import request from "supertest";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { AlertModel } from "../src/models/alert.js";
import { EventModel } from "../src/models/event.js";
import { API_KEY, USER, clearCollections, event, shutdownMongo, startHarness, type Harness } from "./helpers.js";

let h: Harness;

beforeAll(async () => {
  h = await startHarness();
});
afterAll(async () => {
  await h.stop();
  await shutdownMongo();
});
beforeEach(async () => {
  await clearCollections();
  h.collector.engine.reset();
});

async function loggedIn(): Promise<ReturnType<typeof request.agent>> {
  const agent = request.agent(h.url);
  await agent.post("/auth/login").send(USER).expect(200);
  return agent;
}

const post = (body: unknown, key: string | null = API_KEY) => {
  const req = request(h.url).post("/events");
  return (key ? req.set("X-Collector-Key", key) : req).send(body as object);
};

describe("POST /events", () => {
  it("exige la clé du collecteur", async () => {
    await post(event(), null).expect(401);
    await post(event(), "wrong").expect(401);
  });

  it("valide le schéma", async () => {
    const res = await post({ type: "nope", ip: "1.2.3.4" }).expect(400);
    expect(res.body.error).toBe("invalid event");
  });

  it("stocke les événements et crée une alerte brute force", async () => {
    const now = Date.now();
    const batch = Array.from({ length: 5 }, (_, i) => event({ timestamp: new Date(now + i * 1000) }));
    const res = await post(batch).expect(202);
    expect(res.body.accepted).toBe(5);
    expect(res.body.alerts).toHaveLength(1);
    expect(await EventModel.countDocuments()).toBe(5);
    const alert = await AlertModel.findOne().lean();
    expect(alert).toMatchObject({ rule: "bruteforce", ip: "203.0.113.7", eventCount: 5 });
  });
});

describe("authentification", () => {
  it("refuse l'accès sans session", async () => {
    for (const path of ["/alerts", "/stats", "/auth/me", "/alerts/000000000000000000000000"]) {
      await request(h.url).get(path).expect(401);
    }
  });

  it("refuse un mauvais mot de passe et un corps non JSON", async () => {
    await request(h.url).post("/auth/login").send({ username: USER.username, password: "bad" }).expect(401);
    await request(h.url).post("/auth/login").send({ username: "ghost", password: "bad" }).expect(401);
    await request(h.url).post("/auth/login").send({}).expect(400);
    await request(h.url).post("/auth/login").type("form").send("username=a&password=b").expect(415);
  });

  it("ouvre une session HttpOnly et la ferme", async () => {
    const login = await request(h.url).post("/auth/login").send(USER).expect(200);
    const cookie = String(login.headers["set-cookie"]);
    expect(cookie).toMatch(/collector\.sid=.*HttpOnly.*SameSite=Lax/i);
    const agent = await loggedIn();
    await agent.get("/auth/me").expect(200, { username: USER.username });
    await agent.post("/auth/logout").send({}).expect(204);
    await agent.get("/auth/me").expect(401);
  });
});

describe("consultation", () => {
  beforeEach(async () => {
    const base = Date.now();
    await AlertModel.insertMany(
      Array.from({ length: 25 }, (_, i) => ({
        rule: i % 2 ? "bruteforce" : "injection",
        severity: i % 5 === 0 ? "critical" : "high",
        ip: i < 3 ? "198.51.100.1" : "203.0.113.7",
        title: `alerte ${i}`,
        description: "test",
        firstSeen: new Date(base),
        lastSeen: new Date(base),
      })),
    );
  });

  it("pagine et filtre les alertes", async () => {
    const agent = await loggedIn();
    const page1 = await agent.get("/alerts?limit=10").expect(200);
    expect(page1.body).toMatchObject({ page: 1, limit: 10, total: 25, pages: 3 });
    expect(page1.body.items).toHaveLength(10);
    const page3 = await agent.get("/alerts?limit=10&page=3").expect(200);
    expect(page3.body.items).toHaveLength(5);
    expect((await agent.get("/alerts?rule=bruteforce").expect(200)).body.total).toBe(12);
    expect((await agent.get("/alerts?severity=critical").expect(200)).body.total).toBe(5);
    expect((await agent.get("/alerts?ip=198.51.100.1").expect(200)).body.total).toBe(3);
    expect((await agent.get("/alerts?since=2999-01-01").expect(200)).body.total).toBe(0);
    await agent.get("/alerts?limit=1000").expect(400);
  });

  it("renvoie le détail d'une alerte", async () => {
    const agent = await loggedIn();
    const { body } = await agent.get("/alerts?limit=1").expect(200);
    const id = body.items[0]._id as string;
    const detail = await agent.get(`/alerts/${id}`).expect(200);
    expect(detail.body._id).toBe(id);
    await agent.get("/alerts/not-an-id").expect(400);
    await agent.get("/alerts/000000000000000000000000").expect(404);
  });

  it("calcule les statistiques par type et par minute", async () => {
    await post([event(), event({ type: "http_request", status: 200 }), event()].map((e) => ({ ...e, timestamp: new Date() }))).expect(202);
    const agent = await loggedIn();
    const { body } = await agent.get("/stats?minutes=60").expect(200);
    expect(body.eventsByType).toMatchObject({ auth_failure: 2, http_request: 1 });
    expect(body.perMinute.length).toBeGreaterThanOrEqual(1);
    expect(body.alertsBySeverity).toMatchObject({ critical: 5, high: 20 });
    await agent.get("/stats?minutes=0").expect(400);
  });
});

describe("divers", () => {
  it("health, 404 JSON et en-têtes helmet", async () => {
    const res = await request(h.url).get("/health").expect(200);
    expect(res.body).toEqual({ status: "ok", database: "up" });
    expect(res.headers["x-powered-by"]).toBeUndefined();
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    await request(h.url).get("/nope").expect(404, { error: "not found" });
  });

  it("lance le scénario de démonstration une fois à la fois", async () => {
    const agent = await loggedIn();
    await request(h.url).post("/demo/bruteforce").send({}).expect(401);
    const res = await agent.post("/demo/bruteforce").send({}).expect(202);
    expect(res.body.target).toMatch(/a09\/fixed\/login$/);
    expect(h.demoCalls).toContain("http://127.0.0.1:5999");
  });
});

describe("limitation des connexions (doit rester le dernier test du fichier)", () => {
  it("renvoie 429 après trop de tentatives", async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 30; i++) {
      const res = await request(h.url).post("/auth/login").send({ username: USER.username, password: `bad${i}` });
      statuses.push(res.status);
    }
    expect(statuses).toContain(429);
    expect(statuses.filter((s) => s === 401).length).toBeLessThanOrEqual(25);
  });
});
