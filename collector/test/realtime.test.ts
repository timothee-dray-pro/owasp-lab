import { io as connect, type Socket } from "socket.io-client";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { API_KEY, USER, clearCollections, event, shutdownMongo, startHarness, type Harness } from "./helpers.js";

let h: Harness;

beforeAll(async () => {
  h = await startHarness();
  await clearCollections();
});
afterAll(async () => {
  await h.stop();
  await shutdownMongo();
});

function open(cookie?: string): Socket {
  return connect(h.url, {
    transports: ["websocket"],
    extraHeaders: cookie ? { Cookie: cookie } : {},
    reconnection: false,
  });
}

describe("WebSocket", () => {
  it("refuse une connexion sans session", async () => {
    const socket = open();
    const error = await new Promise<Error>((resolve) => socket.on("connect_error", resolve));
    expect(error.message).toBe("unauthorized");
    socket.close();
  });

  it("pousse l'alerte brute force en temps réel à un analyste connecté", async () => {
    const login = await request(h.url).post("/auth/login").send(USER).expect(200);
    const cookie = (login.headers["set-cookie"] as unknown as string[]).map((c) => c.split(";")[0]).join("; ");
    const socket = open(cookie);
    await new Promise<void>((resolve, reject) => {
      socket.on("connect", resolve);
      socket.on("connect_error", reject);
    });
    const received = new Promise<Record<string, unknown>>((resolve) => socket.on("alert", resolve));
    const events: string[] = [];
    socket.on("event", (e: { type: string }) => events.push(e.type));

    const now = Date.now();
    await request(h.url)
      .post("/events")
      .set("X-Collector-Key", API_KEY)
      .send(Array.from({ length: 6 }, (_, i) => ({ ...event({ ip: "192.0.2.50" }), timestamp: new Date(now + i) })))
      .expect(202);

    const alert = await received;
    expect(alert).toMatchObject({ rule: "bruteforce", ip: "192.0.2.50", severity: "high" });
    expect(events.length).toBeGreaterThanOrEqual(1);
    socket.close();
  });
});
