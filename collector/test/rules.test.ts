import { describe, expect, it } from "vitest";
import { loadRules, rulesSchema } from "../src/rules/config.js";
import { DetectionEngine } from "../src/rules/engine.js";
import { hostOf, isInternalHost } from "../src/rules/network.js";
import { at, event, testConfig } from "./helpers.js";

const rules = loadRules(testConfig().rulesPath);
const engine = (): DetectionEngine => new DetectionEngine(rules);

describe("règle bruteforce", () => {
  it("déclenche au 5e échec d'une même IP dans la fenêtre", () => {
    const e = engine();
    const alerts = [0, 5, 10, 15, 20].flatMap((s) => e.process(event({ timestamp: at(s) })));
    expect(alerts).toHaveLength(1);
    expect(alerts[0]).toMatchObject({ rule: "bruteforce", severity: "high", ip: "203.0.113.7", eventCount: 5 });
    expect(alerts[0]?.evidence.targetedUsers).toEqual(["admin"]);
  });

  it("ne déclenche pas sous le seuil ou hors fenêtre", () => {
    const e = engine();
    expect([0, 1, 2, 3].flatMap((s) => e.process(event({ timestamp: at(s) })))).toHaveLength(0);
    const spaced = engine();
    expect([0, 30, 61, 92, 123].flatMap((s) => spaced.process(event({ timestamp: at(s) })))).toHaveLength(0);
  });

  it("compte les IP séparément", () => {
    const e = engine();
    const alerts = [0, 1, 2, 3, 4].flatMap((s) =>
      e.process(event({ ip: `198.51.100.${s}`, timestamp: at(s) })),
    );
    expect(alerts).toHaveLength(0);
  });

  it("respecte le délai de refroidissement puis ré-alerte", () => {
    const e = engine();
    const first = [0, 1, 2, 3, 4, 5, 6].flatMap((s) => e.process(event({ timestamp: at(s) })));
    expect(first).toHaveLength(1);
    const later = [70, 71, 72, 73, 74].flatMap((s) => e.process(event({ timestamp: at(s) })));
    expect(later).toHaveLength(1);
  });

  it("ignore les succès d'authentification", () => {
    const e = engine();
    expect([0, 1, 2, 3, 4, 5].flatMap((s) => e.process(event({ type: "auth_success", timestamp: at(s) })))).toEqual([]);
  });
});

describe("règle scan", () => {
  const notFound = (path: string, s: number) =>
    event({ type: "http_request", status: 404, path, method: "GET", timestamp: at(s), details: { params: {} } });

  it("déclenche à 10 chemins distincts en 404", () => {
    const e = engine();
    const alerts = Array.from({ length: 10 }, (_, i) => e.process(notFound(`/a01/vuln/p${i}`, i))).flat();
    expect(alerts).toHaveLength(1);
    expect(alerts[0]).toMatchObject({ rule: "scan", severity: "medium" });
  });

  it("ne déclenche pas sur le même chemin répété ni sur des 200", () => {
    const e = engine();
    expect(Array.from({ length: 20 }, (_, i) => e.process(notFound("/same", i))).flat()).toHaveLength(0);
    const ok = Array.from({ length: 20 }, (_, i) =>
      e.process(event({ type: "http_request", status: 200, path: `/p${i}`, timestamp: at(i), details: {} })),
    ).flat();
    expect(ok).toHaveLength(0);
  });
});

describe("règle injection", () => {
  const request = (params: Record<string, string>, s = 0) =>
    event({ type: "http_request", status: 200, timestamp: at(s), details: { params } });

  it.each([
    ["sql-comment", "admin'--"],
    ["sql-tautology", "' OR '1'='1"],
    ["sql-union", "x' UNION SELECT username, password FROM users--"],
    ["sql-time", "1 OR pg_sleep(2)"],
    ["xss-script", "<script>alert(1)</script>"],
    ["xss-handler", '<img src=x onerror="alert(1)">'],
    ["yaml-python-tag", "!!python/object/new:tuple"],
  ])("détecte %s", (pattern, value) => {
    const alerts = engine().process(request({ q: value }));
    expect(alerts).toHaveLength(1);
    expect(alerts[0]?.evidence).toMatchObject({ parameter: "q", pattern });
  });

  it("ne déclenche pas sur des valeurs normales", () => {
    const e = engine();
    for (const value of ["clavier", "O'Neil", "rock and roll", "SELECT un produit", "a < b"]) {
      expect(e.process(request({ q: value }))).toEqual([]);
    }
  });

  it("applique le refroidissement par IP et par type", () => {
    const e = engine();
    expect(e.process(request({ q: "<script>" }, 0))).toHaveLength(1);
    expect(e.process(request({ q: "<script>" }, 1))).toHaveLength(0);
    expect(e.process(request({ q: "' OR 1=1--" }, 2))).toHaveLength(1);
  });

  it("ignore les événements sans paramètres", () => {
    expect(engine().process(event({ type: "http_request", details: {} }))).toEqual([]);
  });
});

describe("règle SSRF", () => {
  const outbound = (url: string, type: "outbound_request" | "ssrf_blocked" = "outbound_request", s = 0) =>
    event({ type, timestamp: at(s), details: { url }, module: "a10" });

  it.each([
    "http://127.0.0.1:8169/latest/meta-data/",
    "http://2130706433:8169/",
    "http://example.com@127.0.0.1/",
    "http://[::1]:8169/",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.1.2.3/",
    "http://lab-flask:5000/",
  ])("déclenche une alerte critique pour %s", (url) => {
    const alerts = engine().process(outbound(url));
    expect(alerts).toHaveLength(1);
    expect(alerts[0]?.severity).toBe("critical");
  });

  it("alerte en sévérité moyenne quand la requête a été bloquée", () => {
    const alerts = engine().process(outbound("http://127.0.0.1/", "ssrf_blocked"));
    expect(alerts[0]).toMatchObject({ severity: "medium", evidence: { blocked: true } });
  });

  it("ne déclenche pas pour une adresse publique ou une URL invalide", () => {
    const e = engine();
    expect(e.process(outbound("https://example.com/"))).toEqual([]);
    expect(e.process(outbound("https://93.184.215.14/"))).toEqual([]);
    expect(e.process(outbound("not a url"))).toEqual([]);
  });
});

describe("configuration", () => {
  it("permet de désactiver une règle", () => {
    const e = new DetectionEngine({ ...rules, bruteforce: { ...rules.bruteforce, enabled: false } });
    expect([0, 1, 2, 3, 4, 5].flatMap((s) => e.process(event({ timestamp: at(s) })))).toEqual([]);
  });

  it("rejette un fichier de règles invalide", () => {
    expect(() => rulesSchema.parse({ ...rules, scan: { ...rules.scan, threshold: -1 } })).toThrow();
  });

  it("reset() vide l'état", () => {
    const e = engine();
    [0, 1, 2, 3].forEach((s) => e.process(event({ timestamp: at(s) })));
    e.reset();
    expect(e.process(event({ timestamp: at(4) }))).toEqual([]);
  });

  it("classe les hôtes", () => {
    expect(isInternalHost("192.168.1.10")).toBe(true);
    expect(isInternalHost("172.20.0.5")).toBe(true);
    expect(isInternalHost("172.32.0.5")).toBe(false);
    expect(isInternalHost("fd12:3456::1")).toBe(true);
    expect(isInternalHost("::ffff:127.0.0.1")).toBe(true);
    expect(isInternalHost("2606:4700::1111")).toBe(false);
    expect(isInternalHost("api.internal")).toBe(true);
    expect(isInternalHost("example.com")).toBe(false);
    expect(hostOf("http://0x7f.1/")).toBe("127.0.0.1");
  });
});
