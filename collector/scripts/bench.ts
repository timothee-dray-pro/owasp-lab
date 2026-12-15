/**
 * Performance check (cahier des charges §9): REST queries must stay under 200 ms
 * with 10 000 events stored. Uses an in-memory MongoDB and the real Express app.
 *   npm run bench
 */
import type { AddressInfo } from "node:net";
import session from "express-session";
import { MongoMemoryServer } from "mongodb-memory-server";
import mongoose from "mongoose";
import request from "supertest";
import { loadConfig } from "../src/config.js";
import { AlertModel } from "../src/models/alert.js";
import { EventModel } from "../src/models/event.js";
import { ensureDashboardUser } from "../src/models/user.js";
import { buildCollector } from "../src/server.js";

const EVENTS = 10_000;
const ALERTS = 500;
const RUNS = 50;
const TYPES = ["http_request", "auth_failure", "rate_limited", "outbound_request", "ssrf_blocked"] as const;

const mongo = await MongoMemoryServer.create();
await mongoose.connect(mongo.getUri("bench"));
await mongoose.syncIndexes();
const now = Date.now();
await EventModel.insertMany(
  Array.from({ length: EVENTS }, (_, i) => ({
    type: TYPES[i % TYPES.length],
    ip: `10.0.${Math.floor(i / 250) % 256}.${i % 250}`,
    module: `a0${(i % 9) + 1}`,
    variant: i % 2 ? "vuln" : "fixed",
    path: `/p${i % 100}`,
    method: "GET",
    status: 200,
    details: { params: { q: `v${i}` } },
    timestamp: new Date(now - (i % 1800) * 1000),
  })),
);
await AlertModel.insertMany(
  Array.from({ length: ALERTS }, (_, i) => ({
    rule: (["bruteforce", "scan", "injection", "ssrf"] as const)[i % 4],
    severity: (["low", "medium", "high", "critical"] as const)[i % 4],
    ip: `10.0.0.${i % 250}`,
    title: `bench ${i}`,
    description: "bench",
    evidence: { events: [] },
    firstSeen: new Date(now - i * 1000),
    lastSeen: new Date(now - i * 1000),
  })),
);
const config = { ...loadConfig(), mongoUrl: mongo.getUri("bench"), dashboardPassword: "bench-password" };
await ensureDashboardUser(config.dashboardUser, config.dashboardPassword, 4);
const { httpServer, io } = buildCollector(config, { sessionStore: new session.MemoryStore() });
await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
const base = `http://127.0.0.1:${(httpServer.address() as AddressInfo).port}`;
const agent = request.agent(base);
await agent.post("/auth/login").send({ username: config.dashboardUser, password: config.dashboardPassword }).expect(200);

async function measure(path: string): Promise<{ path: string; p50: number; p95: number; max: number }> {
  const samples: number[] = [];
  for (let i = 0; i < RUNS; i++) {
    const start = performance.now();
    await agent.get(path).expect(200);
    samples.push(performance.now() - start);
  }
  samples.sort((a, b) => a - b);
  const pick = (q: number): number => Number(samples[Math.min(samples.length - 1, Math.floor(q * samples.length))]?.toFixed(1));
  return { path, p50: pick(0.5), p95: pick(0.95), max: pick(1) };
}

const results = [];
for (const path of ["/alerts?limit=20", "/alerts?rule=bruteforce&severity=low&page=3", "/alerts?ip=10.0.0.42", "/stats?minutes=30"]) {
  results.push(await measure(path));
}
console.info(`${EVENTS} événements, ${ALERTS} alertes, ${RUNS} requêtes par route (ms)`);
console.table(results);
const worst = Math.max(...results.map((r) => r.p95));
console.info(worst < 200 ? `OK : p95 max = ${worst} ms < 200 ms` : `ÉCHEC : p95 max = ${worst} ms`);
await io.close();
await mongoose.disconnect();
await mongo.stop();
process.exit(worst < 200 ? 0 : 1);
