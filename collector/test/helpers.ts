import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import session from "express-session";
import { MongoMemoryServer } from "mongodb-memory-server";
import mongoose from "mongoose";
import type { CollectorConfig } from "../src/config.js";
import type { DemoResult } from "../src/demo.js";
import { ensureDashboardUser } from "../src/models/user.js";
import { buildCollector, type Collector } from "../src/server.js";
import type { SecurityEvent } from "../src/types.js";

export const API_KEY = "test-collector-key";
export const USER = { username: "analyste", password: "test-password" };

export function testConfig(mongoUrl = "mongodb://unused"): CollectorConfig {
  return {
    port: 0,
    host: "127.0.0.1",
    mongoUrl,
    apiKey: API_KEY,
    sessionSecret: "test-session-secret",
    secureCookies: false,
    dashboardUser: USER.username,
    dashboardPassword: USER.password,
    labUrl: "http://127.0.0.1:5999",
    rulesPath: fileURLToPath(new URL("../rules.json", import.meta.url)),
    corsOrigin: null,
    loginAttemptsPerMinute: 25,
  };
}

export interface Harness {
  collector: Collector;
  url: string;
  demoCalls: string[];
  stop: () => Promise<void>;
}

let mongo: MongoMemoryServer | undefined;

export async function startHarness(): Promise<Harness> {
  mongo ??= await MongoMemoryServer.create();
  if (mongoose.connection.readyState !== 1) await mongoose.connect(mongo.getUri());
  await mongoose.syncIndexes();
  await ensureDashboardUser(USER.username, USER.password, 4);
  const demoCalls: string[] = [];
  const collector = buildCollector(testConfig(mongo.getUri()), {
    sessionStore: new session.MemoryStore(),
    runDemo: async (labUrl: string): Promise<DemoResult> => {
      demoCalls.push(labUrl);
      return { target: labUrl, attempts: 0, statuses: [] };
    },
  });
  await new Promise<void>((resolve) => collector.httpServer.listen(0, "127.0.0.1", resolve));
  const { port } = collector.httpServer.address() as AddressInfo;
  return {
    collector,
    url: `http://127.0.0.1:${port}`,
    demoCalls,
    stop: async () => {
      await collector.io.close();
    },
  };
}

export async function clearCollections(): Promise<void> {
  const db = mongoose.connection.db;
  if (!db) return;
  await Promise.all(["events", "alerts"].map((name) => db.collection(name).deleteMany({})));
}

export async function shutdownMongo(): Promise<void> {
  await mongoose.disconnect();
  await mongo?.stop();
  mongo = undefined;
}

export function event(overrides: Partial<SecurityEvent> = {}): SecurityEvent {
  return {
    type: "auth_failure",
    ip: "203.0.113.7",
    module: "a09",
    variant: "fixed",
    path: "/login",
    method: "POST",
    status: 403,
    details: { username: "admin" },
    timestamp: new Date("2026-12-15T10:00:00Z"),
    source: "lab-flask",
    ...overrides,
  };
}

export function at(seconds: number): Date {
  return new Date(Date.parse("2026-12-15T10:00:00Z") + seconds * 1000);
}
