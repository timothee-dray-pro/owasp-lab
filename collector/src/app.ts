import { timingSafeEqual } from "node:crypto";
import bcrypt from "bcryptjs";
import { MongoStore } from "connect-mongo";
import express, { type NextFunction, type Request, type Response } from "express";
import { rateLimit } from "express-rate-limit";
import session from "express-session";
import helmet from "helmet";
import mongoose from "mongoose";
import type { Server } from "socket.io";
import type { CollectorConfig } from "./config.js";
import type { DemoResult } from "./demo.js";
import { AlertModel } from "./models/alert.js";
import { EventModel } from "./models/event.js";
import { UserModel } from "./models/user.js";
import { SOCKET_EVENTS } from "./realtime.js";
import type { DetectionEngine } from "./rules/engine.js";
import { alertsQuerySchema, eventsPayloadSchema, loginSchema, statsQuerySchema } from "./schemas.js";
import type { SecurityEvent } from "./types.js";

declare module "express-session" {
  interface SessionData {
    userId?: string;
    username?: string;
  }
}

export interface AppDeps {
  config: CollectorConfig;
  engine: DetectionEngine;
  io?: () => Server | undefined;
  runDemo?: (labUrl: string) => Promise<DemoResult>;
  sessionStore?: session.Store;
}

function sameSecret(expected: string, received: string | undefined): boolean {
  if (!received) return false;
  const a = Buffer.from(expected);
  const b = Buffer.from(received);
  return a.length === b.length && timingSafeEqual(a, b);
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  if (req.session.userId) {
    next();
    return;
  }
  res.status(401).json({ error: "authentication required" });
}

function requireJson(req: Request, res: Response, next: NextFunction): void {
  // Cross-site forms cannot send application/json without a CORS preflight: simple CSRF defence.
  if (!req.is("application/json")) {
    res.status(415).json({ error: "application/json required" });
    return;
  }
  next();
}

export function createSessionMiddleware(config: CollectorConfig, store?: session.Store): express.RequestHandler {
  return session({
    name: "collector.sid",
    secret: config.sessionSecret,
    resave: false,
    saveUninitialized: false,
    store: store ?? MongoStore.create({ mongoUrl: config.mongoUrl, collectionName: "sessions" }),
    cookie: { httpOnly: true, sameSite: "lax", secure: config.secureCookies, maxAge: 8 * 60 * 60 * 1000 },
  });
}

export function createApp(deps: AppDeps): { app: express.Express; sessionMiddleware: express.RequestHandler } {
  const { config, engine } = deps;
  const app = express();
  const sessionMiddleware = createSessionMiddleware(config, deps.sessionStore);
  app.disable("x-powered-by");
  app.set("trust proxy", 1);
  app.use(helmet());
  app.use(express.json({ limit: "256kb" }));

  app.get("/health", (_req, res) => {
    const db = mongoose.connection.readyState === 1 ? "up" : "down";
    res.status(db === "up" ? 200 : 503).json({ status: db === "up" ? "ok" : "degraded", database: db });
  });

  // ------------------------------------------------------------------ ingestion
  app.post("/events", async (req, res) => {
    if (config.apiKey && !sameSecret(config.apiKey, req.get("X-Collector-Key"))) {
      res.status(401).json({ error: "invalid collector key" });
      return;
    }
    const parsed = eventsPayloadSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "invalid event", issues: parsed.error.issues.slice(0, 5) });
      return;
    }
    const events = (Array.isArray(parsed.data) ? parsed.data : [parsed.data]) as SecurityEvent[];
    await EventModel.insertMany(events);
    const drafts = events.flatMap((event) => engine.process(event));
    const alerts = drafts.length ? await AlertModel.insertMany(drafts) : [];
    const io = deps.io?.();
    for (const event of events) {
      io?.emit(SOCKET_EVENTS.event, { type: event.type, ip: event.ip, module: event.module, timestamp: event.timestamp });
    }
    for (const alert of alerts) io?.emit(SOCKET_EVENTS.alert, alert.toJSON());
    res.status(202).json({ accepted: events.length, alerts: alerts.map((a) => a.id) });
  });

  // ------------------------------------------------------------- authentication
  app.use(sessionMiddleware);
  const loginLimiter = rateLimit({ windowMs: 60_000, limit: config.loginAttemptsPerMinute, standardHeaders: "draft-8", legacyHeaders: false });

  app.post("/auth/login", loginLimiter, requireJson, async (req, res) => {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "username and password required" });
      return;
    }
    const user = await UserModel.findOne({ username: parsed.data.username }).lean();
    // Compare against a dummy hash when the user does not exist (constant-time-ish answer).
    const hash = user?.passwordHash ?? "$2b$12$C6UzMDM.H6dfI/f/IKcEeO5D7yQnHq7dvQe5fJ0w1pKQ3w6lI5bKi";
    const valid = await bcrypt.compare(parsed.data.password, hash);
    if (!user || !valid) {
      res.status(401).json({ error: "invalid credentials" });
      return;
    }
    req.session.regenerate((err) => {
      if (err) {
        res.status(500).json({ error: "session error" });
        return;
      }
      req.session.userId = String(user._id);
      req.session.username = user.username;
      res.json({ username: user.username });
    });
  });

  app.post("/auth/logout", requireJson, (req, res) => {
    req.session.destroy(() => {
      res.clearCookie("collector.sid");
      res.status(204).end();
    });
  });

  app.get("/auth/me", requireAuth, (req, res) => {
    res.json({ username: req.session.username });
  });

  // ------------------------------------------------------------------- queries
  app.get("/alerts", requireAuth, async (req, res) => {
    const parsed = alertsQuerySchema.safeParse(req.query);
    if (!parsed.success) {
      res.status(400).json({ error: "invalid query", issues: parsed.error.issues.slice(0, 5) });
      return;
    }
    const { page, limit, severity, rule, ip, since } = parsed.data;
    const filter: Record<string, unknown> = {};
    if (severity) filter.severity = severity;
    if (rule) filter.rule = rule;
    if (ip) filter.ip = ip;
    if (since) filter.createdAt = { $gte: since };
    const [items, total] = await Promise.all([
      AlertModel.find(filter).sort({ createdAt: -1 }).skip((page - 1) * limit).limit(limit).lean(),
      AlertModel.countDocuments(filter),
    ]);
    res.json({ items, page, limit, total, pages: Math.ceil(total / limit) });
  });

  app.get("/alerts/:id", requireAuth, async (req, res) => {
    const id = String(req.params.id);
    if (!mongoose.isValidObjectId(id)) {
      res.status(400).json({ error: "invalid id" });
      return;
    }
    const alert = await AlertModel.findById(id).lean();
    if (!alert) {
      res.status(404).json({ error: "alert not found" });
      return;
    }
    res.json(alert);
  });

  app.get("/stats", requireAuth, async (req, res) => {
    const parsed = statsQuerySchema.safeParse(req.query);
    if (!parsed.success) {
      res.status(400).json({ error: "invalid query" });
      return;
    }
    const since = new Date(Date.now() - parsed.data.minutes * 60_000);
    const [perMinute, byType, bySeverity, eventsTotal, alertsTotal] = await Promise.all([
      EventModel.aggregate<{ _id: { minute: Date; type: string }; count: number }>([
        { $match: { timestamp: { $gte: since } } },
        { $group: { _id: { minute: { $dateTrunc: { date: "$timestamp", unit: "minute" } }, type: "$type" }, count: { $sum: 1 } } },
        { $sort: { "_id.minute": 1 } },
      ]),
      EventModel.aggregate<{ _id: string; count: number }>([
        { $match: { timestamp: { $gte: since } } },
        { $group: { _id: "$type", count: { $sum: 1 } } },
      ]),
      AlertModel.aggregate<{ _id: string; count: number }>([
        { $match: { createdAt: { $gte: since } } },
        { $group: { _id: "$severity", count: { $sum: 1 } } },
      ]),
      EventModel.estimatedDocumentCount(),
      AlertModel.estimatedDocumentCount(),
    ]);
    const minutes = new Map<string, Record<string, number>>();
    for (const row of perMinute) {
      const key = row._id.minute.toISOString();
      const bucket = minutes.get(key) ?? {};
      bucket[row._id.type] = row.count;
      minutes.set(key, bucket);
    }
    res.json({
      since: since.toISOString(),
      minutes: parsed.data.minutes,
      eventsTotal,
      alertsTotal,
      eventsByType: Object.fromEntries(byType.map((r) => [r._id, r.count])),
      alertsBySeverity: Object.fromEntries(bySeverity.map((r) => [r._id, r.count])),
      perMinute: [...minutes.entries()].map(([minute, counts]) => ({ minute, counts })),
    });
  });

  // ---------------------------------------------------------------------- demo
  let demoRunning = false;
  app.post("/demo/bruteforce", requireAuth, requireJson, (req, res) => {
    if (!deps.runDemo) {
      res.status(503).json({ error: "demo disabled" });
      return;
    }
    if (demoRunning) {
      res.status(409).json({ error: "demo already running" });
      return;
    }
    demoRunning = true;
    deps
      .runDemo(config.labUrl)
      .then((result) => console.info("demo bruteforce", JSON.stringify(result)))
      .catch((err: unknown) => console.error("demo bruteforce failed", err))
      .finally(() => {
        demoRunning = false;
      });
    res.status(202).json({ started: true, target: `${config.labUrl}/a09/fixed/login` });
  });

  app.use((_req, res) => {
    res.status(404).json({ error: "not found" });
  });
  // Generic error handler: never leak stack traces (A05).
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    console.error(err);
    res.status(500).json({ error: "internal error" });
  });
  return { app, sessionMiddleware };
}
