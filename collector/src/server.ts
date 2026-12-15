import { createServer, type Server as HttpServer } from "node:http";
import type session from "express-session";
import type { Server } from "socket.io";
import { createApp } from "./app.js";
import type { CollectorConfig } from "./config.js";
import { runBruteforceDemo } from "./demo.js";
import { createRealtime } from "./realtime.js";
import { loadRules } from "./rules/config.js";
import { DetectionEngine } from "./rules/engine.js";

export interface Collector {
  httpServer: HttpServer;
  io: Server;
  engine: DetectionEngine;
}

export function buildCollector(
  config: CollectorConfig,
  options: { sessionStore?: session.Store; runDemo?: typeof runBruteforceDemo } = {},
): Collector {
  const engine = new DetectionEngine(loadRules(config.rulesPath));
  const holder: { io?: Server } = {};
  const { app, sessionMiddleware } = createApp({
    config,
    engine,
    io: () => holder.io,
    runDemo: options.runDemo ?? ((labUrl) => runBruteforceDemo(labUrl)),
    sessionStore: options.sessionStore,
  });
  const httpServer = createServer(app);
  const io = createRealtime(httpServer, sessionMiddleware);
  holder.io = io;
  return { httpServer, io, engine };
}
