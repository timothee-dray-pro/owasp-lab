import { z } from "zod";
import { EVENT_TYPES } from "./types.js";

export const incomingEventSchema = z.object({
  type: z.enum(EVENT_TYPES),
  ip: z.string().min(1).max(64),
  module: z.string().min(1).max(32),
  variant: z.enum(["vuln", "fixed", "lab"]),
  path: z.string().max(2048).default(""),
  method: z.string().max(16).default("GET"),
  status: z.number().int().nullable().default(null),
  details: z.record(z.string(), z.unknown()).default({}),
  timestamp: z.coerce.date().default(() => new Date()),
  source: z.string().max(64).default("lab-flask"),
});

export const eventsPayloadSchema = z.union([
  incomingEventSchema,
  z.array(incomingEventSchema).min(1).max(100),
]);

export const alertsQuerySchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  severity: z.enum(["low", "medium", "high", "critical"]).optional(),
  rule: z.enum(["bruteforce", "scan", "injection", "ssrf"]).optional(),
  ip: z.string().max(64).optional(),
  since: z.coerce.date().optional(),
});

export const statsQuerySchema = z.object({
  minutes: z.coerce.number().int().min(1).max(24 * 60).default(30),
});

export const loginSchema = z.object({
  username: z.string().min(1).max(64),
  password: z.string().min(1).max(256),
});
