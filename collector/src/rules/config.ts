import { readFileSync } from "node:fs";
import { z } from "zod";

const severity = z.enum(["low", "medium", "high", "critical"]);

export const rulesSchema = z.object({
  bruteforce: z.object({
    enabled: z.boolean(),
    severity,
    eventTypes: z.array(z.string()).min(1),
    threshold: z.number().int().positive(),
    windowSeconds: z.number().positive(),
    cooldownSeconds: z.number().nonnegative(),
  }),
  scan: z.object({
    enabled: z.boolean(),
    severity,
    threshold: z.number().int().positive(),
    windowSeconds: z.number().positive(),
    cooldownSeconds: z.number().nonnegative(),
  }),
  injection: z.object({
    enabled: z.boolean(),
    severity,
    cooldownSeconds: z.number().nonnegative(),
    patterns: z
      .array(z.object({ name: z.string(), kind: z.string(), regex: z.string() }))
      .min(1),
  }),
  ssrf: z.object({
    enabled: z.boolean(),
    severity,
    blockedSeverity: severity,
    cooldownSeconds: z.number().nonnegative(),
  }),
});

export type RulesConfig = z.infer<typeof rulesSchema>;

export function loadRules(path: string): RulesConfig {
  return rulesSchema.parse(JSON.parse(readFileSync(path, "utf-8")));
}
