import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";

export interface CollectorConfig {
  port: number;
  host: string;
  mongoUrl: string;
  apiKey: string;
  sessionSecret: string;
  secureCookies: boolean;
  dashboardUser: string;
  dashboardPassword: string;
  labUrl: string;
  rulesPath: string;
  corsOrigin: string | null;
  loginAttemptsPerMinute: number;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): CollectorConfig {
  const sessionSecret = env.SESSION_SECRET ?? randomBytes(32).toString("hex");
  if (!env.SESSION_SECRET) console.warn("SESSION_SECRET absent : secret aléatoire (sessions perdues au redémarrage)");
  if (!env.COLLECTOR_API_KEY) console.warn("COLLECTOR_API_KEY absent : POST /events n'exige pas de clé");
  return {
    port: Number(env.PORT ?? 4000),
    host: env.HOST ?? "127.0.0.1",
    mongoUrl: env.MONGO_URL ?? "mongodb://127.0.0.1:27017/owasp_lab_events",
    apiKey: env.COLLECTOR_API_KEY ?? "",
    sessionSecret,
    secureCookies: env.SECURE_COOKIES === "true",
    dashboardUser: env.DASHBOARD_USER ?? "analyste",
    dashboardPassword: env.DASHBOARD_PASSWORD ?? "change-me-lab-only",
    labUrl: env.LAB_URL ?? "http://127.0.0.1:5000",
    rulesPath: env.RULES_PATH ?? fileURLToPath(new URL("../rules.json", import.meta.url)),
    corsOrigin: env.CORS_ORIGIN ?? null,
    loginAttemptsPerMinute: Number(env.LOGIN_ATTEMPTS_PER_MINUTE ?? 5),
  };
}
