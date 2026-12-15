import type { RuleName, Severity } from "./types";

export const SEVERITY_LABEL: Record<Severity, string> = {
  low: "Faible",
  medium: "Moyenne",
  high: "Élevée",
  critical: "Critique",
};

export const SEVERITY_STYLE: Record<Severity, string> = {
  low: "bg-slate-700 text-slate-100",
  medium: "bg-amber-500/20 text-amber-300 ring-1 ring-amber-500/40",
  high: "bg-orange-500/20 text-orange-300 ring-1 ring-orange-500/40",
  critical: "bg-red-500/20 text-red-300 ring-1 ring-red-500/50",
};

export const RULE_LABEL: Record<RuleName, string> = {
  bruteforce: "Brute force",
  scan: "Scan",
  injection: "Injection",
  ssrf: "SSRF",
};

export const EVENT_COLORS: Record<string, string> = {
  http_request: "#64748b",
  auth_failure: "#f97316",
  rate_limited: "#eab308",
  outbound_request: "#ef4444",
  ssrf_blocked: "#a855f7",
  token_rejected: "#ec4899",
  access_denied: "#14b8a6",
  csrf_failure: "#22d3ee",
  integrity_failure: "#84cc16",
  auth_success: "#22c55e",
  server_error: "#f43f5e",
};

export function formatTime(iso: string): string {
  return new Date(iso).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
