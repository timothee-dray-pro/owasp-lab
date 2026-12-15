export const EVENT_TYPES = [
  "http_request",
  "auth_failure",
  "auth_success",
  "rate_limited",
  "outbound_request",
  "ssrf_blocked",
  "csrf_failure",
  "integrity_failure",
  "token_rejected",
  "access_denied",
  "server_error",
] as const;

export type EventType = (typeof EVENT_TYPES)[number];
export type Severity = "low" | "medium" | "high" | "critical";
export type RuleName = "bruteforce" | "scan" | "injection" | "ssrf";

/** A security event as received on POST /events (see shared/events.py in the lab). */
export interface SecurityEvent {
  type: EventType;
  ip: string;
  module: string;
  variant: "vuln" | "fixed" | "lab";
  path: string;
  method: string;
  status: number | null;
  details: Record<string, unknown>;
  timestamp: Date;
  source: string;
}

/** Alert produced by the detection engine, before persistence. */
export interface AlertDraft {
  rule: RuleName;
  severity: Severity;
  ip: string;
  title: string;
  description: string;
  module: string;
  evidence: Record<string, unknown>;
  eventCount: number;
  firstSeen: Date;
  lastSeen: Date;
}
