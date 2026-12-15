export type Severity = "low" | "medium" | "high" | "critical";
export type RuleName = "bruteforce" | "scan" | "injection" | "ssrf";

export interface Alert {
  _id: string;
  rule: RuleName;
  severity: Severity;
  ip: string;
  title: string;
  description: string;
  module: string;
  evidence: Record<string, unknown>;
  eventCount: number;
  firstSeen: string;
  lastSeen: string;
  createdAt: string;
}

export interface AlertPage {
  items: Alert[];
  page: number;
  limit: number;
  total: number;
  pages: number;
}

export interface Stats {
  since: string;
  minutes: number;
  eventsTotal: number;
  alertsTotal: number;
  eventsByType: Record<string, number>;
  alertsBySeverity: Partial<Record<Severity, number>>;
  perMinute: { minute: string; counts: Record<string, number> }[];
}

export interface LiveEvent {
  type: string;
  ip: string;
  module: string;
  timestamp: string;
}
