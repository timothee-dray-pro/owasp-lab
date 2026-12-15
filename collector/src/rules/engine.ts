import type { AlertDraft, RuleName, SecurityEvent, Severity } from "../types.js";
import type { RulesConfig } from "./config.js";
import { hostOf, isInternalHost } from "./network.js";

const MAX_EVIDENCE_EVENTS = 10;

interface CompiledPattern {
  name: string;
  kind: string;
  regex: RegExp;
}

function summarize(event: SecurityEvent): Record<string, unknown> {
  return {
    type: event.type,
    timestamp: event.timestamp.toISOString(),
    module: event.module,
    variant: event.variant,
    method: event.method,
    path: event.path,
    status: event.status,
    details: event.details,
  };
}

/**
 * Stateful detection engine. State (sliding windows, cooldowns) lives in memory:
 * enough for one collector instance (see docs/decisions/0007).
 * Time is taken from the event timestamps, which makes the engine deterministic.
 */
export class DetectionEngine {
  private readonly windows = new Map<string, SecurityEvent[]>();
  private readonly cooldowns = new Map<string, number>();
  private readonly patterns: CompiledPattern[];

  constructor(private readonly rules: RulesConfig) {
    this.patterns = rules.injection.patterns.map((p) => ({
      name: p.name,
      kind: p.kind,
      regex: new RegExp(p.regex, "i"),
    }));
  }

  process(event: SecurityEvent): AlertDraft[] {
    const alerts: AlertDraft[] = [];
    const push = (alert: AlertDraft | null): void => {
      if (alert) alerts.push(alert);
    };
    if (this.rules.bruteforce.enabled) push(this.bruteforce(event));
    if (this.rules.scan.enabled) push(this.scan(event));
    if (this.rules.injection.enabled) push(this.injection(event));
    if (this.rules.ssrf.enabled) push(this.ssrf(event));
    return alerts;
  }

  reset(): void {
    this.windows.clear();
    this.cooldowns.clear();
  }

  private inCooldown(rule: RuleName, ip: string, now: number, seconds: number): boolean {
    const key = `${rule}:${ip}`;
    const until = this.cooldowns.get(key);
    if (until !== undefined && now < until) return true;
    this.cooldowns.set(key, now + seconds * 1000);
    return false;
  }

  private slide(key: string, event: SecurityEvent, windowSeconds: number): SecurityEvent[] {
    const now = event.timestamp.getTime();
    const kept = (this.windows.get(key) ?? []).filter(
      (e) => now - e.timestamp.getTime() < windowSeconds * 1000,
    );
    kept.push(event);
    this.windows.set(key, kept);
    return kept;
  }

  private draft(
    rule: RuleName,
    severity: Severity,
    events: SecurityEvent[],
    title: string,
    description: string,
    extra: Record<string, unknown> = {},
  ): AlertDraft {
    const first = events[0];
    const last = events[events.length - 1];
    if (!first || !last) throw new Error("an alert needs at least one event");
    return {
      rule,
      severity,
      ip: last.ip,
      title,
      description,
      module: last.module,
      evidence: { ...extra, events: events.slice(-MAX_EVIDENCE_EVENTS).map(summarize) },
      eventCount: events.length,
      firstSeen: first.timestamp,
      lastSeen: last.timestamp,
    };
  }

  /** More than N authentication failures from one IP within T seconds. */
  private bruteforce(event: SecurityEvent): AlertDraft | null {
    const cfg = this.rules.bruteforce;
    if (!cfg.eventTypes.includes(event.type)) return null;
    const events = this.slide(`bruteforce:${event.ip}`, event, cfg.windowSeconds);
    if (events.length < cfg.threshold) return null;
    if (this.inCooldown("bruteforce", event.ip, event.timestamp.getTime(), cfg.cooldownSeconds)) return null;
    const users = [...new Set(events.map((e) => String(e.details.username ?? "?")))];
    return this.draft(
      "bruteforce",
      cfg.severity,
      events,
      `Brute force depuis ${event.ip}`,
      `${events.length} échecs d'authentification en moins de ${cfg.windowSeconds} s (seuil ${cfg.threshold}).`,
      { targetedUsers: users, threshold: cfg.threshold, windowSeconds: cfg.windowSeconds },
    );
  }

  /** More than N distinct paths answered 404 for one IP within T seconds. */
  private scan(event: SecurityEvent): AlertDraft | null {
    const cfg = this.rules.scan;
    if (event.type !== "http_request" || event.status !== 404) return null;
    const events = this.slide(`scan:${event.ip}`, event, cfg.windowSeconds);
    const paths = new Set(events.map((e) => e.path));
    if (paths.size < cfg.threshold) return null;
    if (this.inCooldown("scan", event.ip, event.timestamp.getTime(), cfg.cooldownSeconds)) return null;
    return this.draft(
      "scan",
      cfg.severity,
      events,
      `Scan de ressources depuis ${event.ip}`,
      `${paths.size} chemins distincts introuvables (404) en moins de ${cfg.windowSeconds} s.`,
      { distinctPaths: [...paths].slice(0, 30) },
    );
  }

  /** SQL / XSS / deserialization patterns in request parameters. */
  private injection(event: SecurityEvent): AlertDraft | null {
    const params = event.details.params;
    if (event.type !== "http_request" || typeof params !== "object" || params === null) return null;
    for (const [name, raw] of Object.entries(params as Record<string, unknown>)) {
      const value = String(raw);
      const match = this.patterns.find((p) => p.regex.test(value));
      if (!match) continue;
      if (this.inCooldown("injection", `${event.ip}:${match.kind}`, event.timestamp.getTime(),
        this.rules.injection.cooldownSeconds)) {
        return null;
      }
      const label = match.kind === "sqli" ? "Injection SQL" : match.kind === "xss" ? "XSS" : "Charge malveillante";
      return this.draft(
        "injection",
        this.rules.injection.severity,
        [event],
        `${label} détectée depuis ${event.ip}`,
        `Le paramètre « ${name} » contient un motif « ${match.name} ».`,
        { parameter: name, value: value.slice(0, 500), pattern: match.name, kind: match.kind },
      );
    }
    return null;
  }

  /** Outbound request from the lab to an internal address. */
  private ssrf(event: SecurityEvent): AlertDraft | null {
    if (event.type !== "outbound_request" && event.type !== "ssrf_blocked") return null;
    const url = String(event.details.url ?? "");
    const host = hostOf(url);
    if (!host || !isInternalHost(host)) return null;
    const blocked = event.type === "ssrf_blocked";
    if (this.inCooldown("ssrf", `${event.ip}:${blocked}`, event.timestamp.getTime(), this.rules.ssrf.cooldownSeconds)) {
      return null;
    }
    return this.draft(
      "ssrf",
      blocked ? this.rules.ssrf.blockedSeverity : this.rules.ssrf.severity,
      [event],
      blocked ? `Tentative de SSRF bloquée depuis ${event.ip}` : `SSRF : requête sortante vers ${host}`,
      blocked
        ? `Le serveur a refusé de joindre ${host} (adresse interne).`
        : `Le serveur a émis une requête vers une adresse interne (${host}) à la demande de ${event.ip}.`,
      { url, host, blocked },
    );
  }
}
