import type { Alert } from "../types";

export function makeAlert(overrides: Partial<Alert> = {}): Alert {
  return {
    _id: "65a000000000000000000001",
    rule: "bruteforce",
    severity: "high",
    ip: "127.0.0.1",
    title: "Brute force depuis 127.0.0.1",
    description: "8 échecs d'authentification en moins de 60 s (seuil 5).",
    module: "a09",
    evidence: { targetedUsers: ["admin"], events: [{ type: "auth_failure", path: "/login" }] },
    eventCount: 8,
    firstSeen: "2026-12-15T10:00:00.000Z",
    lastSeen: "2026-12-15T10:00:07.000Z",
    createdAt: "2026-12-15T10:00:07.000Z",
    ...overrides,
  };
}
