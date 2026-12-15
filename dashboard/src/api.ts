import type { Alert, AlertPage, Stats } from "./types";

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function call<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(`/api${path}`, {
    credentials: "same-origin",
    ...init,
    headers: { Accept: "application/json", ...(init.body ? { "Content-Type": "application/json" } : {}), ...init.headers },
  });
  if (!response.ok) {
    const body = (await response.json().catch(() => ({}))) as { error?: string };
    throw new ApiError(response.status, body.error ?? response.statusText);
  }
  return (response.status === 204 ? undefined : await response.json()) as T;
}

export const api = {
  me: () => call<{ username: string }>("/auth/me"),
  login: (username: string, password: string) =>
    call<{ username: string }>("/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }),
  logout: () => call<unknown>("/auth/logout", { method: "POST", body: "{}" }),
  alerts: (params: Record<string, string | number> = {}) =>
    call<AlertPage>(`/alerts?${new URLSearchParams(Object.entries(params).map(([k, v]) => [k, String(v)]))}`),
  alert: (id: string) => call<Alert>(`/alerts/${encodeURIComponent(id)}`),
  stats: (minutes = 30) => call<Stats>(`/stats?minutes=${minutes}`),
  startDemo: () => call<{ started: boolean; target: string }>("/demo/bruteforce", { method: "POST", body: "{}" }),
};
