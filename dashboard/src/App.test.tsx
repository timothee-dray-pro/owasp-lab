import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { buildChartRows } from "./chart";

vi.mock("socket.io-client", () => ({
  io: () => ({ on: vi.fn(), close: vi.fn() }),
}));

function respond(routes: Record<string, { status: number; body: unknown }>) {
  return vi.fn(async (input: RequestInfo | URL) => {
    const path = String(input).replace(/^\/api/, "").split("?")[0] ?? "";
    const route = routes[path] ?? { status: 404, body: { error: "not found" } };
    return new Response(JSON.stringify(route.body), { status: route.status });
  });
}

afterEach(() => vi.unstubAllGlobals());

describe("App", () => {
  it("affiche la connexion quand la session est absente (tableau de bord protégé)", async () => {
    vi.stubGlobal("fetch", respond({ "/auth/me": { status: 401, body: { error: "authentication required" } } }));
    render(<App />);
    expect(await screen.findByRole("button", { name: "Se connecter" })).toBeInTheDocument();
    expect(screen.queryByText("Alertes en direct")).not.toBeInTheDocument();
  });

  it("ouvre le tableau de bord après connexion", async () => {
    let logged = false;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input).replace(/^\/api/, "").split("?")[0];
      if (path === "/auth/login" && init?.method === "POST") {
        logged = true;
        return new Response(JSON.stringify({ username: "analyste" }), { status: 200 });
      }
      if (path === "/auth/me") return new Response("{}", { status: logged ? 200 : 401 });
      if (path === "/alerts") return new Response(JSON.stringify({ items: [], page: 1, limit: 50, total: 0, pages: 0 }));
      if (path === "/stats") {
        return new Response(
          JSON.stringify({ since: new Date().toISOString(), minutes: 30, eventsTotal: 3, alertsTotal: 0, eventsByType: { auth_failure: 3 }, alertsBySeverity: {}, perMinute: [] }),
        );
      }
      return new Response("{}", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);
    await userEvent.type(await screen.findByLabelText("Utilisateur"), "analyste");
    await userEvent.type(screen.getByLabelText("Mot de passe"), "pw");
    await userEvent.click(screen.getByRole("button", { name: "Se connecter" }));
    expect(await screen.findByText("Alertes en direct")).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Lancer la démo brute force" })).toBeInTheDocument();
    const loginCall = fetchMock.mock.calls.find(([url]) => String(url) === "/api/auth/login");
    expect(loginCall?.[1]?.headers).toMatchObject({ "Content-Type": "application/json" });
  });
});

describe("buildChartRows", () => {
  it("fusionne l'instantané /stats et les événements reçus en direct", () => {
    const since = "2026-12-15T09:30:00.000Z";
    const rows = buildChartRows(
      { since, minutes: 30, eventsTotal: 0, alertsTotal: 0, eventsByType: {}, alertsBySeverity: {},
        perMinute: [{ minute: "2026-12-15T09:59:00.000Z", counts: { auth_failure: 2 } }] },
      [
        { type: "auth_failure", timestamp: "2026-12-15T09:59:30.000Z" },
        { type: "auth_failure", timestamp: "2026-12-15T10:00:10.000Z" },
        { type: "rate_limited", timestamp: "2026-12-15T10:00:20.000Z" },
      ],
    );
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({ auth_failure: 2 });
    expect(rows[1]).toMatchObject({ auth_failure: 1, rate_limited: 1 });
  });
});
