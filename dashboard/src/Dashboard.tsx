import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "./api";
import { AlertDetail } from "./components/AlertDetail";
import { AlertFeed } from "./components/AlertFeed";
import { DemoButton } from "./components/DemoButton";
import { EventsChart } from "./components/EventsChart";
import { buildChartRows } from "./chart";
import { StatCards } from "./components/StatCards";
import { useLiveFeed } from "./hooks/useLiveFeed";
import type { Alert, Stats } from "./types";

const REFRESH_MS = 15_000;

export function Dashboard({ username, onLogout }: { username: string; onLogout: () => void }) {
  const [initial, setInitial] = useState<Alert[]>([]);
  const [stats, setStats] = useState<Stats | null>(null);
  const [selected, setSelected] = useState<Alert | null>(null);
  const { connected, alerts, events } = useLiveFeed(initial);

  const refresh = useCallback(() => {
    api.stats(30).then(setStats).catch(() => undefined);
  }, []);

  useEffect(() => {
    api.alerts({ limit: 50 }).then((page) => setInitial(page.items)).catch(() => undefined);
    refresh();
    const timer = setInterval(refresh, REFRESH_MS);
    return () => clearInterval(timer);
  }, [refresh]);

  const rows = useMemo(() => buildChartRows(stats, events), [stats, events]);
  const types = useMemo(
    () => [...new Set(rows.flatMap((r) => Object.keys(r).filter((k) => k !== "minute")))].sort(),
    [rows],
  );

  async function select(alert: Alert) {
    setSelected(alert);
    setSelected(await api.alert(alert._id).catch(() => alert));
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <div className="bg-amber-400 py-1 text-center text-xs font-bold tracking-wide text-slate-950">
        LAB PÉDAGOGIQUE — SUPERVISION LOCALE UNIQUEMENT
      </div>
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 px-6 py-4">
        <div>
          <h1 className="text-lg font-bold">OWASP Lab — Supervision</h1>
          <p className="text-xs text-slate-400">
            <span
              className={`mr-1 inline-block h-2 w-2 rounded-full ${connected ? "bg-emerald-400" : "bg-red-500"}`}
              aria-hidden
            />
            {connected ? "Flux temps réel connecté" : "Flux temps réel déconnecté"}
          </p>
        </div>
        <div className="flex items-center gap-4 text-sm">
          <span className="text-slate-400">{username}</span>
          <button type="button" onClick={onLogout} className="rounded-lg px-3 py-1.5 ring-1 ring-slate-700 hover:bg-slate-800">
            Déconnexion
          </button>
        </div>
      </header>
      <main className="space-y-6 p-6">
        <DemoButton onStart={api.startDemo} />
        <StatCards stats={stats} liveAlerts={alerts.length} />
        <EventsChart rows={rows} types={types} />
        <div className="grid gap-6 lg:grid-cols-2">
          <section>
            <h2 className="mb-3 text-sm font-semibold text-slate-300">Alertes en direct</h2>
            <AlertFeed alerts={alerts} selectedId={selected?._id ?? null} onSelect={select} />
          </section>
          <AlertDetail alert={selected} />
        </div>
      </main>
    </div>
  );
}
