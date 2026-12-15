import type { Stats } from "../types";

export function StatCards({ stats, liveAlerts }: { stats: Stats | null; liveAlerts: number }) {
  const cards = [
    { label: "Événements (30 min)", value: Object.values(stats?.eventsByType ?? {}).reduce((a, b) => a + b, 0) },
    { label: "Alertes affichées", value: liveAlerts },
    { label: "Alertes critiques (30 min)", value: stats?.alertsBySeverity.critical ?? 0 },
    { label: "Événements stockés", value: stats?.eventsTotal ?? 0 },
  ];
  return (
    <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
      {cards.map((card) => (
        <div key={card.label} className="rounded-xl bg-slate-900 p-4 ring-1 ring-slate-800">
          <p className="text-xs uppercase tracking-wide text-slate-500">{card.label}</p>
          <p className="mt-1 text-2xl font-bold tabular-nums text-slate-100">{card.value}</p>
        </div>
      ))}
    </div>
  );
}
