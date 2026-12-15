import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { EVENT_COLORS } from "../format";

export interface ChartRow {
  minute: string;
  [type: string]: number | string;
}

export function EventsChart({ rows, types }: { rows: ChartRow[]; types: string[] }) {
  return (
    <section className="rounded-xl bg-slate-900 p-4 ring-1 ring-slate-800" aria-label="Événements par minute">
      <h2 className="mb-3 text-sm font-semibold text-slate-300">Événements par type et par minute</h2>
      <div className="h-64">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={rows}>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
            <XAxis dataKey="minute" stroke="#64748b" fontSize={12} />
            <YAxis allowDecimals={false} stroke="#64748b" fontSize={12} />
            <Tooltip contentStyle={{ background: "#0f172a", border: "1px solid #334155" }} />
            <Legend wrapperStyle={{ fontSize: 12 }} />
            {types.map((type) => (
              <Bar key={type} dataKey={type} stackId="events" isAnimationActive={false} fill={EVENT_COLORS[type] ?? "#38bdf8"} />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}
