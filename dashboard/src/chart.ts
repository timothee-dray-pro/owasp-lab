import type { ChartRow } from "./components/EventsChart";
import type { Stats } from "./types";

function minuteKey(iso: string): string {
  const d = new Date(iso);
  d.setSeconds(0, 0);
  return d.toISOString();
}

/**
 * Merge the last /stats snapshot with the events received over WebSocket since
 * that snapshot, so that the chart moves in real time between two refreshes.
 */
export function buildChartRows(stats: Stats | null, live: { type: string; timestamp: string }[]): ChartRow[] {
  const buckets = new Map<string, Record<string, number>>();
  for (const row of stats?.perMinute ?? []) buckets.set(minuteKey(row.minute), { ...row.counts });
  const fetchedAt = stats ? Date.parse(stats.since) + stats.minutes * 60_000 : 0;
  for (const event of live) {
    if (Date.parse(event.timestamp) <= fetchedAt) continue;
    const key = minuteKey(event.timestamp);
    const bucket = buckets.get(key) ?? {};
    bucket[event.type] = (bucket[event.type] ?? 0) + 1;
    buckets.set(key, bucket);
  }
  return [...buckets.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .slice(-30)
    .map(([minute, counts]) => ({
      minute: new Date(minute).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" }),
      ...counts,
    }));
}
