import { RULE_LABEL, formatTime } from "../format";
import type { Alert } from "../types";
import { SeverityBadge } from "./SeverityBadge";

interface Props {
  alerts: Alert[];
  selectedId: string | null;
  onSelect: (alert: Alert) => void;
}

export function AlertFeed({ alerts, selectedId, onSelect }: Props) {
  if (alerts.length === 0) {
    return (
      <p className="rounded-xl bg-slate-900 p-6 text-sm text-slate-400 ring-1 ring-slate-800">
        Aucune alerte pour l'instant. Lance le scénario de démonstration ou un exploit du lab.
      </p>
    );
  }
  return (
    <ul aria-label="Flux d'alertes" className="divide-y divide-slate-800 overflow-hidden rounded-xl bg-slate-900 ring-1 ring-slate-800">
      {alerts.map((alert) => (
        <li key={alert._id}>
          <button
            type="button"
            onClick={() => onSelect(alert)}
            aria-current={alert._id === selectedId}
            className={`flex w-full items-start gap-3 px-4 py-3 text-left hover:bg-slate-800/60 ${
              alert._id === selectedId ? "bg-slate-800" : ""
            }`}
          >
            <SeverityBadge severity={alert.severity} />
            <span className="min-w-0 flex-1">
              <span className="block truncate font-medium text-slate-100">{alert.title}</span>
              <span className="block text-xs text-slate-400">
                {RULE_LABEL[alert.rule]} · {alert.module.toUpperCase()} · {alert.eventCount} événement(s)
              </span>
            </span>
            <time className="shrink-0 text-xs tabular-nums text-slate-500" dateTime={alert.createdAt}>
              {formatTime(alert.createdAt)}
            </time>
          </button>
        </li>
      ))}
    </ul>
  );
}
