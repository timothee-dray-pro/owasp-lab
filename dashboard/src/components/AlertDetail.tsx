import { RULE_LABEL, formatTime } from "../format";
import type { Alert } from "../types";
import { SeverityBadge } from "./SeverityBadge";

export function AlertDetail({ alert }: { alert: Alert | null }) {
  if (!alert) {
    return (
      <aside className="rounded-xl bg-slate-900 p-6 text-sm text-slate-400 ring-1 ring-slate-800">
        Sélectionne une alerte pour voir sa preuve brute.
      </aside>
    );
  }
  return (
    <aside aria-label="Détail de l'alerte" className="space-y-4 rounded-xl bg-slate-900 p-6 ring-1 ring-slate-800">
      <div className="flex items-center gap-3">
        <SeverityBadge severity={alert.severity} />
        <h2 className="text-lg font-semibold text-slate-100">{alert.title}</h2>
      </div>
      <p className="text-sm text-slate-300">{alert.description}</p>
      <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
        <dt className="text-slate-500">Règle</dt>
        <dd className="text-slate-200">{RULE_LABEL[alert.rule]}</dd>
        <dt className="text-slate-500">IP source</dt>
        <dd className="font-mono text-slate-200">{alert.ip}</dd>
        <dt className="text-slate-500">Module</dt>
        <dd className="text-slate-200">{alert.module.toUpperCase()}</dd>
        <dt className="text-slate-500">Fenêtre</dt>
        <dd className="text-slate-200">
          {formatTime(alert.firstSeen)} → {formatTime(alert.lastSeen)}
        </dd>
      </dl>
      <div>
        <h3 className="mb-2 text-sm font-semibold text-slate-300">Preuve brute</h3>
        <pre className="max-h-96 overflow-auto rounded-lg bg-slate-950 p-3 text-xs text-emerald-300" data-testid="evidence">
          {JSON.stringify(alert.evidence, null, 2)}
        </pre>
      </div>
    </aside>
  );
}
