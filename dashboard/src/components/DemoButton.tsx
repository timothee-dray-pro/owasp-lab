import { useState } from "react";

export function DemoButton({ onStart }: { onStart: () => Promise<unknown> }) {
  const [status, setStatus] = useState<string | null>(null);

  async function start() {
    setStatus("Brute force en cours contre /a09/fixed/login…");
    try {
      await onStart();
      setStatus("Scénario lancé : l'alerte doit apparaître en direct dans quelques secondes.");
    } catch {
      setStatus("Impossible de lancer le scénario (déjà en cours ou lab injoignable).");
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-3">
      <button
        type="button"
        onClick={start}
        className="rounded-lg bg-red-500 px-4 py-2 text-sm font-semibold text-white hover:bg-red-400"
      >
        Lancer la démo brute force
      </button>
      {status && (
        <p role="status" className="text-sm text-slate-400">
          {status}
        </p>
      )}
    </div>
  );
}
