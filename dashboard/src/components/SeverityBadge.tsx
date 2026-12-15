import { SEVERITY_LABEL, SEVERITY_STYLE } from "../format";
import type { Severity } from "../types";

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`rounded-full px-2 py-0.5 text-xs font-semibold ${SEVERITY_STYLE[severity]}`}>
      {SEVERITY_LABEL[severity]}
    </span>
  );
}
