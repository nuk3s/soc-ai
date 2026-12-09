// Source → destination IP pair, rendered the Security Onion way: both ends always
// shown with a direction arrow. Used everywhere an alert/investigation flow is
// displayed so a single surface never hides one of the two hosts.
//
// Each end names its machine when the Hosts data has a name or a role:
// "ws-01 (workstation) 10.20.30.5". An address with neither prints alone
// (prod review 2026-11-12, ui-core 9). Both ends are neutral data in one
// colour on every surface, and the arrow states the direction. The source was
// amber and the destination green, and amber means a wait in the design
// system, so 47 rows of amber read as 47 waits (review 2026-12-05,
// triage-f8). The one place below keeps the rule of ui-core 11: no surface
// colours the two ends in its own way.
import { hostLabelText, hostOf, useHostNames } from '../lib/hostNames';

/** The colour of each end. One place, so no surface can swap them. */
export const FLOW_SRC_TONE = 'text-text-2';
export const FLOW_DST_TONE = 'text-text-2';

/** The name and the role of the machine behind an address, or nothing. Put
 *  it before an address that a surface prints by hand. */
export function HostLabel({ value, className = '' }: { value?: string | null; className?: string }) {
  useHostNames([value]);
  const text = hostLabelText(hostOf(value));
  if (!text) return null;
  return (
    <span data-testid="host-label" className={`break-words font-sans text-text-2 ${className}`}>
      {text}{' '}
    </span>
  );
}

function End({
  value,
  tone,
  testId,
  onPivot,
  labels = true,
}: {
  value?: string | null;
  tone: string;
  testId: string;
  onPivot?: () => void;
  labels?: boolean;
}) {
  const label = labels ? hostLabelText(hostOf(value)) : null;
  const shown = value ?? '—';
  return (
    <span data-testid={testId} className="inline-flex min-w-0 flex-wrap items-baseline gap-x-1">
      {label && (
        <span data-testid="host-label" className="min-w-0 break-words font-sans text-text-2">
          {label}
        </span>
      )}
      {onPivot ? (
        <span
          className={`min-w-0 cursor-pointer break-words hover:underline ${tone}`}
          onClick={(e) => {
            e.stopPropagation();
            onPivot();
          }}
          title={`Pivot to ${shown}`}
        >
          {shown}
        </span>
      ) : (
        <span className={`min-w-0 break-words ${tone}`}>{shown}</span>
      )}
    </span>
  );
}

export function FlowBadge({
  src,
  dst,
  port,
  className = '',
  onPivotSrc,
  onPivotDst,
  labels = true,
}: {
  src?: string | null;
  dst?: string | null;
  /** The destination port, printed once against the destination. */
  port?: number | string | null;
  className?: string;
  /** Make an end a link to its entity page. */
  onPivotSrc?: () => void;
  onPivotDst?: () => void;
  /** Print the name and the role of each machine before its address. A
   *  narrow cell turns them off and keeps them in the hover: the role words
   *  wrapped one pair to six lines at 1100 px (review 2026-12-06,
   *  triage-w12). */
  labels?: boolean;
}) {
  useHostNames([src, dst]);
  if (!src && !dst) return <span className="text-faint">—</span>;
  const words = (v?: string | null) => {
    const label = hostLabelText(hostOf(v));
    return label ? `${label} ${v}` : v ?? '—';
  };
  return (
    <span
      data-testid="flow-badge"
      className={`inline-flex min-w-0 flex-wrap items-center gap-x-1 font-mono text-meta ${className}`}
      title={`${words(src)} → ${words(dst)}`}
    >
      <End value={src} tone={FLOW_SRC_TONE} testId="flow-src" onPivot={onPivotSrc} labels={labels} />
      <span className="flex-none text-faint">→</span>
      <span className="inline-flex min-w-0 flex-wrap items-baseline">
        <End value={dst} tone={FLOW_DST_TONE} testId="flow-dst" onPivot={onPivotDst} labels={labels} />
        {port != null && port !== '' && <span className="text-faint">:{port}</span>}
      </span>
    </span>
  );
}
