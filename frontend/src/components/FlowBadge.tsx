// Source → destination IP pair, rendered the Security Onion way: both ends always
// shown with a direction arrow. Used everywhere an alert/investigation flow is
// displayed so a single surface never hides one of the two hosts.
//
// Each end names its machine when the Hosts data has a name or a role:
// "ws-01 (workstation) 10.20.30.5". A machine with a role and no name has its
// role after the address: "10.40.50.7 (server, guess)" (visual dogfood,
// CI-46). An address with neither prints alone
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

/** The label of the machine behind an address, for its place: a name stands
 *  before the address, and a role with no name follows it. */
function labelAt(value: string | null | undefined, after: boolean): string | null {
  const host = hostOf(value);
  return after === !host?.name?.trim() ? hostLabelText(host) : null;
}

/** The name and the role of the machine behind an address, or nothing. A
 *  surface that prints an address by hand puts one label before it, and one
 *  with `after` behind it. One of the two prints at most. */
export function HostLabel({
  value,
  after = false,
  className = '',
}: {
  value?: string | null;
  after?: boolean;
  className?: string;
}) {
  useHostNames([value]);
  const text = labelAt(value, after);
  if (!text) return null;
  return (
    <span data-testid="host-label" className={`break-words font-sans text-text-2 ${className}`}>
      {after && ' '}
      {text}
      {!after && ' '}
    </span>
  );
}

function End({
  value,
  tone,
  testId,
  onPivot,
  labels = true,
  port,
}: {
  value?: string | null;
  tone: string;
  testId: string;
  onPivot?: () => void;
  labels?: boolean;
  /** Printed against the address, before a role that follows it. */
  port?: number | string | null;
}) {
  const label = (after: boolean) => {
    const text = labels ? labelAt(value, after) : null;
    return (
      text && (
        <span data-testid="host-label" className="min-w-0 break-words font-sans text-text-2">
          {text}
        </span>
      )
    );
  };
  const shown = value ?? '—';
  return (
    <span data-testid={testId} className="inline-flex min-w-0 flex-wrap items-baseline gap-x-1">
      {label(false)}
      <span className="inline-flex min-w-0 flex-wrap items-baseline">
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
        {port != null && port !== '' && <span className="text-faint">:{port}</span>}
      </span>
      {label(true)}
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
  /** Print the name and the role of each machine beside its address. A
   *  narrow cell turns them off and keeps them in the hover: the role words
   *  wrapped one pair to six lines at 1100 px (review 2026-12-06,
   *  triage-w12). */
  labels?: boolean;
}) {
  useHostNames([src, dst]);
  if (!src && !dst) return <span className="text-faint">—</span>;
  const words = (v?: string | null) => {
    const [before, after] = [labelAt(v, false), labelAt(v, true)];
    return [before, v ?? '—', after].filter(Boolean).join(' ');
  };
  return (
    <span
      data-testid="flow-badge"
      className={`inline-flex min-w-0 flex-wrap items-center gap-x-1 font-mono text-meta ${className}`}
      title={`${words(src)} → ${words(dst)}`}
    >
      <End value={src} tone={FLOW_SRC_TONE} testId="flow-src" onPivot={onPivotSrc} labels={labels} />
      <span className="flex-none text-faint">→</span>
      <End value={dst} tone={FLOW_DST_TONE} testId="flow-dst" onPivot={onPivotDst} labels={labels} port={port} />
    </span>
  );
}
