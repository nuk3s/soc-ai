// One KPI card, and the vocabulary for a number that could not be read.
//
// Shared by the two strips this app has: the host page's (what one machine is
// doing) and the host list's (what the network looks like). They sit one
// navigation apart, so a padding or a type step that moved on one of them would
// read as two components rather than one idea at two altitudes.

import type { ReactNode } from 'react';
import { cn } from '../lib/cn';

export function Kpi({
  testId,
  label,
  value,
  sub,
  icon,
  tone,
  title,
  chart,
  fact = false,
}: {
  testId: string;
  label: string;
  value: ReactNode;
  sub: ReactNode;
  icon: ReactNode;
  /** Text colour class for the icon + the number. */
  tone: string;
  /** Card-level hover text, for a number whose SCOPE the label cannot carry —
   *  "every host, whatever the table below is filtered to". A sub-line can only
   *  hold that in one of its branches; this holds it in all of them. */
  title?: string;
  /** An optional in-card chart, rendered between the number and the sub-line
   *  (the Events card's volume sparkline). Callers pass nothing rather than an
   *  empty box when there is nothing honest to draw. */
  chart?: ReactNode;
  /** A fact with no page window, such as the services of the profile. The
   *  label names its source, and the card sits after the window counts
   *  (dogfood 2026-11-17, AB1). The card took a dashed border, a second
   *  border style (review 2026-12-06, objects-r4): it now has the one panel
   *  border, and `data-fact` marks it. */
  fact?: boolean;
}) {
  return (
    <div
      data-testid={testId}
      data-fact={fact ? 'true' : undefined}
      title={title}
      className={cn(
        'rounded-panel border border-border bg-surface-1 px-4 py-3.5',
      )}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="text-meta text-dim">
          {label}
        </div>
        {/* The icon names the card and states no condition: faint. */}
        <span className="flex flex-none text-faint">{icon}</span>
      </div>
      <div className={cn('mt-2 font-mono text-numeral font-semibold leading-none tabular-nums', tone)}>
        {value}
      </div>
      {chart}
      <div className="mt-1.5 text-meta leading-[1.4] text-dim">{sub}</div>
    </div>
  );
}

/** The dash, and the muted tone that goes with it. Kept together so a degraded
 *  number can never accidentally render in a confident colour. */
export const UNKNOWN = '—';
export const UNKNOWN_TONE = 'text-ghost';
