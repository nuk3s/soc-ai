import { outcomeOf } from './alertFilters';
import type { CustomRange } from '../components/TimeRangeFilter';
import type { AlertGroup, Severity, Verdict } from './types';

// ---------------------------------------------------------------------------
// The counts of a list of alert groups: one rule for the chart of the Alerts
// page and for the situation strip of the home page. The Dashboard held this
// rule until the design refresh of 2026-11-22 removed that page.
// ---------------------------------------------------------------------------

export const SEV_META: Record<Severity, { label: string; color: string }> = {
  critical: { label: 'Critical', color: '#f04438' },
  high: { label: 'High', color: '#f79009' },
  medium: { label: 'Medium', color: '#eab308' },
  low: { label: 'Low', color: '#6b87a8' },
  info: { label: 'Info', color: '#8b949e' },
  unknown: { label: 'Unknown', color: '#9a8fb0' },
};

/** The display order. `info` is absent: it exists only for the ramp.
 *  `unknown` stays: it holds the alerts with no severity label, and on the
 *  measured grid that was the whole queue of 24 hours. */
export const SEV_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'unknown'];

/** The verdict that needs the analyst most comes first. */
export const VERDICT_ORDER: Verdict[] = [
  'true_positive',
  'needs_more_info',
  'inconclusive',
  'false_positive',
  'untriaged',
];

export interface AlertMetrics {
  events: number;
  groups: number;
  verdict: Record<Verdict, number>;
  sev: Record<Severity, number>;
  triaging: number;
  /** Groups counted under a verdict from an investigation before the window. */
  inherited: number;
}

export function computeAlertMetrics(groups: readonly AlertGroup[]): AlertMetrics {
  const verdict: Record<Verdict, number> = {
    true_positive: 0,
    false_positive: 0,
    needs_more_info: 0,
    inconclusive: 0,
    untriaged: 0,
  };
  const sev: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };
  let events = 0;
  let triaging = 0;
  let inherited = 0;
  for (const g of groups) {
    events += g.count || 0;
    sev[g.sev] = (sev[g.sev] ?? 0) + 1;
    // The worst verdict among the investigations of the group inside the
    // window. A newer false positive, an investigation in flight or a
    // pipeline fallback must not hide a true positive (prod 2026-10-13). A
    // group with no investigation in the window keeps its older verdict
    // (owner rule, 2026-10-14).
    const o = outcomeOf(g);
    const outcome = o.verdict;
    if (g.triaging) triaging += 1;
    // A group with a live investigation and no verdict is in flight. It does
    // not count as a group with no verdict.
    if (g.triaging && outcome === 'untriaged') continue;
    // A pipeline fallback is a failure to retry. It is no verdict.
    if (outcome === null) continue;
    verdict[outcome] = (verdict[outcome] ?? 0) + 1;
    if (o.inherited) inherited += 1;
  }
  return { events, groups: groups.length, verdict, sev, triaging, inherited };
}

/**
 * The window and the acknowledge filter that a count used, as query
 * parameters of the Alerts page. Alerts hides acknowledged groups by
 * default, and a count that includes them must say so in its link. One
 * window read 9,598 on a tile and 1,877 on the list (dogfood 2026-11-17, AA6).
 */
export function alertsWindowParams(range: string, custom: CustomRange | null, hideAcked = false): URLSearchParams {
  const p = new URLSearchParams();
  if (range === 'custom' && custom) {
    p.set('range', 'custom');
    p.set('from', custom.from);
    p.set('to', custom.to);
  } else {
    p.set('range', range);
  }
  if (!hideAcked) p.set('hide_acked', 'false');
  return p;
}

/** The Alerts list that a verdict count opens: the same verdict, the same
 *  window, acknowledged groups shown. */
export function verdictDestination(v: Verdict, range: string, custom: CustomRange | null, hideAcked = false): string {
  const p = alertsWindowParams(range, custom, hideAcked);
  p.set('verdict', v);
  return `/alerts?${p}`;
}

export function severityDestination(sev: string, range: string, custom: CustomRange | null): string {
  const p = alertsWindowParams(range, custom);
  p.set('sev', sev);
  return `/alerts?${p}`;
}

/** The Alerts list of a window, acknowledged groups shown unless
 *  `hideAcked` is true. */
export function alertEventsDestination(range: string, custom: CustomRange | null, hideAcked = false): string {
  return `/alerts?${alertsWindowParams(range, custom, hideAcked)}`;
}
