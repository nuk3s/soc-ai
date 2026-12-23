// The time window of a host page and of an entity page (bulk plan, decision
// 45; lane D2).
//
// The two pages had a toggle of two literals, 24h and 7d, and each block
// read the literal. The pages now take the time filter of the console: 24
// hours, 7 days, 30 days and a custom window, with 24 hours by default. The
// window lives in the address (`range`, `from`, `to`), so a reload and a link
// keep it. Each block reads the one `HostWindow` of the page:
//
//   label   "last 24 hours", "window 2026-11-01 00:00 to 2026-11-02 00:00 UTC"
//   short   "last 24h", the same custom words: "in the {short}"
//   note    "Last 24h", "Window 2026-11-01 00:00 to ...": the note of a panel
//   query   the bounds of a read, from the clock at the call
//
// For the two old presets the words of every block stay as they were.

import type { CustomRange } from '../components/TimeRangeFilter';
import { pageWindow, rangeBounds, windowParams, windowQuery } from './timeRange';

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
/** The most days that `GET /hunts/observations` takes in `days`. A read with
 *  `since` reads its window, and `days` only has to be valid. */
const MAX_OBSERVATION_DAYS = 90;

/** The default window of the host page and of the entity page. */
export const HOST_DEFAULT_RANGE = '24h';

/** The presets of the time filter of the two pages. */
export const HOST_WINDOW_PRESETS = ['24h', '7d', '30d'];

export type VolumeInterval = 'hour' | 'day' | 'week';

export interface HostWindow {
  /** Changes with the window only. A read keys on it. */
  key: string;
  /** A preset ("24h", "7d", "30d") or "custom". */
  range: string;
  custom: CustomRange | null;
  /** "last 24 hours", or "window A to B UTC". */
  label: string;
  /** "last 24h", or "window A to B UTC". */
  short: string;
  /** The note of a panel: "Last 24h", or "Window A to B UTC". */
  note: string;
  /** The span of the window in ms, at the call. */
  spanMs: () => number;
  /** The whole days that hold the window, at least 1. */
  days: number;
  /** The bucket of the volume chart, as the server picks it. */
  interval: VolumeInterval;
  /** The query bounds of a read, from the clock at the call. The lower
   *  bound is always set. */
  query: () => { since: string; until?: string };
  /** The URL params of the window for a link to a list that reads it. */
  params: Record<string, string>;
}

/** The bucket of the volume chart for a span: the rule of the server
 *  (`host_activity_window.interval_of`). */
export function intervalOf(spanMs: number): VolumeInterval {
  if (spanMs <= 2 * DAY_MS) return 'hour';
  if (spanMs <= 120 * DAY_MS) return 'day';
  return 'week';
}

/** The length of one bucket of an interval in ms. */
export function intervalMs(interval: VolumeInterval): number {
  return interval === 'hour' ? HOUR_MS : interval === 'day' ? DAY_MS : 7 * DAY_MS;
}

/** The window of a range preset or a custom range. */
export function hostWindowOf(range: string, custom: CustomRange | null = null): HostWindow {
  const page = pageWindow(range, custom);
  const isCustom = range === 'custom' && !!custom?.from && !!custom?.to;
  const spanMs = () => {
    const { from, to } = rangeBounds(range, custom);
    return Math.max(0, to - from);
  };
  const short = isCustom ? page.label : `last ${range}`;
  return {
    key: page.key,
    range,
    custom: isCustom ? custom : null,
    label: page.label,
    short,
    note: short.charAt(0).toUpperCase() + short.slice(1),
    spanMs,
    days: Math.min(MAX_OBSERVATION_DAYS, Math.max(1, Math.ceil(spanMs() / DAY_MS))),
    interval: intervalOf(spanMs()),
    query: () => {
      const q = windowQuery(range, custom);
      return { ...q, since: q.since ?? page.bounds().since };
    },
    params: windowParams(range, isCustom ? custom : null),
  };
}
