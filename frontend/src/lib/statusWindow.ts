// The time windows of the Status page.
//
// The time filter stands in the head of the escalations that wait on an answer,
// and it scopes that panel alone. The failed investigations of Auto-Investigate
// keep a fixed window of 30 days. Every other panel states a state of now, or
// the window of its own read on screen. Decision D-34 of the dogfood of 1.6.2
// reverses decision 45 of the bulk plan here: a filter in the page header
// changed nothing on most of the page. The default is 30 days. The preset "all"
// shows every claim at any age: a claim that never settles blocks the escalation
// of its alert at any age.

import type { CustomRange } from '../components/TimeRangeFilter';
import { ALL_TIME_RANGE, pageWindow, windowParams, windowQuery, type PageWindow } from './timeRange';

export const STATUS_DEFAULT_WINDOW = '30d';

/** The window that a panel reads. */
export interface StatusWindow {
  window: PageWindow;
  /** True for the preset "all": the reads send no bound. */
  allTime: boolean;
  /** The query bounds, from the clock at the call. */
  query: () => { since?: string; until?: string };
  /** The URL params of the window, for a link to a list that reads the
   *  same window: "range=30d", or "range=custom&from=...&to=...". */
  linkParams: string;
}

/** The window of a range preset or a custom range. */
export function statusWindowOf(range: string, custom: CustomRange | null = null): StatusWindow {
  const window = pageWindow(range, custom);
  const allTime = range === ALL_TIME_RANGE;
  return {
    window,
    allTime,
    query: () => windowQuery(range, custom),
    linkParams: new URLSearchParams(windowParams(range, custom)).toString(),
  };
}
