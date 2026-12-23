// The time window of the Status page (bulk plan, decision 45).
//
// The page filter scopes the two panels of Status that list records by
// time: the failed investigations of Auto-Investigate and the escalations
// that wait on an answer. Every other panel states a state of now, or the
// window of its own read on screen. The default is 30 days. The preset "all"
// shows every failed investigation and every claim at any age: a claim that
// never settles blocks the escalation of its alert at any age.

import type { CustomRange } from '../components/TimeRangeFilter';
import { ALL_TIME_RANGE, pageWindow, windowParams, windowQuery, type PageWindow } from './timeRange';

export const STATUS_DEFAULT_WINDOW = '30d';

/** The window that the page gives each panel. */
export interface StatusWindow {
  window: PageWindow;
  /** The window as the object of a sentence: "the last 30 days", "all
   *  time", or "the window A to B UTC". */
  phrase: string;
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
    phrase: allTime ? window.label : `the ${window.label}`,
    allTime,
    query: () => windowQuery(range, custom),
    linkParams: new URLSearchParams(windowParams(range, custom)).toString(),
  };
}
