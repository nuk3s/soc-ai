// The time window of a page, in one hook (decision 45 of the bulk plan).
//
// The hook keeps `range`, `from` and `to` in the URL, so a custom window is
// still there after a reload, after Back and from a link. It gives the query
// bounds of each read, the page window of each block, and the props of the
// TimeRangeFilter. Three pages kept the window in the URL with their own code,
// and the Hunts page lost a custom window on a reload.
//
//   all          no bounds: every record at any age
//   older:30d    `until` only: every record older than 30 days
//   24h, 7d      `since` only: the upper edge is the server's now
//   custom       `since` and `until`
//
// `query()` reads the clock at each call, as `window.bounds()` does. A page
// keys its reads on `window.key` and calls `query()` in each read, so a poll
// of a page that stays open moves its window with the clock. A value
// computed at the change of the range kept its first `since` for the life of
// the page.
//
// A bulk press freezes the page window as absolute bounds at the preview, so
// a press obeys the filter of the page. `bulkWindow` sends a preset as a span
// (`newer_than_minutes`, `older_than_days`), and the server freezes it from
// its own clock.

import { useCallback, useMemo } from 'react';
import { useSearchParams } from 'react-router-dom';
import type { CustomRange, TimeRangeFilterProps } from '../components/TimeRangeFilter';
import {
  ALL_TIME_RANGE,
  bulkWindow,
  OLDER_PREFIX,
  pageWindow,
  windowFromSearch,
  windowQuery,
  type BulkWindow,
  type PageWindow,
} from './timeRange';

export interface UsePageWindowOpts {
  /** Offer the preset `all`: no bounds. */
  allTime?: boolean;
  /** The "older than" presets, as spans: ['30d'] offers `older:30d`. */
  olderThan?: string[];
  /** The span presets of the filter. The default is 24h, 7d and 30d. */
  presets?: string[];
}

export interface PageWindowState {
  range: string;
  custom?: CustomRange;
  set(range: string, custom?: CustomRange): void;
  /** The window of the blocks. `window.key` changes with the range only. */
  window: PageWindow;
  /** The query bounds, from the clock at the call. The function keeps its identity
   *  while the range stays. */
  query: () => { since?: string; until?: string };
  /** The window of a bulk filter: a preset as a span that the server freezes at the
   *  preview. The value keeps its identity while the range stays. */
  bulkWindow: BulkWindow;
  filterProps: TimeRangeFilterProps;
}

const DEFAULT_SPANS = ['24h', '7d', '30d'];

/** The presets that a page offers, in the order of the filter. */
export function pagePresets(opts: UsePageWindowOpts = {}): string[] {
  return [
    ...(opts.presets ?? DEFAULT_SPANS),
    ...(opts.allTime ? [ALL_TIME_RANGE] : []),
    ...(opts.olderThan ?? []).map((span) => `${OLDER_PREFIX}${span}`),
  ];
}

export function usePageWindow(defaultRange: string, opts: UsePageWindowOpts = {}): PageWindowState {
  const [params, setParams] = useSearchParams();
  const presetsKey = pagePresets(opts).join(' ');
  const presets = useMemo(() => presetsKey.split(' '), [presetsKey]);
  const { range, custom } = useMemo(() => {
    const found = windowFromSearch(params, defaultRange);
    // A preset that the page does not offer reads as the default: a link from
    // another page cannot open a window that this filter cannot show.
    if (found.range !== 'custom' && !presets.includes(found.range)) {
      return { range: defaultRange, custom: null };
    }
    return found;
  }, [params, defaultRange, presets]);

  const set = useCallback(
    (next: string, nextCustom?: CustomRange) => {
      setParams(
        (prev) => {
          const out = new URLSearchParams(prev);
          out.delete('from');
          out.delete('to');
          if (next === defaultRange) {
            out.delete('range');
          } else if (next === 'custom' && nextCustom) {
            out.set('range', 'custom');
            out.set('from', nextCustom.from);
            out.set('to', nextCustom.to);
          } else {
            out.set('range', next);
          }
          return out;
        },
        { replace: true },
      );
    },
    [setParams, defaultRange],
  );

  const customKey = custom ? `${custom.from}|${custom.to}` : '';
  const window = useMemo(
    () => pageWindow(range, custom),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [range, customKey],
  );
  const query = useCallback(
    () => windowQuery(range, custom),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [range, customKey],
  );
  const bulk = useMemo(
    () => bulkWindow(range, custom),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [range, customKey],
  );
  return {
    range,
    custom: custom ?? undefined,
    set,
    window,
    query,
    bulkWindow: bulk,
    filterProps: { value: range, custom, onChange: set, presets, utc: true },
  };
}
