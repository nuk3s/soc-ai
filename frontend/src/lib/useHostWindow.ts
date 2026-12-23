// The page window of a host page and of an entity page (lane D2).
//
// `usePageWindow` keeps the window in the address. The two object pages keep
// router state on their entry too: the host page keeps the list it came from,
// and the entity page keeps the decision of its back link. A change of the
// window here replaces the entry with that state, so the back control holds
// after a press on the filter.

import { useCallback, useMemo } from 'react';
import { useLocation, useSearchParams } from 'react-router-dom';
import type { CustomRange, TimeRangeFilterProps } from '../components/TimeRangeFilter';
import { HOST_DEFAULT_RANGE, HOST_WINDOW_PRESETS, hostWindowOf, type HostWindow } from './hostWindow';
import { usePageWindow } from './usePageWindow';

export interface HostPageWindow {
  window: HostWindow;
  set(range: string, custom?: CustomRange): void;
  filterProps: TimeRangeFilterProps;
}

/** The URL params after a change of the window: the rule of `usePageWindow`. */
export function windowSearch(
  prev: URLSearchParams,
  next: string,
  custom: CustomRange | undefined,
  defaultRange: string,
): URLSearchParams {
  const out = new URLSearchParams(prev);
  out.delete('from');
  out.delete('to');
  if (next === defaultRange) out.delete('range');
  else if (next === 'custom' && custom) {
    out.set('range', 'custom');
    out.set('from', custom.from);
    out.set('to', custom.to);
  } else out.set('range', next);
  return out;
}

/** The window of the page. `state` is the router state that a change of the
 *  window keeps on the entry: the state of the entry by default. */
export function useHostWindow(state?: unknown): HostPageWindow {
  const page = usePageWindow(HOST_DEFAULT_RANGE, { presets: HOST_WINDOW_PRESETS });
  const [, setParams] = useSearchParams();
  const location = useLocation();
  const keep = state === undefined ? location.state : state;
  const customKey = page.custom ? `${page.custom.from}|${page.custom.to}` : '';
  const window = useMemo(
    () => hostWindowOf(page.range, page.custom ?? null),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [page.range, customKey],
  );
  const set = useCallback(
    (next: string, custom?: CustomRange) =>
      setParams((prev) => windowSearch(prev, next, custom, HOST_DEFAULT_RANGE), { replace: true, state: keep }),
    [setParams, keep],
  );
  return { window, set, filterProps: { ...page.filterProps, onChange: set } };
}
