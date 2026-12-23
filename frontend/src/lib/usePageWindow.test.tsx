// The page window hook: one window per page, kept in the URL (decision 45 of
// the bulk plan). `all` sends no bounds, `older:30d` sends `until` only, and a
// custom window is still there after a reload because the URL holds it.
import { act, renderHook } from '@testing-library/react';
import type { ReactNode } from 'react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  bulkWindow,
  EPOCH_ISO,
  lastWindowWords,
  olderSpan,
  pageWindow,
  presetLabel,
  rangeBounds,
  windowFromSearch,
  windowQuery,
} from './timeRange';
import { pagePresets, usePageWindow } from './usePageWindow';

const DAY = 86_400_000;

function wrap(entry: string) {
  return function Wrapper({ children }: { children: ReactNode }) {
    return <MemoryRouter initialEntries={[entry]}>{children}</MemoryRouter>;
  };
}

function useBoth(defaultRange: string, opts?: Parameters<typeof usePageWindow>[1]) {
  return { page: usePageWindow(defaultRange, opts), location: useLocation() };
}

afterEach(() => vi.useRealTimers());

describe('usePageWindow', () => {
  it('reads the default when the URL names no window', () => {
    const { result } = renderHook(() => useBoth('all', { allTime: true, olderThan: ['30d'] }), {
      wrapper: wrap('/needs-you'),
    });
    expect(result.current.page.range).toBe('all');
    expect(result.current.page.query()).toEqual({});
    expect(result.current.page.bulkWindow).toEqual({});
    expect(result.current.page.window.label).toBe('all time');
    expect(result.current.page.filterProps.presets).toEqual(['24h', '7d', '30d', 'all', 'older:30d']);
    expect(result.current.page.filterProps.utc).toBe(true);
  });

  it('keeps a custom window in the URL, so a reload opens it again', () => {
    const from = '2026-11-01T00:00:00.000Z';
    const to = '2026-11-02T00:00:00.000Z';
    const { result } = renderHook(() => useBoth('24h'), {
      wrapper: wrap(`/hunts?tab=all&range=custom&from=${from}&to=${to}`),
    });
    expect(result.current.page.range).toBe('custom');
    expect(result.current.page.custom).toEqual({ from, to });
    expect(result.current.page.query()).toEqual({ since: from, until: to });
    expect(result.current.page.bulkWindow).toEqual({ since: from, until: to });

    act(() => result.current.page.set('7d'));
    const search = new URLSearchParams(result.current.location.search);
    expect(search.get('range')).toBe('7d');
    expect(search.get('from')).toBeNull();
    // Another param of the page stays.
    expect(search.get('tab')).toBe('all');
    expect(result.current.page.range).toBe('7d');

    act(() => result.current.page.set('custom', { from, to }));
    const again = new URLSearchParams(result.current.location.search);
    expect([again.get('range'), again.get('from'), again.get('to')]).toEqual(['custom', from, to]);

    // The default leaves the URL clean.
    act(() => result.current.page.set('24h'));
    expect(new URLSearchParams(result.current.location.search).get('range')).toBeNull();
  });

  it('sends until only for an older-than window', () => {
    const before = Date.now();
    const { result } = renderHook(() => useBoth('all', { allTime: true, olderThan: ['30d'] }), {
      wrapper: wrap('/needs-you?range=older:30d'),
    });
    expect(result.current.page.range).toBe('older:30d');
    const { since, until } = result.current.page.query();
    expect(since).toBeUndefined();
    const at = new Date(until ?? '').getTime();
    expect(at).toBeGreaterThanOrEqual(before - 30 * DAY - 1000);
    expect(at).toBeLessThanOrEqual(Date.now() - 30 * DAY + 1000);
    expect(result.current.page.window.label).toBe('older than 30 days');
    // A block that needs a lower bound gets the earliest time the server takes.
    expect(result.current.page.window.bounds().since).toBe(EPOCH_ISO);
    // A press sends the span, and the server freezes it from its own clock.
    expect(result.current.page.bulkWindow).toEqual({ older_than_days: 30 });
  });

  it('reads the clock at each call, so a page that stays open moves its window', () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-15T08:00:00Z'));
    const { result, rerender } = renderHook(() => useBoth('24h'), { wrapper: wrap('/alerts') });
    const first = result.current.page;
    expect(first.query()).toEqual({ since: '2026-12-14T08:00:00.000Z' });
    // The tab stays open for three days.
    vi.setSystemTime(new Date('2026-12-18T08:00:00Z'));
    expect(first.query()).toEqual({ since: '2026-12-17T08:00:00.000Z' });
    rerender();
    const later = result.current.page;
    expect(later.query()).toEqual(later.window.bounds());
    expect(later.window.label).toBe('last 24 hours');
    // The window and the two functions keep their identity, so a page keys
    // its reads on them with no loop.
    expect(later.query).toBe(first.query);
    expect(later.window).toBe(first.window);
    expect(later.bulkWindow).toBe(first.bulkWindow);
    expect(later.bulkWindow).toEqual({ newer_than_minutes: 1440 });
  });

  it('reads a preset that the page does not offer as the default', () => {
    const { result } = renderHook(() => useBoth('24h'), { wrapper: wrap('/alerts?range=older:30d') });
    expect(result.current.page.range).toBe('24h');
    expect(result.current.page.query().since).toBeDefined();
  });
});

describe('the windows of the time helpers', () => {
  it('reads all and older-than from the URL', () => {
    expect(windowFromSearch('?range=all')).toEqual({ range: 'all', custom: null });
    expect(windowFromSearch('?range=older:30d')).toEqual({ range: 'older:30d', custom: null });
    expect(windowFromSearch('?range=older:soon', '7d')).toEqual({ range: '7d', custom: null });
  });

  it('gives the bounds and the words of each form', () => {
    const now = Date.parse('2026-12-15T12:00:00Z');
    expect(windowQuery('all', null, now)).toEqual({});
    expect(windowQuery('older:30d', null, now)).toEqual({ until: '2026-11-15T12:00:00.000Z' });
    expect(windowQuery('24h', null, now)).toEqual({ since: '2026-12-14T12:00:00.000Z' });
    expect(rangeBounds('all', null, now)).toEqual({ from: 0, to: now });
    expect(rangeBounds('older:1d', null, now)).toEqual({ from: 0, to: now - DAY });
    expect(olderSpan('older:2h')).toBe(2 * 3_600_000);
    expect(olderSpan('24h')).toBeNull();
    expect(lastWindowWords('older:1d')).toBe('older than 1 day');
    expect(presetLabel('older:30d')).toBe('older than 30d');
    expect(presetLabel('24h')).toBe('24h');
    expect(pageWindow('all', null).bounds()).toEqual({ since: EPOCH_ISO });
    expect(pagePresets({ presets: ['24h'], allTime: true })).toEqual(['24h', 'all']);
  });

  it('gives the window of a bulk filter in the form that the server freezes', () => {
    expect(bulkWindow('all', null)).toEqual({});
    expect(bulkWindow('older:30d', null)).toEqual({ older_than_days: 30 });
    expect(bulkWindow('24h', null)).toEqual({ newer_than_minutes: 1440 });
    expect(bulkWindow('7d', null)).toEqual({ newer_than_minutes: 7 * 1440 });
    expect(bulkWindow('15m', null)).toEqual({ newer_than_minutes: 15 });
    const custom = { from: '2026-11-01T00:00:00.000Z', to: '2026-11-02T00:00:00.000Z' };
    expect(bulkWindow('custom', custom)).toEqual({ since: custom.from, until: custom.to });
    // An older span that is no whole number of days has no relative form.
    const now = Date.parse('2026-12-15T12:00:00Z');
    expect(bulkWindow('older:2h', null, now)).toEqual({ until: '2026-12-15T10:00:00.000Z' });
  });
});
