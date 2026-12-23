// The window of the host page and of the entity page (decision 45, lane D2).
// The two old presets keep the words of every block. A custom window states
// its bounds in UTC, and each read sends both bounds.
import { describe, expect, it } from 'vitest';
import { hostWindowOf, intervalMs, intervalOf } from './hostWindow';
import { windowSearch } from './useHostWindow';

const DAY = 86_400_000;

describe('hostWindowOf', () => {
  it('keeps the words of the two old presets', () => {
    const day = hostWindowOf('24h');
    expect([day.label, day.short, day.note, day.days, day.interval]).toEqual([
      'last 24 hours',
      'last 24h',
      'Last 24h',
      1,
      'hour',
    ]);
    const week = hostWindowOf('7d');
    expect([week.label, week.short, week.note, week.days, week.interval]).toEqual([
      'last 7 days',
      'last 7d',
      'Last 7d',
      7,
      'day',
    ]);
    expect(day.params).toEqual({ range: '24h' });
  });

  it('reads 30 days by the day', () => {
    const month = hostWindowOf('30d');
    expect([month.label, month.note, month.days, month.interval]).toEqual(['last 30 days', 'Last 30d', 30, 'day']);
    const since = new Date(month.query().since).getTime();
    expect((Date.now() - since) / DAY).toBeGreaterThan(29.99);
    expect(month.query().until).toBeUndefined();
  });

  it('states a custom window in UTC and sends both bounds', () => {
    const custom = { from: '2026-11-01T00:00:00.000Z', to: '2026-11-03T12:00:00.000Z' };
    const w = hostWindowOf('custom', custom);
    expect(w.label).toBe('window 2026-11-01 00:00 to 2026-11-03 12:00 UTC');
    expect(w.short).toBe(w.label);
    expect(w.note).toBe('Window 2026-11-01 00:00 to 2026-11-03 12:00 UTC');
    expect(w.days).toBe(3);
    expect(w.interval).toBe('day');
    expect(w.query()).toEqual({ since: custom.from, until: custom.to });
    expect(w.params).toEqual({ range: 'custom', from: custom.from, to: custom.to });
  });

  it('keeps the days of a long window inside the bound of the observations route', () => {
    const w = hostWindowOf('custom', { from: '2026-01-01T00:00:00.000Z', to: '2026-12-01T00:00:00.000Z' });
    expect(w.days).toBe(90);
    expect(w.interval).toBe('week');
  });
});

describe('the bucket of the volume chart', () => {
  it('follows the rule of the server', () => {
    expect(intervalOf(2 * DAY)).toBe('hour');
    expect(intervalOf(2 * DAY + 1)).toBe('day');
    expect(intervalOf(120 * DAY)).toBe('day');
    expect(intervalOf(121 * DAY)).toBe('week');
    expect(intervalMs('week')).toBe(7 * DAY);
  });
});

describe('windowSearch', () => {
  it('keeps the other params, and drops the default', () => {
    const prev = new URLSearchParams('address=192.0.2.1&range=7d');
    expect(windowSearch(prev, '24h', undefined, '24h').toString()).toBe('address=192.0.2.1');
    expect(windowSearch(prev, '30d', undefined, '24h').toString()).toBe('address=192.0.2.1&range=30d');
    const custom = windowSearch(prev, 'custom', { from: 'a', to: 'b' }, '24h');
    expect(custom.get('range')).toBe('custom');
    expect(custom.get('from')).toBe('a');
    expect(custom.get('to')).toBe('b');
    // A preset after a custom window drops the bounds.
    expect(windowSearch(custom, '7d', undefined, '24h').toString()).toBe('address=192.0.2.1&range=7d');
  });
});
