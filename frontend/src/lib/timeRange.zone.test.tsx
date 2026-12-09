// Walk 3, objects-x2: the server sends some instants with no zone
// ("2026-10-02T12:05:38.931000"). `new Date` read such a value as local time,
// so a browser in America/New_York showed 16:05:38 under the label UTC. A
// time with no zone is UTC, the clock of the server, in every helper.
import { render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { UtcTime } from '../components/UtcTime';
import { absoluteTime, ago, inRange, localTitle, parseInstant, utcStamp, utcWindow } from './timeRange';

const NAIVE = '2026-10-02T12:05:38.931000';

describe.each(['America/New_York', 'Asia/Tokyo'])('a time with no zone in the browser zone %s', (zone) => {
  const saved = process.env.TZ;
  beforeEach(() => {
    process.env.TZ = zone;
  });
  afterEach(() => {
    if (saved === undefined) delete process.env.TZ;
    else process.env.TZ = saved;
  });

  it('runs in a browser zone outside UTC', () => {
    // Negative control: the zone is in force, so `new Date` reads the naive
    // value as local time and gives a different instant.
    expect(new Date(NAIVE).toISOString()).not.toBe('2026-10-02T12:05:38.931Z');
  });

  it('reads as UTC in UtcTime', async () => {
    render(<UtcTime testId="t" iso={NAIVE} />);
    expect((await screen.findByTestId('t')).textContent).toBe('2026-10-02 12:05:38 UTC');
  });

  it('reads as UTC in each helper', () => {
    expect(parseInstant(NAIVE).toISOString()).toBe('2026-10-02T12:05:38.931Z');
    expect(utcStamp(NAIVE, { seconds: true })).toBe('2026-10-02 12:05:38 UTC');
    expect(utcWindow('2026-10-02T12:05:00', '2026-10-02T13:00:00')).toBe('2026-10-02 12:05 to 13:00 UTC');
    expect(absoluteTime(NAIVE, { timeZone: 'UTC' })).toBe('2026-10-02 12:05 UTC');
    expect(localTitle(NAIVE, { timeZone: 'UTC' })).toBe('Local time: 2026-10-02 12:05 UTC');
    const now = Date.parse('2026-10-02T14:05:38.931Z');
    expect(ago(NAIVE, now)).toBe('2h ago');
  });

  it('keeps a time with a zone and a number as they are', () => {
    expect(utcStamp('2026-10-02T08:05:38-04:00', { seconds: true })).toBe('2026-10-02 12:05:38 UTC');
    expect(utcStamp('2026-10-02T12:05:38Z', { seconds: true })).toBe('2026-10-02 12:05:38 UTC');
    const ms = Date.parse('2026-10-02T12:05:38Z');
    expect(parseInstant(ms).getTime()).toBe(ms);
  });

  it('filters a time with no zone by its UTC instant', () => {
    const custom = { from: '2026-10-02T12:00:00.000Z', to: '2026-10-02T12:10:00.000Z' };
    expect(inRange(NAIVE, 'custom', custom)).toBe(true);
    // Negative control: one minute past the window is out.
    expect(inRange('2026-10-02T12:11:00', 'custom', custom)).toBe(false);
  });
});
