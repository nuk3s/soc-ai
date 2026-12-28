// The departure marks of the volume chart sit on the point of their bucket
// (review of the design refresh, R39).
//
// The polyline spaces its points by index: point i at 2 + i * 256 / (n - 1).
// The marks used a time scale from the first bucket to the end of the newest
// one. On 7d with 8 daily buckets, a departure at 02:00 of the newest day sat
// at x 235, beside the point of the day before (221) and far from its own
// point (258).
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { utcStamp, withLocalTime } from '../lib/timeRange';
import type { HostActivity } from '../lib/types';
import { HostActivityRow, VolumeChart } from './HostActivityRow';
import { hostWindowOf } from '../lib/hostWindow';

type HostActivityPeers = HostActivity['peers'];

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

/** The x of point i of the polyline: pad 2, inner width 256. */
const pointX = (i: number, n: number) => 2 + (i * 256) / (n - 1);

const marks = () => screen.getAllByTestId('volume-departure').map((m) => Number(m.getAttribute('x1')));

describe('VolumeChart: the departure marks', () => {
  it('puts a departure of the newest day on the point of the newest day', () => {
    // Day 0 starts 7 days and 20 hours ago, so "now" is 20:00 of day 7.
    const day0 = Date.now() - 7 * DAY - 20 * HOUR;
    const volume = Array.from({ length: 8 }, (_, i) => ({ ts: new Date(day0 + i * DAY).toISOString(), events: 10 + i }));
    const at = (day: number, hour: number) => new Date(day0 + day * DAY + hour * HOUR).toISOString();
    render(
      <VolumeChart
        volume={volume}
        win={hostWindowOf('7d')}
        departures={[
          { id: 1, summary: 'newest day', at: at(7, 2), leadId: null },
          { id: 2, summary: 'day 3', at: at(3, 23), leadId: null },
          // NEGATIVE CONTROL: a departure at the start of the first bucket
          // sits on the first point.
          { id: 3, summary: 'first day', at: at(0, 0), leadId: null },
        ]}
      />,
    );
    const [newest, day3, first] = marks();
    expect(newest).toBeCloseTo(pointX(7, 8), 1);
    expect(day3).toBeCloseTo(pointX(3, 8), 1);
    expect(first).toBeCloseTo(pointX(0, 8), 1);
  });

  it('puts a departure of an hour on the point of its hour', () => {
    const hour0 = Date.now() - 24 * HOUR - 30 * 60_000;
    const volume = Array.from({ length: 25 }, (_, i) => ({ ts: new Date(hour0 + i * HOUR).toISOString(), events: 5 }));
    render(
      <VolumeChart
        volume={volume}
        win={hostWindowOf('24h')}
        departures={[{ id: 1, summary: 'late hour', at: new Date(hour0 + 23 * HOUR + 50 * 60_000).toISOString(), leadId: null }]}
      />,
    );
    expect(marks()[0]).toBeCloseTo(pointX(23, 25), 1);
  });

  // Review V3: two departures of the newest day sat on one x. The two lines
  // lay on top of each other, the key read "2 departures", and only the top
  // line had a title to hover.
  it('draws one mark for the departures of one bucket, and its title lists each one', () => {
    const day0 = Date.now() - 7 * DAY - 21 * HOUR;
    const volume = Array.from({ length: 8 }, (_, i) => ({ ts: new Date(day0 + i * DAY).toISOString(), events: 10 + i }));
    const at = (day: number, hour: number) => new Date(day0 + day * DAY + hour * HOUR).toISOString();
    render(
      <VolumeChart
        volume={volume}
        win={hostWindowOf('7d')}
        departures={[
          { id: 1, summary: 'late in the newest day', at: at(7, 20), leadId: null },
          { id: 2, summary: 'early in the newest day', at: at(7, 2), leadId: null },
          // NEGATIVE CONTROL: a departure of another day keeps its own mark.
          { id: 3, summary: 'day 3', at: at(3, 5), leadId: null },
        ]}
      />,
    );
    const lines = screen.getAllByTestId('volume-departure');
    expect(lines).toHaveLength(2);
    const newest = lines.find((l) => Number(l.getAttribute('x1')) > 250) as Element;
    expect(Number(newest.getAttribute('x1'))).toBeCloseTo(pointX(7, 8), 1);
    expect(newest.getAttribute('data-count')).toBe('2');
    // The title lists both departures, the older one first, each with its UTC time.
    expect(newest.querySelector('title')?.textContent).toBe(
      withLocalTime(`${utcStamp(at(7, 2))}: early in the newest day\n${utcStamp(at(7, 20))}: late in the newest day`),
    );
    const day3 = lines.find((l) => l !== newest) as Element;
    expect(day3.getAttribute('data-count')).toBe('1');
    expect(day3.querySelector('title')?.textContent).toBe(withLocalTime(`${utcStamp(at(3, 5))}: day 3`));
    // The key counts the departures and states why a mark can hold more than one.
    expect(screen.getByTestId('volume-departure-key')).toHaveTextContent(
      '3 departures from the baseline. Each mark holds the departures of one day.',
    );
  });

  // HHC-43: a departure that started before the window and ended inside it
  // keeps its mark, on the first point. One that ended before it has none.
  it('puts a departure that crosses the start of the window on the first point', () => {
    const hour0 = Date.now() - 24 * HOUR - 30 * 60_000;
    const at = (h: number) => new Date(hour0 + h * HOUR).toISOString();
    const volume = Array.from({ length: 25 }, (_, i) => ({ ts: at(i), events: 5 }));
    render(
      <VolumeChart
        volume={volume}
        win={hostWindowOf('24h')}
        departures={[
          { id: 1, summary: 'crosses the start', at: at(-2), end: at(1), leadId: null },
          { id: 2, summary: 'ended before', at: at(-5), end: at(-3), leadId: null },
        ]}
      />,
    );
    expect(marks()).toHaveLength(1);
    expect(marks()[0]).toBeCloseTo(pointX(0, 25), 1);
    // The title states the true start.
    expect(screen.getByTestId('volume-departure').textContent).toContain(utcStamp(at(-2)));
    // The key states the one with no mark, so it agrees with the header.
    expect(screen.getByTestId('volume-departure-key').textContent).toBe(
      '1 departure from the baseline. 1 more ended before the start of this chart.',
    );
  });

  // Review 2 of HHC-43: the header counts each departure that a sweep found in
  // the window. The events of one can lie outside the chart, and the key then
  // counted the marks only.
  describe('a departure outside the chart', () => {
    const hour0 = Date.now() - 24 * HOUR - 30 * 60_000;
    const at = (h: number) => new Date(hour0 + h * HOUR).toISOString();
    const dep = (id: number, start: string | null, end?: string) => ({ id, summary: `departure ${id}`, at: start, end, leadId: null });
    /** 25 hours of volume, or the first `n` of them. */
    const chart = (departures: ReturnType<typeof dep>[], n = 25) =>
      render(
        <VolumeChart
          volume={Array.from({ length: n }, (_, i) => ({ ts: at(i), events: 5 }))}
          win={hostWindowOf('24h')}
          departures={departures}
        />,
      );
    const key = () => screen.getByTestId('volume-departure-key');

    it('keeps the key when the chart has no mark, and the key shows no mark', () => {
      chart([dep(1, at(-6), at(-3))]);
      expect(screen.queryByTestId('volume-departure')).toBeNull();
      expect(key().textContent).toBe('1 departure from the baseline ended before the start of this chart.');
      expect(screen.queryByTestId('volume-departure-swatch')).toBeNull();
    });

    it('counts each departure one time, on both sides of the chart and with no time', () => {
      chart([dep(1, at(-6), at(-3)), dep(2, at(-9), at(-8)), dep(3, at(2)), dep(4, at(2.5)), dep(5, at(15), at(16)), dep(6, null)], 10);
      expect(screen.getAllByTestId('volume-departure')).toHaveLength(1);
      expect(key().textContent).toBe(
        '2 departures from the baseline. Each mark holds the departures of one hour. ' +
          '2 more ended before the start of this chart. 1 more started after the end of this chart. 1 more has no time.',
      );
      expect(screen.getByTestId('volume-departure-swatch')).toBeInTheDocument();
    });

    it('shows no key with no departure', () => {
      // NEGATIVE CONTROL.
      chart([]);
      expect(screen.queryByTestId('volume-departure-key')).toBeNull();
    });
  });

  // NEGATIVE CONTROL: departures of different hours keep one mark each, and
  // the key states no grouping.
  it('keeps one mark for each departure of a different bucket', () => {
    const hour0 = Date.now() - 24 * HOUR - 30 * 60_000;
    const volume = Array.from({ length: 25 }, (_, i) => ({ ts: new Date(hour0 + i * HOUR).toISOString(), events: 5 }));
    render(
      <VolumeChart
        volume={volume}
        win={hostWindowOf('24h')}
        departures={[
          { id: 1, summary: 'hour 3', at: new Date(hour0 + 3 * HOUR + 60_000).toISOString(), leadId: null },
          { id: 2, summary: 'hour 4', at: new Date(hour0 + 4 * HOUR + 60_000).toISOString(), leadId: null },
        ]}
      />,
    );
    expect(marks()).toHaveLength(2);
    expect(screen.getByTestId('volume-departure-key').textContent).toBe('2 departures from the baseline');
  });

  // NEGATIVE CONTROL: a departure outside the chart has no mark.
  it('draws no mark for a departure before the first bucket', () => {
    const day0 = Date.now() - 7 * DAY;
    const volume = Array.from({ length: 8 }, (_, i) => ({ ts: new Date(day0 + i * DAY).toISOString(), events: 3 }));
    render(
      <VolumeChart
        volume={volume}
        win={hostWindowOf('7d')}
        departures={[{ id: 1, summary: 'too old', at: new Date(day0 - HOUR).toISOString(), leadId: null }]}
      />,
    );
    expect(screen.queryByTestId('volume-departure')).toBeNull();
  });
});

// Review 2026-12-06, round 3, O8: on securityonion the Peers panel spanned
// two thirds of the row with one line, "No peer traffic", and left a hole
// beside the stacked Volume and Users panels.
describe('HostActivityRow: the row packs when no peer exists', () => {
  const HOST_ACTIVITY = {
    peers: [],
    volume: [],
    users: null,
    alerts_7d: 0,
    latest_investigation: null,
    peers_truncated: false,
    users_truncated: false,
  };
  const row = (peers: HostActivityPeers) =>
    render(
      <MemoryRouter>
        <HostActivityRow
          ip="192.0.2.10"
          activity={{ ...HOST_ACTIVITY, peers }}
          state="ok"
          error={null}
          loading={false}
          win={hostWindowOf('24h')}
          onRetry={() => {}}
        />
      </MemoryRouter>,
    );

  it('states no peer in one line over the row, and the other panels share the row', () => {
    const { container } = row([]);
    const grid = container.querySelector('[data-tour="host-activity"]') as HTMLElement;
    expect(grid.getAttribute('data-peers')).toBe('none');
    expect(grid.className).toContain('lg:grid-cols-2');
    expect(screen.getByTestId('host-peers-title')).toHaveTextContent('Peers');
    // The window stands in the note of each head: Peers, Volume and Users.
    expect(screen.getAllByText('Last 24h')).toHaveLength(3);
    expect(screen.getByTestId('host-peers-empty')).toHaveTextContent('No peer traffic for this host in the last 24h.');
    // The Volume and the Users panels are two cells of the grid, side by side.
    const volume = screen.getByTestId('host-volume');
    const users = screen.getByTestId('host-users');
    expect(volume.closest('.contents')).not.toBeNull();
    expect(users.closest('.contents')).toBe(volume.closest('.contents'));
  });

  it('keeps the peer graph at two thirds beside the stacked panels when a peer exists', () => {
    // NEGATIVE CONTROL: one peer, the row as before.
    const { container } = row([{ ip: '192.0.2.20', hostname: null, direction: 'out', ports: [443], events: 10, alerted: false }]);
    const grid = container.querySelector('[data-tour="host-activity"]') as HTMLElement;
    expect(grid.getAttribute('data-peers')).toBe('some');
    expect(grid.className).toContain('lg:grid-cols-3');
    expect(screen.queryByTestId('host-peers-empty')).toBeNull();
    expect(screen.getByTestId('host-volume').closest('.contents')).toBeNull();
  });
});
