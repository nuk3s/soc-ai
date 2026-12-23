// The second walk on the range, 2026-11-23, K4. The page of 127.0.0.1 read
// "The grid answered. It holds no connection record of this address in the
// window." beside a chart of the connection records with "peak 15". The peer
// list leaves out the address itself and every address that is no machine, so
// self traffic gave records and no peer. The panel now states what it counts.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { HostActivity, HostActivityRange } from '../../lib/types';
import { AddressActivity, talkersLine } from './AddressActivity';
import { hostWindowOf } from '../../lib/hostWindow';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const ago = (ms: number) => new Date(Date.now() - ms).toISOString();

const activity = (over: Partial<HostActivity> = {}): HostActivity => ({
  peers: [],
  volume: Array.from({ length: 8 }, (_, i) => ({ ts: ago((7 - i) * DAY), events: [0, 0, 0, 3, 1, 9, 15, 2][i] })),
  users: null,
  alerts_7d: 0,
  alerts: 0,
  latest_investigation: null,
  peers_truncated: false,
  users_truncated: false,
  conn_datasets: ['zeek', 'zeek.conn'],
  auth_datasets: [],
  newest_event: ago(HOUR),
  window_end: new Date().toISOString(),
  ...over,
});

const mount = (a: HostActivity, range: HostActivityRange = '7d') =>
  render(
    <MemoryRouter>
      <AddressActivity
        ip="127.0.0.1"
        activity={a}
        state="ok"
        error={null}
        loading={false}
        win={hostWindowOf(range)}
        onRetry={() => {}}
      />
    </MemoryRouter>,
  );

const NO_RECORDS = Array.from({ length: 8 }, (_, i) => ({ ts: ago((7 - i) * DAY), events: 0 }));

describe('the peer panel of an address with records and no other machine', () => {
  it('says that no other machine exchanged traffic, beside the chart of the records', () => {
    mount(activity());
    expect(screen.getByTestId('address-talkers-line').textContent).toBe(
      'No other machine exchanged traffic with this address in the last 7 days.',
    );
    const empty = screen.getByTestId('address-peers-empty').textContent ?? '';
    expect(empty).toBe('The grid holds connection records of this address in the window. No record names another machine.');
    // The defect: the panel denied the records that the chart draws.
    expect(screen.getByTestId('address-activity').textContent).not.toContain('holds no connection record');
    // The chart beside it draws the records.
    expect(screen.getByTestId('address-volume').textContent).toContain('peak');
  });

  it('states the window of 24 hours', () => {
    expect(talkersLine(activity(), '24h')).toBe(
      'No other machine exchanged traffic with this address in the last 24 hours.',
    );
  });

  // NEGATIVE CONTROL. A window with no record keeps the words of an empty
  // window, in both panels.
  it('NEGATIVE CONTROL: keeps the empty words when the window holds no record', () => {
    mount(activity({ volume: NO_RECORDS, conn_datasets: [], newest_event: null }));
    expect(screen.getByTestId('address-talkers-line').textContent).toBe(
      'No address exchanged traffic with this address in the last 7 days.',
    );
    expect(screen.getByTestId('address-peers-empty').textContent).toBe(
      'The grid answered. It holds no connection record of this address in the window.',
    );
    // The empty window is one line, with no empty chart panel (system-19).
    expect(screen.getByTestId('address-activity').getAttribute('data-state')).toBe('empty');
    expect(screen.queryByTestId('address-volume')).toBeNull();
  });

  // NEGATIVE CONTROL. An address with peers draws the graph and counts them.
  it('NEGATIVE CONTROL: counts the peers and draws the graph when other machines talked', () => {
    mount(
      activity({
        peers: [{ ip: '10.20.30.5', hostname: 'mainsrv', direction: 'in', ports: [443], events: 15, alerted: false }],
      }),
    );
    expect(screen.getByTestId('address-talkers-line').textContent).toBe(
      '1 address exchanged traffic with this address in the last 7 days.',
    );
    expect(screen.getByTestId('address-peer-graph')).toBeTruthy();
    expect(screen.queryByTestId('address-peers-empty')).toBeNull();
  });
});
