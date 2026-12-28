// The page of an address that no machine holds (design refresh 2026-11-22).
// The page was a header and a list of cards. It now names its type in the
// breadcrumb, shows the records on a time axis and the machines that talked
// with the address, and links to the alerts of the address.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { EntityDetail, HostActivity } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getEntity: vi.fn(),
  resolveMachine: vi.fn(),
  getObservations: vi.fn(),
  getLeads: vi.fn(),
  getHostActivity: vi.fn(),
}));

import { ApiError, getEntity, getHostActivity, getLeads, getObservations, resolveMachine } from '../lib/api';
import { Entity } from './Entity';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const ago = (ms: number) => new Date(Date.now() - ms).toISOString();
const ADDRESS = '203.0.113.7';

const entity = (over: Partial<EntityDetail> = {}): EntityDetail => ({
  value: ADDRESS,
  kind: 'ip',
  type: 'external_address',
  host_key: null,
  first_seen: ago(3 * DAY),
  last_seen: ago(2 * HOUR),
  timeline: [
    {
      ts: ago(2 * HOUR),
      kind: 'investigation',
      title: 'Outbound connection to a rare address',
      verdict: 'true_positive',
      confidence: 0.9,
      link: '/app/investigation/01J0000000000000000000000',
    },
    {
      ts: ago(3 * DAY),
      kind: 'investigation',
      title: 'Policy rule on the same address',
      verdict: 'false_positive',
      confidence: 0.8,
      link: '/app/investigation/01J0000000000000000000001',
    },
  ],
  summary: {
    investigationCount: 2,
    huntFindingCount: 0,
    latestVerdict: 'true_positive',
    truePositiveCount: 1,
    leadCount: 0,
    openLeadCount: 0,
    observationCount: 0,
  },
  ...over,
});

const activity = (over: Partial<HostActivity> = {}): HostActivity =>
  ({
    peers: [
      { ip: '192.0.2.10', hostname: 'web01', direction: 'in', ports: [443], events: 40, alerted: true, machine_key: 'agent:a1' },
      { ip: '192.0.2.20', hostname: 'files01', direction: 'in', ports: [443], events: 9, alerted: false, machine_key: 'agent:a2' },
    ],
    volume: Array.from({ length: 8 }, (_, i) => ({ ts: ago((7 - i) * DAY), events: 5 + i })),
    users: null,
    alerts_7d: 4,
    alerts: 4,
    latest_investigation: null,
    peers_truncated: false,
    users_truncated: false,
    conn_datasets: ['zeek.conn'],
    auth_datasets: [],
    newest_event: ago(HOUR),
    window_end: new Date().toISOString(),
    ...over,
  }) as never;

const mount = (url = `/entity/${ADDRESS}`) =>
  render(
    <MemoryRouter initialEntries={[url]}>
      <Routes>
        <Route path="/entity/:value" element={<Entity />} />
      </Routes>
    </MemoryRouter>,
  );

beforeEach(() => {
  vi.mocked(getEntity).mockReset().mockResolvedValue(entity());
  vi.mocked(getHostActivity).mockReset().mockResolvedValue(activity());
  vi.mocked(getObservations).mockReset().mockResolvedValue({ entity: ADDRESS, days: 7, observations: [] });
  vi.mocked(getLeads).mockReset().mockResolvedValue([]);
  vi.mocked(resolveMachine)
    .mockReset()
    .mockRejectedValue(new ApiError('No machine holds this value.', 404, 'no_host'));
});

describe('Entity: the page of an external address', () => {
  it('names the type in the chip and keeps one back control', async () => {
    mount();
    await screen.findByTestId('entity-header');
    expect(screen.getByTestId('entity-type').textContent).toBe('external address');
    // The top bar holds the crumb. The page held a second crumb that named
    // the value a third time (review 2026-12-06, objects-18).
    expect(screen.queryByTestId('entity-crumb')).toBeNull();
    expect(screen.queryByTestId('entity-crumb-page')).toBeNull();
    // Walk 3, objects-x15: a direct load has no earlier page of the console,
    // so the back control names the Hosts list. Back left the console.
    expect(screen.getByTestId('entity-back-hosts')).toHaveAttribute('href', '/hosts');
    expect(screen.queryByRole('button', { name: 'Back' })).toBeNull();
  });

  it('goes back to the earlier page of the console when one exists', () => {
    // NEGATIVE CONTROL: with an earlier page the control is Back.
    render(
      <MemoryRouter initialEntries={['/investigations/1', `/entity/${ADDRESS}`]} initialIndex={1}>
        <Routes>
          <Route path="/entity/:value" element={<Entity />} />
        </Routes>
      </MemoryRouter>,
    );
    expect(screen.getByRole('button', { name: 'Back' })).toBeInTheDocument();
    expect(screen.queryByTestId('entity-back-hosts')).toBeNull();
  });

  it('keeps the Hosts link of a first page after a change of the window', async () => {
    // Walk 4, objects-y1: the press on 24h replaced the entry with a new
    // key, and the link turned to Back and left the console.
    mount();
    const range = await screen.findByTestId('entity-range');
    fireEvent.click(within(range).getByRole('button', { name: '24h' }));
    await waitFor(() =>
      expect(within(range).getByRole('button', { name: '24h' })).toHaveAttribute('aria-pressed', 'true'),
    );
    expect(screen.getByTestId('entity-back-hosts')).toHaveAttribute('href', '/hosts');
    expect(screen.queryByRole('button', { name: 'Back' })).toBeNull();
    fireEvent.click(within(range).getByRole('button', { name: '7d' }));
    await waitFor(() =>
      expect(within(range).getByRole('button', { name: '7d' })).toHaveAttribute('aria-pressed', 'true'),
    );
    expect(screen.getByTestId('entity-back-hosts')).toBeInTheDocument();
  });

  it('keeps Back after a change of the window when an earlier page exists', async () => {
    // NEGATIVE CONTROL: the held decision is Back when the page did not open first.
    render(
      <MemoryRouter initialEntries={['/investigations/1', `/entity/${ADDRESS}`]} initialIndex={1}>
        <Routes>
          <Route path="/entity/:value" element={<Entity />} />
        </Routes>
      </MemoryRouter>,
    );
    const range = await screen.findByTestId('entity-range');
    fireEvent.click(within(range).getByRole('button', { name: '24h' }));
    await waitFor(() =>
      expect(within(range).getByRole('button', { name: '24h' })).toHaveAttribute('aria-pressed', 'true'),
    );
    expect(screen.getByRole('button', { name: 'Back' })).toBeInTheDocument();
    expect(screen.queryByTestId('entity-back-hosts')).toBeNull();
  });

  it('puts the picture under the header and above the open work and the list', async () => {
    mount();
    const picture = await screen.findByTestId('entity-picture');
    // Walk 3, shell-x10: one gap of 24 px between the panels, as on the
    // campaign page and the host page.
    expect(picture.className.split(' ')).toEqual(expect.arrayContaining(['gap-6', 'mb-6']));
    const header = screen.getByTestId('entity-header');
    const hunting = screen.getByTestId('entity-hunting');
    expect(header.compareDocumentPosition(picture) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(picture.compareDocumentPosition(hunting) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // The records on a time axis: one mark for each record.
    expect(within(picture).getAllByTestId('record-timeline-mark')).toHaveLength(2);
    // The machines that talked with the address, from the grid.
    await within(picture).findByTestId('address-peer-graph');
    // The page opens on 24 hours (decision 45). It opened on 7 days.
    expect(getHostActivity).toHaveBeenCalledWith(ADDRESS, '24h', expect.objectContaining({ since: expect.any(String) }));
    expect(screen.getByTestId('address-talkers-line').textContent).toBe(
      '2 addresses exchanged traffic with this address in the last 24 hours.',
    );
    expect(within(picture).getByTestId('address-volume')).toBeTruthy();
  });

  // Review R21: the summary counts every investigation, and the read sends
  // the newest ones only. The chart states the bound.
  it('states the bound of the read on the chart of the records', async () => {
    vi.mocked(getEntity).mockResolvedValue(entity({ summary: { ...entity().summary, investigationCount: 128 } }));
    mount();
    const picture = await screen.findByTestId('entity-picture');
    expect(within(picture).getByTestId('record-timeline-bound').textContent).toBe(
      `The chart holds the newest 2 of the 128 investigations that name ${ADDRESS}.`,
    );
  });

  it('states the count of the alerts of the window and links to them', async () => {
    mount();
    const line = await screen.findByTestId('entity-alerts');
    await waitFor(() => expect(line.textContent).toBe('4 alerts name this address in the last 24 hours. Open the alerts.'));
    const href = within(line).getByRole('link', { name: 'Open the alerts.' }).getAttribute('href') ?? '';
    expect(href).toMatch(/^\/alerts\?range=24h&hide_acked=false&q=/);
    expect(decodeURIComponent(href)).toContain(`(source.ip:${ADDRESS} OR destination.ip:${ADDRESS})`);
  });

  it('says that no alert names the address when the grid counts none', async () => {
    vi.mocked(getHostActivity).mockResolvedValue(activity({ alerts: 0 }));
    mount();
    const line = await screen.findByTestId('entity-alerts');
    await waitFor(() => expect(line.textContent).toBe('No alert names this address in the last 24 hours.'));
    expect(within(line).queryByRole('link')).toBeNull();
  });

  // Review 2026-12-06, round 3, O9: the h1 of the entity page sat 14 px
  // lower than on the campaign page, because the 32 px toggle set the height
  // of the back row. The row is one line of text tall, 12 px above the Brief.
  it('keeps the back row one line tall with the window toggle in it', async () => {
    mount();
    const toggle = await screen.findByTestId('entity-range');
    const row = screen.getByTestId('entity-back-row');
    expect(row.contains(toggle)).toBe(true);
    expect(row.className).toMatch(/(^| )mb-3( |$)/);
    expect(row.className).toContain('min-h-5');
    // The toggle overhangs the row and does not set its height.
    expect((toggle.parentElement as HTMLElement).className).toContain('-my-1.5');
    // Walk 4, shell-y4: the time segment of the list pages, 30 px segments
    // in a 32 px frame at weight 500. It was 22 px at weight 600.
    // The time filter of the console (decision 45) in place of the 24h and
    // 7d toggle: the segments of the list pages.
    expect(within(toggle).getByTestId('time-segments')).toBeTruthy();
    for (const b of within(toggle).getAllByRole('button')) {
      expect(b.className).not.toContain('font-semibold');
    }
  });

  it('reads the window of 7 days from its button, and states that window', async () => {
    mount();
    await screen.findByTestId('address-peer-graph');
    vi.mocked(getHostActivity).mockResolvedValue(activity({ alerts: 1, peers: [] }));
    fireEvent.click(within(screen.getByTestId('entity-range')).getByRole('button', { name: '7d' }));
    await waitFor(() => expect(getHostActivity).toHaveBeenLastCalledWith(ADDRESS, '7d', expect.objectContaining({ since: expect.any(String) })));
    await waitFor(() =>
      expect(screen.getByTestId('entity-alerts').textContent).toBe('1 alert names this address in the last 7 days. Open the alerts.'),
    );
    // The read holds records and no peer: no other machine (walk K4).
    expect(screen.getByTestId('address-talkers-line').textContent).toBe(
      'No other machine exchanged traffic with this address in the last 7 days.',
    );
    expect(screen.queryByTestId('address-peer-graph')).toBeNull();
  });

  // A read in work states no count: a loading block shows no "0".
  it('states no count while the grid read is in work', async () => {
    vi.mocked(getHostActivity).mockReturnValue(new Promise(() => {}));
    mount();
    const line = await screen.findByTestId('entity-alerts');
    expect(line.textContent).toBe('Open the alerts that name this address in the last 24 hours.');
    expect(screen.getByTestId('address-activity-loading')).toBeTruthy();
    expect(screen.queryByTestId('address-talkers-line')).toBeNull();
  });

  // A grid failure keeps the records of the store on the page.
  it('says that the grid read failed, and keeps the records', async () => {
    vi.mocked(getHostActivity).mockRejectedValue(new Error('grid down'));
    mount();
    const degraded = await screen.findByTestId('address-activity-degraded');
    expect(degraded.textContent).toContain('grid down');
    expect(screen.getAllByTestId('record-timeline-mark')).toHaveLength(2);
    expect(screen.getByText('Outbound connection to a rare address')).toBeTruthy();
  });
});

// NEGATIVE CONTROL. A user and a domain have no traffic read. The time
// filter stays: the timeline and the counts read the window (lane D2).
describe('Entity: the page of a user', () => {
  it('asks the grid nothing, and keeps the record timeline', async () => {
    vi.mocked(getEntity).mockResolvedValue(entity({ value: 'alice', kind: 'unknown', type: 'user' }));
    mount('/entity/alice?type=user');
    await screen.findByTestId('entity-header');
    expect(screen.getByTestId('entity-type').textContent).toMatch(/user/i);
    expect(screen.getAllByTestId('record-timeline-mark')).toHaveLength(2);
    expect(screen.getByTestId('entity-range')).toBeTruthy();
    expect(getEntity).toHaveBeenCalledWith('alice', 'user', expect.objectContaining({ since: expect.any(String) }));
    expect(screen.queryByTestId('entity-alerts')).toBeNull();
    expect(screen.queryByTestId('address-activity')).toBeNull();
    expect(getHostActivity).not.toHaveBeenCalled();
  });
});

// Review 2026-12-06, objects-f12: every known value wore the amber wait
// rail, also with no open lead.
describe('the rail of the entity brief', () => {
  it('reads neutral with no open lead', async () => {
    mount();
    const header = await screen.findByTestId('entity-header');
    expect(header).toHaveAttribute('data-tone', 'neutral');
  });

  it('wears the wait rail while an open lead names the value', async () => {
    // NEGATIVE CONTROL: the same value with one open lead.
    vi.mocked(getEntity).mockResolvedValue(
      entity({ summary: { ...entity().summary, leadCount: 1, openLeadCount: 1 } }),
    );
    mount();
    const header = await screen.findByTestId('entity-header');
    await waitFor(() => expect(header).toHaveAttribute('data-tone', 'waits'));
  });
});

describe('Entity: the feed that lists the value', () => {
  const LINE = 'The feed abuse.ch URLhaus lists this address now. The feed file is 45 days old.';

  it('shows the feed line above the records of a known address', async () => {
    // Panel 1.6.2, I08: the page of a listed address did not name the feed.
    vi.mocked(getEntity).mockResolvedValue(entity({ feed_line: LINE }));
    mount();
    const line = await screen.findByTestId('entity-feed');
    expect(line.textContent).toBe(LINE);
    const worry = screen.getByTestId('entity-worry');
    expect(line.compareDocumentPosition(worry) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('shows the feed line of an address that no record names', async () => {
    vi.mocked(getEntity).mockResolvedValue(
      entity({
        feed_line: LINE,
        timeline: [],
        first_seen: null,
        last_seen: null,
        summary: {
          investigationCount: 0,
          huntFindingCount: 0,
          latestVerdict: null,
          truePositiveCount: 0,
          leadCount: 0,
          openLeadCount: 0,
          observationCount: 0,
        },
      }),
    );
    mount();
    const line = await screen.findByTestId('entity-feed');
    const nothing = screen.getByTestId('entity-nothing-known');
    expect(line.compareDocumentPosition(nothing) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it.each([null, undefined])('shows no line for a value that no feed lists (%s)', async (feed_line) => {
    // NEGATIVE CONTROL: a miss adds no text.
    vi.mocked(getEntity).mockResolvedValue(entity({ feed_line }));
    mount();
    await screen.findByTestId('entity-worry');
    expect(screen.queryByTestId('entity-feed')).toBeNull();
  });
});
