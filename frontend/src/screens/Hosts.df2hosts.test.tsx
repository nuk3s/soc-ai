// The Hosts list of the second repair wave: the read after a chat write
// (HHC2-03), the words of the attention order (P-03), the note on quiet
// machines (P-12) and the Host column that stays in view (WK2-09).
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  listMachines: vi.fn(),
  getMachineSummary: vi.fn(),
  getHostLastEvents: vi.fn(),
  getDossierConflicts: vi.fn(),
  getDossierSummary: vi.fn(),
  getDossierRefreshStatus: vi.fn(),
  getMe: vi.fn(),
  listSavedViews: vi.fn(),
}));

import {
  getDossierConflicts,
  getDossierRefreshStatus,
  getDossierSummary,
  getHostLastEvents,
  getMachineSummary,
  getMe,
  listMachines,
  listSavedViews,
} from '../lib/api';
import { emitChatActionDone } from '../lib/chatActions';
import type { DossierSummary, MachineRow, MachineSummary } from '../lib/types';
import { attentionOrderTitle, Hosts } from './Hosts';

const row = (waiting: number): MachineRow => ({
  key: 'agent:a1',
  href: '/hosts/agent%3Aa1',
  name: 'web01',
  name_source: 'agent',
  names: [],
  primary_ip: '192.0.2.10',
  address_count: 1,
  addresses: ['192.0.2.10'],
  container_count: 0,
  agent: null,
  role: { value: null, label: null, confidence: null, state: 'unknown', guess: null, stale_hours: null },
  events: 4,
  first_seen: '2026-09-01T00:00:00+00:00',
  last_seen: '2026-10-01T11:00:00+00:00',
  flags: { declared: false, conflict: false, broken: false, new: false, rebound: false },
  findings: { confirmed: 0, open_leads: 0, days: 7 },
  waiting: { count: waiting, days: null },
});

const summary = (machines: number): MachineSummary => ({
  machines,
  addresses: 205,
  with_agent: 12,
  without_agent: 132,
  new_7d: 4,
  named: 60,
  unnamed: 84,
  roles: { server: 20, workstation: 7, hypervisor: 0, low_confidence: 9, stale: 2, unknown: 103 },
  needs_attention: 0,
  conflicts: 0,
  never_built: 0,
  last_sweep_at: '2026-10-01T08:00:00+00:00',
  stale_hours: null,
});

/** `total` rows of the list, `active` machines with events, `all` machines. */
const serve = (total: number, active: number, all: number, waiting = 0) => {
  vi.mocked(listMachines).mockResolvedValue({
    rows: [row(waiting)],
    total,
    limit: 50,
    offset: 0,
    sort: 'attention',
    dir: 'desc',
  });
  vi.mocked(getMachineSummary).mockImplementation(async (activity) => summary(activity === 'active' ? active : all));
};

beforeEach(() => {
  sessionStorage.clear();
  for (const f of [listMachines, getMachineSummary]) vi.mocked(f).mockReset();
  serve(110, 110, 144);
  vi.mocked(getHostLastEvents).mockReset().mockResolvedValue({ events: {}, window: '24h' });
  vi.mocked(getDossierConflicts).mockReset().mockResolvedValue({ pending: 0, rows: [] });
  vi.mocked(getDossierSummary)
    .mockReset()
    .mockResolvedValue({ hosts: 337, schedule_enabled: false, roles: {} } as unknown as DossierSummary);
  vi.mocked(getDossierRefreshStatus)
    .mockReset()
    .mockResolvedValue({ running: false, last_run: null, last_summary: null, note: null });
  vi.mocked(getMe).mockReset().mockResolvedValue({ username: 'ana', role: 'analyst', status: '' });
  vi.mocked(listSavedViews).mockReset().mockResolvedValue([]);
});

function Path() {
  return <div data-testid="path">{useLocation().pathname}</div>;
}

const mount = (url = '/hosts') =>
  render(
    <MemoryRouter initialEntries={[url]}>
      <Path />
      <Routes>
        <Route path="/hosts" element={<Hosts />} />
        <Route path="/hosts/:key" element={null} />
      </Routes>
    </MemoryRouter>,
  );

const ready = () => screen.findByRole('link', { name: 'web01, 192.0.2.10' });

describe('the Hosts list after a press in the chat', () => {
  it('reads the rows and both counts again', async () => {
    serve(110, 110, 144, 2);
    mount();
    expect(await screen.findByText('2 true positives wait on you')).toBeTruthy();
    await waitFor(() => expect(getMachineSummary).toHaveBeenCalledTimes(2));
    serve(110, 110, 144, 0);
    act(() => emitChatActionDone());
    await waitFor(() => expect(screen.queryByText('2 true positives wait on you')).toBeNull());
    expect(listMachines).toHaveBeenCalledTimes(2);
    await waitFor(() => expect(getMachineSummary).toHaveBeenCalledTimes(4));
  });

  it('reads the queue of the disagreements again, because a card can declare a value', async () => {
    mount();
    await ready();
    expect(getDossierConflicts).toHaveBeenCalledTimes(1);
    act(() => emitChatActionDone());
    await waitFor(() => expect(getDossierConflicts).toHaveBeenCalledTimes(2));
  });

  it('NEGATIVE CONTROL: another event of the window reads nothing', async () => {
    mount();
    await ready();
    act(() => {
      window.dispatchEvent(new CustomEvent('soc-ai:other'));
    });
    expect(listMachines).toHaveBeenCalledTimes(1);
    expect(getDossierConflicts).toHaveBeenCalledTimes(1);
  });
});

it('names the attention order as the server sorts it', () => {
  expect(attentionOrderTitle('last 7 days')).toBe(
    'Sort the machines by the work on them: true positives that wait, then open leads, then a campaign that waits, then departures in the last 7 days, then each other campaign.',
  );
});

describe('the note on quiet machines', () => {
  const settled = async () => {
    await ready();
    await waitFor(() => expect(getMachineSummary).toHaveBeenCalledTimes(2));
    await screen.findAllByText(/144/);
  };

  it('shows when the list hides a machine', async () => {
    mount();
    expect(await screen.findByText(/hides quiet machines/)).toBeTruthy();
    expect(screen.getByTestId('hosts-show-all-foot')).toBeTruthy();
  });

  it('does not show when the list holds each machine', async () => {
    serve(144, 144, 144);
    mount();
    await settled();
    expect(screen.queryByText(/hides quiet machines/)).toBeNull();
    expect(screen.queryByTestId('hosts-show-all-foot')).toBeNull();
  });

  it('does not show under a filter when no machine is quiet', async () => {
    // The filter makes the list short, and no machine is quiet.
    serve(12, 144, 144);
    mount('/hosts?agent=yes');
    await settled();
    expect(screen.queryByText(/hides quiet machines/)).toBeNull();
  });

  it('NEGATIVE CONTROL: shows under a filter when a machine is quiet', async () => {
    serve(12, 110, 144);
    mount('/hosts?agent=yes');
    expect(await screen.findByText(/hides quiet machines/)).toBeTruthy();
  });

  it('does not show while the count of the machines loads', async () => {
    vi.mocked(getMachineSummary).mockReturnValue(new Promise(() => {}));
    mount();
    await ready();
    expect(screen.queryByText(/hides quiet machines/)).toBeNull();
  });
});

describe('the Host column of a table that scrolls sideways', () => {
  it('stays at the left edge with the ground of the row', async () => {
    mount();
    await ready();
    const head = screen.getByRole('columnheader', { name: /^Host/ });
    const cell = screen.getByTestId('machine-row-agent:a1').querySelector('td')!;
    for (const el of [head, cell]) expect(el.className).toContain('sticky left-0');
    expect(head.className).toContain('bg-surface-2');
    expect(cell.className).toMatch(/bg-surface-1 .*group-hover:bg-surface-hover/);
    // NEGATIVE CONTROL: no other column stays.
    expect(document.querySelectorAll('.sticky.left-0')).toHaveLength(2);
  });

  it('keeps the row one link for a mouse and one tab stop for a keyboard', async () => {
    mount();
    await ready();
    const line = screen.getByTestId('machine-row-agent:a1');
    // The pinned cell holds the stretch of the name link, so a second link
    // covers the other cells. It has no tab stop and no name.
    const cover = within(line).getByTestId('machine-row-cover');
    expect(cover).toHaveAttribute('href', '/hosts/agent%3Aa1');
    expect(cover).toHaveAttribute('tabindex', '-1');
    expect(cover).toHaveAttribute('aria-hidden', 'true');
    expect(within(line).getAllByRole('link')).toHaveLength(1);
    fireEvent.click(cover);
    expect(screen.getByTestId('path').textContent).toBe('/hosts/agent%3Aa1');
  });
});
