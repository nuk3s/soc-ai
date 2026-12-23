// The top row of Ctrl K changed about a second after typing (review 2,
// finding 14, A4). The campaign "jump01 against fs01" showed first at once,
// because the campaigns are read when the palette opens. The host jump01
// came from the server after the debounce and went above it. The selection
// stayed on index 0, so a quick Enter opened the host and not the campaign
// the analyst saw. The rows already on screen now keep their order, and the
// selection follows its row.
import { act, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { getCampaigns, listMachines, searchEntityIndex } from '../lib/api';
import type { CampaignRow } from '../lib/api';
import type { MachineRow } from '../lib/types';
import { CommandPalette, commandKeys } from './CommandPalette';
import { ShellProvider } from './ShellContext';

const navigateMock = vi.fn();
vi.mock('react-router-dom', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-router-dom')>();
  return { ...actual, useNavigate: () => navigateMock };
});

vi.mock('../lib/api', () => ({
  getAbout: vi.fn(() => Promise.resolve({ version: '1.6.0' })),
  getAlerts: vi.fn(() => Promise.resolve({ groups: [], truncated: false, other_docs: 0 })),
  getCampaigns: vi.fn(),
  getLeads: vi.fn(() => Promise.resolve([])),
  getInvestigations: vi.fn(() => Promise.resolve([])),
  getConfig: vi.fn(() => Promise.resolve({ groups: [], tokens: [], users: [], dangerHost: '' })),
  listMachines: vi.fn(),
  searchEntityIndex: vi.fn(),
  signOut: vi.fn(),
}));

const CAMPAIGN = {
  id: 1,
  title: 'jump01 against fs01',
  status: 'open',
  stage: null,
  actors: [{ name: 'jump01', address: '192.0.2.50' }],
  targets: [{ name: 'fs01', address: '192.0.2.60' }],
  targetsMore: 0,
  firstEvent: '2026-12-20T10:00:00Z',
  lastEvent: '2026-12-20T11:00:00Z',
  members: 2,
} as unknown as CampaignRow;

const HOST = {
  key: 'agent:7f3a',
  href: '/hosts/agent%3A7f3a',
  name: 'jump01',
  name_source: 'agent',
  names: [{ value: 'jump01', source: 'agent' }],
  primary_ip: '192.0.2.50',
  address_count: 1,
  addresses: ['192.0.2.50'],
  container_count: 0,
  agent: null,
  role: { value: null, label: null, confidence: null, state: 'unknown', guess: null, stale_hours: null },
  events: 4,
  first_seen: null,
  last_seen: null,
  flags: { declared: false, conflict: false, broken: false, new: false, rebound: false },
} as unknown as MachineRow;

const CAMPAIGN_2 = { ...CAMPAIGN, id: 2, title: 'jump01 to db01', targets: [{ name: 'db01', address: '192.0.2.70' }] } as CampaignRow;

const page = (rows: MachineRow[]) => ({ rows, total: rows.length, limit: 8, offset: 0, sort: 'last_seen' as const, dir: 'desc' as const });

async function openPalette() {
  render(
    <MemoryRouter>
      <ShellProvider>
        <CommandPalette />
      </ShellProvider>
    </MemoryRouter>,
  );
  fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
  await screen.findByRole('combobox');
  // The campaigns are read on the open.
  await act(async () => {
    await vi.advanceTimersByTimeAsync(0);
  });
}

function type(text: string) {
  fireEvent.change(screen.getByRole('combobox'), { target: { value: text } });
}

const labels = () => screen.getAllByRole('option').map((o) => o.textContent ?? '');
const selected = () => screen.getAllByRole('option').find((o) => o.getAttribute('aria-selected') === 'true')?.textContent ?? '';

beforeEach(() => {
  vi.clearAllMocks();
  vi.useFakeTimers({ shouldAdvanceTime: true });
  vi.mocked(getCampaigns).mockResolvedValue({ rows: [CAMPAIGN, CAMPAIGN_2], total: 2, stale: false } as never);
  vi.mocked(searchEntityIndex).mockResolvedValue({ q: '', hits: [] });
  // The host answer lands a second after the debounce.
  vi.mocked(listMachines).mockImplementation(
    () => new Promise((resolve) => setTimeout(() => resolve(page([HOST])), 1000)),
  );
});

async function late() {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(1300);
  });
}

describe('CommandPalette: the order holds once shown', () => {
  it('keeps the campaign on the top row when the host answer lands late, and Enter opens it', async () => {
    await openPalette();
    type('jump01');
    expect(labels()[0]).toContain('jump01 against fs01');
    expect(selected()).toContain('jump01 against fs01');
    await late();
    // The host row came, under the rows that were on screen.
    expect(labels().some((l) => l.includes('Hosts'))).toBe(true);
    expect(labels()[0]).toContain('jump01 against fs01');
    expect(selected()).toContain('jump01 against fs01');
    fireEvent.keyDown(window, { key: 'Enter' });
    expect(navigateMock).toHaveBeenCalledWith('/campaigns/1');
  });

  it('keeps the selection on its row when the analyst moved it before the answer', async () => {
    await openPalette();
    type('jump01');
    const before = labels();
    fireEvent.keyDown(window, { key: 'ArrowDown' });
    const chosen = selected();
    expect(chosen).toBe(before[1]);
    await late();
    expect(selected()).toBe(chosen);
  });

  it('puts a late host under the last row on screen', async () => {
    await openPalette();
    type('jump01');
    expect(labels()[0]).toContain('jump01 against fs01');
    expect(labels()[1]).toContain('jump01 to db01');
    await late();
    // Final review F14, walker D4: a late host went under the selected row,
    // and the row under the pointer moved down.
    expect(labels()[0]).toContain('jump01 against fs01');
    expect(labels()[1]).toContain('jump01 to db01');
    expect(labels()[2]).toContain('Hosts');
  });

  it('ranks the whole list again for a new query', async () => {
    await openPalette();
    type('jump01');
    fireEvent.keyDown(window, { key: 'ArrowDown' });
    await late();
    expect(labels()[1]).toContain('jump01 to db01');
    // A new query starts on the first row, and the old selection holds
    // nothing.
    type('jump0');
    expect(selected()).toBe(labels()[0]);
  });
});

// Final review F14, walker D4: the pointer reached the second row about
// 120 ms after the typing. The host answer landed in the same render as the
// selection of the hover, and the order held the rows up to the selection of
// the render before. So the host went above the row under the pointer.
describe('CommandPalette: a hover and a late answer in one render', () => {
  it('keeps the hovered row in its place', async () => {
    let land: (v: ReturnType<typeof page>) => void = () => {};
    vi.mocked(listMachines).mockImplementation(
      () => new Promise((resolve) => {
        land = resolve;
      }),
    );
    await openPalette();
    type('jump01');
    // The debounce sends the read of the hosts.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(200);
    });
    const before = labels();
    expect(before[1]).toContain('jump01 to db01');
    await act(async () => {
      fireEvent.mouseMove(screen.getAllByRole('option')[1]);
      land(page([HOST]));
      await Promise.resolve();
    });
    expect(labels()[1]).toBe(before[1]);
    expect(selected()).toBe(before[1]);
    expect(labels().slice(0, before.length)).toEqual(before);
    expect(labels()[before.length]).toContain('Hosts');
  });
});

describe('commandKeys', () => {
  it('gives a repeat its own key', () => {
    expect(
      commandKeys([
        { group: 'Hosts', label: 'a', detail: 'x' },
        { group: 'Hosts', label: 'a', detail: 'x' },
        { group: 'Hosts', label: 'b' },
      ]),
    ).toEqual(['Hosts:a:x', 'Hosts:a:x#1', 'Hosts:b:']);
  });
});
