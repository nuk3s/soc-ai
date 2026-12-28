// Pins three palette contracts: (1) the "Go to" group covers every primary
// sidebar route — including Dashboard, Notifications and Backtest, which were
// previously missing — (2) the results expose combobox/listbox/option semantics
// so the arrow-key highlight is announced via aria-activedescendant, and (3) the
// "Settings" group makes the Config page's settings searchable (dogfood: typing
// a settings concept like "inherit" or "egress" returned "No matches", because
// ~275 settings across 31 sections had no search path at all).
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { getCampaigns, getInvestigations, getLeads, listMachines } from '../lib/api';
import type { CampaignRow, Lead } from '../lib/api';
import type { InvestigationRow } from '../lib/types';
import type { Config, Setting } from '../lib/types';
import { CommandPalette, PALETTE_FINDS, PALETTE_NO_RESULT } from './CommandPalette';
import { ShellProvider } from './ShellContext';
import { flushEffects } from '../test/flushEffects';

// Stub useNavigate so the Settings entries' navigate(to, { state }) contract —
// the exact shape the Config page reads to flash the matched row — is assertable.
const navigateMock = vi.fn();
vi.mock('react-router-dom', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-router-dom')>();
  return { ...actual, useNavigate: () => navigateMock };
});

// Small fictional settings corpus: two server-driven groups under two different
// top-level parents. Section ids are NOT hardcoded here — they come out of
// buildConfigLayout ('Triage' → #triage, 'Egress' → #egress), same as the
// Config page renders them.
const setting = (key: string, label: string, help: string): Setting => ({
  key,
  label,
  help,
  source: 'db',
  apply: 'hot-apply',
  type: 'text',
  value: '',
  // None of this fixture's keys are in the real day1 curation — this file
  // tests the palette's own search/navigate contract, not the tier split.
  day1: false,
});

const CONFIG_FIXTURE: Config = {
  groups: [
    {
      title: 'Triage',
      parent: 'Triage & Workflow',
      items: [
        setting('webui_inherit_window_days', 'Verdict inheritance window', 'Days a prior verdict carries forward.'),
        setting('webui_queue_floor', 'Queue severity floor', 'Lowest severity the queue shows.'),
      ],
    },
    {
      title: 'Egress',
      parent: 'Privacy & Egress',
      items: [setting('webui_egress_allowlist', 'Outbound allowlist', 'Hosts the agent may reach.')],
    },
  ],
  tokens: [],
  users: [],
  dangerHost: '',
};

const getConfigMock = vi.fn();

vi.mock('../lib/api', () => ({
  getAbout: vi.fn(() => Promise.resolve({ version: '1.6.0' })),
  getAlerts: vi.fn(() => Promise.resolve({ groups: [], truncated: false, other_docs: 0 })),
  getCampaigns: vi.fn(() => Promise.resolve({ rows: [], total: 0, stale: false })),
  getLeads: vi.fn(() => Promise.resolve([])),
  getInvestigations: vi.fn(() => Promise.resolve([])),
  getConfig: () => getConfigMock(),
  listMachines: vi.fn(),
  searchEntityIndex: vi.fn(() => Promise.resolve({ q: '', hits: [] })),
  signOut: vi.fn(),
}));

async function openPalette() {
  render(
    <MemoryRouter>
      <ShellProvider>
        <CommandPalette />
      </ShellProvider>
    </MemoryRouter>,
  );
  // The global ⌘K/Ctrl-K listener is armed even while the palette is closed.
  fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
  await screen.findByRole('combobox');
}

function type(text: string) {
  fireEvent.change(screen.getByRole('combobox'), { target: { value: text } });
}

describe('CommandPalette', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getConfigMock.mockResolvedValue(CONFIG_FIXTURE);
    // Default: no hosts corpus, so the existing (host-agnostic) tests below
    // see the palette behave exactly as before host search was added.
    vi.mocked(listMachines).mockResolvedValue({ rows: [], total: 0, limit: 8, offset: 0, sort: 'last_seen', dir: 'desc' });
  });

  it('offers Go-to entries for every primary route, incl. Needs you/Notifications/Backtest/Status', async () => {
    await openPalette();
    for (const label of ['Needs you', 'Notifications', 'Backtest', 'Alerts', 'Investigations', 'Hunts', 'Campaigns', 'Status', 'Runbooks', 'Settings']) {
      expect(screen.getByRole('option', { name: new RegExp(`${label}\\s+Go to`) })).toBeInTheDocument();
    }
    // The old names are gone: one page, one name (dogfood 2026-10-06).
    expect(screen.queryByRole('option', { name: /^Config\s+Go to/ })).toBeNull();
    expect(screen.queryByRole('option', { name: /^Operate\s+Go to/ })).toBeNull();
    // The Dashboard is gone (design refresh 2026-11-22).
    expect(screen.queryByRole('option', { name: /^Dashboard\s+Go to/ })).toBeNull();
  });

  // The palette keeps the order of the sidebar: Campaigns follows the queue.
  it('offers Campaigns after Needs you and opens the list', async () => {
    await openPalette();
    const names = screen.getAllByRole('option').map((o) => o.textContent ?? '');
    const queue = names.findIndex((n) => /^Needs you\s*Go to/.test(n));
    expect(queue).toBeGreaterThanOrEqual(0);
    expect(names[queue + 1]).toMatch(/^Campaigns\s*Go to/);
    fireEvent.click(screen.getByRole('option', { name: /^Campaigns\s+Go to/ }));
    expect(navigateMock).toHaveBeenCalledWith('/campaigns');
  });

  // The help button opened the palette and the palette held no help. The
  // shortcut sheet opened only with "?" on Alerts (dogfood 2026-10-06).
  it('offers the keyboard shortcuts and the guide', async () => {
    await openPalette();
    expect(screen.getByRole('option', { name: /Keyboard shortcuts\s+Help/ })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: /Open the guide on the docs site\s+Help/ })).toBeInTheDocument();
  });

  it('exposes combobox/listbox semantics with aria-activedescendant tracking the highlight', async () => {
    await openPalette();
    const input = screen.getByRole('combobox');
    const listbox = screen.getByRole('listbox');
    expect(input).toHaveAttribute('aria-controls', listbox.id);
    expect(input).toHaveAttribute('aria-expanded', 'true');

    const options = screen.getAllByRole('option');
    expect(options[0]).toHaveAttribute('aria-selected', 'true');
    expect(input).toHaveAttribute('aria-activedescendant', options[0].id);

    fireEvent.keyDown(window, { key: 'ArrowDown' });
    expect(options[1]).toHaveAttribute('aria-selected', 'true');
    expect(options[0]).toHaveAttribute('aria-selected', 'false');
    expect(input).toHaveAttribute('aria-activedescendant', options[1].id);
  });

  it('surfaces a Settings entry for a setting concept, labelled with its section', async () => {
    await openPalette();
    type('inherit');
    const hit = await screen.findByRole('option', { name: /Verdict inheritance window · Triage\s+Settings/ });
    expect(hit).toBeInTheDocument();
  });

  it('runs a setting entry as /config#<section> with state.highlightKey', async () => {
    await openPalette();
    type('inherit');
    await screen.findByRole('option', { name: /Verdict inheritance window · Triage/ });

    // Label matches rank first, so the matched setting is the highlighted row.
    // The Enter listener of the new results attaches in an effect. Run it.
    flushEffects();
    fireEvent.keyDown(window, { key: 'Enter' });
    expect(navigateMock).toHaveBeenCalledWith('/config#triage', {
      state: { highlightKey: 'webui_inherit_window_days' },
    });
  });

  it('runs a section entry as a bare /config#<section> with no highlight state', async () => {
    await openPalette();
    type('egress');
    const section = await screen.findByRole('option', { name: /Egress policy · section/ });

    // Sections rank above key-only setting matches.
    const labels = screen.getAllByRole('option').map((o) => o.textContent ?? '');
    expect(labels.findIndex((l) => l.includes('· section'))).toBeLessThan(
      labels.findIndex((l) => l.includes('Outbound allowlist')),
    );

    fireEvent.click(section);
    expect(navigateMock).toHaveBeenCalledWith('/config#egress-policy');
  });

  it('degrades silently when getConfig is rejected (non-admin) and never retries', async () => {
    getConfigMock.mockRejectedValue(new Error('403'));
    await openPalette();
    type('inherit');
    expect(await screen.findByText('No result matches the search.')).toBeInTheDocument();
    expect(screen.queryAllByText('Settings')).toHaveLength(0);

    // Reopening must not restart the failed fetch (no retry storm).
    fireEvent.keyDown(window, { key: 'Escape' });
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await screen.findByRole('combobox');
    await waitFor(() => expect(getConfigMock).toHaveBeenCalledTimes(1));
  });

  it('keeps Settings entries out of the empty and 1-char result lists', async () => {
    await openPalette();
    type('inherit');
    await screen.findByRole('option', { name: /Verdict inheritance window · Triage/ });

    // A setting hit is named "<setting> · <section> Settings". The Go-to
    // entry for the Settings page is "Settings Go to" and is not a hit.
    const settingHits = () => screen.queryAllByRole('option', { name: /Settings$/ });
    type('i');
    expect(settingHits()).toHaveLength(0);

    type('');
    expect(settingHits()).toHaveLength(0);
  });

  it('asks the machine search the Hosts list uses, 8 rows, and opens the machine page', async () => {
    // The palette searched the per-address dossier list while the Hosts page
    // searched with another scope, so the two gave two answers (U7). Both now
    // call GET /hosts?q=.
    vi.mocked(listMachines).mockResolvedValue({
      rows: [
        {
          key: 'agent:7f3a',
          href: '/hosts/agent%3A7f3a',
          name: 'ws-15',
          name_source: 'agent',
          names: [{ value: 'ws-15', source: 'agent' }],
          primary_ip: '192.0.2.15',
          address_count: 2,
          addresses: ['192.0.2.15', '198.51.100.15'],
          container_count: 0,
          agent: { id: '7f3a', name: 'ws-15', os: 'Fedora 42', last_report: null },
          role: { value: 'workstation', label: 'workstation', confidence: 0.9, state: 'inferred', guess: null, stale_hours: null },
          events: 199468,
          first_seen: null,
          last_seen: null,
          flags: { declared: false, conflict: false, broken: false, new: false, rebound: false },
        },
      ],
      total: 1,
      limit: 8,
      offset: 0,
      sort: 'last_seen',
      dir: 'desc',
    });
    await openPalette();
    type('192.0.2.15');
    const hit = await screen.findByRole('option', { name: /ws-15 · 192\.0\.2\.15 · workstation/ });
    expect(hit).toBeInTheDocument();
    expect(vi.mocked(listMachines)).toHaveBeenLastCalledWith({ q: '192.0.2.15', limit: 8 });
    // The row reads "<name> · <primary address> · <role>". No dash.
    expect(hit.textContent).not.toMatch(/[–—]/);

    // The Enter listener of the new results attaches in an effect. Run it.
    flushEffects();
    fireEvent.keyDown(window, { key: 'Enter' });
    expect(navigateMock).toHaveBeenCalledWith('/hosts/agent%3A7f3a');
  });

  // Review 2026-12-06, shell-w5 and shell-r6.
  it('matches each word of a settings query and drops a leading "settings"', async () => {
    await openPalette();
    type('settings queue floor');
    expect(await screen.findByRole('option', { name: /Queue severity floor · Triage\s+Settings/ })).toBeInTheDocument();
    // The words match apart: "floor queue" names the same setting.
    type('floor queue');
    expect(await screen.findByRole('option', { name: /Queue severity floor · Triage\s+Settings/ })).toBeInTheDocument();
    // Negative control: a word that no setting holds finds no setting.
    type('settings kerberos');
    expect(await screen.findByText('No result matches the search.')).toBeInTheDocument();
  });

  it('finds a campaign and a lead by address, after the hosts and before the investigations', async () => {
    vi.mocked(getCampaigns).mockResolvedValue({
      rows: [
        {
          id: 1,
          title: '10.99.0.40 against 10.99.0.30',
          status: 'open',
          stage: null,
          actors: [{ machineKey: 'ip:10.99.0.40', name: null, address: '10.99.0.40' }],
          targets: [{ machineKey: 'ip:10.99.0.30', name: null, address: '10.99.0.30' }],
          targetsMore: 0,
          firstEvent: '2026-12-01T00:00:00Z',
          lastEvent: '2026-12-06T13:14:00Z',
          members: 2,
        } as CampaignRow,
      ],
      total: 1,
      stale: false,
    });
    vi.mocked(getLeads).mockResolvedValue([
      { id: 11, status: 'open', entities: [['address', '10.99.0.40']], kinds: [], observations: [] } as unknown as Lead,
    ]);
    vi.mocked(getInvestigations).mockResolvedValue([
      { id: '01M83KVFP28TV3EKQFS7CKZKBH', name: 'ET INFO APT agent', verdict: 'false_positive', conf: 1, host: '10.99.0.30', dst: '10.99.0.50', when: '13d' } as InvestigationRow,
    ]);
    await openPalette();
    type('10.99');
    await screen.findByRole('option', { name: /10\.99\.0\.40 against 10\.99\.0\.30.*Campaigns/ });
    const names = screen.getAllByRole('option').map((o) => o.textContent ?? '');
    const campaign = names.findIndex((n) => n.endsWith('Campaigns'));
    const lead = names.findIndex((n) => n.endsWith('Leads'));
    const inv = names.findIndex((n) => n.endsWith('Investigations'));
    expect(campaign).toBeGreaterThanOrEqual(0);
    expect(lead).toBe(campaign + 1);
    expect(inv).toBeGreaterThan(lead);
    fireEvent.click(screen.getByRole('option', { name: /Lead 11.*Leads/ }));
    expect(navigateMock).toHaveBeenCalledWith('/leads/11');
  });

  it('keeps an investigation id on one line in the detail', async () => {
    vi.mocked(getInvestigations).mockResolvedValue([
      { id: '01M83KVFP28TV3EKQFS7CKZKBH', name: 'ET INFO APT agent', verdict: 'false_positive', conf: 1, host: '10.99.0.30', dst: '10.99.0.50', when: '13d' } as InvestigationRow,
    ]);
    await openPalette();
    type('APT agent');
    const opt = await screen.findByRole('option', { name: /ET INFO APT agent/ });
    const detail = opt.querySelector('[data-testid="palette-detail"]') as HTMLElement;
    expect(detail.className).not.toContain('break-all');
    const idPart = [...detail.querySelectorAll('span')].find((e) => e.textContent === 'Investigation 01M83KVFP28TV3EKQFS7CKZKBH');
    expect(idPart?.className).toContain('whitespace-nowrap');
    expect(detail.textContent).toBe('10.99.0.30 → 10.99.0.50 · Investigation 01M83KVFP28TV3EKQFS7CKZKBH');
  });


  // Walk 3 (2026-12-06, shell-x15): the detail line was mono for words. The
  // words are sans now, and only the address and the id are mono.
  it('writes the detail in sans with only the data in mono', async () => {
    vi.mocked(getInvestigations).mockResolvedValue([
      { id: '01M83KVFP28TV3EKQFS7CKZKBH', name: 'ET INFO APT agent', verdict: 'false_positive', conf: 1, host: '10.99.0.30', dst: '10.99.0.50', when: '13d' } as InvestigationRow,
    ]);
    await openPalette();
    type('APT agent');
    const opt = await screen.findByRole('option', { name: /ET INFO APT agent/ });
    const detail = opt.querySelector('[data-testid="palette-detail"]') as HTMLElement;
    expect(detail.className).not.toContain('font-mono');
    const data = [...detail.querySelectorAll('[data-testid="palette-detail-datum"]')].map((e) => e.textContent);
    expect(data).toEqual(['10.99.0.30', '10.99.0.50', '01M83KVFP28TV3EKQFS7CKZKBH']);
    // NEGATIVE CONTROL: the words stay out of the mono spans.
    expect(data).not.toContain('Investigation');
  });

  it('names what the search finds when nothing matches', async () => {
    await openPalette();
    type('zzzqqq-nothing');
    const empty = await screen.findByTestId('palette-empty');
    expect(empty.textContent).toContain(PALETTE_NO_RESULT);
    expect(empty.textContent).toContain(PALETTE_FINDS);
  });

  it('marks the option that Enter runs with a rail, and only that option', async () => {
    await openPalette();
    const options = screen.getAllByRole('option');
    expect(options[0].querySelector('[data-testid="palette-active-rail"]')).not.toBeNull();
    expect(screen.getAllByTestId('palette-active-rail')).toHaveLength(1);
    fireEvent.keyDown(window, { key: 'ArrowDown' });
    expect(options[0].querySelector('[data-testid="palette-active-rail"]')).toBeNull();
    expect(options[1].querySelector('[data-testid="palette-active-rail"]')).not.toBeNull();
  });
});
