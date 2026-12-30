// The host list: one row per MACHINE (dogfood 2026-10-02). The owner's words:
// "I am not convinced that the search works. The columns cannot be filtered or
// sorted. There is clearly an issue with hosts with multiple nics being
// displayed multiple times." These tests pin the rebuilt screen:
//   * a real table: column headers that sort both ways and say so with
//     aria-sort, header filters for role, agent and activity, and one tab
//     stop per row (plus the checkbox for an admin);
//   * one search box that asks the server over the whole census, debounced,
//     from page 1 in one request, and says that it reads every host;
//   * every control in the URL, so Back, reload and the breadcrumb return to
//     the same list;
//   * the cards and the role bar are links to the filters they count.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { useLayoutEffect } from 'react';
import { MemoryRouter, Route, Routes, useLocation, useNavigate } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type {
  Dossier,
  DossierConflicts,
  DossierSummary,
  MachineList,
  MachineRow,
  MachineSummary,
} from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  listMachines: vi.fn(),
  getMachineSummary: vi.fn(),
  getHostLastEvents: vi.fn(),
  listDossiers: vi.fn(),
  getDossier: vi.fn(),
  getDossierConflicts: vi.fn(),
  getDossierSummary: vi.fn(),
  getDossierRefreshStatus: vi.fn(),
  startDossierRefresh: vi.fn(),
  getMe: vi.fn(),
  bulkSetDossierOverride: vi.fn(),
  listSavedViews: vi.fn(),
}));

import {
  bulkSetDossierOverride,
  getHostLastEvents,
  getDossier,
  getDossierConflicts,
  getDossierRefreshStatus,
  getDossierSummary,
  getMachineSummary,
  getMe,
  listDossiers,
  listMachines,
  listSavedViews,
  startDossierRefresh,
} from '../lib/api';
import { listUrlToReturnTo } from '../lib/hostsList';
import { TABLE_SCROLL_CUE } from '../components/ui/SidewaysScroll';
import { Hosts } from './Hosts';
import { withLocalTime } from '../lib/timeRange';

// ---- fixtures ---------------------------------------------------------------

const UNKNOWN_ROLE = {
  value: null,
  label: null,
  confidence: null,
  state: 'unknown' as const,
  guess: null,
  stale_hours: null,
};

const NO_FLAGS = { declared: false, conflict: false, broken: false, new: false, rebound: false };

const machine = (key: string, over: Partial<MachineRow> = {}): MachineRow => ({
  key,
  href: `/hosts/${encodeURIComponent(key)}`,
  name: null,
  name_source: null,
  names: [],
  primary_ip: '192.0.2.99',
  address_count: 1,
  addresses: [over.primary_ip ?? '192.0.2.99'],
  container_count: 0,
  agent: null,
  role: UNKNOWN_ROLE,
  events: 4,
  first_seen: '2026-09-01T00:00:00+00:00',
  last_seen: '2026-10-01T11:00:00+00:00',
  flags: NO_FLAGS,
  ...over,
});

// A machine with seven addresses: one row, the primary address, "+6".
const PROXY = machine('agent:a1', {
  name: 'web01',
  name_source: 'agent',
  names: [{ value: 'web01', source: 'agent' }],
  primary_ip: '192.0.2.10',
  address_count: 7,
  addresses: ['192.0.2.10', '198.51.100.4', '198.51.100.5', '198.51.100.6', '198.51.100.7'],
  agent: { id: 'a1', name: 'web01', os: 'Ubuntu 24.04', last_report: '2026-10-01T10:00:00+00:00' },
  role: { value: 'server', label: 'server', confidence: 0.9, state: 'inferred', guess: null, stale_hours: null },
  events: 11158,
});

// No name, a role the resolver withheld.
const UNNAMED = machine('mac:aa:bb:cc:dd:ee:01', {
  primary_ip: '192.0.2.20',
  addresses: ['192.0.2.20'],
  role: {
    value: null,
    label: null,
    confidence: 0.4,
    state: 'low_confidence',
    guess: 'hypervisor',
    stale_hours: null,
  },
});

// A DNS name and a stale role.
const PRINTER = machine('ip:192.0.2.30', {
  name: 'printer.example.test',
  name_source: 'dns',
  primary_ip: '192.0.2.30',
  addresses: ['192.0.2.30'],
  role: { value: null, label: null, confidence: 0.8, state: 'stale', guess: 'iot', stale_hours: 200 },
});

const page = (rows: MachineRow[], total = rows.length, offset = 0): MachineList => ({
  rows,
  total,
  limit: 50,
  offset,
  sort: 'last_seen',
  dir: 'desc',
});

const SUMMARY: MachineSummary = {
  machines: 144,
  addresses: 205,
  with_agent: 12,
  without_agent: 132,
  new_7d: 4,
  named: 60,
  unnamed: 84,
  roles: { server: 20, workstation: 7, hypervisor: 0, low_confidence: 9, stale: 2, unknown: 103 },
  needs_attention: 5,
  conflicts: 2,
  never_built: 3,
  last_sweep_at: '2026-10-01T08:00:00+00:00',
  stale_hours: null,
};

// The same census under activity=active: the header menus read this one.
const ACTIVE_SUMMARY: MachineSummary = {
  ...SUMMARY,
  machines: 110,
  with_agent: 12,
  without_agent: 136,
  roles: { server: 16, workstation: 5, hypervisor: 0, low_confidence: 8, stale: 0, unknown: 81 },
};

// The address census: swept, schedule off.
const CENSUS: DossierSummary = {
  hosts: 337,
  never_built: 3,
  named: 55,
  reporting: 43,
  conflicts: 2,
  roles: { server: 20 },
  last_built_at: '2026-10-01T08:00:00+00:00',
  schedule_enabled: false,
};

const CONFLICTS: DossierConflicts = {
  pending: 2,
  rows: [
    {
      ip: '192.0.2.10',
      field: 'role',
      kind: 'mismatch',
      first_seen_at: '2026-09-03T09:00:00+00:00',
      observations: 7,
      last_prompted_at: null,
      prompt_count: 1,
      snoozed_until: null,
      operator_value: 'hypervisor',
      operator_value_json: null,
      inferred_value: 'server',
      inferred_value_json: null,
      identity_rebound_at: null,
      href: '/entity/192.0.2.10',
    },
    {
      ip: '192.0.2.20',
      field: 'services_offered',
      kind: 'mismatch',
      first_seen_at: '2026-09-04T09:00:00+00:00',
      observations: 3,
      last_prompted_at: null,
      prompt_count: 0,
      snoozed_until: null,
      operator_value: null,
      operator_value_json: ['ssh'],
      inferred_value: null,
      inferred_value_json: ['ssh', 'http'],
      identity_rebound_at: null,
      href: '/entity/192.0.2.20',
    },
  ],
};

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(listMachines).mockReset().mockResolvedValue(page([PROXY, UNNAMED, PRINTER]));
  vi.mocked(getMachineSummary).mockReset().mockResolvedValue(SUMMARY);
  vi.mocked(getHostLastEvents).mockReset().mockResolvedValue({ events: {}, window: '24h' });
  vi.mocked(listDossiers).mockReset();
  vi.mocked(getDossier).mockReset();
  vi.mocked(getDossierConflicts).mockReset().mockResolvedValue({ pending: 0, rows: [] });
  vi.mocked(getDossierSummary).mockReset().mockResolvedValue(CENSUS);
  vi.mocked(getDossierRefreshStatus)
    .mockReset()
    .mockResolvedValue({ running: false, last_run: null, last_summary: null, note: null });
  vi.mocked(startDossierRefresh).mockReset();
  vi.mocked(getMe).mockReset().mockResolvedValue({ username: 'ana', role: 'analyst', status: '' });
  vi.mocked(bulkSetDossierOverride).mockReset().mockResolvedValue({ updated: [], not_found: [], failed: [] });
  vi.mocked(listSavedViews).mockReset().mockResolvedValue([]);
});

// ---- harness ----------------------------------------------------------------

/** The machine page stand-in: where the row link went, with a Back button. */
function HostStub() {
  const loc = useLocation();
  const navigate = useNavigate();
  return (
    <div>
      <div data-testid="here">{loc.pathname}</div>
      <div data-testid="here-state">{JSON.stringify(loc.state)}</div>
      <button type="button" onClick={() => navigate(-1)}>
        go back
      </button>
    </div>
  );
}

/** The machine page stand-in that does what the browser does when the long
 *  list leaves the pane: the pane is short now, so its scroll goes to 0 and a
 *  scroll event fires. It runs in a layout effect, before the list's passive
 *  unmount cleanup. */
function PaneResetStub() {
  useLayoutEffect(() => {
    const pane = document.querySelector<HTMLElement>('[data-testid="scroller"]');
    if (!pane) return;
    pane.scrollTop = 0;
    pane.dispatchEvent(new Event('scroll'));
  }, []);
  return <HostStub />;
}

function UrlProbe() {
  const loc = useLocation();
  return <div data-testid="url">{`${loc.pathname}${loc.search}`}</div>;
}

const mount = (url = '/hosts') =>
  render(
    <MemoryRouter initialEntries={[url]}>
      <UrlProbe />
      <Routes>
        <Route path="/hosts" element={<Hosts />} />
        <Route path="/hosts/:key" element={<HostStub />} />
      </Routes>
    </MemoryRouter>,
  );

/** The last query listMachines was called with. */
const lastQuery = () => vi.mocked(listMachines).mock.calls.slice(-1)[0][0]!;
const url = () => screen.getByTestId('url').textContent;
const rowOf = (m: MachineRow) => screen.getByTestId(`machine-row-${m.key}`);
const header = (name: string) => screen.getByRole('columnheader', { name: new RegExp(`^${name}`) });
const asAdmin = () =>
  vi.mocked(getMe).mockResolvedValue({ username: 'root', role: 'admin', status: '' });
/** The list has rendered: the web01 row's link is on screen. */
const ready = () => screen.findByRole('link', { name: 'web01, 192.0.2.10' });

// ---- the table --------------------------------------------------------------

describe('Hosts table: one row per machine', () => {
  // Walk 3, objects-x9: FIRST SEEN wrapped on two lines at 1440 px. On a
  // wide screen each head keeps one line. At 1100 px a head of one line
  // overran its column by 7 px, so the rule starts at the xl width.
  it('keeps each sortable head on one line on a wide screen', async () => {
    mount();
    await ready();
    const sort = screen.getByTitle(/^Sort by first seen/);
    expect(sort.className).toContain('xl:whitespace-nowrap');
    // NEGATIVE CONTROL: no head is held to one line at every width.
    expect(sort.className.split(' ')).not.toContain('whitespace-nowrap');
  });

  it('is a real table with column headers', async () => {
    mount();
    await ready();
    const table = screen.getByRole('table');
    const headers = within(table)
      .getAllByRole('columnheader')
      .map((h) => (h.textContent ?? '').trim());
    expect(headers).toEqual([
      'Host',
      'Address',
      'Agent',
      'Role',
      'Work',
      // The header states the window of the count (objects-12).
      expect.stringMatching(/^Events(\d+ days|sweep window)$/),
      'First seen',
      'Last seen',
    ]);
    // One row per machine: three machines, three body rows.
    expect(within(table).getAllByRole('row')).toHaveLength(4);
  });

  it('states the window of the Events column and the time of the state (objects-12)', async () => {
    vi.mocked(getMachineSummary).mockResolvedValue({
      ...SUMMARY,
      lookback_days: 14,
      last_sweep_at: '2026-10-02T12:10:28Z',
    });
    mount();
    await ready();
    const events = header('Events');
    await waitFor(() => expect(events.textContent).toBe('Events14 days'));
    expect(within(events).getByTestId('header-scope-events').textContent).toBe('14 days');
    expect(events.getAttribute('title')).toBe(
      withLocalTime('The events that the sweep of 2026-10-02 12:10 UTC counted for this machine, in the 14 days before it.'),
    );
    // The schedule is off, so the header names the time of the state. It
    // read "updated now" beside a sweep two months old.
    expect((await screen.findByTestId('hosts-state-of')).textContent).toBe(
      'State of 2026-10-02 12:10 UTC. Automatic sweeps are off.',
    );
  });

  it('shows a machine with many addresses once, with the primary address and +N', async () => {
    mount();
    await ready();
    const row = rowOf(PROXY);
    expect(within(row).getByText('192.0.2.10')).toBeTruthy();
    const more = within(row).getByTestId('address-more');
    expect(more.textContent).toBe('+6');
    // NEGATIVE CONTROL: seven addresses keep the count, with no second line.
    expect(within(row).queryByTestId('address-second')).toBeNull();
    // The other addresses ride the tooltip. The API sends the first five, so
    // the rest are counted.
    expect(more.getAttribute('title')).toBe(
      '198.51.100.4, 198.51.100.5, 198.51.100.6, 198.51.100.7, and 2 more addresses',
    );
    // No other row repeats the machine.
    expect(screen.getAllByText('web01', { selector: 'a' })).toHaveLength(1);
  });

  // Walk O11: the list broke "10.20.30.254" into "10.20.30.2" and "54" beside
  // its "+1", "10.40.50.129" into "10.40.50.12" and "9", and the agent name
  // "securityonion" into "securityonio" and "n". Every cell broke at any
  // letter. An address stays on one line, and the +N moves under it when the
  // column has no room. An agent name breaks only between its words.
  it('keeps an address on one line and breaks an agent name only between words', async () => {
    const LONG = machine('agent:long', {
      name: 'fleetserver-securityonion',
      primary_ip: '198.51.100.254',
      address_count: 2,
      addresses: ['198.51.100.254', '198.51.100.253'],
      agent: { id: 'long', name: 'fleetserver-securityonion', os: 'Red Hat Enterprise Linux 9.8', last_report: null },
    });
    vi.mocked(listMachines).mockResolvedValue(page([LONG]));
    mount();
    const row = await screen.findByTestId('machine-row-agent:long');
    const address = within(row).getByText('198.51.100.254');
    expect(address.className).toMatch(/\bwhitespace-nowrap\b/);
    // Walk 4, objects-y8: the second address is written in full. A "+1" hid it.
    expect(within(row).getByTestId('address-second')).toHaveTextContent('198.51.100.253');
    expect(within(row).queryByTestId('address-more')).toBeNull();
    expect(address.className).not.toMatch(/break-all/);
    expect((address.parentElement as HTMLElement).className).toMatch(/\bflex-wrap\b/);
    // The agent name equals the host name, so the cell does not repeat it
    // (review 2026-12-06, objects-f9).
    expect(within(row).getByTestId('agent-same-agent:long')).toHaveTextContent(/^installed$/);
    expect(within(row).queryByText('fleetserver-securityonion', { selector: 'span' })).toBeNull();
    expect(within(row).getByTestId('agent-same-agent:long').closest('[title]')?.getAttribute('title')).toMatch(
      /^Agent fleetserver-securityonion\. /,
    );
    // The stale mark moves under a long name and leaves the name its width.
    expect((within(row).getByTestId('agent-same-agent:long').parentElement as HTMLElement).className).toMatch(
      /\bflex-wrap\b/,
    );
    // The column holds the longest IPv4 address at the narrowest table.
    // Chromium draws "255.255.255.255" in the cell font in 120 px. A
    // percentage width resolves against the width of the table, and each
    // cell has 20 px of padding. The percentages leave room for the 38 px
    // select column (objects-19).
    const table = screen.getByTestId('hosts-table');
    const minTable = Number(table.className.match(/min-w-\[(\d+)px\]/)?.[1]);
    const share = Number(header('Address').className.match(/\bw-\[(\d+)%\]/)?.[1]);
    expect(minTable * (share / 100) - 20).toBeGreaterThanOrEqual(120);
    const shares = Array.from(table.querySelectorAll('th'))
      .map((th) => Number(th.className.match(/\bw-\[(\d+)%\]/)?.[1] ?? 0))
      .reduce((a, b) => a + b, 0);
    expect(minTable * (1 - shares / 100)).toBeGreaterThanOrEqual(38);
  });

  // Panel of 1.6.2, M22: at 200% zoom three columns ran past the panel, and
  // nothing said that the table scrolls.
  it('says that the table scrolls sideways when the panel is narrower than the table', async () => {
    const sw = vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockReturnValue(830);
    const cw = vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(640);
    try {
      mount();
      await screen.findByTestId('hosts-table');
      expect(await screen.findByTestId('hosts-table-scroll-cue')).toHaveTextContent(TABLE_SCROLL_CUE);
      const box = screen.getByRole('region', { name: /^Hosts\. / });
      expect(box).toBe(screen.getByTestId('hosts-table-scroll'));
      expect(box).toHaveAttribute('tabindex', '0');
      expect(box).toContainElement(screen.getByTestId('hosts-table'));
      // A size container can hold a fixed child in its own box. The filter
      // menus of the head are fixed to the window.
      expect(box.className).not.toContain('container-type');
    } finally {
      sw.mockRestore();
      cw.mockRestore();
    }
  });

  it('NEGATIVE CONTROL: a table that fits shows no cue and adds no tab stop', async () => {
    const sw = vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockReturnValue(1100);
    const cw = vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(1100);
    try {
      mount();
      await screen.findByTestId('hosts-table');
      const box = screen.getByTestId('hosts-table-scroll');
      expect(screen.queryByTestId('hosts-table-scroll-cue')).toBeNull();
      expect(box).not.toHaveAttribute('role');
      expect(box).not.toHaveAttribute('tabindex');
    } finally {
      sw.mockRestore();
      cw.mockRestore();
    }
  });

  it('breaks an agent name that differs from the host name only after a hyphen', async () => {
    const OTHER = machine('agent:other', {
      name: 'fleet',
      primary_ip: '198.51.100.250',
      agent: { id: 'other', name: 'fleetserver-securityonion', os: null, last_report: null },
    });
    vi.mocked(listMachines).mockResolvedValue(page([OTHER]));
    mount();
    const row = await screen.findByTestId('machine-row-agent:other');
    const agent = within(row).getByText((_, el) => el?.tagName === 'SPAN' && el.textContent === 'fleetserver-securityonion');
    // The one break point is after the hyphen; no break inside a word.
    expect(agent.querySelectorAll('wbr')).toHaveLength(1);
    expect(agent.innerHTML).toContain('-<wbr>');
    expect(agent.className).toContain('[overflow-wrap:normal]');
    expect(agent.className).not.toMatch(/\bbreak-(words|all)\b/);
    // NEGATIVE CONTROL: a name that differs is shown, with no "installed".
    expect(within(row).queryByTestId('agent-same-agent:other')).toBeNull();
  });

  // NEGATIVE CONTROL: a host name still breaks inside a long word, so a long
  // name cannot push the row out of its column.
  it('keeps the host name free to break', async () => {
    mount();
    await ready();
    expect(screen.getByTestId(`machine-link-${PROXY.key}`).className).toMatch(/\bbreak-words\b/);
  });

  it('names the machine and its name source, and says "no name" when there is none', async () => {
    mount();
    await ready();
    expect(within(rowOf(PROXY)).getByText('agent', { selector: 'span' })).toBeTruthy();
    expect(within(rowOf(PRINTER)).getByText('DNS')).toBeTruthy();
    expect(within(rowOf(UNNAMED)).getByText('no name')).toBeTruthy();
  });

  // Walk 2026-12-06, objects-w10: the OS name stood in up to three lines
  // under the agent, and the rows ran from 50 to 110 px. The OS is in the
  // hover of the cell.
  it('shows the agent name with the OS in the hover, or "none"', async () => {
    mount();
    await ready();
    expect(within(rowOf(PROXY)).queryByText('Ubuntu 24.04')).toBeNull();
    expect(within(rowOf(PROXY)).getByTitle(/Ubuntu 24\.04/)).toBeTruthy();
    expect(within(rowOf(UNNAMED)).getByText('none')).toBeTruthy();
  });

  it('gives the two show-all controls one look', async () => {
    mount();
    await ready();
    const head = screen.queryByTestId('hosts-show-all-head');
    const foot = screen.getByTestId('hosts-show-all-foot');
    expect(foot.className).toContain('text-accent');
    // NEGATIVE CONTROL of the old look: no underline at rest, no dim text.
    expect(foot.className.split(' ')).not.toContain('underline');
    expect(foot.className).not.toContain('text-dim');
    if (head) expect(head.className).toContain('text-accent');
    // Walk 3, objects-x9: one text and one weight for the two controls.
    expect(foot.textContent).toBe('Show all machines.');
    if (head) {
      expect(head.className).toBe(foot.className);
      expect(head.textContent).toBe(foot.textContent);
    }
  });

  it('shows the role with its state from the wire', async () => {
    vi.mocked(listMachines).mockResolvedValue(
      page([PROXY, UNNAMED, PRINTER, machine('ip:192.0.2.40', { primary_ip: '192.0.2.40' })]),
    );
    mount();
    await ready();
    expect(within(rowOf(PROXY)).getByText('server')).toBeTruthy();
    expect(within(rowOf(PROXY)).getByText('inferred')).toBeTruthy();
    // The guess is whole in the chip, and the state words follow it.
    const low = within(rowOf(UNNAMED)).getByTestId('role-low-confidence');
    expect(within(low).getByTestId('role-guess').textContent).toBe('hypervisor');
    expect(within(low).getByTestId('role-qualifier').textContent).toBe('low confidence');
    const stale = within(rowOf(PRINTER)).getByTestId('role-stale');
    expect(within(stale).getByTestId('role-guess').textContent).toBe('IoT device');
    expect(within(stale).getByTestId('role-qualifier').textContent).toBe('stale 8d');
    expect(screen.getByTestId('role-unknown').textContent).toBe('unknown');
  });

  // N7 of the 2026-10-05 verification. The Role column cut "low confidence:
  // security appliance" to "security applianc". jsdom has no layout, so the
  // test pins the parts and the classes that decide the cut.
  it('keeps a long guessed role whole and lets it wrap', async () => {
    const appliance = machine('agent:appliance', {
      primary_ip: '192.0.2.77',
      role: {
        value: null,
        label: null,
        state: 'low_confidence',
        guess: 'security_appliance',
        confidence: 0.5,
        stale_hours: null,
      },
    });
    vi.mocked(listMachines).mockResolvedValue(page([PROXY, appliance]));
    mount();
    await ready();
    const cell = within(rowOf(appliance)).getByTestId('role-low-confidence');
    const chip = within(cell).getByTestId('role-guess');
    expect(chip.textContent).toBe('security appliance');
    expect(within(cell).getByTestId('role-qualifier').textContent).toBe('low confidence');
    expect(chip.className).not.toContain('truncate');
    // The guess is words with no chip, and it wraps between its words only.
    // break-words also broke "workstation" into "workstatio" and "n"
    // (review 2026-12-06, objects-f9).
    expect(chip.className).toContain('[overflow-wrap:normal]');
    expect(chip.className).not.toMatch(/\bbreak-(words|all)\b/);
    // The state words are always on the second line (HHC-42).
    expect(cell.className).toContain('flex-col');
    // The hover still says why the role is withheld.
    expect(cell.getAttribute('title')).toContain('The evidence is too weak to assert it.');
  });

  it('gives each row one tab stop, a link to the machine page', async () => {
    mount();
    await ready();
    const row = rowOf(PROXY);
    const links = within(row).getAllByRole('link');
    expect(links).toHaveLength(1);
    expect(links[0].getAttribute('href')).toBe('/hosts/agent%3Aa1');
    // Nothing else in the row takes focus for an analyst.
    expect(within(row).queryAllByRole('button')).toHaveLength(0);
    expect(within(row).queryAllByRole('checkbox')).toHaveLength(0);
  });

  it('adds the checkbox as the second tab stop for an admin', async () => {
    asAdmin();
    mount();
    await screen.findByLabelText('Select web01');
    const row = rowOf(PROXY);
    expect(within(row).getAllByRole('link')).toHaveLength(1);
    expect(within(row).getAllByRole('checkbox')).toHaveLength(1);
  });

  it('opens the machine page from a row click', async () => {
    mount();
    await ready();
    fireEvent.click(within(rowOf(PRINTER)).getByText('IoT device'));
    expect((await screen.findByTestId('here')).textContent).toBe('/hosts/ip%3A192.0.2.30');
  });

  it('says the header count in machines and addresses', async () => {
    mount();
    await ready();
    await waitFor(() =>
      expect(screen.getByTestId('hosts-count').textContent).toBe('144 machines · 205 addresses'),
    );
  });
});

// ---- sorting ----------------------------------------------------------------

describe('Hosts sort: every header sorts, both ways', () => {
  // The list opened in the order of the last seen time, and it did not lead
  // to the machines that need attention (usability study 2026-11-22, C14).
  it('lands on the attention order, and the Work header says so with aria-sort', async () => {
    mount();
    await ready();
    expect(lastQuery()).toMatchObject({ sort: 'attention', dir: 'desc' });
    expect(header('Work').getAttribute('aria-sort')).toBe('descending');
    expect(header('Last seen').getAttribute('aria-sort')).toBe('none');
    expect(header('Host').getAttribute('aria-sort')).toBe('none');
  });

  // Review V4: an older address sorts on the findings key. That key orders
  // on the true positives of 7 days, and the Work cell no longer shows that
  // count. No header carried the key, so no arrow explained the order.
  it('reads an older findings sort as the attention order of the Work header', async () => {
    mount('/hosts?sort=findings&dir=desc');
    await ready();
    expect(lastQuery()).toMatchObject({ sort: 'attention', dir: 'desc' });
    expect(header('Work').getAttribute('aria-sort')).toBe('descending');
    expect(header('Last seen').getAttribute('aria-sort')).toBe('none');
  });

  // Walk O12: a press on the Work header asked for "?dir=asc". The server
  // keeps a machine with no work last in both directions, so that order put
  // the open leads first and was no reverse of the attention order. The
  // attention order has one direction.
  it('keeps the Work order in its one direction', async () => {
    mount('/hosts?dir=asc');
    await ready();
    expect(lastQuery()).toMatchObject({ sort: 'attention', dir: 'desc' });
    expect(header('Work').getAttribute('aria-sort')).toBe('descending');
    const work = within(header('Work')).getByRole('button', { name: /^Work/ });
    expect(work.getAttribute('title')).toBe('Sort by work, descending.');
    fireEvent.click(work);
    await waitFor(() => expect(url()).toBe('/hosts'));
    expect(lastQuery()).toMatchObject({ sort: 'attention', dir: 'desc' });
    expect(vi.mocked(listMachines).mock.calls.some(([q]) => q?.dir === 'asc')).toBe(false);
  });

  it('sorts on the last seen time from its header', async () => {
    mount();
    await ready();
    fireEvent.click(within(header('Last seen')).getByRole('button', { name: /^Last seen/ }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ sort: 'last_seen', dir: 'desc' }));
    expect(header('Last seen').getAttribute('aria-sort')).toBe('descending');
    expect(header('Work').getAttribute('aria-sort')).toBe('none');
  });

  it('sorts on a header click, then toggles the direction', async () => {
    mount();
    await ready();
    fireEvent.click(within(header('Host')).getByRole('button', { name: /^Host/ }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ sort: 'name', dir: 'asc' }));
    expect(header('Host').getAttribute('aria-sort')).toBe('ascending');
    expect(header('Last seen').getAttribute('aria-sort')).toBe('none');
    expect(url()).toBe('/hosts?sort=name');

    fireEvent.click(within(header('Host')).getByRole('button', { name: /^Host/ }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ sort: 'name', dir: 'desc' }));
    expect(header('Host').getAttribute('aria-sort')).toBe('descending');
    expect(url()).toBe('/hosts?sort=name&dir=desc');
  });

  it('starts a count or a time column at the biggest, and an address at the lowest', async () => {
    mount();
    await ready();
    fireEvent.click(within(header('Events')).getByRole('button', { name: /^Events/ }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ sort: 'events', dir: 'desc' }));
    fireEvent.click(within(header('Address')).getByRole('button', { name: /^Address/ }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ sort: 'address', dir: 'asc' }));
  });

  it('resets the page to 1 in the same request', async () => {
    mount('/hosts?page=3');
    await waitFor(() => expect(lastQuery()).toMatchObject({ offset: 100 }));
    const before = vi.mocked(listMachines).mock.calls.length;
    fireEvent.click(within(header('Agent')).getByRole('button', { name: /^Agent/ }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ sort: 'agent', offset: 0 }));
    expect(vi.mocked(listMachines).mock.calls.length).toBe(before + 1);
  });
});

// ---- header filters -----------------------------------------------------------

describe('Hosts header filters', () => {
  it('lists the roles machines hold, with counts, and the three buckets', async () => {
    mount();
    await ready();
    await waitFor(() => expect(getMachineSummary).toHaveBeenCalled());
    fireEvent.click(screen.getByRole('button', { name: 'Filter by role' }));
    const menu = await screen.findByRole('menu', { name: 'Role filter' });
    const roleGroup = within(menu).getByRole('group', { name: 'Role' });
    const items = within(roleGroup)
      .getAllByRole('menuitemradio')
      .map((i) => (i.textContent ?? '').replace(/\s+/g, ' ').trim());
    expect(items).toEqual([
      'any role',
      'server20',
      'workstation7',
      'weak guess9',
      'old guess2',
      'no role103',
    ]);
    // A role no machine holds is not offered.
    expect(within(menu).queryByText('hypervisor')).toBeNull();
    // Seams Y8: the note of the group set the width of the menu, and the
    // menu reached the right edge of the window at 1440 px. The menu has a
    // sensible width, and the labels wrap whole: no cut label.
    expect(menu.className).toContain('max-w-[min(320px,calc(100vw-16px))]');
    expect(menu.className).toContain('min-w-[200px]');
    for (const item of within(menu).getAllByRole('menuitemradio')) {
      expect(item.innerHTML).not.toMatch(/truncate|text-ellipsis|line-clamp/);
    }
  });

  it('counts each menu choice under the activity the list shows', async () => {
    // Dogfood 2026-10-02: the Role menu read "unknown 117" and the Agent menu
    // "without an agent 172" from the whole census. The default list keeps the
    // machines with events and showed 81 and 136.
    vi.mocked(getMachineSummary).mockImplementation((activity) =>
      Promise.resolve(activity === 'active' ? ACTIVE_SUMMARY : SUMMARY),
    );
    mount();
    await ready();
    // The menus send the window of the page too: 7 days by default.
    await waitFor(() => expect(getMachineSummary).toHaveBeenCalledWith('active', { since: expect.any(String) }));
    fireEvent.click(screen.getByRole('button', { name: 'Filter by role' }));
    const roleMenu = await screen.findByRole('menu', { name: 'Role filter' });
    const roleItems = within(within(roleMenu).getByRole('group', { name: 'Role' }))
      .getAllByRole('menuitemradio')
      .map((i) => (i.textContent ?? '').replace(/\s+/g, ' ').trim());
    // The stale bucket stays on offer at 0. A missing option reads as a
    // broken filter, and the count says the list is empty.
    expect(roleItems).toEqual(['any role', 'server16', 'workstation5', 'weak guess8', 'old guess0', 'no role81']);
    // The menu names the population its counts cover (dogfood 2026-10-06).
    expect(within(roleMenu).getByTestId('filter-group-note').textContent).toBe(
      `Counts in this list of ${ACTIVE_SUMMARY.machines} machines with events or open work.`,
    );
    fireEvent.keyDown(document, { key: 'Escape' });
    fireEvent.click(screen.getByRole('button', { name: 'Filter by agent' }));
    expect(await screen.findByRole('menuitemradio', { name: /^without an agent/ })).toHaveProperty(
      'textContent',
      'without an agent136',
    );
    // The labels sit at the left beside the check mark. A button centers its
    // text, and the labels stood in the middle (walk 2026-12-06, objects-w10).
    for (const item of screen.getAllByRole('menuitemradio')) expect(item.className).toContain('text-left');
    // The cards count every machine. They read the summary with no activity.
    expect(getMachineSummary).toHaveBeenCalledWith(undefined, { since: expect.any(String) });
    expect(screen.getByTestId('sum-without-agent').textContent).toContain('132');
  });

  it('counts the menus over every machine when the list shows every machine', async () => {
    // NEGATIVE CONTROL: activity=all must not read the active counts.
    vi.mocked(getMachineSummary).mockImplementation((activity) =>
      Promise.resolve(activity === 'active' ? ACTIVE_SUMMARY : SUMMARY),
    );
    mount('/hosts?activity=all');
    await ready();
    await waitFor(() => expect(getMachineSummary).toHaveBeenCalled());
    fireEvent.click(screen.getByRole('button', { name: 'Filter by agent' }));
    expect(await screen.findByRole('menuitemradio', { name: /^without an agent/ })).toHaveProperty(
      'textContent',
      'without an agent132',
    );
    expect(getMachineSummary).not.toHaveBeenCalledWith('active', expect.anything());
  });

  it('filters on unknown, and the request names it', async () => {
    mount('/hosts?page=2');
    await ready();
    fireEvent.click(screen.getByRole('button', { name: 'Filter by role' }));
    fireEvent.click(await screen.findByRole('menuitemradio', { name: /^no role/ }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ role: 'unknown', offset: 0 }));
    expect(url()).toBe('/hosts?role=unknown');
    expect(screen.getByRole('button', { name: 'Filter by role' }).getAttribute('data-active')).toBe('true');
    expect(screen.getByRole('button', { name: /Remove the filter Role: no role/ })).toBeTruthy();
  });

  it('opens the menu at the button, outside the clipped table panel', async () => {
    // The table panel clips its overflow. An absolute menu on a list with no
    // rows was cut off exactly when the operator needed to change a filter.
    vi.mocked(listMachines).mockResolvedValue(page([], 0));
    mount('/hosts?role=stale');
    await screen.findByText(/No machines match/);
    fireEvent.click(screen.getByRole('button', { name: 'Filter by role' }));
    const menu = await screen.findByRole('menu', { name: 'Role filter' });
    expect(menu.style.position).toBe('fixed');
    // Escape closes it.
    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
  });

  it('filters on the agent', async () => {
    mount();
    await ready();
    fireEvent.click(screen.getByRole('button', { name: 'Filter by agent' }));
    fireEvent.click(await screen.findByRole('menuitemradio', { name: /^without an agent/ }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ agent: 'no' }));
    expect(url()).toBe('/hosts?agent=no');
  });

  it('filters on activity, and the default asks for machines with events', async () => {
    mount();
    await ready();
    expect(lastQuery()).toMatchObject({ activity: 'active' });
    fireEvent.click(screen.getByRole('button', { name: 'Filter by activity' }));
    fireEvent.click(await screen.findByRole('menuitemradio', { name: /^all machines/ }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ activity: 'all' }));
    expect(url()).toBe('/hosts?activity=all');
  });

  it('filters on the declaration from the role menu', async () => {
    mount();
    await ready();
    fireEvent.click(screen.getByRole('button', { name: 'Filter by role' }));
    fireEvent.click(await screen.findByRole('menuitemradio', { name: 'declared by an operator' }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ declared: 'yes' }));
  });

  it('removes a filter from its chip', async () => {
    mount('/hosts?role=server&agent=yes');
    await ready();
    fireEvent.click(screen.getByRole('button', { name: /Remove the filter With an agent/ }));
    await waitFor(() => expect(url()).toBe('/hosts?role=server'));
    expect(lastQuery().agent).toBeUndefined();
  });

  it('has no Show control and no Sort dropdown any more', async () => {
    // The Show control mixed the traffic filter with the declaration filter,
    // so the two could not combine (U14). The header filters replace it.
    mount();
    await ready();
    expect(screen.queryByLabelText('Show')).toBeNull();
    expect(screen.queryByLabelText('Sort')).toBeNull();
  });
});

// ---- the age of a row -------------------------------------------------------

// The list showed agent state from a sweep 61 h old while the machine page
// read live activity (range dogfood 2026-10-05, M5 and C8). A row whose agent
// last reported more than a day ago carries a stale marker.
describe('Hosts stale agent marker', () => {
  const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString();
  const OLD = machine('agent:old', {
    name: 'old01',
    primary_ip: '192.0.2.41',
    addresses: ['192.0.2.41'],
    agent: { id: 'old', name: 'old01', os: 'Debian 12', last_report: hoursAgo(61) },
  });
  const FRESH = machine('agent:fresh', {
    name: 'fresh01',
    primary_ip: '192.0.2.42',
    addresses: ['192.0.2.42'],
    agent: { id: 'fresh', name: 'fresh01', os: 'Debian 12', last_report: hoursAgo(2) },
  });

  beforeEach(() => {
    vi.mocked(listMachines).mockResolvedValue(page([OLD, FRESH]));
    vi.mocked(getMachineSummary).mockResolvedValue({ ...SUMMARY, last_sweep_at: hoursAgo(61), stale_hours: 61 });
  });

  it('marks a row whose agent report is older than a day, and says the sweep is off', async () => {
    mount();
    const marker = await screen.findByTestId('agent-stale-agent:old');
    expect(marker.textContent).toBe('stale');
    // "stale" is a second fact: its own neutral chip, not a word that reads
    // on with "installed" (review 2026-12-06, round 3, O4).
    expect(marker.getAttribute('data-tone')).toBe('neutral');
    await waitFor(() => expect(marker.getAttribute('title')).toContain('Automatic sweeps are off.'));
    expect(marker.getAttribute('title')).toContain('The last sweep ran 61 h ago.');
    expect(marker.getAttribute('title')).toContain('The agent last reported 61 h ago.');
  });

  it('marks no row whose agent reported in the last day', async () => {
    mount();
    await screen.findByTestId('agent-stale-agent:old');
    expect(screen.queryByTestId('agent-stale-agent:fresh')).toBeNull();
  });

  it('says when the sweep ran and not that it is off when the schedule runs', async () => {
    vi.mocked(getDossierSummary).mockResolvedValue({ ...CENSUS, schedule_enabled: true });
    vi.mocked(getMachineSummary).mockResolvedValue({ ...SUMMARY, last_sweep_at: hoursAgo(3), stale_hours: 3 });
    mount();
    const marker = await screen.findByTestId('agent-stale-agent:old');
    await waitFor(() => expect(marker.getAttribute('title')).toContain('The last sweep ran 3 h ago.'));
    expect(marker.getAttribute('title')).not.toContain('Automatic sweeps are off.');
  });

  it('dates the list beside the sweeps-off line', async () => {
    mount();
    expect((await screen.findByTestId('hosts-as-of')).textContent).toMatch(
      /^the list shows the state as of /,
    );
  });
});

// ---- search -----------------------------------------------------------------

describe('Hosts search', () => {
  // The box cut its placeholder at "OS" (range dogfood 2026-10-05, C9).
  it('sizes the search box to show the whole placeholder', async () => {
    mount();
    const box = (await screen.findByLabelText('Search hosts')) as HTMLInputElement;
    const placeholder = 'Search name, address, MAC, OS, role, agent';
    expect(box.placeholder).toBe(placeholder);
    expect(box.style.width).toBe(`calc(${placeholder.length}ch + 40px)`);
  });

  it('asks the server over the whole census, debounced, in one request from page 1', async () => {
    mount('/hosts?page=2');
    await waitFor(() => expect(lastQuery()).toMatchObject({ offset: 50 }));
    const before = vi.mocked(listMachines).mock.calls.length;
    vi.mocked(listMachines).mockResolvedValue(page([PROXY], 1));

    fireEvent.change(screen.getByLabelText('Search hosts'), { target: { value: 'web' } });
    fireEvent.change(screen.getByLabelText('Search hosts'), { target: { value: 'web01' } });
    // Nothing until the debounce runs out.
    expect(vi.mocked(listMachines).mock.calls.length).toBe(before);

    await waitFor(() => expect(lastQuery()).toMatchObject({ q: 'web01', offset: 0, limit: 50 }));
    // One request for the search: the page reset rides in the same URL write.
    expect(vi.mocked(listMachines).mock.calls.length).toBe(before + 1);
    expect(url()).toBe('/hosts?q=web01');
    // The pager counts the matches.
    await waitFor(() => expect(screen.getByTestId('hosts-pager').textContent).toBe('1 to 1 of 1'));
  });

  it('says it searches all hosts while a query is set', async () => {
    mount('/hosts?q=web01');
    await ready();
    expect(screen.getByTestId('hosts-search-scope').textContent).toBe(
      'Searching all hosts. The activity filter does not apply to a search.',
    );
    // The quiet-machines note describes the activity filter, which the search
    // does not apply.
    expect(screen.queryByText(/hides quiet machines/i)).toBeNull();
  });

  it('says nothing about scope without a query', async () => {
    mount();
    await ready();
    expect(screen.queryByTestId('hosts-search-scope')).toBeNull();
    expect(screen.getByText(/hides quiet machines/i)).toBeTruthy();
  });

  it('says what the search reads when nothing matches', async () => {
    vi.mocked(listMachines).mockResolvedValue(page([], 0));
    mount('/hosts?q=files01');
    expect(await screen.findByText(/No machine matches "files01"/)).toBeTruthy();
  });
});

// ---- URL state --------------------------------------------------------------

describe('Hosts URL state', () => {
  it('reads every control from the URL', async () => {
    mount('/hosts?q=web01&sort=name&dir=desc&role=server&agent=yes&activity=all&seen=new&declared=yes&page=2');
    await ready();
    expect(vi.mocked(listMachines).mock.calls[0][0]).toEqual({
      q: 'web01',
      sort: 'name',
      dir: 'desc',
      role: 'server',
      agent: 'yes',
      activity: 'all',
      seen: 'new',
      declared: 'yes',
      limit: 50,
      offset: 50,
    });
    expect((screen.getByLabelText('Search hosts') as HTMLInputElement).value).toBe('web01');
  });

  it('returns to the same list on Back from the machine page', async () => {
    mount('/hosts?role=server&sort=name');
    await ready();
    fireEvent.click(within(rowOf(PROXY)).getByRole('link'));
    expect((await screen.findByTestId('here')).textContent).toBe('/hosts/agent%3Aa1');
    // The machine page learns that the list is the entry behind it.
    expect(screen.getByTestId('here-state').textContent).toBe(
      JSON.stringify({ fromList: '/hosts?role=server&sort=name' }),
    );

    const calls = vi.mocked(listMachines).mock.calls.length;
    fireEvent.click(screen.getByRole('button', { name: 'go back' }));
    await ready();
    expect(url()).toBe('/hosts?role=server&sort=name');
    await waitFor(() => expect(vi.mocked(listMachines).mock.calls.length).toBe(calls + 1));
    expect(lastQuery()).toMatchObject({ role: 'server', sort: 'name', dir: 'asc' });
  });

  it('remembers the list URL for the breadcrumb and a reload', async () => {
    mount('/hosts?agent=no&seen=new');
    await ready();
    expect(listUrlToReturnTo()).toBe('/hosts?agent=no&seen=new');
  });

  it('restores the scroll position after the rows load', async () => {
    sessionStorage.setItem(
      'soc-ai:hosts-list:scroll',
      JSON.stringify({ search: '?role=server', top: 640 }),
    );
    let resolveList: (v: MachineList) => void = () => {};
    vi.mocked(listMachines).mockImplementation(
      () => new Promise<MachineList>((r) => (resolveList = r)),
    );
    render(
      <MemoryRouter initialEntries={['/hosts?role=server']}>
        <div data-testid="scroller" style={{ overflowY: 'auto', height: '300px' }}>
          <Routes>
            <Route path="/hosts" element={<Hosts />} />
          </Routes>
        </div>
      </MemoryRouter>,
    );
    const scroller = screen.getByTestId('scroller');
    // Before the rows load, the page is too short to hold the old position.
    expect(scroller.scrollTop).toBe(0);
    await act(async () => {
      resolveList(page([PROXY, UNNAMED, PRINTER]));
    });
    await ready();
    await waitFor(() => expect(scroller.scrollTop).toBe(640));
  });

  it('keeps the position the row click saved when the pane resets before the unmount', async () => {
    // Dogfood 2026-10-02: the click saved {"top":1729}. The machine page took
    // the place of the long list, the pane went back to the top, and the
    // list's unmount cleanup 52 ms later wrote {"top":0} over the click.
    render(
      <MemoryRouter initialEntries={['/hosts?activity=all&page=2']}>
        <div data-testid="scroller" style={{ overflowY: 'auto', height: '300px' }}>
          <Routes>
            <Route path="/hosts" element={<Hosts />} />
            <Route path="/hosts/:key" element={<PaneResetStub />} />
          </Routes>
        </div>
      </MemoryRouter>,
    );
    await ready();
    const scroller = screen.getByTestId('scroller');
    scroller.scrollTop = 1729;
    fireEvent.scroll(scroller);
    fireEvent.click(within(rowOf(PROXY)).getByRole('link'));
    expect((await screen.findByTestId('here')).textContent).toBe('/hosts/agent%3Aa1');
    expect(JSON.parse(sessionStorage.getItem('soc-ai:hosts-list:scroll') ?? 'null')).toEqual({
      search: '?activity=all&page=2',
      top: 1729,
    });
    fireEvent.click(screen.getByRole('button', { name: 'go back' }));
    await ready();
    await waitFor(() => expect(scroller.scrollTop).toBe(1729));
  });

  it('saves the scroll position on an unmount that no row click started', async () => {
    // NEGATIVE CONTROL: the unmount still writes when no click saved first.
    const view = render(
      <MemoryRouter initialEntries={['/hosts?role=server']}>
        <div data-testid="scroller" style={{ overflowY: 'auto', height: '300px' }}>
          <Routes>
            <Route path="/hosts" element={<Hosts />} />
          </Routes>
        </div>
      </MemoryRouter>,
    );
    await ready();
    const scroller = screen.getByTestId('scroller');
    scroller.scrollTop = 300;
    fireEvent.scroll(scroller);
    view.unmount();
    expect(JSON.parse(sessionStorage.getItem('soc-ai:hosts-list:scroll') ?? 'null')).toEqual({
      search: '?role=server',
      top: 300,
    });
  });

  it('does not restore a scroll position saved for another list', async () => {
    sessionStorage.setItem(
      'soc-ai:hosts-list:scroll',
      JSON.stringify({ search: '?role=workstation', top: 640 }),
    );
    render(
      <MemoryRouter initialEntries={['/hosts?role=server']}>
        <div data-testid="scroller" style={{ overflowY: 'auto', height: '300px' }}>
          <Routes>
            <Route path="/hosts" element={<Hosts />} />
          </Routes>
        </div>
      </MemoryRouter>,
    );
    await ready();
    expect(screen.getByTestId('scroller').scrollTop).toBe(0);
  });
});

// ---- cards ------------------------------------------------------------------

describe('Hosts cards', () => {
  it('applies the filter a card counts', async () => {
    mount('/hosts?q=web01&role=server');
    await ready();
    fireEvent.click(await screen.findByTestId('card-with-agent'));
    await waitFor(() => expect(url()).toBe('/hosts?agent=yes&activity=all'));
    await waitFor(() => expect(lastQuery()).toMatchObject({ agent: 'yes', activity: 'all' }));
    expect(lastQuery().q).toBeUndefined();
    expect(lastQuery().role).toBeUndefined();
  });

  it('keeps the sort when a card applies its filter', async () => {
    mount('/hosts?sort=events');
    await ready();
    expect(screen.getByTestId('card-new').getAttribute('href')).toBe(
      '/hosts?sort=events&seen=new&activity=all',
    );
  });

  it('keeps the window of the page in the link of the new machines', async () => {
    vi.mocked(getMachineSummary).mockResolvedValue({ ...SUMMARY, new_7d: 4, new_in_window: 1 });
    mount('/hosts?range=24h');
    await ready();
    const card = await screen.findByTestId('card-new');
    expect(card.getAttribute('href')).toBe('/hosts?seen=new&activity=all&range=24h');
    // The card counts the window of the page, and it names the window.
    await waitFor(() => expect(within(card).getByTestId('sum-new').textContent).toMatch(/New in the last 24 hours/));
    expect(within(card).getByTestId('sum-new').querySelector('.font-mono')?.textContent).toBe('1');
  });

  it('names the window of its answer on the card of the new machines while the next read is in work', async () => {
    // Review of lane H 2026-12-15: the read keeps the last answer while the
    // next read is in work. The card took its words from the page window and
    // its number from the last answer.
    vi.mocked(getMachineSummary).mockResolvedValue({ ...SUMMARY, new_7d: 4, new_in_window: 1 });
    mount('/hosts?range=24h');
    await ready();
    const card = await screen.findByTestId('card-new');
    await waitFor(() => expect(within(card).getByTestId('sum-new').textContent).toMatch(/New in the last 24 hours/));
    vi.mocked(getMachineSummary).mockImplementation(() => new Promise(() => {}));
    const calls = vi.mocked(getMachineSummary).mock.calls.length;
    fireEvent.click(screen.getByRole('button', { name: '7d' }));
    await waitFor(() => expect(vi.mocked(getMachineSummary).mock.calls.length).toBeGreaterThan(calls));
    const sum = within(screen.getByTestId('card-new')).getByTestId('sum-new');
    expect(sum.textContent).not.toMatch(/last 7 days/);
    expect(sum.textContent).toMatch(/New in the last 24 hours/);
    expect(sum.querySelector('.font-mono')?.textContent).toBe('1');
  });

  it('links a role bar segment to its role filter', async () => {
    mount();
    await ready();
    fireEvent.click(await screen.findByTestId('role-seg-unknown'));
    await waitFor(() => expect(lastQuery()).toMatchObject({ role: 'unknown', activity: 'all' }));
  });

  it('keeps the table when the summary fails', async () => {
    vi.mocked(getMachineSummary).mockRejectedValue(new Error('500 Internal Server Error'));
    mount();
    await ready();
    await waitFor(() =>
      expect(screen.getByTestId('hosts-summary').textContent).toMatch(/could not be read/i),
    );
    // Walk 4, shell-y5: one sentence for a failed count, stated once.
    expect(screen.getByTestId('hosts-count').textContent).toBe('soc-ai could not read the count.');
    expect(screen.queryByTestId('hosts-census-count')).toBeNull();
    expect(screen.queryByText(/could not count the machines/)).toBeNull();
  });
});

// ---- quiet census, failures, first run ---------------------------------------

describe('Hosts empty states', () => {
  it('a real but quiet census is "no machines match", never "first run"', async () => {
    vi.mocked(listMachines).mockImplementation((q) =>
      Promise.resolve(q?.activity === 'active' ? page([], 0) : page([UNNAMED], 1)),
    );
    mount();
    expect(await screen.findByText(/No machines match the current filters/)).toBeTruthy();
    expect(screen.queryByText(/has not run yet/i)).toBeNull();
    fireEvent.click(screen.getByTestId('hosts-show-all-foot'));
    await waitFor(() => expect(lastQuery()).toMatchObject({ activity: 'all' }));
    await screen.findByText('no name');
  });

  it('a failed list fetch is an error with Retry, never the first-run panel', async () => {
    vi.mocked(getDossierSummary).mockResolvedValue({ ...CENSUS, hosts: 0 });
    vi.mocked(listMachines).mockRejectedValue(new Error('500 Internal Server Error'));
    mount();
    expect(await screen.findByText(/could not load the host list/i)).toBeTruthy();
    expect(screen.getByRole('button', { name: /retry/i })).toBeTruthy();
    expect(screen.queryByText(/has not run yet/i)).toBeNull();
    expect(screen.queryByText(/hides quiet machines/i)).toBeNull();
  });

  it('first run is one sentence and one action', async () => {
    asAdmin();
    vi.mocked(listMachines).mockResolvedValue(page([], 0));
    vi.mocked(getDossierSummary).mockResolvedValue({ ...CENSUS, hosts: 0, last_built_at: null });
    mount();
    expect(await screen.findByText(/has not run yet/i)).toBeTruthy();
    expect(screen.getByRole('button', { name: /run the first sweep/i })).toBeTruthy();
    expect(screen.queryByLabelText('Search hosts')).toBeNull();
    expect(screen.queryByTestId('hosts-summary')).toBeNull();
  });
});

// Dogfood 2026-10-06: the Needs attention card read 37 and its click listed 3
// addresses in another table. Each part of the card is now a filter on the
// machine list, so the click lists the machines the number counts.
describe('Hosts needs-attention filters', () => {
  it('lists the machines with no clean build, each failure in a sentence', async () => {
    const broken = machine('ip:192.0.2.140', {
      primary_ip: '192.0.2.140',
      addresses: ['192.0.2.140'],
      flags: { ...NO_FLAGS, broken: true },
      build_error: '192.0.2.140: TimeoutError:',
    });
    vi.mocked(listMachines).mockResolvedValue(page([broken]));
    mount('/hosts?health=broken&activity=all');
    expect(
      (await screen.findByTestId('machine-build-error-ip:192.0.2.140')).textContent,
    ).toBe('The sweep could not read 192.0.2.140: the grid timed out.');
    expect(lastQuery()).toMatchObject({ health: 'broken', activity: 'all', offset: 0 });
    // The filter shows as a chip, and the chip clears it. The filter lists
    // failed builds too, so the chip does not say "Never built" (R4-D16).
    expect(screen.queryByRole('button', { name: /Remove the filter Never built/ })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /Remove the filter No clean build/ }));
    await waitFor(() => expect(lastQuery().health).toBeUndefined());
  });

  it('sends the out-of-date part as its own filter', async () => {
    mount('/hosts?health=stale&activity=all');
    await waitFor(() => expect(lastQuery()).toMatchObject({ health: 'stale' }));
    expect(screen.getByRole('button', { name: /Remove the filter Out of date/ })).toBeTruthy();
  });

  it('ignores a health value the list does not know', async () => {
    // NEGATIVE CONTROL: a hand-edited link cannot put the list in an error.
    mount('/hosts?health=sideways');
    await waitFor(() => expect(listMachines).toHaveBeenCalled());
    expect(lastQuery().health).toBeUndefined();
  });

  it('shows an empty filtered list for a filter at 0, never the whole list', async () => {
    vi.mocked(listMachines).mockImplementation((q) =>
      Promise.resolve(q?.conflict === 'yes' ? page([], 0) : page([PROXY, UNNAMED, PRINTER])),
    );
    mount('/hosts?conflict=yes&activity=all');
    await waitFor(() => expect(lastQuery()).toMatchObject({ conflict: 'yes' }));
    expect(await screen.findByText(/No machines match the current filters/)).toBeTruthy();
    expect(screen.queryByTestId(`machine-row-${PROXY.key}`)).toBeNull();
    expect(
      screen.getByRole('button', { name: /Remove the filter A declaration and the sweep disagree/ }),
    ).toBeTruthy();
  });
});

describe('Hosts list scope', () => {
  it('says the list shows the active machines of the census', async () => {
    vi.mocked(listMachines).mockResolvedValue(page([PROXY, UNNAMED, PRINTER], 18));
    vi.mocked(getMachineSummary).mockResolvedValue({ ...SUMMARY, machines: 37 });
    mount();
    await waitFor(() =>
      expect(screen.getByTestId('hosts-list-scope').textContent).toBe(
        'Showing 18 active machines of 37. Show all machines.',
      ),
    );
    fireEvent.click(within(screen.getByTestId('hosts-list-scope')).getByRole('button', { name: 'Show all machines.' }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ activity: 'all' }));
  });

  it('reads plain when the list shows every machine', async () => {
    // NEGATIVE CONTROL
    vi.mocked(listMachines).mockResolvedValue(page([PROXY, UNNAMED, PRINTER], 37));
    vi.mocked(getMachineSummary).mockResolvedValue({ ...SUMMARY, machines: 37 });
    mount('/hosts?activity=all');
    await waitFor(() => expect(screen.getByTestId('hosts-list-scope').textContent).toBe('Machines · 37'));
  });

  // Dogfood 2026-10-19 (R4-D19): under a role filter the header read
  // "Showing 12 of 37 machines." The 12 are the machines with events, and the
  // 37 counts quiet machines too. The base is the active count.
  it('names the active base when a filter narrows the active list', async () => {
    vi.mocked(listMachines).mockResolvedValue(page([PROXY, UNNAMED, PRINTER], 12));
    vi.mocked(getMachineSummary).mockImplementation((activity) =>
      Promise.resolve(activity === 'active' ? { ...SUMMARY, machines: 18 } : { ...SUMMARY, machines: 37 }),
    );
    mount('/hosts?role=unknown');
    await waitFor(() =>
      expect(screen.getByTestId('hosts-list-scope').textContent).toBe('Showing 12 of 18 active machines.'),
    );
  });

  it('keeps the whole census as the base when a filter narrows the full list', async () => {
    // NEGATIVE CONTROL: with quiet machines shown, 37 is the right base.
    vi.mocked(listMachines).mockResolvedValue(page([PROXY, UNNAMED, PRINTER], 31));
    vi.mocked(getMachineSummary).mockImplementation((activity) =>
      Promise.resolve(activity === 'active' ? { ...SUMMARY, machines: 18 } : { ...SUMMARY, machines: 37 }),
    );
    mount('/hosts?role=unknown&activity=all');
    await waitFor(() =>
      expect(screen.getByTestId('hosts-list-scope').textContent).toBe('Showing 31 of 37 machines.'),
    );
  });

  it('keeps the whole census as the base for a search', async () => {
    // NEGATIVE CONTROL: a search reads every machine, quiet ones too.
    vi.mocked(listMachines).mockResolvedValue(page([PROXY], 1));
    vi.mocked(getMachineSummary).mockImplementation((activity) =>
      Promise.resolve(activity === 'active' ? { ...SUMMARY, machines: 18 } : { ...SUMMARY, machines: 37 }),
    );
    mount('/hosts?q=proxy');
    await waitFor(() =>
      expect(screen.getByTestId('hosts-list-scope').textContent).toBe('Showing 1 of 37 machines.'),
    );
  });
});

describe('Hosts row: one pointer target', () => {
  it('stretches the name link over the row and lets the stale chip open the machine', async () => {
    const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString();
    const late = machine('agent:late', {
      name: 'late01',
      primary_ip: '192.0.2.43',
      addresses: ['192.0.2.43'],
      agent: { id: 'late', name: 'late01', os: null, last_report: hoursAgo(61) },
    });
    vi.mocked(listMachines).mockResolvedValue(page([late]));
    mount();
    const link = await screen.findByTestId('machine-link-agent:late');
    expect(link.className).toContain('after:absolute');
    expect(link.className).toContain('after:inset-0');
    expect(rowOf(late).className).toContain('relative');
    // The stale chip no longer swallows the click.
    fireEvent.click(await screen.findByTestId('agent-stale-agent:late'));
    expect((await screen.findByTestId('here')).textContent).toBe('/hosts/agent%3Alate');
  });
});

// ---- the disagreement queue ----------------------------------------------------

describe('Hosts conflicts queue', () => {
  it('opens from the Conflicts card link (?conflicts=1) with both claims', async () => {
    vi.mocked(getDossierConflicts).mockResolvedValue(CONFLICTS);
    mount('/hosts?conflicts=1');
    const link = await screen.findByText('192.0.2.10 · role');
    expect(link.getAttribute('href')).toBe('/hosts/192.0.2.10?field=role');
    expect(screen.getByText('["ssh","http"]')).toBeTruthy();
  });

  it('counts the open disagreements and reveals them on demand', async () => {
    vi.mocked(getDossierConflicts).mockResolvedValue(CONFLICTS);
    mount();
    const banner = await screen.findByRole('button', { name: /2 disagreements need review/i });
    expect(screen.queryByText('192.0.2.10 · role')).toBeNull();
    fireEvent.click(banner);
    expect(await screen.findByText('192.0.2.10 · role')).toBeTruthy();
  });
});

// ---- rebuild ------------------------------------------------------------------

describe('Hosts rebuild control', () => {
  it('is hidden from an analyst', async () => {
    mount();
    await ready();
    expect(screen.queryByRole('button', { name: /rebuild/i })).toBeNull();
  });

  it('says the master switch is off rather than pretending a sweep ran', async () => {
    asAdmin();
    vi.mocked(startDossierRefresh).mockResolvedValue({
      running: false,
      last_run: null,
      last_summary: null,
      note: 'dossier disabled',
    });
    mount();
    fireEvent.click(await screen.findByRole('button', { name: /rebuild/i }));
    const notice = await screen.findByRole('link', { name: /host dossier/i });
    expect(notice).toHaveAttribute('href', '/config#host-dossier');
  });
});

// ---- bulk declare --------------------------------------------------------------

const dossierWith = (ip: string, criticality: string | null): Dossier =>
  ({
    ip,
    found: true,
    fields: [
      {
        field: 'criticality',
        value: criticality,
        value_json: null,
        source: criticality ? 'operator' : null,
        confidence: criticality ? 1 : 0,
        strength: criticality ? 'strong' : 'none',
        reason: criticality ? null : 'no_signal',
        overridden: !!criticality,
        conflict_kind: null,
      },
    ],
  }) as unknown as Dossier;

describe('Hosts bulk declare', () => {
  it('offers no checkboxes to an analyst', async () => {
    mount();
    await ready();
    expect(screen.queryByLabelText(/select every machine on this page/i)).toBeNull();
  });

  it('declares on the primary address of every selected machine', async () => {
    asAdmin();
    vi.mocked(getDossier).mockImplementation(async (ip) => dossierWith(ip, null));
    vi.mocked(bulkSetDossierOverride).mockResolvedValue({
      updated: ['192.0.2.10', '192.0.2.20', '192.0.2.30'],
      not_found: [],
      failed: [],
    });
    mount();
    fireEvent.click(await screen.findByLabelText(/select every machine on this page/i));
    expect(await screen.findByText(/machines selected/i)).toBeTruthy();
    fireEvent.change(await screen.findByDisplayValue('choose'), { target: { value: 'low' } });
    fireEvent.click(screen.getByRole('button', { name: /declare \(3\)/i }));
    await waitFor(() =>
      expect(vi.mocked(bulkSetDossierOverride)).toHaveBeenCalledWith(
        ['192.0.2.10', '192.0.2.20', '192.0.2.30'],
        { field: 'criticality', value: 'low' },
      ),
    );
    expect(await screen.findByText(/Declared criticality "low" on 3 of 3 machines/)).toBeTruthy();
  });

  it('names the addresses that failed and keeps them selected for a retry', async () => {
    asAdmin();
    vi.mocked(getDossier).mockImplementation(async (ip) => dossierWith(ip, null));
    vi.mocked(bulkSetDossierOverride).mockResolvedValue({
      updated: ['192.0.2.10'],
      not_found: ['192.0.2.30'],
      failed: [{ ip: '192.0.2.20', reason: 'SQLAlchemyError' }],
    });
    mount();
    fireEvent.click(await screen.findByLabelText(/select every machine on this page/i));
    fireEvent.change(await screen.findByDisplayValue('choose'), { target: { value: 'high' } });
    fireEvent.click(screen.getByRole('button', { name: /declare \(3\)/i }));
    expect(await screen.findByText(/1 not swept yet: 192\.0\.2\.30/)).toBeTruthy();
    expect(screen.getByText(/1 failed: 192\.0\.2\.20\. Try those again/)).toBeTruthy();
    expect(screen.getByRole('button', { name: /declare \(2\)/i })).toBeTruthy();
  });

  it('constrains the bulk role to the vocabulary on the wire', async () => {
    asAdmin();
    vi.mocked(getDossierSummary).mockResolvedValue({ ...CENSUS, role_vocabulary: ['workstation', 'jump_host'] });
    mount();
    fireEvent.click(await screen.findByLabelText('Select web01'));
    fireEvent.change(await screen.findByDisplayValue('Criticality'), { target: { value: 'role' } });
    const control = (await screen.findByLabelText('Role to declare')) as HTMLSelectElement;
    await waitFor(() =>
      expect(Array.from(control.options).map((o) => o.value)).toEqual(['', 'jump_host', 'workstation']),
    );
  });
});


// L2 (review 2026-11-12): the list had no security column, and LAST SEEN read
// "5h ago" on every row: the age of the sweep. The host page read "last grid
// event now".
describe('Hosts list: findings and the last grid event', () => {
  it('states the confirmed threats and the open leads of each machine', async () => {
    vi.mocked(listMachines).mockResolvedValue(
      page([
        { ...PROXY, findings: { confirmed: 27, open_leads: 2, days: 7 } },
        { ...UNNAMED, findings: { confirmed: 0, open_leads: 1, days: 7 } },
        { ...PRINTER, findings: { confirmed: 0, open_leads: 0, days: 7 } },
      ]),
    );
    mount();
    const cell = await screen.findByTestId(`machine-findings-${PROXY.key}`);
    // WI3: each count states its own window in visible text. The header
    // stated "7d" over a count at any age (study 2026-11-22, C15).
    expect(cell.textContent).toBe('27 true positives in 7 days2 open leads at any age');
    expect(screen.getByTestId(`machine-findings-${UNNAMED.key}`).textContent).toBe('1 open lead at any age');
    expect(screen.queryByTestId(`machine-findings-${PRINTER.key}`)).toBeNull();
    const header = screen.getByRole('columnheader', { name: /Work/ });
    expect(header.getAttribute('title')).toMatch(/last 7 days/);
    expect(header.getAttribute('title')).toMatch(/at any age/);
    // One window on a header over two windows was the defect.
    expect(within(header).queryByTestId('header-scope-findings')).toBeNull();
  });

  // WI3: the server sorted on the stored last seen while the cell printed a
  // newer grid read, so "16h ago" stood above "now" (study 2026-11-22, C14).
  it('shows the last seen the server sorted on, and reads no second value', async () => {
    const live = new Date(Date.now() - 2 * 60_000).toISOString();
    const older = new Date(Date.now() - 16 * 3_600_000).toISOString();
    vi.mocked(listMachines).mockResolvedValue({
      ...page([
        { ...PROXY, last_seen: live, last_seen_from: 'grid' },
        { ...PRINTER, last_seen: older, last_seen_from: 'sweep' },
      ]),
      last_seen_source: 'grid',
    });
    // A page read would put "now" on the printer, below "2m ago".
    vi.mocked(getHostLastEvents).mockResolvedValue({ events: { '192.0.2.30': new Date().toISOString() }, window: '24h' });
    mount();
    await waitFor(() =>
      expect(screen.getByTestId(`machine-last-seen-${PROXY.key}`).textContent).toBe('2m ago'),
    );
    expect(screen.getByTestId(`machine-last-seen-${PRINTER.key}`).textContent).toBe('16h ago');
    expect(getHostLastEvents).not.toHaveBeenCalled();
    expect(screen.getByTestId(`machine-last-seen-${PROXY.key}`).getAttribute('title')).toMatch(/sorts on it/);
  });

  // Production holds more machines than the list reads from the grid at
  // once. The server then sorts on the last sweep, and every cell read the
  // age of the sweep. The page reads the grid for its rows and says so.
  it('reads the grid for the page and states the order when the server sorted on the sweep', async () => {
    const older = new Date(Date.now() - 16 * 3_600_000).toISOString();
    vi.mocked(listMachines).mockResolvedValue({
      ...page([{ ...PRINTER, last_seen: older, last_seen_from: 'sweep' }]),
      last_seen_source: 'sweep',
    });
    vi.mocked(getHostLastEvents).mockResolvedValue({
      events: { [PRINTER.primary_ip]: new Date(Date.now() - 3 * 60_000).toISOString() },
      window: '24h',
    });
    mount('/hosts?sort=last_seen');
    await waitFor(() =>
      expect(screen.getByTestId(`machine-last-seen-${PRINTER.key}`).textContent).toBe('3m ago'),
    );
    expect(getHostLastEvents).toHaveBeenCalled();
    expect(screen.getByTestId('hosts-sort-note').textContent).toBe(
      'The order follows the last sweep. Each cell shows the newest grid event of its machine.',
    );
  });

  it('states no order note when the server sorted on the grid', async () => {
    vi.mocked(listMachines).mockResolvedValue({ ...page([PROXY]), last_seen_source: 'grid' });
    mount();
    await screen.findByTestId(`machine-row-${PROXY.key}`);
    expect(screen.queryByTestId('hosts-sort-note')).toBeNull();
  });

  it('offers the attention order and names its parts', async () => {
    mount('/hosts?sort=name');
    await screen.findByTestId(`machine-row-${PROXY.key}`);
    const chip = screen.getByRole('button', { name: /Attention order/ });
    expect(chip.getAttribute('title')).toBe(
      'Sort the machines by the work on them: true positives that wait, then open leads, then a campaign that waits, then departures in the last 7 days, then each other campaign.',
    );
    fireEvent.click(chip);
    await waitFor(() =>
      expect(vi.mocked(listMachines).mock.calls.some(([q]) => q?.sort === 'attention')).toBe(true),
    );
  });

  // The cell shows each count of the attention order, so the order of the
  // rows and the values on the rows agree (study 2026-11-22, C14).
  it('states what waits and the departures in the Work cell', async () => {
    vi.mocked(listMachines).mockResolvedValue(
      page([
        {
          ...PROXY,
          findings: { confirmed: 5, open_leads: 1, days: 7 },
          true_positives: { count: 5, days: 7 },
          open_leads: { count: 1, days: null },
          waiting: { count: 2, days: null },
          departures: { count: 3, days: 7 },
        },
        {
          ...UNNAMED,
          findings: { confirmed: 0, open_leads: 0, days: 7 },
          departures: { count: 1, days: 7 },
        },
        { ...PRINTER, findings: { confirmed: 0, open_leads: 0, days: 7 }, departures: { count: 0, days: 7 } },
      ]),
    );
    mount();
    const cell = await screen.findByTestId(`machine-findings-${PROXY.key}`);
    expect([...cell.children].map((line) => line.textContent)).toEqual([
      '2 true positives wait on you',
      '1 open lead at any age',
      '3 departures in 7 days',
    ]);
    // A machine with a departure and no verdict has work to show.
    expect(screen.getByTestId(`machine-findings-${UNNAMED.key}`).textContent).toBe('1 departure in 7 days');
    // NEGATIVE CONTROL: a machine with no work shows no count.
    expect(screen.queryByTestId(`machine-findings-${PRINTER.key}`)).toBeNull();
  });

  // Review R17: a machine with 5 true positives in 7 days, all of them acted
  // on, read "5 true positives in 7 days" in bold red. Red marks a true
  // positive that waits. The attention order has no key for that line, so
  // the red row sorted among the rows that read "none".
  it('states no true positive that does not wait, so each line of the cell is a key of the order', async () => {
    vi.mocked(listMachines).mockResolvedValue(
      page([
        {
          ...PROXY,
          findings: { confirmed: 5, open_leads: 0, days: 7 },
          true_positives: { count: 5, days: 7 },
          open_leads: { count: 0, days: null },
          waiting: { count: 0, days: null },
          departures: { count: 0, days: 7 },
        },
        {
          ...UNNAMED,
          findings: { confirmed: 5, open_leads: 1, days: 7 },
          true_positives: { count: 5, days: 7 },
          open_leads: { count: 1, days: null },
          waiting: { count: 0, days: null },
          departures: { count: 0, days: 7 },
        },
      ]),
    );
    mount();
    await screen.findByTestId(`machine-row-${PROXY.key}`);
    expect(screen.queryByTestId(`machine-findings-${PROXY.key}`)).toBeNull();
    const row = screen.getByTestId(`machine-row-${PROXY.key}`);
    expect(row.textContent).not.toMatch(/true positives? in 7 days/);
    expect(row.querySelector('.text-danger')).toBeNull();
    const cell = screen.getByTestId(`machine-findings-${UNNAMED.key}`);
    expect([...cell.children].map((line) => line.textContent)).toEqual(['1 open lead at any age']);
    expect(cell.querySelector('.text-danger')).toBeNull();
  });

  // The census tiles took the first screen above the list (study 2026-11-22,
  // C14). A fold holds them, and its head states the count of the machines.
  it('holds the census in a fold that is closed at first', async () => {
    mount();
    await screen.findByTestId(`machine-row-${PROXY.key}`);
    const fold = screen.getByTestId('hosts-census') as HTMLDetailsElement;
    expect(fold.open).toBe(false);
    expect(within(fold).getByText('Census of the network')).toBeTruthy();
    // The head states no count: the page header states it (review
    // 2026-12-06, objects-r8).
    await waitFor(() => expect(within(fold).getByTestId('hosts-summary')).toBeTruthy());
    expect(screen.queryByTestId('hosts-census-count')).toBeNull();
    // The fold sits under the list toolbar and above the table.
    const table = screen.getByTestId('hosts-table');
    expect(fold.compareDocumentPosition(table) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(within(fold).getByTestId('hosts-summary')).toBeTruthy();
  });

  it('names the campaign of a machine on its row', async () => {
    vi.mocked(listMachines).mockResolvedValue(
      page([
        {
          ...PROXY,
          campaign: { id: 4, title: 'Authorized test from mainsrv', href: '/campaigns/4', decision: 'authorized', role: 'target' },
        },
        UNNAMED,
      ]),
    );
    mount();
    const chip = await screen.findByTestId(`machine-campaign-${PROXY.key}`);
    // One line with the number of the campaign and the party role of the
    // machine; the title is the hover (review 2026-12-05, objects-10).
    expect(chip.textContent).toBe('Campaign 4 · target · authorized');
    expect(chip.getAttribute('title')).toContain('Authorized test from mainsrv');
    expect(chip.getAttribute('href')).toBe('/campaigns/4');
    // NEGATIVE CONTROL: a machine in no campaign carries no chip.
    expect(screen.queryByTestId(`machine-campaign-${UNNAMED.key}`)).toBeNull();
  });

  // Review 2026-12-06, objects-f2: the Work cell named no campaign that
  // waits, while the host page and Needs you named it.
  it('states a campaign that waits on a decision in the Work cell', async () => {
    const none = { count: 0, days: null };
    const quiet = { findings: { confirmed: 0, open_leads: 0, days: 7 }, true_positives: none, open_leads: none, waiting: none, departures: none };
    vi.mocked(listMachines).mockResolvedValue(
      page([
        {
          ...PROXY,
          ...quiet,
          campaign: { id: 1, title: 'actor-a against web-1', href: '/campaigns/1', decision: null, role: 'actor' },
        },
        {
          ...UNNAMED,
          ...quiet,
          campaign: { id: 4, title: 'Authorized test from mainsrv', href: '/campaigns/4', decision: 'authorized', role: 'target' },
        },
      ]),
    );
    mount();
    // A row whose only work is the campaign does not read "none".
    const cell = await screen.findByTestId(`machine-findings-${PROXY.key}`);
    expect([...cell.children].map((line) => line.textContent)).toEqual(['Campaign 1 waits on you']);
    expect(within(cell).getByTestId('machine-campaign-waits').className).toContain('text-warn');
    // NEGATIVE CONTROL: a campaign with a decision waits on nobody.
    expect(screen.queryByTestId(`machine-findings-${UNNAMED.key}`)).toBeNull();
    expect(screen.queryAllByTestId('machine-campaign-waits')).toHaveLength(1);
  });

  // Review 2026-12-06, round 3, O2: "1 true positive waits on you" was red
  // and "Campaign 1 waits on you" amber in one cell. Both lines state a wait.
  it('states each wait of the Work cell in the wait tone, never in red', async () => {
    const none = { count: 0, days: null };
    vi.mocked(listMachines).mockResolvedValue(
      page([
        {
          ...PROXY,
          findings: { confirmed: 1, open_leads: 1, days: 7 },
          true_positives: none,
          open_leads: { count: 1, days: null },
          waiting: { count: 1, days: null },
          departures: none,
          campaign: { id: 1, title: 'actor-a against web-1', href: '/campaigns/1', decision: null, role: 'actor' },
        },
      ]),
    );
    mount();
    const cell = await screen.findByTestId(`machine-findings-${PROXY.key}`);
    const lines = [...cell.children] as HTMLElement[];
    expect(lines.map((l) => l.textContent)).toEqual([
      '1 true positive waits on you',
      'Campaign 1 waits on you',
      '1 open lead at any age',
    ]);
    expect(lines[0].className).toContain('text-warn');
    expect(lines[1].className).toContain('text-warn');
    expect(cell.querySelector('.text-danger')).toBeNull();
    // NEGATIVE CONTROL: the open lead waits on nobody, so it is not amber.
    expect(lines[2].className).not.toContain('text-warn');
  });

  // Walk 2026-12-06, objects-w1: a lead that waits on a decision read as a
  // neutral "1 open lead" on the list, while the host page and Needs you
  // said that it waits.
  it('states the leads that wait on a decision apart from the other open leads', async () => {
    const none = { count: 0, days: null };
    const base = { true_positives: none, waiting: none, departures: none, campaign: null };
    vi.mocked(listMachines).mockResolvedValue(
      page([
        {
          ...PROXY,
          ...base,
          findings: { confirmed: 0, open_leads: 3, days: 7 },
          open_leads: { count: 3, days: null },
          leads_waiting: { count: 1, days: null },
        },
        {
          ...UNNAMED,
          ...base,
          findings: { confirmed: 0, open_leads: 2, days: 7 },
          open_leads: { count: 2, days: null },
          leads_waiting: { count: 2, days: null },
        },
      ]),
    );
    mount();
    const cell = await screen.findByTestId(`machine-findings-${PROXY.key}`);
    const lines = [...cell.children] as HTMLElement[];
    expect(lines.map((l) => l.textContent)).toEqual(['1 lead waits on you', '2 open leads at any age']);
    expect(lines[0].className).toContain('text-warn');
    // NEGATIVE CONTROL: when every open lead waits, no neutral line repeats them.
    const all = screen.getByTestId(`machine-findings-${UNNAMED.key}`);
    expect([...all.children].map((l) => l.textContent)).toEqual(['2 leads wait on you']);
  });

  it('keeps the one open-lead line for a server that sends no waiting leads', async () => {
    const none = { count: 0, days: null };
    vi.mocked(listMachines).mockResolvedValue(
      page([
        {
          ...PROXY,
          findings: { confirmed: 0, open_leads: 1, days: 7 },
          true_positives: none,
          open_leads: { count: 1, days: null },
          waiting: none,
          departures: none,
          campaign: null,
        },
      ]),
    );
    mount();
    const cell = await screen.findByTestId(`machine-findings-${PROXY.key}`);
    expect(cell.textContent).toBe('1 open lead at any age');
    expect(screen.queryByTestId('machine-leads-waiting')).toBeNull();
  });

  // Round 3, O10: at 1100 px "Campaign 1 · actor" ran past the Host column
  // on one line that did not wrap.
  it('lets the campaign chip wrap between its parts and never inside one', async () => {
    vi.mocked(listMachines).mockResolvedValue(
      page([
        {
          ...PROXY,
          campaign: { id: 4, title: 'Authorized test', href: '/campaigns/4', decision: 'authorized', role: 'target' },
        },
      ]),
    );
    mount();
    const chip = await screen.findByTestId(`machine-campaign-${PROXY.key}`);
    expect(chip.className).not.toContain('whitespace-nowrap');
    const parts = [...within(chip).getByTestId('machine-campaign-words').children] as HTMLElement[];
    expect(parts.map((p) => p.textContent)).toEqual(['Campaign 4', '· target', '· authorized']);
    expect(parts.every((p) => p.className.includes('whitespace-nowrap'))).toBe(true);
    // Walk 2026-12-06, objects-w10: the wash is on the number alone, so the
    // chip wraps whole and never breaks inside itself.
    expect(parts[0].className).toContain('rounded-chip');
    expect(parts.slice(1).every((p) => !p.className.includes('rounded-chip'))).toBe(true);
    expect(chip.className).not.toContain('bg-surface-3');
  });

  // Walk 3, objects-x3: 10.99.0.50 is no party of campaign 1, but a true
  // positive that names it waits on the campaign. The row named no campaign
  // while the host page did. The server now sends the role "named".
  it('names a campaign that waits on a true positive of a machine that is no party', async () => {
    vi.mocked(listMachines).mockResolvedValue(
      page([
        {
          ...PROXY,
          findings: { confirmed: 0, open_leads: 0, days: 7 },
          campaign: { id: 1, title: 'c', href: '/campaigns/1', decision: null, role: 'named' },
        },
      ]),
    );
    mount();
    const chip = await screen.findByTestId(`machine-campaign-${PROXY.key}`);
    const parts = [...within(chip).getByTestId('machine-campaign-words').children] as HTMLElement[];
    expect(parts.map((p) => p.textContent)).toEqual(['Campaign 1', '· named by an investigation']);
    const cell = await screen.findByTestId(`machine-findings-${PROXY.key}`);
    expect(within(cell).getByTestId('machine-campaign-waits')).toHaveTextContent('Campaign 1 waits on you');
  });

  // Review 2026-12-06, objects-r4: an IPv6 primary ran over the Agent cell.
  it('lets an IPv6 address break after a colon and keeps an IPv4 address whole', async () => {
    const v6 = machine('ip:2001:db8::1', { primary_ip: '2001:db8:85a3:0:0:8a2e:370:7334', addresses: [] });
    vi.mocked(listMachines).mockResolvedValue(page([PROXY, v6]));
    mount();
    const wide = await screen.findByTestId('address-primary-ip:2001:db8::1');
    expect(wide.className).toContain('[overflow-wrap:anywhere]');
    expect(wide.querySelectorAll('wbr')).toHaveLength(7);
    expect(wide.textContent).toBe('2001:db8:85a3:0:0:8a2e:370:7334');
    // NEGATIVE CONTROL: an IPv4 address stays on one line.
    expect(screen.getByTestId(`address-primary-${PROXY.key}`).className).toContain('whitespace-nowrap');
  });

  // Round 3, O3: a failed sweep showed a red triangle beside the name and a
  // second triangle in front of its sentence.
  it('states a failed sweep once, with one dim mark', async () => {
    const broken = machine('ip:192.0.2.140', {
      primary_ip: '192.0.2.140',
      addresses: ['192.0.2.140'],
      flags: { ...NO_FLAGS, broken: true },
      build_error: '192.0.2.140: TimeoutError:',
    });
    const never = machine('ip:192.0.2.141', {
      primary_ip: '192.0.2.141',
      addresses: ['192.0.2.141'],
      flags: { ...NO_FLAGS, broken: true },
      build_error: null,
    });
    vi.mocked(listMachines).mockResolvedValue(page([broken, never]));
    mount('/hosts?activity=all');
    const row = await screen.findByTestId('machine-row-ip:192.0.2.140');
    expect(within(row).getAllByLabelText('build failed')).toHaveLength(1);
    expect(row.querySelector('.text-danger')).toBeNull();
    expect(within(row).getAllByText(/The sweep could not read/)).toHaveLength(1);
    // NEGATIVE CONTROL: a row with no sentence keeps the flag, in the dim tone.
    const other = screen.getByTestId('machine-row-ip:192.0.2.141');
    const flag = within(other).getByLabelText('build failed');
    expect(flag.className).toContain('text-dim');
    expect(other.querySelector('.text-danger')).toBeNull();
  });

  it('reads the newest grid event of the page in one request', async () => {
    const recent = new Date(Date.now() - 2 * 60_000).toISOString();
    vi.mocked(getHostLastEvents).mockResolvedValue({ events: { '198.51.100.5': recent }, window: '24h' });
    mount();
    await waitFor(() =>
      expect(screen.getByTestId(`machine-last-seen-${PROXY.key}`).textContent).toBe('2m ago'),
    );
    expect(getHostLastEvents).toHaveBeenCalledTimes(1);
    const sent = vi.mocked(getHostLastEvents).mock.calls[0][0];
    expect(sent).toEqual(expect.arrayContaining(['192.0.2.10', '198.51.100.5', '192.0.2.20', '192.0.2.30']));
    expect(screen.getByTestId(`machine-last-seen-${PROXY.key}`).getAttribute('title')).toMatch(
      /read it from the grid/,
    );
  });

  it('keeps the time the sweep saw when the grid read fails', async () => {
    // NEGATIVE CONTROL: a grid outage never blanks the column.
    vi.mocked(getHostLastEvents).mockRejectedValue(new Error('grid down'));
    mount();
    const cell = await screen.findByTestId(`machine-last-seen-${PROXY.key}`);
    await waitFor(() => expect(getHostLastEvents).toHaveBeenCalled());
    expect(cell.textContent).not.toBe('');
    expect(cell.getAttribute('title')).toMatch(/the last sweep saw/);
  });
});

// Review of lane D, finding 4: under a window of 30 days the hover texts of
// the list still said 7 days, and the menu of First seen counted the census
// card of 7 days under the words of the window.
describe('Hosts: the window of the page in each text of the list', () => {
  it('states the window of the page in the hovers and counts it in the menu', async () => {
    const NEW = machine('ip:192.0.2.40', {
      primary_ip: '192.0.2.40',
      addresses: ['192.0.2.40'],
      flags: { ...NO_FLAGS, new: true },
    });
    vi.mocked(listMachines).mockResolvedValue(page([PROXY, NEW]));
    const windowed = { ...SUMMARY, new_7d: 4, new_in_window: 9 } as MachineSummary;
    vi.mocked(getMachineSummary).mockResolvedValue(windowed);
    mount('/hosts?range=30d');
    await ready();
    expect(screen.getByRole('columnheader', { name: /^Work/ }).getAttribute('title')).toContain(
      'the departures from the baseline in the last 30 days.',
    );
    expect(screen.getByTitle(/^Sort the machines by the work on them/).getAttribute('title')).toContain(
      'then departures in the last 30 days,',
    );
    expect(within(rowOf(NEW)).getByText('new').getAttribute('title')).toBe('First seen in the last 30 days.');
    // NEGATIVE CONTROL: no hover of the list states 7 days.
    expect(document.body.innerHTML).not.toMatch(/7 days\./);
    // The menu of First seen counts the window of the page.
    fireEvent.click(screen.getByRole('button', { name: 'Filter by first seen' }));
    const menu = await screen.findByRole('menu', { name: 'First seen filter' });
    const items = within(menu)
      .getAllByRole('menuitemradio')
      .map((i) => (i.textContent ?? '').replace(/\s+/g, ' ').trim());
    expect(items).toEqual(['any time', 'in the last 30 days9']);
  });
});

// HHC-42, HHC-13 and HHC-50 of the dogfood of 1.6.2.
describe('Hosts list: the role, the window of Events and the Work column on a phone', () => {
  const SERVER_GUESS = machine('ip:192.0.2.60', {
    primary_ip: '192.0.2.60',
    addresses: ['192.0.2.60'],
    role: { value: null, label: null, confidence: 0.4, state: 'low_confidence', guess: 'server', stale_hours: null },
  });

  it('puts the detail of each role on a second line', async () => {
    vi.mocked(listMachines).mockResolvedValue(page([PROXY, SERVER_GUESS]));
    mount();
    const words = await screen.findByTestId('role-words');
    for (const [role, detail] of [
      [words, 'inferred'],
      [screen.getByTestId('role-guess'), 'low confidence'],
    ] as const) {
      expect(role).toHaveTextContent(/^server$/);
      expect(role.nextElementSibling).toHaveTextContent(detail);
      expect((role.parentElement as HTMLElement).className).toMatch(/\bflex-col\b/);
    }
  });

  it('names the window of Events beside the time filter', async () => {
    vi.mocked(getMachineSummary).mockResolvedValue({ ...SUMMARY, lookback_days: 14 });
    mount();
    const note = await screen.findByTestId('hosts-window');
    await waitFor(() =>
      expect(note.textContent).toContain(
        'Findings, departures and new machines: last 7 days. Waits and open leads: at any age. Events: the 14 days before the last sweep.',
      ),
    );
  });

  it('names the last sweep when the server sends no days', async () => {
    vi.mocked(getMachineSummary).mockResolvedValue({ ...SUMMARY, lookback_days: undefined });
    mount();
    await ready();
    expect(screen.getByTestId('hosts-window').textContent).toContain('Events: the window of the last sweep.');
  });

  const windowIs = (wide: boolean) =>
    vi.spyOn(window, 'matchMedia').mockImplementation(
      (query: string) =>
        ({ matches: wide, media: query, addEventListener: () => {}, removeEventListener: () => {} }) as never,
    );
  const ROWS = [
    { ...PROXY, findings: { confirmed: 0, open_leads: 2, days: 7 } },
    { ...UNNAMED, findings: { confirmed: 0, open_leads: 0, days: 7 } },
  ];

  it('prints the work under the host name in a narrow window', async () => {
    const spy = windowIs(false);
    try {
      vi.mocked(listMachines).mockResolvedValue(page(ROWS));
      mount();
      const work = await screen.findByTestId(`machine-findings-${PROXY.key}`);
      expect(work.closest('td')).toBe(screen.getByTestId(`machine-link-${PROXY.key}`).closest('td'));
      expect(screen.queryByRole('columnheader', { name: /Work/ })).toBeNull();
      // Each row has one cell for each head.
      const row = screen.getByTestId(`machine-row-${PROXY.key}`);
      expect(row.querySelectorAll('td')).toHaveLength(screen.getAllByRole('columnheader').length);
      // A machine with no work prints no word for it under its name.
      const quiet = screen.getByTestId(`machine-link-${UNNAMED.key}`).closest('td') as HTMLElement;
      expect(quiet.textContent).not.toContain('none');
      // The order that the column sorted stays in reach.
      expect(screen.getByRole('button', { name: 'Attention order' })).toBeInTheDocument();
    } finally {
      spy.mockRestore();
    }
  });

  it('keeps the Work column in a wide window', async () => {
    // NEGATIVE CONTROL.
    const spy = windowIs(true);
    try {
      vi.mocked(listMachines).mockResolvedValue(page(ROWS));
      mount();
      const work = await screen.findByTestId(`machine-findings-${PROXY.key}`);
      expect(work.closest('td')).not.toBe(screen.getByTestId(`machine-link-${PROXY.key}`).closest('td'));
      expect(screen.getByRole('columnheader', { name: /Work/ })).toBeInTheDocument();
    } finally {
      spy.mockRestore();
    }
  });
});
