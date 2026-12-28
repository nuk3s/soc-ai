// The host page is the machine page (dogfood 2026-10-02). A machine with
// three addresses was three pages that each told a third of the story. These
// tests pin the machine page:
//   * /hosts/<address> and /hosts/<name> resolve to the machine key and keep
//     the address in focus (old links, /entity redirects, bookmarks);
//   * a 404 from the resolve read keeps the "never seen" page of the address;
//   * the header names the machine, its name source, the agent or its
//     absence, the primary address and the role;
//   * the Addresses section lists every address with its type, and the
//     containers sit collapsed under it;
//   * the breadcrumb goes back to the list the operator came from.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation, useNavigate } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushEffects } from '../test/flushEffects';
import type {
  Dossier,
  DossierField,
  DossierFieldName,
  HostActivity,
  MachineDetail,
} from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getDossier: vi.fn(),
  getMachine: vi.fn(),
  resolveMachine: vi.fn(),
  getHostActivity: vi.fn(),
  getDossierRefreshStatus: vi.fn(),
  getDossierSummary: vi.fn().mockResolvedValue({}),
  getMe: vi.fn(),
  getHostChat: vi.fn(),
  postHostChat: vi.fn(),
  clearHostChat: vi.fn(),
  getObservations: vi.fn(),
  getLeads: vi.fn(),
  getThreats: vi.fn(),
}));

import {
  ApiError,
  getDossier,
  getDossierRefreshStatus,
  getHostActivity,
  getHostChat,
  getLeads,
  getMachine,
  getMe,
  getObservations,
  getThreats,
  resolveMachine,
} from '../lib/api';
import { DemoProvider } from '../lib/demo';
import { rememberListUrl } from '../lib/hostsList';
import { ShellProvider, useShell } from '../shell/ShellContext';
import { HostDetail } from './HostDetail';
import { HOST_CAMPAIGNS, THREAT_CAMPAIGN } from '../test/campaign';
import { WithChat } from '../test/chatHarness';

const PRIMARY = '192.0.2.10';
const BRIDGE = '198.51.100.1';
const LEASE = '198.51.100.44';

const FIELD_NAMES: DossierFieldName[] = [
  'hostname',
  'mac',
  'os_family',
  'os_detail',
  'role',
  'services_offered',
  'management_plane',
  'domain_membership',
  'is_static_addressed',
  'activity_profile',
  'criticality',
  'policy_notes',
];

function field(name: DossierFieldName, over: Partial<DossierField> = {}): DossierField {
  return {
    field: name,
    value: null,
    value_json: null,
    source: null,
    confidence: 0,
    strength: 'none',
    reason: 'no_signal',
    overridden: false,
    conflict_kind: null,
    evidence: {},
    observed_at: null,
    first_seen: null,
    last_run_at: null,
    retracted_at: null,
    operator_actor: null,
    operator_note: null,
    operator_set_at: null,
    inferred_value: null,
    inferred_value_json: null,
    inferred_confidence: null,
    inferred_source: null,
    conflict: null,
    ...over,
  };
}

function dossier(
  ip: string,
  patch: Partial<Record<DossierFieldName, Partial<DossierField>>> = {},
  over: Partial<Dossier> = {},
): Dossier {
  return {
    ip,
    found: true,
    fields: FIELD_NAMES.map((name) => field(name, patch[name] ?? {})),
    first_seen: '2026-09-01T08:00:00Z',
    last_seen: '2026-10-01T09:00:00Z',
    last_built_at: '2026-10-01T06:00:00Z',
    last_observed_at: '2026-10-01T09:00:00Z',
    event_count: 3662,
    identity_rebound_at: null,
    build_error: null,
    override_count: 0,
    conflict_count: 0,
    reporting: true,
    ...over,
  };
}

const ROLE_FIELD: Partial<DossierField> = {
  value: 'server',
  source: 'behaviour',
  confidence: 0.8,
  strength: 'strong',
  reason: null,
};

const MACHINE: MachineDetail = {
  key: 'agent:ea2d',
  href: '/hosts/agent%3Aea2d',
  name: 'files01',
  name_source: 'agent',
  names: [
    { value: 'files01', source: 'agent' },
    { value: 'files01.example.test', source: 'dns' },
  ],
  primary_ip: PRIMARY,
  address_count: 3,
  addresses: [
    { ip: PRIMARY, kind: 'agent', primary: true, first_seen: '2026-09-01T08:00:00Z', last_seen: '2026-10-01T09:00:00Z', events: 3662 },
    { ip: BRIDGE, kind: 'agent', primary: false, first_seen: '2026-09-02T08:00:00Z', last_seen: '2026-10-01T08:00:00Z', events: 12 },
    { ip: LEASE, kind: 'dhcp', primary: false, first_seen: '2026-09-20T08:00:00Z', last_seen: '2026-09-30T08:00:00Z', events: 40 },
  ],
  container_count: 2,
  containers: [
    { ip: '198.51.100.2', first_seen: null, last_seen: '2026-10-01T08:00:00Z', events: 5 },
    { ip: '198.51.100.3', first_seen: null, last_seen: '2026-10-01T08:00:00Z', events: 7 },
  ],
  agent: { id: 'ea2d', name: 'files01', os: 'Debian 12', last_report: new Date(Date.now() - 3_600_000).toISOString() },
  role: { value: 'server', label: 'server', confidence: 0.8, state: 'inferred', guess: null, stale_hours: null },
  events: 3714,
  first_seen: '2026-09-01T08:00:00Z',
  last_seen: '2026-10-01T09:00:00Z',
  flags: { declared: false, conflict: false, broken: false, new: false, rebound: false },
  macs: ['aa:bb:cc:dd:ee:01'],
  merged_from: [],
  dossier: dossier(PRIMARY, { role: ROLE_FIELD }),
};

const activity = (): HostActivity => ({
  peers: [],
  volume: [],
  users: null,
  alerts_7d: 0,
  latest_investigation: null,
  peers_truncated: false,
  users_truncated: false,
});

const noMachine = () => new ApiError('No machine holds this value.', 404, 'no_host');

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getDossier).mockReset().mockImplementation(async (ip) => dossier(ip));
  vi.mocked(getMachine).mockReset().mockResolvedValue(MACHINE);
  vi.mocked(resolveMachine)
    .mockReset()
    .mockResolvedValue({ key: 'agent:ea2d', primary_ip: PRIMARY, matched: 'address' });
  vi.mocked(getHostActivity).mockReset().mockResolvedValue(activity());
  vi.mocked(getDossierRefreshStatus)
    .mockReset()
    .mockResolvedValue({ running: false, last_run: null, last_summary: { errors: [] }, note: null });
  vi.mocked(getMe).mockReset().mockResolvedValue({ username: 'ana', role: 'analyst', status: '' });
  vi.mocked(getHostChat).mockReset().mockResolvedValue({ messages: [], pending: false });
  vi.mocked(getObservations).mockReset().mockResolvedValue({ entity: PRIMARY, days: 7, observations: [] });
  vi.mocked(getLeads).mockReset().mockResolvedValue([]);
  vi.mocked(getThreats)
    .mockReset()
    .mockResolvedValue({ window: { since: '', until: '' }, rows: [], authorized: [], total: 0 });
});

function Probe() {
  const loc = useLocation();
  const navigate = useNavigate();
  return (
    <>
      <div data-testid="url">{`${loc.pathname}${loc.search}`}</div>
      <button type="button" onClick={() => navigate(-1)}>
        history back
      </button>
    </>
  );
}

function ListStub() {
  const loc = useLocation();
  return <div data-testid="list">{`${loc.pathname}${loc.search}`}</div>;
}

const mount = (entries: Array<string | { pathname: string; search?: string; state?: unknown }>, index?: number) =>
  render(
    <MemoryRouter initialEntries={entries} initialIndex={index ?? entries.length - 1}>
      <Probe />
      <Routes>
        <Route path="/hosts" element={<ListStub />} />
        <Route path="/hosts/:key" element={<HostDetail />} />
      </Routes>
    </MemoryRouter>,
  );

const url = () => screen.getByTestId('url').textContent;

// ---------------------------------------------------------------------------

describe('HostDetail: an address or a name resolves to the machine', () => {
  it('replaces /hosts/<address> with the machine key and keeps the address in focus', async () => {
    mount([`/hosts/${BRIDGE}?field=role`]);
    await waitFor(() => expect(url()).toBe(`/hosts/agent%3Aea2d?field=role&address=${BRIDGE}`));
    expect(resolveMachine).toHaveBeenCalledWith(BRIDGE);
    // The machine read starts in an effect after the new URL renders.
    await waitFor(() => expect(getMachine).toHaveBeenCalledWith('agent:ea2d'));
    // The address in focus opens in the Addresses section, marked.
    const row = await screen.findByTestId(`address-row-${BRIDGE}`);
    expect(row.getAttribute('data-focus')).toBe('true');
    expect(await screen.findByTestId(`address-facts-${BRIDGE}`)).toBeTruthy();
    await waitFor(() => expect(getDossier).toHaveBeenCalledWith(BRIDGE));
  });

  it('replaces the URL, so Back skips the address URL', async () => {
    mount(['/hosts?role=server', `/hosts/${PRIMARY}`]);
    await screen.findByTestId('host-addresses');
    expect(url()).toBe(`/hosts/agent%3Aea2d?address=${PRIMARY}`);
    // A pushed redirect would put the address URL behind this entry, and Back
    // would land on it and redirect again.
    fireEvent.click(screen.getByRole('button', { name: 'history back' }));
    expect((await screen.findByTestId('list')).textContent).toBe('/hosts?role=server');
  });

  it('resolves a bare name and keeps no address focus', async () => {
    vi.mocked(resolveMachine).mockResolvedValue({ key: 'agent:ea2d', primary_ip: PRIMARY, matched: 'name' });
    mount(['/hosts/files01']);
    await waitFor(() => expect(url()).toBe('/hosts/agent%3Aea2d'));
    expect(resolveMachine).toHaveBeenCalledWith('files01');
  });

  it('keeps the "never seen" page of an address no machine holds', async () => {
    vi.mocked(resolveMachine).mockRejectedValue(noMachine());
    vi.mocked(getDossier).mockResolvedValue(
      dossier('192.0.2.200', {}, { found: false, first_seen: null, last_seen: null, last_built_at: null, last_observed_at: null, event_count: 0 }),
    );
    mount(['/hosts/192.0.2.200']);
    expect(await screen.findByTestId('host-never-seen')).toBeTruthy();
    expect(getDossier).toHaveBeenCalledWith('192.0.2.200');
    expect(getMachine).not.toHaveBeenCalled();
    expect(url()).toBe('/hosts/192.0.2.200');
  });

  it('shows the address alone, and says so, when no machine holds a swept address', async () => {
    vi.mocked(resolveMachine).mockRejectedValue(noMachine());
    mount(['/hosts/192.0.2.201']);
    expect(await screen.findByTestId('host-no-machine')).toBeTruthy();
    expect(screen.queryByTestId('host-addresses')).toBeNull();
  });

  it('says it could not find the machine when the resolve read fails, and shows the address', async () => {
    // A failed read is not "no machine". The page says it could not check.
    vi.mocked(resolveMachine).mockRejectedValue(new ApiError('503 Service Unavailable', 503));
    mount(['/hosts/192.0.2.202']);
    const notice = await screen.findByTestId('host-resolve-failed');
    expect(notice.textContent).toMatch(/could not find the machine/);
    expect(screen.queryByTestId('host-no-machine')).toBeNull();
    vi.mocked(resolveMachine).mockResolvedValue({ key: 'agent:ea2d', primary_ip: PRIMARY, matched: 'address' });
    fireEvent.click(within(notice).getByRole('button', { name: /retry/i }));
    await waitFor(() => expect(url()).toBe('/hosts/agent%3Aea2d?address=192.0.2.202'));
  });

  it('says it could not find the machine above a "never seen" page too', async () => {
    // "Never seen" is a fact about the address record. It is not proof that
    // no machine holds the address, and the machine read failed.
    vi.mocked(resolveMachine).mockRejectedValue(new ApiError('503 Service Unavailable', 503));
    vi.mocked(getDossier).mockResolvedValue(
      dossier('192.0.2.203', {}, { found: false, first_seen: null, last_seen: null, last_built_at: null, last_observed_at: null, event_count: 0 }),
    );
    mount(['/hosts/192.0.2.203']);
    expect(await screen.findByTestId('host-never-seen')).toBeTruthy();
    expect(screen.getByTestId('host-resolve-failed')).toBeTruthy();
  });

  it('follows a machine key that a merge retired', async () => {
    vi.mocked(getMachine).mockImplementation(async (key) => {
      if (key === 'mac:aa:bb:cc:dd:ee:01') throw noMachine();
      return MACHINE;
    });
    mount(['/hosts/mac%3Aaa%3Abb%3Acc%3Add%3Aee%3A01']);
    await waitFor(() => expect(url()).toBe('/hosts/agent%3Aea2d'));
    expect(resolveMachine).toHaveBeenCalledWith('aa:bb:cc:dd:ee:01');
    expect(await screen.findByTestId('host-addresses')).toBeTruthy();
  });

  it('reads a machine key straight, with no resolve read', async () => {
    mount(['/hosts/agent%3Aea2d']);
    await screen.findByTestId('host-addresses');
    expect(resolveMachine).not.toHaveBeenCalled();
    expect(getMachine).toHaveBeenCalledWith('agent:ea2d');
  });
});

describe('HostDetail: the line of a reader with no admin role', () => {
  const page = (demo: boolean) =>
    render(
      <MemoryRouter initialEntries={['/hosts/agent%3Aea2d']}>
        <DemoProvider demo={demo}>
          <Routes>
            <Route path="/hosts/:key" element={<HostDetail />} />
          </Routes>
        </DemoProvider>
      </MemoryRouter>,
    );

  it('names no sign-in in the demo, which has no accounts', async () => {
    vi.mocked(getMe).mockResolvedValue({ username: 'anonymous', role: 'demo', status: '' });
    page(true);
    expect(
      await screen.findByText('The demo does not show the controls that declare values and resolve disagreements.'),
    ).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/Sign in/);
  });

  it('NEGATIVE CONTROL: names the sign-in for an analyst of a real deployment', async () => {
    page(false);
    expect(await screen.findByText(/Sign in as an admin to declare values/)).toBeInTheDocument();
  });
});

describe('HostDetail: the machine header', () => {
  it('names the machine, the name source, the agent, the primary address and the role', async () => {
    mount(['/hosts/agent%3Aea2d']);
    expect((await screen.findByTestId('hero-name')).textContent).toBe('files01');
    expect(screen.getByTestId('hero-name-source').textContent).toBe('name from the agent');
    const agent = screen.getByTestId('hero-agent');
    expect(agent.textContent).toMatch(/agent files01/);
    expect(agent.textContent).toMatch(/Debian 12/);
    // The last report states its UTC time, and the age is in the hover
    // (walk 2026-12-06, objects-w9).
    expect(screen.getByTestId('hero-last-report').textContent).toMatch(/^\d{4}-\d\d-\d\d \d\d:\d\d UTC$/);
    expect(screen.getByTestId('hero-last-report').parentElement?.getAttribute('title')).toMatch(/^1h ago\./);
    expect(agent.textContent).not.toMatch(/\bago\b/);
    expect(screen.getByTestId('hero-primary').textContent).toMatch(/primary address 192\.0\.2\.10/);
    expect(screen.getByTestId('hero-primary').textContent).toMatch(/and 2 more/);
    expect(screen.getByTestId('hero-role').textContent).toMatch(/server/);
    expect(screen.getByTestId('hero-role').textContent).toMatch(/inferred/);
    // The top bar names the machine. The page holds one back control and no
    // second crumb (review 2026-12-06, objects-18).
    expect(screen.queryByTestId('host-crumb-name')).toBeNull();
  });

  it('says when no agent reports from the machine', async () => {
    vi.mocked(getMachine).mockResolvedValue({ ...MACHINE, agent: null, name: null, name_source: null });
    mount(['/hosts/agent%3Aea2d']);
    expect((await screen.findByTestId('hero-agent')).textContent).toBe('No agent');
    expect(screen.getByTestId('hero-name').textContent).toBe(PRIMARY);
    expect(screen.getByTestId('hero-name-source').textContent).toBe('no name');
  });

  it('reads the activity, observations and chat of the primary address', async () => {
    // The chat is the shell's Ask soc-ai panel. The page lends it the host
    // scope, and the panel reads the thread of the primary address on open.
    render(
      <MemoryRouter initialEntries={['/hosts/agent%3Aea2d']}>
        <WithChat>
          <Routes>
            <Route path="/hosts/:key" element={<HostDetail />} />
          </Routes>
        </WithChat>
      </MemoryRouter>,
    );
    await screen.findByTestId('host-addresses');
    await waitFor(() => expect(getHostActivity).toHaveBeenCalledWith(PRIMARY, '24h', expect.objectContaining({ since: expect.any(String) })));
    await waitFor(() => expect(getObservations).toHaveBeenCalledWith(PRIMARY, expect.anything(), expect.objectContaining({ since: expect.any(String) })));
    // A closed panel reads no thread.
    expect(getHostChat).not.toHaveBeenCalled();
    // The page registers its chat scope in an effect. Wait for the button.
    fireEvent.click(await screen.findByRole('button', { name: 'Ask soc-ai about this host' }));
    await waitFor(() => expect(getHostChat).toHaveBeenCalledWith(PRIMARY));
    expect(screen.getByTestId('host-facts-address').textContent).toMatch(/primary address 192\.0\.2\.10/);
  });
});

describe('HostDetail: the Addresses section', () => {
  it('lists every address with its type, first and last seen, and events', async () => {
    mount(['/hosts/agent%3Aea2d']);
    const section = await screen.findByTestId('host-addresses');
    const rows = within(section).getAllByTestId(/^address-row-/);
    expect(rows.map((r) => r.getAttribute('data-testid'))).toEqual([
      `address-row-${PRIMARY}`,
      `address-row-${BRIDGE}`,
      `address-row-${LEASE}`,
    ]);
    expect(within(rows[0]).getByText('primary')).toBeTruthy();
    expect(within(rows[0]).getByText('agent')).toBeTruthy();
    expect(within(rows[2]).getByText('DHCP lease')).toBeTruthy();
    expect(within(rows[2]).getByText('40')).toBeTruthy();
  });

  it('opens the facts of one address on demand, with a link to its record', async () => {
    vi.mocked(getDossier).mockImplementation(async (ip) =>
      dossier(ip, { hostname: { value: 'files01-lease', source: 'telemetry', confidence: 0.8, strength: 'strong', reason: null } }),
    );
    mount(['/hosts/agent%3Aea2d']);
    await screen.findByTestId('host-addresses');
    expect(screen.queryByTestId(`address-facts-${LEASE}`)).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: `Show the facts for ${LEASE}` }));
    const facts = await screen.findByTestId(`address-facts-${LEASE}`);
    await within(facts).findByText('files01-lease');
    expect(getDossier).toHaveBeenCalledWith(LEASE);
    expect(within(facts).getByRole('link', { name: `Open the record for ${LEASE}` }).getAttribute('href')).toBe(
      `/hosts/${LEASE}?view=address`,
    );
  });

  it('keeps the containers in a collapsed section', async () => {
    mount(['/hosts/agent%3Aea2d']);
    const containers = await screen.findByTestId('host-containers');
    expect(containers.tagName).toBe('DETAILS');
    expect(containers.hasAttribute('open')).toBe(false);
    expect(within(containers).getByText('2 containers on this machine')).toBeTruthy();
  });

  it('opens the record of one address without resolving it away', async () => {
    mount([`/hosts/${LEASE}?view=address`]);
    expect(await screen.findByTestId('host-address-only')).toBeTruthy();
    expect(url()).toBe(`/hosts/${LEASE}?view=address`);
    expect(getDossier).toHaveBeenCalledWith(LEASE);
    expect(
      (await screen.findByRole('link', { name: 'Open the machine page' })).getAttribute('href'),
    ).toBe(`/hosts/agent%3Aea2d?address=${LEASE}`);
  });

  it('marks a field of the focused address there, and not on the primary facts', async () => {
    vi.mocked(getDossier).mockImplementation(async (ip) => dossier(ip, { role: ROLE_FIELD }));
    mount([`/hosts/agent%3Aea2d?address=${BRIDGE}&field=role`]);
    const facts = await screen.findByTestId(`address-facts-${BRIDGE}`);
    await waitFor(() =>
      expect(facts.querySelector('[data-field="role"]')?.getAttribute('data-highlight')).toBe('true'),
    );
    // The primary facts panel holds the role row too, and it is not marked:
    // the link named another address.
    const primaryRole = await screen.findByTestId('field-role');
    expect(primaryRole.getAttribute('data-highlight')).toBe('false');
  });

  it('marks the field on the primary facts when the link names the primary address', async () => {
    mount([`/hosts/agent%3Aea2d?address=${PRIMARY}&field=role`]);
    const primaryRole = await screen.findByTestId('field-role');
    expect(primaryRole.getAttribute('data-highlight')).toBe('true');
  });
});

// hunts-hosts-chat:obs-21: a redirect adds the primary address to the link, so
// an ordinary link opened the page 1777 px down, with the brief out of view.
describe('HostDetail: the scroll to the address of the link', () => {
  const scrolled: string[] = [];
  const own = Object.getOwnPropertyDescriptor(Element.prototype, 'scrollIntoView');
  beforeEach(() => {
    scrolled.length = 0;
    Element.prototype.scrollIntoView = function (this: Element) {
      scrolled.push(this.id);
    };
  });
  afterEach(() => {
    if (own) Object.defineProperty(Element.prototype, 'scrollIntoView', own);
    else delete (Element.prototype as Partial<Element>).scrollIntoView;
  });

  it('keeps the top of the page for the primary address, and opens its row', async () => {
    mount([`/hosts/agent%3Aea2d?address=${PRIMARY}`]);
    expect(await screen.findByTestId(`address-facts-${PRIMARY}`)).toBeInTheDocument();
    // The row is open before the effect that scrolls. With no flush, an empty
    // list proves nothing on a loaded runner.
    flushEffects();
    expect(scrolled).toEqual([]);
  });

  it('scrolls to a second address of the machine', async () => {
    mount([`/hosts/agent%3Aea2d?address=${BRIDGE}`]);
    expect(await screen.findByTestId(`address-facts-${BRIDGE}`)).toBeInTheDocument();
    await waitFor(() => expect(scrolled).toEqual([`address-${BRIDGE}`]));
  });
});

describe('HostDetail: the way back to the list', () => {
  it('goes back in history when the list opened the page', async () => {
    mount(
      [
        { pathname: '/hosts', search: '?role=server&sort=name' },
        { pathname: '/hosts/agent%3Aea2d', state: { fromList: '/hosts?role=server&sort=name' } },
      ],
      1,
    );
    await screen.findByTestId('host-addresses');
    fireEvent.click(screen.getByTestId('hosts-crumb'));
    expect((await screen.findByTestId('list')).textContent).toBe('/hosts?role=server&sort=name');
  });

  it('opens the stored list URL when the page came from elsewhere', async () => {
    rememberListUrl('?agent=no&page=2');
    mount(['/hosts/agent%3Aea2d']);
    await screen.findByTestId('host-addresses');
    const crumb = screen.getByTestId('hosts-crumb');
    expect(crumb.getAttribute('href')).toBe('/hosts?agent=no&page=2');
    await act(async () => {
      fireEvent.click(crumb);
    });
    expect((await screen.findByTestId('list')).textContent).toBe('/hosts?agent=no&page=2');
  });

  it('keeps the list state through the resolve redirect', async () => {
    mount(
      [
        { pathname: '/hosts', search: '?q=files' },
        { pathname: `/hosts/${PRIMARY}`, state: { fromList: '/hosts?q=files' } },
      ],
      1,
    );
    await waitFor(() => expect(url()).toBe(`/hosts/agent%3Aea2d?address=${PRIMARY}`));
    await screen.findByTestId('host-addresses');
    fireEvent.click(screen.getByTestId('hosts-crumb'));
    expect((await screen.findByTestId('list')).textContent).toBe('/hosts?q=files');
  });
});

describe('HostDetail: the way back to a campaign (objects-5)', () => {
  it('names the campaign in the crumb and goes back to it with its folds', async () => {
    mount(
      [
        { pathname: '/campaigns/1', search: '?open=machines' },
        {
          pathname: '/hosts/agent%3Aea2d',
          state: { fromCampaign: { to: '/campaigns/1?open=machines', label: 'Campaign 1' } },
        },
      ],
      1,
    );
    await screen.findByTestId('host-addresses');
    const crumb = screen.getByTestId('campaign-crumb');
    expect(crumb.textContent).toBe(' Campaign 1');
    expect(crumb.getAttribute('href')).toBe('/campaigns/1?open=machines');
    // NEGATIVE CONTROL: the Hosts crumb does not show beside it.
    expect(screen.queryByTestId('hosts-crumb')).toBeNull();
    fireEvent.click(crumb);
    await waitFor(() => expect(url()).toBe('/campaigns/1?open=machines'));
  });
});

describe('HostDetail: the role control of the header (objects-15)', () => {
  it('opens the declare form of an unknown role under the header', async () => {
    vi.mocked(getMe).mockResolvedValue({ username: 'ana', role: 'admin', status: '' });
    vi.mocked(getMachine).mockResolvedValue({
      ...MACHINE,
      role: { value: null, label: null, confidence: null, state: 'unknown', guess: null, stale_hours: null },
    });
    mount(['/hosts/agent%3Aea2d']);
    const button = await screen.findByTestId('hero-role-declare');
    expect(button.textContent).toBe('Declare the role');
    expect(screen.queryByTestId('host-role-declare')).toBeNull();
    fireEvent.click(button);
    expect(await screen.findByTestId('host-role-declare')).toBeInTheDocument();
    // Walk 3, objects-x10: the form names its write and the host.
    expect(screen.getByTestId('host-role-declare-title').textContent).toMatch(/^Declare the role of \S+/);
  });

  it('keeps the chip for a session that cannot declare', async () => {
    // NEGATIVE CONTROL: an analyst reads the role, with no control.
    vi.mocked(getMachine).mockResolvedValue({
      ...MACHINE,
      role: { value: null, label: null, confidence: null, state: 'unknown', guess: null, stale_hours: null },
    });
    mount(['/hosts/agent%3Aea2d']);
    expect((await screen.findByTestId('hero-role')).textContent).toBe('role unknown');
    expect(screen.queryByTestId('hero-role-declare')).toBeNull();
  });
});

// The top bar read the raw key "agent:<uuid>" (range dogfood 2026-10-05, C5).
// The page reports the machine name to the shell, and takes it back when it
// leaves.
describe('HostDetail: the top bar name', () => {
  function CrumbProbe() {
    const { crumbName } = useShell();
    return <div data-testid="crumb-name">{crumbName ? `${crumbName.key}=${crumbName.name}` : 'none'}</div>;
  }

  function Leave() {
    const navigate = useNavigate();
    return (
      <button type="button" onClick={() => navigate('/hosts')}>
        leave
      </button>
    );
  }

  it('reports the machine name for its key and clears it on leave', async () => {
    render(
      <MemoryRouter initialEntries={['/hosts/agent%3Aea2d']}>
        <ShellProvider>
          <CrumbProbe />
          <Leave />
          <Routes>
            <Route path="/hosts" element={<ListStub />} />
            <Route path="/hosts/:key" element={<HostDetail />} />
          </Routes>
        </ShellProvider>
      </MemoryRouter>,
    );
    await waitFor(() => expect(screen.getByTestId('crumb-name').textContent).toBe('agent:ea2d=files01'));
    fireEvent.click(screen.getByRole('button', { name: 'leave' }));
    await waitFor(() => expect(screen.getByTestId('crumb-name').textContent).toBe('none'));
  });

  it('reports the primary address of a machine with no name', async () => {
    vi.mocked(getMachine).mockResolvedValue({ ...MACHINE, name: null, name_source: null });
    render(
      <MemoryRouter initialEntries={['/hosts/agent%3Aea2d']}>
        <ShellProvider>
          <CrumbProbe />
          <Routes>
            <Route path="/hosts/:key" element={<HostDetail />} />
          </Routes>
        </ShellProvider>
      </MemoryRouter>,
    );
    await waitFor(() =>
      expect(screen.getByTestId('crumb-name').textContent).toBe(`agent:ea2d=${PRIMARY}`),
    );
  });
});

// Review 2026-11-12 (ui-hunt 7): the page of an attacked host answered "what
// is it" and "what is covered", and not "what do I do".
describe('HostDetail: the confirmed threats strip', () => {
  const threatRow = {
    target: { address: PRIMARY, name: 'files01', role: 'server', machineKey: 'agent:ea2d' },
    direction: 'inbound' as const,
    headline: 'An exploit chain ran against the file server and opened a shell.',
    impact: 'succeeded' as const,
    runs: 42,
    alertRuns: 37,
    findingRuns: 5,
    sources: [{ address: '203.0.113.7', name: null }],
    sourcesMore: 2,
    rules: ['ET EXPLOIT Example RCE'],
    rulesMore: 0,
    firstSeen: new Date(Date.now() - 5 * 86_400_000).toISOString(),
    lastSeen: new Date(Date.now() - 3_600_000).toISOString(),
    waitingActions: 3,
    newestInvestigationId: 'inv-42',
    investigationsHref: '/investigations?entity=agent%3Aea2d&verdict=true_positive',
  };

  it('states the threat of the host under the header, with its waiting action', async () => {
    vi.mocked(getThreats).mockResolvedValue({ window: { since: '', until: '' }, rows: [threatRow], authorized: [], total: 42 });
    mount(['/hosts/agent%3Aea2d']);
    const strip = await screen.findByTestId('host-threats');
    expect(within(strip).getByTestId('host-threats-count').textContent).toBe(
      'This host has 42 true positive investigations in the last 24 hours.',
    );
    expect(within(strip).getByTestId('impact-chip').textContent).toBe('Attack succeeded');
    expect(strip.textContent).toContain(threatRow.headline);
    expect(within(strip).getByTestId('host-threats-primary').textContent).toBe('3 actions wait');
    // The read names the machine key and the page window: 24 hours by
    // default. It read 30 days under a 24h toggle (AB1).
    const q = vi.mocked(getThreats).mock.calls[0][0];
    expect(q.host).toBe('agent:ea2d');
    expect(Math.abs(Date.now() - Date.parse(q.since) - 86_400_000)).toBeLessThan(60_000);
    // The strip sits under the header and above the investigations.
    const hero = screen.getByTestId('hero-name');
    expect(hero.compareDocumentPosition(strip) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    const invs = await screen.findByTestId('host-investigations-title');
    expect(strip.compareDocumentPosition(invs) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('shows no strip when the host has no row', async () => {
    mount(['/hosts/agent%3Aea2d']);
    await screen.findByTestId('host-addresses');
    await waitFor(() => expect(getThreats).toHaveBeenCalled());
    expect(screen.queryByTestId('host-threats')).toBeNull();
    expect(screen.queryByTestId('confirmed-threats-error')).toBeNull();
  });
});

// The campaign is the unit of work (owner, 2026-11-14). The host page names
// the campaigns of the machine directly under the header.
describe('HostDetail: the campaigns of the machine', () => {
  it('lists the campaigns under the header, with the state of each decision', async () => {
    vi.mocked(getMachine).mockResolvedValue({
      ...MACHINE,
      campaigns: [{ ...HOST_CAMPAIGNS[0], decision: null, waitsSince: '2026-10-24T00:40:00Z' }, HOST_CAMPAIGNS[1]],
    });
    vi.mocked(getThreats).mockResolvedValue({
      window: { since: '', until: '' },
      campaigns: [THREAT_CAMPAIGN],
      rows: [],
      authorized: [],
      total: 25,
    });
    mount(['/hosts/agent%3Aea2d']);
    const strip = await screen.findByTestId('host-campaigns');
    const lines = within(strip).getAllByTestId('host-campaign');
    expect(lines).toHaveLength(2);
    expect(within(lines[0]).getByRole('link', { name: 'actor-a against web-1' })).toHaveAttribute('href', '/campaigns/7');
    expect(within(lines[0]).getByTestId('host-campaign-role').textContent).toBe('Target');
    // The campaign waits on the analyst: the state chip states it in the
    // warning tone. The authorized investigations come from the confirmed
    // threats of the host.
    expect(within(lines[0]).getByTestId('campaign-state')).toHaveTextContent('Waits');
    expect(within(lines[0]).getByTestId('campaign-state')).toHaveAttribute('data-waits', 'true');
    expect(await within(lines[0]).findByTestId('host-campaign-authorized')).toHaveTextContent('4 authorized');
    expect(within(lines[0]).queryByTestId('host-campaign-waiting')).toBeNull();
    const hero = screen.getByTestId('hero-name');
    expect(hero.compareDocumentPosition(strip) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // Every true positive of the host is in a campaign: no host threat strip.
    expect(screen.queryByTestId('host-threats')).toBeNull();
  });

  // NEGATIVE CONTROL. A machine in no campaign, and a server of an earlier
  // release, show no campaign strip.
  it('shows no campaign strip for a machine in no campaign', async () => {
    mount(['/hosts/agent%3Aea2d']);
    await screen.findByTestId('host-addresses');
    expect(screen.queryByTestId('host-campaigns')).toBeNull();
  });
});
