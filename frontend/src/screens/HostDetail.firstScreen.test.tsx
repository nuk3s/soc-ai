// The host page, read from its first screen (dogfood 2026-10-06, hosts S2 to
// S4 and architecture change 4). The range attacker's page opened on "has
// appeared on the network. Nothing else is known about it yet." and "ALERTS
// 7D 0 · nothing fired", while lower on the page sat six alert verdicts and a
// hunted lead. These tests pin what the page says before the first scroll.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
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
  getLeadCount: vi.fn(),
  getLeadCounts: vi.fn(),
  getNeedsYou: vi.fn(),
  listInvestigations: vi.fn(),
  setDossierOverride: vi.fn(),
  clearDossierOverride: vi.fn(),
}));

import {
  ApiError,
  getDossier,
  getDossierRefreshStatus,
  getHostActivity,
  getHostChat,
  getLeadCount,
  getLeadCounts,
  getLeads,
  getMachine,
  getMe,
  getNeedsYou,
  getObservations,
  clearDossierOverride,
  listInvestigations,
  resolveMachine,
  setDossierOverride,
} from '../lib/api';
import { leadCountsOf } from '../test/leadCounts';
import { timeTitle, utcStamp } from '../lib/timeRange';
import { HostDetail } from './HostDetail';

const PRIMARY = '192.0.2.10';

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
    reporting: false,
    ...over,
  };
}

const ago = (ms: number) => new Date(Date.now() - ms).toISOString();
const HOUR = 3_600_000;
const DAY = 24 * HOUR;

const machine = (over: Partial<MachineDetail> = {}): MachineDetail => ({
  key: 'agent:ea2d',
  href: '/hosts/agent%3Aea2d',
  name: 'files01',
  name_source: 'agent',
  names: [{ value: 'files01', source: 'agent' }],
  primary_ip: PRIMARY,
  address_count: 1,
  addresses: [
    { ip: PRIMARY, kind: 'agent', primary: true, first_seen: ago(30 * DAY), last_seen: ago(4 * DAY), events: 3662 },
  ],
  container_count: 0,
  containers: [],
  agent: null,
  role: { value: null, label: null, confidence: null, state: 'unknown', guess: null, stale_hours: null },
  events: 3662,
  first_seen: ago(30 * DAY),
  last_seen: ago(4 * DAY),
  flags: { declared: false, conflict: false, broken: false, new: false, rebound: false },
  macs: [],
  merged_from: [],
  dossier: dossier(PRIMARY),
  ...over,
});

const activity = (over: Partial<HostActivity> = {}): HostActivity => ({
  peers: [],
  volume: [],
  users: null,
  alerts_7d: 0,
  latest_investigation: null,
  peers_truncated: false,
  users_truncated: false,
  ...over,
});

const noMachine = () => new ApiError('No machine holds this value.', 404, 'no_host');

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getDossier).mockReset().mockImplementation(async (ip) => dossier(ip));
  vi.mocked(getMachine).mockReset().mockResolvedValue(machine());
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
  vi.mocked(getLeadCount)
    .mockReset()
    .mockImplementation(async (status = 'open', query) => ({ status, entity: query?.entity ?? null, total: 0 }));
  vi.mocked(getLeadCounts)
    .mockReset()
    .mockImplementation(async (query) => leadCountsOf(() => 0, query));
  vi.mocked(getNeedsYou).mockReset().mockRejectedValue(new Error('offline'));
  vi.mocked(listInvestigations).mockReset().mockResolvedValue({
    rows: [],
    total: 0,
    running: 0,
    truePositives: 0,
    totalAll: 0,
    active: false,
    limit: 3,
    offset: 0,
  });
});

function Here() {
  const loc = useLocation();
  return <div data-testid="url">{`${loc.pathname}${loc.search}`}</div>;
}

const mount = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Here />
      <Routes>
        <Route path="/hosts/:key" element={<HostDetail />} />
      </Routes>
    </MemoryRouter>,
  );

// ---------------------------------------------------------------------------
// S2: an address no machine holds
// ---------------------------------------------------------------------------

describe('HostDetail: an address the census never saw', () => {
  it('links the entity page, which lists what names the address', async () => {
    vi.mocked(resolveMachine).mockRejectedValue(noMachine());
    vi.mocked(getDossier).mockResolvedValue(
      dossier('192.0.2.226', {}, { found: false, first_seen: null, last_seen: null, last_built_at: null }),
    );
    mount('/hosts/192.0.2.226');
    const box = await screen.findByTestId('host-never-seen-entity');
    expect(within(box).getByRole('link').getAttribute('href')).toBe('/entity/192.0.2.226?view=entity');
  });

  it('offers no entity link on a host the census holds', async () => {
    // NEGATIVE CONTROL: the machine page is the answer for a machine.
    mount(`/hosts/agent%3Aea2d`);
    await screen.findByTestId('host-hero');
    await waitFor(() => expect(getHostActivity).toHaveBeenCalled());
    expect(screen.queryByTestId('host-never-seen-entity')).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// S3 and architecture change 4: the first screen
// ---------------------------------------------------------------------------

const huntedLead = (id: number, over: Record<string, unknown> = {}) => ({
  id,
  status: 'open',
  formed_at: ago(6 * DAY),
  updated_at: ago(5 * DAY),
  entities: [['host', PRIMARY]],
  kinds: ['alert'],
  weight_at_formation: 1.0,
  scope_count: 1,
  hunt_id: `hunt-${id}`,
  hunt_status: 'complete',
  hunt_outcome_label: 'Threat findings',
  shadow: false,
  single_signal: false,
  observations: [],
  ...over,
});

const alertObservation = (id: number, verdict: string, bornMsAgo: number) => ({
  id,
  kind: 'alert',
  spec_id: 'alert',
  source: 'alert',
  shadow: false,
  summary: `Rule ${id}: ${verdict.replace(/_/g, ' ')}`,
  weight_now: 0.5,
  lead_id: 11,
  born_at: ago(bornMsAgo),
  occurrences: 1,
  read: true,
  verdict,
});

describe('HostDetail: the first screen leads with leads and verdicts', () => {
  beforeEach(() => {
    vi.mocked(getLeads).mockResolvedValue([
      huntedLead(11) as never,
      // A closed lead is history, not open work.
      huntedLead(4, { status: 'dismissed', hunt_outcome_label: 'No threat observed' }) as never,
    ]);
    vi.mocked(getObservations).mockResolvedValue({
      entity: PRIMARY,
      days: 7,
      observations: [
        ...[1, 2, 3, 4, 5].map((i) => alertObservation(i, 'true_positive', 5 * DAY + i * 60_000)),
        alertObservation(6, 'needs_more_info', 2 * DAY),
      ] as never,
    });
  });

  it('opens on the three rows of the header: identity, behavior and work', async () => {
    mount('/hosts/agent%3Aea2d?range=7d');
    const lines = await screen.findByTestId('host-situation');
    await waitFor(() =>
      expect(within(lines).getAllByRole('listitem').map((li) => li.textContent)).toEqual([
        // A threat line opens with its red chip (review 2026-12-06, objects-f5).
        // Each line that opens an item ends in an arrow link that names it
        // (walk 2026-12-06, objects-w12).
        'Threat foundLead 11 waits on a decision. Its hunt found a threat. at any age Open the lead',
        'True positive5 investigated alerts with the verdict True positive, 5 days ago. last 7 days',
        '1 investigated alert with the verdict Needs more info, 2 days ago. last 7 days',
      ]),
    );
    // The sentence stays in the text color. The arrow link is the one link
    // of the line, and it names its target.
    expect(within(lines).getByRole('link', { name: 'Open the lead' }).getAttribute('href')).toBe('/leads/11');
    expect(within(lines).queryByRole('link', { name: /Lead 11/ })).toBeNull();
    // NEGATIVE CONTROL: a verdict line opens nothing, so it has no arrow.
    expect(within(lines).getAllByTestId('situation-open')).toHaveLength(1);
    // The identity follows, and it does not claim that nothing is known.
    const sentence = screen.getByTestId('host-sentence').textContent ?? '';
    expect(sentence).toBe('files01 has no known role or system yet.');
    expect(sentence).not.toMatch(/Nothing else is known/);
    // The header states one labeled row for each question (design refresh
    // 2026-11-22): which machine, how it behaves, what waits. The lead and the
    // verdicts are in the row "Work" of the header, so the first screen holds
    // them (dogfood 2026-10-06, hosts S3).
    // The header is a Brief (design system, 2026-12-05): Identity and
    // Behavior in the main column, Work in the aside with the amber wash.
    const hero = screen.getByTestId('host-hero');
    const rows = within(hero).getByTestId('host-rows');
    expect([...rows.children].map((row) => row.getAttribute('data-testid'))).toEqual([
      'host-row-identity',
      'host-row-behavior',
    ]);
    expect(within(rows).getByTestId('host-row-identity')).toHaveTextContent(/^Identity/);
    expect(within(rows).getByTestId('host-row-identity').contains(screen.getByTestId('host-sentence'))).toBe(true);
    const work = within(hero).getByTestId('host-row-work');
    expect(work).toHaveTextContent(/^Work/);
    expect(work.contains(lines)).toBe(true);
    expect(work).toHaveAttribute('data-waits', 'true');
  });

  it('asks the server for the open leads on this host', async () => {
    mount('/hosts/agent%3Aea2d');
    await screen.findByTestId('host-situation');
    // The server filters before its row limit. The page read the newest 50
    // leads of the estate and kept the ones on this host, so an older lead
    // on the host never reached the hero.
    expect(getLeads).toHaveBeenCalledWith('open_or_hunting', { entity: PRIMARY, limit: 200 });
    expect(getLeads).not.toHaveBeenCalledWith('all');
    // The list is not full, so it holds every open lead and the page sends
    // no count (host page speed, 2026-11-24).
    expect(getLeadCount).not.toHaveBeenCalled();
  });

  it('counts every open lead on the host, past the rows it read', async () => {
    // A full list stops at the limit of the server, and the count reads on.
    vi.mocked(getLeads).mockImplementation(async (status = 'open') =>
      status === 'open_or_hunting'
        ? (Array.from({ length: 200 }, (_, i) => huntedLead(100 + i)) as never)
        : [],
    );
    vi.mocked(getLeadCount).mockImplementation(async (status = 'open', query) => ({
      status,
      entity: query?.entity ?? null,
      total: status === 'open_or_hunting' ? 205 : 2,
    }));
    mount('/hosts/agent%3Aea2d');
    const lines = await screen.findByTestId('host-situation');
    await waitFor(() =>
      expect(within(lines).getByText('204 more open leads name this host.')).toBeTruthy(),
    );
    expect(getLeadCount).toHaveBeenCalledWith('open_or_hunting', { entity: PRIMARY });
  });

  it('states the sweep window on the event counts', async () => {
    vi.mocked(getMachine).mockResolvedValue(
      // A sweep of the last hour. An older sweep names its date.
      machine({ dossier: dossier(PRIMARY, {}, { lookback_days: 14, last_built_at: ago(HOUR) }) }),
    );
    mount('/hosts/agent%3Aea2d');
    expect((await screen.findByTestId('hero-events')).textContent).toBe('3,662 events in the last 14 days');
    const table = await screen.findByTestId('host-addresses');
    expect(within(table).getByRole('columnheader', { name: 'Network events, last 14 days' })).toBeTruthy();
  });

  it('counts the alert verdicts under the Alerts card', async () => {
    // NEGATIVE CONTROL: an older server sends the 7-day count alone. The
    // card counts 7 days and says so beside a 24h toggle.
    mount('/hosts/agent%3Aea2d');
    const card = await screen.findByTestId('kpi-alerts');
    expect(card.textContent).toMatch(/Alerts raised · Last 7d/);
    expect((await within(card).findByTestId('kpi-alert-verdicts')).textContent).toBe(
      '6 investigated alerts with the verdict True positive or Needs more info',
    );
    expect(within(card).getByTestId('kpi-alerts-fixed').textContent).toBe('This card counts the last 7 days.');
    expect(card.getAttribute('title')).toMatch(/in the last 7 days\.$/);
  });

  it('counts every number on the page over the 24h and 7d buttons (AB1)', async () => {
    // Dogfood 2026-11-17: the toggle read 24h and the cards read 30d, 7d and
    // all time. The Alerts card, the verdict lines, the observations and the
    // investigations block now read the page window.
    vi.mocked(getHostActivity).mockResolvedValue(activity({ alerts_7d: 40, alerts: 3 }));
    mount('/hosts/agent%3Aea2d');
    const card = await screen.findByTestId('kpi-alerts');
    await waitFor(() => expect(card.textContent).toMatch(/^Alerts raised · Last 24h3/));
    expect(within(card).queryByTestId('kpi-alerts-fixed')).toBeNull();
    expect(within(card).getByRole('link').getAttribute('href')).toMatch(/^\/alerts\?range=24h&/);
    await waitFor(() => expect(getObservations).toHaveBeenCalledWith(PRIMARY, 1, expect.objectContaining({ since: expect.any(String) })));
    const lines = await screen.findByTestId('host-situation');
    await waitFor(() => expect(lines.textContent).toContain('last 24 hours'));
    expect(lines.textContent).not.toContain('last 7 days');
    // The investigations block reads the events of the window.
    await waitFor(() =>
      expect(vi.mocked(listInvestigations).mock.calls.some(([q]) => typeof q?.since === 'string')).toBe(true),
    );
    expect((await screen.findByTestId('host-investigations-title')).textContent).toBe('Investigations on this host');
    // The empty window is one line: the sentence states the window, and the
    // title holds no window of its own (shell-w10).
    expect(screen.getByTestId('host-investigations-count').textContent).toContain('of the last 24 hours');
  });

  // The picture follows the header (design refresh 2026-11-22, owner rule: a
  // graph leads a page). The open work is in the row "Work" of the header,
  // above the graph, and the lists of the work follow the picture.
  it('puts the work row above the peer graph, and the lists of the work under it', async () => {
    vi.mocked(getHostActivity).mockResolvedValue(
      activity({
        peers: [{ ip: '192.0.2.77', hostname: null, direction: 'out', ports: [443], events: 9, alerted: false }],
        latest_investigation: { id: '01INV', verdict: 'false_positive', ts: ago(DAY) },
      }),
    );
    mount('/hosts/agent%3Aea2d');
    const graph = await screen.findByTestId('host-peer-graph');
    const strip = await screen.findByTestId('leads-strip');
    const observations = screen.getByText(/Observations on this host/);
    const work = screen.getByTestId('host-row-work');
    expect(work.compareDocumentPosition(graph) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(graph.compareDocumentPosition(strip) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(graph.compareDocumentPosition(observations) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // The Peers header carries no verdict chip.
    expect(screen.queryByText('latest')).toBeNull();
    expect(screen.queryByRole('link', { name: /latest/ })).toBeNull();
  });
});

describe('HostDetail: nothing known is said only when nothing is known', () => {
  it('says "Nothing else is known" with no lead, no verdict and no identity', async () => {
    // NEGATIVE CONTROL for the test above: all three are empty here.
    mount('/hosts/agent%3Aea2d');
    await waitFor(() => expect(getObservations).toHaveBeenCalled());
    await waitFor(() =>
      expect(screen.getByTestId('host-sentence').textContent).toBe(
        'files01 is on the network. soc-ai knows no other fact about this host.',
      ),
    );
    expect(screen.queryByTestId('host-situation')).toBeNull();
    expect(screen.queryByTestId('kpi-alert-verdicts')).toBeNull();
  });
});

describe('HostDetail: the profile panel reads the setting', () => {
  it('says the host has too few events when profiles run and the host has none', async () => {
    vi.mocked(getMachine).mockResolvedValue(
      machine({ events: 0, dossier: dossier(PRIMARY, {}, { profile: [], profiles_enabled: true }) }),
    );
    mount('/hosts/agent%3Aea2d');
    const empty = await screen.findByTestId('profile-empty');
    expect(empty.textContent).toMatch(/^This host has too few events for a profile\./);
    expect(empty.textContent).not.toMatch(/Turn/);
  });

  // Walk 3, objects-x11: sr-dc01 read "too few events for a profile" under a
  // brief of 1,009,505 events. The sweep had not built the profile.
  it('says the sweep has not built a profile for a host with events', async () => {
    vi.mocked(getMachine).mockResolvedValue(
      machine({ events: 1_009_505, dossier: dossier(PRIMARY, {}, { profile: [], profiles_enabled: true }) }),
    );
    mount('/hosts/agent%3Aea2d');
    const empty = await screen.findByTestId('profile-empty');
    expect(empty.textContent).toMatch(/^The profile sweep has not built a profile for this host\./);
    expect(empty.textContent).not.toMatch(/too few events/);
  });

  it('says profiles are off when they are off', async () => {
    vi.mocked(getMachine).mockResolvedValue(
      machine({ dossier: dossier(PRIMARY, {}, { profile: [], profiles_enabled: false }) }),
    );
    mount('/hosts/agent%3Aea2d');
    expect((await screen.findByTestId('profile-empty')).textContent).toMatch(/Profiles are off/);
  });
});

// ---------------------------------------------------------------------------
// S4: the agent banner and the last-seen time agree with the header
// ---------------------------------------------------------------------------

describe('HostDetail: the agent banner agrees with the header', () => {
  it('says when a late agent last reported, and never that no agent reports', async () => {
    vi.mocked(getMachine).mockResolvedValue(
      machine({
        agent: { id: 'ea2d', name: 'files01', os: 'Oracle Linux 9', last_report: ago(4 * DAY) },
        dossier: dossier(PRIMARY, {}, { reporting: false }),
      }),
    );
    mount('/hosts/agent%3Aea2d');
    // The header states the late agent in the hover of its agent fact. The
    // amber banner under the header repeated "last report 4d ago" (review
    // 2026-12-06, objects-r3).
    const fact = await screen.findByTestId('hero-agent');
    expect(fact).toHaveAttribute('data-late', 'true');
    expect(fact.getAttribute('title')).toBe(
      'The agent last reported 4 days ago. The facts from the agent are as old as that report.',
    );
    expect(screen.queryByTestId('host-agent-late')).toBeNull();
    expect(screen.queryByTestId('host-no-agent')).toBeNull();
    expect(screen.queryByText(/No agent reports from this machine/)).toBeNull();
    // The header names the same agent.
    expect(screen.getByTestId('hero-agent').textContent).toMatch(/agent files01/);
  });

  it('states no agent once, in the header chip, when no agent ever reported', async () => {
    // NEGATIVE CONTROL: no agent on the machine and no field from one. The
    // header chip states it, with the sentence in its hover. The strip held
    // the same sentence a second time (review 2026-12-05, objects-14).
    vi.mocked(getMachine).mockResolvedValue(machine({ agent: null, dossier: dossier(PRIMARY, {}, { reporting: false }) }));
    mount('/hosts/agent%3Aea2d');
    const chip = await screen.findByTestId('hero-agent');
    expect(chip.textContent).toBe('No agent');
    expect(chip.getAttribute('title')).toMatch(/^No agent reports from this machine\./);
    expect(screen.queryByTestId('host-no-agent')).toBeNull();
    expect(screen.queryByTestId('host-agent-late')).toBeNull();
  });

  it('shows no agent banner while the agent reports', async () => {
    vi.mocked(getMachine).mockResolvedValue(
      machine({
        agent: { id: 'ea2d', name: 'files01', os: null, last_report: ago(HOUR) },
        dossier: dossier(PRIMARY, {}, { reporting: true }),
      }),
    );
    mount('/hosts/agent%3Aea2d');
    await screen.findByTestId('host-hero');
    expect(screen.queryByTestId('host-agent-late')).toBeNull();
    expect(screen.queryByTestId('host-no-agent')).toBeNull();
  });
});

describe('HostDetail: one last-seen time', () => {
  it('gives the header and the primary address row the same time', async () => {
    const live = ago(2 * 60_000);
    vi.mocked(getHostActivity).mockResolvedValue(activity({ volume: [{ ts: live, events: 40 }] }));
    mount('/hosts/agent%3Aea2d');
    const row = await screen.findByTestId(`address-row-${PRIMARY}`);
    // The header states the UTC time (walk 2026-12-06, objects-w9).
    await waitFor(() => expect(screen.getByTestId('hero-last-seen')).toHaveTextContent(utcStamp(live)));
    const cells = within(row).getAllByRole('cell');
    // Address, type, first seen, last seen, events, facts.
    expect(cells[3].getAttribute('title')).toBe(timeTitle(live));
  });

  it('keeps the sweep time when the live read saw nothing newer', async () => {
    // NEGATIVE CONTROL: an empty volume leaves both on the sweep stamp.
    const m = machine();
    vi.mocked(getMachine).mockResolvedValue(m);
    mount('/hosts/agent%3Aea2d');
    const row = await screen.findByTestId(`address-row-${PRIMARY}`);
    const sweep = m.addresses[0].last_seen;
    await waitFor(() => expect(getHostActivity).toHaveBeenCalled());
    expect(within(row).getAllByRole('cell')[3].getAttribute('title')).toBe(timeTitle(sweep));
  });
});

// ---------------------------------------------------------------------------
// W items on the host page: the windows of the cards, the sweep failure
// ---------------------------------------------------------------------------

describe('HostDetail: every card names its window', () => {
  it('names the profile window on the Services card and says the buttons do not change it', async () => {
    vi.mocked(getMachine).mockResolvedValue(
      machine({
        dossier: dossier(
          PRIMARY,
          {},
          {
            profile: [
              {
                dimension: 'served_ports',
                shape: 'categorical',
                coverage: 'measured',
                support_days: 30,
                window_days: 30,
                summary: '2 ports · 22, 443',
                top: [
                  ['22', 40],
                  ['443', 9],
                ],
              },
            ],
          },
        ),
      }),
    );
    // One connection record in the window: a window with nothing in it is
    // one line and shows no window cards (system-19).
    vi.mocked(getHostActivity).mockResolvedValue(activity({ volume: [{ ts: new Date().toISOString(), events: 1 }] }));
    mount('/hosts/agent%3Aea2d');
    const card = await screen.findByTestId('kpi-services');
    // A fact of the machine: the label names its source, and the dashed card
    // sits after the window counts (AB1).
    expect(card.textContent).toMatch(/^Services · profile/);
    expect(card.getAttribute('data-fact')).toBe('true');
    expect(card.getAttribute('title')).toMatch(/up to 30 days\. This is a fact of the machine now\. The time filter does not change it\.$/);
    // The two live cards follow the buttons and say the window they show.
    // The Users panel states the users, so the strip has no Users card
    // (review 2026-12-06, shell-f8).
    expect((await screen.findByTestId('kpi-events')).textContent).toMatch(/^Connections · Last 24h/);
    expect(screen.queryByTestId('kpi-users')).toBeNull();
  });
});

describe('HostDetail: a failed build reads as a sentence', () => {
  it('turns the stored error into a sentence and keeps the string in the tooltip', async () => {
    vi.mocked(getMachine).mockResolvedValue(
      machine({ dossier: dossier(PRIMARY, {}, { build_error: `${PRIMARY}: TimeoutError:` }) }),
    );
    mount('/hosts/agent%3Aea2d');
    const error = await screen.findByTestId('host-build-error');
    expect(error.textContent).toBe(`The sweep could not read ${PRIMARY}: the grid timed out.`);
    expect(error.getAttribute('title')).toBe(`${PRIMARY}: TimeoutError:`);
    expect(error.textContent).not.toMatch(/TimeoutError/);
  });
});

describe('HostDetail: the role chip shows that it has a tooltip', () => {
  it('marks the chip and gives it the help pointer', async () => {
    vi.mocked(getMachine).mockResolvedValue(
      machine({
        role: { value: 'server', label: 'server', confidence: 0.8, state: 'inferred', guess: null, stale_hours: null },
      }),
    );
    mount('/hosts/agent%3Aea2d');
    const chip = await screen.findByTestId('hero-role');
    expect(within(chip).getByTestId('hero-role-more')).toBeTruthy();
    expect(chip.className).toContain('cursor-help');
    expect(chip.getAttribute('title')).toBeTruthy();
  });
});

// ---------------------------------------------------------------------------
// Dogfood 2026-10-19, R4-D3 and R4-I1: the investigations of the machine
// ---------------------------------------------------------------------------

describe('HostDetail: the investigations of the machine', () => {
  const runs = (total: number, truePositives: number) => ({
    rows: [
      {
        id: '01INV',
        name: 'DCSync from a workstation',
        kind: 'suricata' as const,
        verdict: 'true_positive' as const,
        conf: 0.9,
        host: PRIMARY,
        status: 'complete' as const,
        when: '20d ago',
        ts: ago(20 * DAY),
      },
    ],
    total,
    running: 0,
    truePositives,
    totalAll: 40,
    active: false,
    limit: 3,
    offset: 0,
  });

  it('reads the machine key over all time and says the true positives in the hero', async () => {
    vi.mocked(listInvestigations).mockResolvedValue(runs(7, 6));
    mount('/hosts/agent%3Aea2d');
    expect((await screen.findByTestId('host-investigations-count')).textContent).toBe(
      '7 investigations name this host. 6 reached a true positive verdict.',
    );
    expect(listInvestigations).toHaveBeenCalledWith({ entity: 'agent:ea2d', limit: 3, tpParts: true });
    const hero = await screen.findByTestId('host-hero');
    await waitFor(() =>
      expect(hero.textContent).toContain('6 investigations of this host reached a true positive verdict.'),
    );
    // The block reads the page window, and its link opens the same window.
    expect(screen.getByTestId('host-investigations-all').getAttribute('href')).toBe(
      '/investigations?entity=agent%3Aea2d&entity_label=files01&range=24h',
    );
  });

  it('adds no hero line when no investigation reached a true positive', async () => {
    // NEGATIVE CONTROL: the block keeps the count, and the hero has no line
    // of a true positive. The Work row states the count of the investigations
    // and that none reached a true positive verdict (review R5).
    vi.mocked(listInvestigations).mockResolvedValue(runs(2, 0));
    mount('/hosts/agent%3Aea2d');
    await screen.findByTestId('host-investigations-count');
    expect(screen.queryByTestId('host-situation')).toBeNull();
    expect(screen.getByTestId('host-hero').textContent).not.toMatch(/\d+ investigations? of this host reached/);
    await waitFor(() =>
      expect(screen.getByTestId('host-no-work')).toHaveTextContent(
        '2 investigations at any age name this machine. None reached a true positive verdict.',
      ),
    );
  });
});

// ---------------------------------------------------------------------------
// Dogfood 2026-10-19, R4-D12, R4-D17 and R4-I4: a declaration and the window
// ---------------------------------------------------------------------------

describe('HostDetail: a declaration on one host', () => {
  const staleRole = dossier(PRIMARY, {
    role: { reason: 'stale', inferred_value: 'server', inferred_confidence: 0.9, last_run_at: ago(17 * DAY) },
  });
  const declared = dossier(PRIMARY, {
    role: {
      value: 'domain_controller',
      source: 'operator',
      reason: null,
      overridden: true,
      inferred_value: 'server',
      last_run_at: ago(17 * DAY),
    },
  });
  const staleMachine = machine({
    dossier: staleRole,
    role: { value: null, label: null, confidence: 0.9, state: 'stale', guess: 'server', stale_hours: 17 * 24 },
  });
  const declaredMachine = machine({
    dossier: declared,
    role: {
      value: 'domain_controller',
      label: 'domain controller',
      confidence: 1,
      state: 'declared',
      guess: null,
      stale_hours: null,
    },
  });

  beforeEach(() => {
    vi.mocked(getMe).mockResolvedValue({ username: 'root', role: 'admin', status: '' });
    vi.mocked(getMachine).mockReset().mockResolvedValueOnce(staleMachine).mockResolvedValue(declaredMachine);
    vi.mocked(setDossierOverride).mockReset().mockResolvedValue(declared);
    vi.mocked(clearDossierOverride).mockReset().mockResolvedValue(staleRole);
  });

  const declare = async () => {
    mount('/hosts/agent%3Aea2d');
    const facts = await screen.findByTestId('host-facts');
    const row = within(facts).getByTestId('field-role');
    fireEvent.click(await within(row).findByRole('button', { name: 'Edit Role' }));
    fireEvent.change(within(row).getByRole('combobox'), { target: { value: 'domain_controller' } });
    fireEvent.click(within(row).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(setDossierOverride).toHaveBeenCalled());
  };

  it('re-reads the machine, so the hero badge shows the declared role', async () => {
    await declare();
    await waitFor(() => expect(getMachine).toHaveBeenCalledTimes(2));
    // The badge shows the old role until the second read renders.
    await waitFor(() => expect(screen.getByTestId('hero-role').textContent).toContain('domain controller'));
  });

  it('offers Undo, and Undo removes a new declaration', async () => {
    await declare();
    const note = await screen.findByTestId('declaration-undo');
    // One receipt line: who, what and the UTC time, and an undo that names
    // its write (review 2026-12-06, objects-r7).
    expect(note.textContent).toMatch(/(declared the role|Role declared): domain controller\./);
    fireEvent.click(within(note).getByRole('button', { name: 'Undo: remove the declared role' }));
    await waitFor(() => expect(clearDossierOverride).toHaveBeenCalledWith(PRIMARY, 'role'));
  });

  // Lead item L-O1: the receipt sat in a bordered box with a close button.
  it('states the receipt in the plain shape, with no frame and no close button', async () => {
    await declare();
    const note = await screen.findByTestId('declaration-undo');
    expect(note.className).not.toMatch(/border|rounded-panel|bg-surface/);
    expect(within(note).queryByRole('button', { name: 'Close the Undo note' })).toBeNull();
    // NEGATIVE CONTROL: the receipt runs no write until the press.
    expect(clearDossierOverride).not.toHaveBeenCalled();
  });
});

describe('HostDetail: the activity window lives in the URL', () => {
  it('opens on the window the URL names', async () => {
    mount('/hosts/agent%3Aea2d?range=7d');
    await waitFor(() => expect(getHostActivity).toHaveBeenCalledWith(PRIMARY, '7d', expect.objectContaining({ since: expect.any(String) })));
  });

  it('writes the chosen window to the URL', async () => {
    mount('/hosts/agent%3Aea2d');
    await waitFor(() => expect(getHostActivity).toHaveBeenCalledWith(PRIMARY, '24h', expect.objectContaining({ since: expect.any(String) })));
    fireEvent.click(await screen.findByRole('button', { name: '7d' }));
    await waitFor(() => expect(screen.getByTestId('url').textContent).toContain('range=7d'));
    await waitFor(() => expect(getHostActivity).toHaveBeenCalledWith(PRIMARY, '7d', expect.objectContaining({ since: expect.any(String) })));
  });

  it('opens on 24h for a window it does not know', async () => {
    // NEGATIVE CONTROL: an odd value is no window.
    mount('/hosts/agent%3Aea2d?range=90d');
    await waitFor(() => expect(getHostActivity).toHaveBeenCalledWith(PRIMARY, '24h', expect.objectContaining({ since: expect.any(String) })));
  });
});

// Decision 45 of the bulk plan (lane D2): the host page takes the time filter
// of the console in place of the 24h and 7d toggle. A preset of 30 days and a
// custom window read the grid, the observations and the investigations of
// the window, and a custom window stays in the URL.
describe('HostDetail: the time filter of the page', () => {
  const DAY = 86_400_000;
  const lastCall = <T,>(calls: T[][]): T[] => calls[calls.length - 1] ?? [];

  it('offers 24h, 7d, 30d and a custom window, with 24h pressed by default', async () => {
    mount('/hosts/agent%3Aea2d');
    const segments = await screen.findByTestId('time-segments');
    expect(within(segments).getAllByRole('button').map((b) => b.textContent?.trim())).toEqual(['24h', '7d', '30d', 'Custom']);
    expect(within(segments).getByRole('button', { name: '24h' }).getAttribute('aria-pressed')).toBe('true');
  });

  it('reads 30 days on every windowed read', async () => {
    mount('/hosts/agent%3Aea2d?range=30d');
    await waitFor(() => expect(getHostActivity).toHaveBeenCalled());
    const [, , opts] = lastCall(vi.mocked(getHostActivity).mock.calls) as [string, string, { since: string }];
    expect((Date.now() - new Date(opts.since).getTime()) / DAY).toBeGreaterThan(29.9);
    await waitFor(() => expect(getObservations).toHaveBeenCalledWith(PRIMARY, 30, expect.objectContaining({ since: expect.any(String) })));
    await waitFor(() =>
      expect(
        vi.mocked(listInvestigations).mock.calls.some(
          ([q]) => typeof q?.since === 'string' && (Date.now() - new Date(q.since).getTime()) / DAY > 29.9,
        ),
      ).toBe(true),
    );
  });

  it('sends both bounds of a custom window from the URL', async () => {
    const from = '2026-11-01T00:00:00.000Z';
    const to = '2026-11-03T00:00:00.000Z';
    mount(`/hosts/agent%3Aea2d?range=custom&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
    await waitFor(() =>
      expect(getHostActivity).toHaveBeenCalledWith(PRIMARY, '24h', { since: from, until: to }),
    );
    await waitFor(() => expect(getObservations).toHaveBeenCalledWith(PRIMARY, 2, { since: from, until: to }));
    await waitFor(() =>
      expect(vi.mocked(listInvestigations).mock.calls.some(([q]) => q?.since === from && q?.until === to)).toBe(true),
    );
    // The URL keeps the window.
    expect(screen.getByTestId('url').textContent).toContain('range=custom');
  });
});

// C13 (usability study 2026-11-22): the host page had no line on usual
// behavior. The row "Behavior" states the departures of the page window, and
// the volume chart marks each one.
describe('HostDetail: the behavior row', () => {
  const departure = (id: number, bornMsAgo: number, summary: string) => ({
    id,
    kind: 'off_hours',
    spec_id: 'profile-activity-outside-measured-hours',
    source: 'profile',
    shadow: false,
    summary,
    weight_now: 0.2,
    lead_id: id === 1 ? 11 : null,
    born_at: ago(bornMsAgo),
    occurrences: 1,
    read: false,
  });

  it('states each departure of the window and marks it on the volume chart', async () => {
    vi.mocked(getObservations).mockResolvedValue({
      entity: PRIMARY,
      days: 1,
      observations: [
        departure(1, 2 * HOUR, 'files01 was active in an hour it has not used in 30 days.'),
        departure(2, 5 * HOUR, 'files01 made 0 connections in an hour. Its baseline is 40.'),
        // A shadow observation is a trial of the analytic and no departure.
        { ...departure(3, 3 * HOUR, 'shadow trial'), shadow: true },
      ] as never,
    });
    vi.mocked(getHostActivity).mockResolvedValue(
      activity({
        volume: Array.from({ length: 24 }, (_, i) => ({ ts: ago((24 - i) * HOUR), events: 10 + i })),
      }),
    );
    mount('/hosts/agent%3Aea2d');
    const behavior = await screen.findByTestId('host-behavior');
    await waitFor(() => expect(behavior).toHaveAttribute('data-state', 'departed'));
    expect(behavior).toHaveTextContent('2 departures from the baseline in the last 24 hours.');
    const rows = screen.getAllByTestId('host-departure');
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent('files01 was active in an hour it has not used in 30 days.');
    expect(within(rows[0]).getByRole('link', { name: 'Lead 11' })).toHaveAttribute('href', '/leads/11');
    expect(within(screen.getByTestId('host-row-behavior')).queryByText('shadow trial')).toBeNull();
    // One mark for each departure on the volume chart, and a key for the mark.
    await waitFor(() => expect(screen.getAllByTestId('volume-departure')).toHaveLength(2));
    expect(screen.getByTestId('volume-departure-key')).toHaveTextContent('2 departures from the baseline');
  });

  it('lists three departures and offers the panel that holds each one', async () => {
    vi.mocked(getObservations).mockResolvedValue({
      entity: PRIMARY,
      days: 1,
      observations: [1, 2, 3, 4, 5].map((i) => departure(i, i * HOUR, `Departure ${i} of files01.`)) as never,
    });
    mount('/hosts/agent%3Aea2d');
    const behavior = await screen.findByTestId('host-behavior');
    await waitFor(() => expect(behavior).toHaveTextContent('5 departures from the baseline in the last 24 hours.'));
    expect(screen.getAllByTestId('host-departure')).toHaveLength(3);
    expect(screen.getByTestId('host-departures-all')).toHaveTextContent('Show each of the 5 departures');
    // The control has a target on the page: the observations panel.
    expect(document.getElementById('host-observations')).not.toBeNull();
  });

  // NEGATIVE CONTROL. With no departure the chart has no mark and no key, and
  // a machine with no measured profile does not read "as usual".
  it('draws no mark with no departure, and claims no usual behavior with no baseline', async () => {
    vi.mocked(getHostActivity).mockResolvedValue(
      activity({ volume: Array.from({ length: 24 }, (_, i) => ({ ts: ago((24 - i) * HOUR), events: 10 })) }),
    );
    mount('/hosts/agent%3Aea2d');
    const behavior = await screen.findByTestId('host-behavior');
    await waitFor(() => expect(behavior.getAttribute('data-state')).not.toBe('loading'));
    expect(behavior.textContent).not.toMatch(/departure from the baseline in/);
    await screen.findByTestId('host-volume');
    expect(screen.queryByTestId('volume-departure')).toBeNull();
    expect(screen.queryByTestId('volume-departure-key')).toBeNull();
  });

  // Walk O3: dc01 has a measured profile, sent no event in 51 days, and
  // read "The machine behaves as usual." The window held no event to measure.
  const measured = () =>
    vi.mocked(getMachine).mockResolvedValue(
      machine({
        dossier: dossier(
          PRIMARY,
          {},
          {
            profile: [
              {
                dimension: 'active_hours',
                shape: 'categorical',
                coverage: 'measured',
                support_days: 30,
                window_days: 30,
                summary: 'active 08:00 to 18:00',
                top: [],
              },
            ],
          },
        ),
      }),
    );

  it('states that a machine with no event in the window sent none, and claims no usual behavior', async () => {
    measured();
    vi.mocked(getHostActivity).mockResolvedValue(
      activity({
        volume: Array.from({ length: 25 }, (_, i) => ({ ts: ago((24 - i) * HOUR), events: 0 })),
        alerts: 0,
        newest_event: null,
      }),
    );
    mount('/hosts/agent%3Aea2d');
    const behavior = await screen.findByTestId('host-behavior');
    await waitFor(() => expect(behavior).toHaveAttribute('data-state', 'silent'));
    expect(behavior).toHaveTextContent(
      'The machine sent no event to the grid in the last 24 hours. soc-ai cannot compare this window with the baseline.',
    );
    expect(behavior.textContent).not.toMatch(/usual/);
  });

  // NEGATIVE CONTROL: the same machine with events in the window behaves as
  // usual, and the row makes no claim before the read of the events answers.
  it('keeps "as usual" for a machine with events, after the read of the events', async () => {
    measured();
    let answer: (a: HostActivity) => void = () => {};
    vi.mocked(getHostActivity).mockImplementation(() => new Promise((resolve) => (answer = resolve)));
    mount('/hosts/agent%3Aea2d');
    const behavior = await screen.findByTestId('host-behavior');
    await waitFor(() => expect(behavior).toHaveTextContent('soc-ai reads the events of this machine.'));
    expect(behavior).toHaveAttribute('data-state', 'loading');
    answer(activity({ volume: [{ ts: ago(2 * HOUR), events: 12 }], alerts: 0, newest_event: ago(2 * HOUR) }));
    await waitFor(() => expect(behavior).toHaveAttribute('data-state', 'usual'));
    expect(behavior).toHaveTextContent('The machine behaves as usual.');
  });

  // WK-07, decision D-25: "The machine behaves as usual." stood above a true
  // positive of today, an open lead and a campaign that waits.
  describe('with work on the machine', () => {
    const events = () =>
      vi.mocked(getHostActivity).mockResolvedValue(
        activity({ volume: [{ ts: ago(2 * HOUR), events: 12 }], alerts: 0, newest_event: ago(2 * HOUR) }),
      );
    const MEASURED_ONLY = 'soc-ai measured no departure from the baseline in the last 24 hours.';

    async function measuredOnly() {
      mount('/hosts/agent%3Aea2d');
      const behavior = await screen.findByTestId('host-behavior');
      await waitFor(() => expect(behavior).toHaveAttribute('data-state', 'usual'));
      await screen.findByTestId('host-situation');
      await waitFor(() => expect(behavior.textContent).toBe(MEASURED_ONLY));
    }

    it('states only the measured sentence beside an open lead', async () => {
      measured();
      events();
      vi.mocked(getLeads).mockResolvedValue([huntedLead(11) as never]);
      await measuredOnly();
    });

    it('states only the measured sentence beside a true positive', async () => {
      measured();
      events();
      vi.mocked(getObservations).mockResolvedValue({
        entity: PRIMARY,
        days: 1,
        observations: [alertObservation(1, 'true_positive', HOUR)] as never,
      });
      await measuredOnly();
    });
  });

  // HHC-43: the mark and the time in the header stood at the time of the sweep.
  it('puts the time of a departure at the start of its events', async () => {
    measured();
    const start = ago(8 * HOUR);
    vi.mocked(getObservations).mockResolvedValue({
      entity: PRIMARY,
      days: 1,
      observations: [
        { ...departure(1, 60_000, 'The rate departed.'), event_start: start, event_end: ago(5 * HOUR) },
      ] as never,
    });
    vi.mocked(getHostActivity).mockResolvedValue(
      activity({
        peers: [{ ip: '192.0.2.77', hostname: 'db01', direction: 'out', ports: [443], events: 3, alerted: false }],
        volume: Array.from({ length: 25 }, (_, i) => ({ ts: ago((24 - i) * HOUR), events: 10 })),
      }),
    );
    mount('/hosts/agent%3Aea2d');
    const row = await screen.findByTestId('host-departure');
    expect(row.querySelector('time')?.getAttribute('datetime')).toBe(start);
    const mark = await screen.findByTestId('volume-departure');
    expect(Number(mark.getAttribute('x1'))).toBeLessThan(200);
    // The center of the peer graph has the name of the machine.
    expect(screen.getByLabelText('Peers of files01')).toBeInTheDocument();
  });

  // Review 2 of HHC-43: the sweep found the departure in the window, and its
  // events ended before the window. The header counted two and the chart one.
  it('gives the header and the key of the chart one count of the departures', async () => {
    measured();
    vi.mocked(getObservations).mockResolvedValue({
      entity: PRIMARY,
      days: 1,
      observations: [
        { ...departure(1, 20 * HOUR, 'The rate departed.'), event_start: ago(30 * HOUR), event_end: ago(27 * HOUR) },
        departure(2, 2 * HOUR, 'files01 used a new port.'),
      ] as never,
    });
    vi.mocked(getHostActivity).mockResolvedValue(
      activity({ volume: Array.from({ length: 25 }, (_, i) => ({ ts: ago((24 - i) * HOUR), events: 10 })) }),
    );
    mount('/hosts/agent%3Aea2d');
    const behavior = await screen.findByTestId('host-behavior');
    await waitFor(() => expect(behavior).toHaveTextContent('2 departures from the baseline in the last 24 hours.'));
    expect((await screen.findByTestId('volume-departure-key')).textContent).toBe(
      '1 departure from the baseline. 1 more ended before the start of this chart.',
    );
    expect(screen.getAllByTestId('volume-departure')).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------
// Walk 2026-12-06, objects-w13: a quiet machine showed three bordered strips
// that each said "nothing" under a Work part that said it too.
// ---------------------------------------------------------------------------

describe('HostDetail: a quiet window with no investigation and no observation', () => {
  it('states the window in one line and shows no empty strip', async () => {
    mount('/hosts/agent%3Aea2d');
    const quiet = await screen.findByTestId('host-quiet-window');
    await waitFor(() => expect(quiet).toHaveAttribute('data-nothing-else', 'true'));
    expect(screen.getByTestId('host-quiet-sentence')).toHaveTextContent(
      'No connection, no logon, no alert, no investigation and no observation for this host in the last 24 hours.',
    );
    expect(screen.queryByTestId('host-investigations-title')).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Observations on this host' })).toBeNull();
  });

  it('keeps the strips when the window holds an investigation', async () => {
    // NEGATIVE CONTROL: one investigation in the window keeps both strips.
    vi.mocked(listInvestigations).mockResolvedValue({
      rows: [],
      total: 1,
      running: 0,
      truePositives: 0,
      totalAll: 1,
      active: false,
      limit: 3,
      offset: 0,
    });
    mount('/hosts/agent%3Aea2d');
    expect(await screen.findByTestId('host-investigations-title')).toBeInTheDocument();
    expect(await screen.findByTestId('host-quiet-window')).not.toHaveAttribute('data-nothing-else');
    expect(await screen.findByRole('heading', { name: 'Observations on this host' })).toBeInTheDocument();
  });
});
