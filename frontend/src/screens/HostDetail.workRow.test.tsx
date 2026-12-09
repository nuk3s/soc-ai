// The rows Work and Behavior of the host header state only what the reads
// answered (review of the design refresh, R5 and R40).
//
// The Work row read "No lead, no verdict and no investigation of this machine
// is on record." each time it had no line that waits. That held for a machine
// with four false-positive investigations, while the block lower on the page
// listed the four. It also held while the reads were in work and after they
// failed. The Behavior row read "soc-ai reads the observations" after the read
// of the observations failed.
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Dossier, DossierField, DossierFieldName, HostActivity, MachineDetail } from '../lib/types';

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
  getObservations: vi.fn(),
  getLeads: vi.fn(),
  getLeadCount: vi.fn(),
  getLeadCounts: vi.fn(),
  getNeedsYou: vi.fn(),
  listInvestigations: vi.fn(),
}));

import {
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
  listInvestigations,
  resolveMachine,
} from '../lib/api';
import { leadCountsOf } from '../test/leadCounts';
import { HostDetail } from './HostDetail';

const PRIMARY = '192.0.2.10';
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const ago = (ms: number) => new Date(Date.now() - ms).toISOString();

const FIELD_NAMES: DossierFieldName[] = ['hostname', 'role', 'os_family'];

function field(name: DossierFieldName): DossierField {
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
  };
}

const dossier = (ip: string): Dossier => ({
  ip,
  found: true,
  fields: FIELD_NAMES.map(field),
  first_seen: ago(30 * DAY),
  last_seen: ago(DAY),
  last_built_at: ago(DAY),
  last_observed_at: ago(DAY),
  event_count: 3662,
  identity_rebound_at: null,
  build_error: null,
  override_count: 0,
  conflict_count: 0,
  reporting: false,
});

const machine = (): MachineDetail => ({
  key: 'agent:ea2d',
  href: '/hosts/agent%3Aea2d',
  name: 'files01',
  name_source: 'agent',
  names: [{ value: 'files01', source: 'agent' }],
  primary_ip: PRIMARY,
  address_count: 1,
  addresses: [
    { ip: PRIMARY, kind: 'agent', primary: true, first_seen: ago(30 * DAY), last_seen: ago(DAY), events: 3662 },
  ],
  container_count: 0,
  containers: [],
  agent: null,
  role: { value: null, label: null, confidence: null, state: 'unknown', guess: null, stale_hours: null },
  events: 3662,
  first_seen: ago(30 * DAY),
  last_seen: ago(DAY),
  flags: { declared: false, conflict: false, broken: false, new: false, rebound: false },
  macs: [],
  merged_from: [],
  dossier: dossier(PRIMARY),
});

const activity = (): HostActivity => ({
  peers: [],
  volume: [],
  users: null,
  alerts_7d: 0,
  latest_investigation: null,
  peers_truncated: false,
  users_truncated: false,
});

const investigations = (total: number, truePositives: number) => ({
  rows: [],
  total,
  running: 0,
  truePositives,
  totalAll: total,
  active: false,
  limit: 3,
  offset: 0,
});

const alertVerdict = (id: number, verdict: string) => ({
  id,
  kind: 'alert',
  spec_id: 'alert',
  source: 'alert',
  shadow: false,
  summary: `Rule ${id}`,
  weight_now: 0.5,
  lead_id: null,
  born_at: ago(2 * HOUR),
  occurrences: 1,
  read: true,
  verdict,
});

const never = () => new Promise<never>(() => {});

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
  vi.mocked(getObservations).mockReset().mockResolvedValue({ entity: PRIMARY, days: 1, observations: [] });
  vi.mocked(getLeads).mockReset().mockResolvedValue([]);
  vi.mocked(getLeadCount)
    .mockReset()
    .mockImplementation(async (status = 'open', query) => ({ status, entity: query?.entity ?? null, total: 0 }));
  vi.mocked(getLeadCounts)
    .mockReset()
    .mockImplementation(async (query) => leadCountsOf(() => 0, query));
  vi.mocked(getNeedsYou).mockReset().mockRejectedValue(new Error('offline'));
  vi.mocked(listInvestigations).mockReset().mockResolvedValue(investigations(0, 0));
});

const mount = (path = '/hosts/agent%3Aea2d') =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/hosts/:key" element={<HostDetail />} />
      </Routes>
    </MemoryRouter>,
  );

const work = async (path?: string) => {
  mount(path);
  await screen.findByTestId('host-hero');
  return screen.getByTestId('host-row-work');
};

// Walk 3, shell-x10: the gap between the blocks of an object page is one
// value, 24 px, as on the campaign page.
describe('HostDetail: the blocks of the page', () => {
  it('stand in one column with one gap of 24 px', async () => {
    await work();
    const blocks = screen.getByTestId('host-blocks');
    expect(blocks.className.split(' ')).toEqual(expect.arrayContaining(['flex', 'flex-col', 'gap-6']));
    // The gap replaces the outer margin of each block.
    expect(blocks.className).toContain('[&>*]:!m-0');
  });
});

describe('HostDetail: the Work row states what the reads answered', () => {
  it('counts the investigations and the verdicts that do not wait', async () => {
    // Four false-positive investigations, two dismissed leads and two
    // false-positive alert verdicts in the window. Nothing of it waits.
    vi.mocked(listInvestigations).mockResolvedValue(investigations(4, 0));
    vi.mocked(getObservations).mockResolvedValue({
      entity: PRIMARY,
      days: 1,
      observations: [alertVerdict(1, 'false_positive'), alertVerdict(2, 'false_positive')] as never,
    });
    const row = await work();
    await waitFor(() =>
      expect(screen.getByTestId('host-no-work')).toHaveTextContent(
        'This machine has no open lead. 4 investigations of all time name this machine. None reached a true-positive verdict. ' +
          'The last 24 hours hold 2 alert verdicts on this machine. None is a true positive, and none needs more information.',
      ),
    );
    expect(row.textContent).not.toMatch(/no investigation|no verdict|on record/);
  });

  // Review V5: the count covers all time, and the 24h page window lists none
  // of the 4 investigations in the block below. The sentence named no scope.
  // It uses the scope words of the investigation lines of the hero.
  it('states the scope of the investigation count under the 24h window', async () => {
    vi.mocked(listInvestigations).mockResolvedValue(investigations(1, 0));
    await work();
    await waitFor(() =>
      expect(screen.getByTestId('host-no-work')).toHaveTextContent(
        '1 investigation of all time names this machine. None reached a true-positive verdict. The last 24 hours hold',
      ),
    );
  });

  it('states that true positives exist when none of them waits', async () => {
    vi.mocked(listInvestigations).mockResolvedValue({
      ...investigations(5, 3),
      truePositiveParts: {
        total: 3,
        waiting: 0,
        decided: 0,
        authorized: 1,
        superseded: 2,
        other: 0,
        campaigns: [],
      },
    });
    await work();
    await waitFor(() =>
      expect(screen.getByTestId('host-no-work')).toHaveTextContent(
        '5 investigations of all time name this machine. 3 reached a true-positive verdict, and none of them waits.',
      ),
    );
  });

  it('states no count while the reads are in work', async () => {
    vi.mocked(getLeads).mockImplementation(never);
    vi.mocked(getObservations).mockImplementation(never);
    vi.mocked(listInvestigations).mockImplementation(never);
    const row = await work();
    const line = screen.getByTestId('host-no-work');
    expect(line).toHaveAttribute('data-state', 'loading');
    expect(line).toHaveTextContent(
      'soc-ai reads the open leads, the investigations and the alert verdicts of this machine.',
    );
    expect(row.textContent).not.toMatch(/\bno\b|\bNo\b/);
  });

  it('names the reads that failed and claims no zero for them', async () => {
    vi.mocked(getLeads).mockRejectedValue(new Error('offline'));
    vi.mocked(listInvestigations).mockRejectedValue(new Error('offline'));
    const row = await work();
    await waitFor(() => expect(screen.getByTestId('host-no-work')).toHaveAttribute('data-state', 'failed'));
    expect(screen.getByTestId('host-no-work')).toHaveTextContent(
      'soc-ai could not read the open leads and the investigations of this machine. ' +
        'The last 24 hours hold no alert verdict on this machine.',
    );
    expect(row.textContent).not.toMatch(/no open lead|no investigation/);
  });

  // NEGATIVE CONTROL: every read answered with no row, so the row may state
  // the three zeros, each with the scope of its read.
  it('states the three zeros when every read answered with none', async () => {
    await work('/hosts/agent%3Aea2d?range=7d');
    await waitFor(() =>
      expect(screen.getByTestId('host-no-work')).toHaveTextContent(
        'This machine has no open lead and no investigation. The last 7 days hold no alert verdict on this machine.',
      ),
    );
    expect(screen.getByTestId('host-no-work')).toHaveAttribute('data-state', 'read');
  });

  // NEGATIVE CONTROL: a line that waits keeps the row of lines.
  it('keeps the lines of the work that waits', async () => {
    vi.mocked(listInvestigations).mockResolvedValue(investigations(2, 2));
    await work();
    await waitFor(() =>
      expect(screen.getByTestId('host-situation')).toHaveTextContent(
        '2 investigations of this host reached a true-positive verdict.',
      ),
    );
    expect(screen.queryByTestId('host-no-work')).toBeNull();
  });

  // Walk 3, objects-x1: a failed lead read gave no lead line, so a row with
  // other lines read as if no lead waited.
  it('states that the leads are not known when the lead read failed', async () => {
    vi.mocked(getLeads).mockRejectedValue(new Error('offline'));
    vi.mocked(listInvestigations).mockResolvedValue(investigations(2, 2));
    await work();
    await waitFor(() =>
      expect(screen.getByTestId('host-situation')).toHaveTextContent(
        'The leads of this host are not known. The read failed.',
      ),
    );
    expect(screen.getByTestId('host-situation')).toHaveTextContent(
      '2 investigations of this host reached a true-positive verdict.',
    );
  });

  // NEGATIVE CONTROL: a lead read that answered gives no such line.
  it('states no failed lead read when the lead read answered', async () => {
    vi.mocked(listInvestigations).mockResolvedValue(investigations(2, 2));
    await work();
    await waitFor(() =>
      expect(screen.getByTestId('host-situation')).toHaveTextContent(
        '2 investigations of this host reached a true-positive verdict.',
      ),
    );
    expect(screen.getByTestId('host-situation').textContent).not.toMatch(/not known/);
  });
});

// Walk O17: the page of 10.20.30.42 read "Lead 9 waits on a decision. Its
// hunt found a threat." in the Work row and nothing more. The 2 true-positive
// investigations of all time that name the machine were missing, though no
// true positive waits. The row with no line states them.
describe('HostDetail: the Work row with a lead line', () => {
  const decidedLead = {
    id: 9,
    status: 'open',
    formed_at: ago(3 * HOUR),
    updated_at: ago(HOUR),
    entities: [['host', PRIMARY]],
    kinds: ['alert'],
    weight_at_formation: 1,
    scope_count: 1,
    hunt_id: 'h9',
    hunt_status: 'complete',
    hunt_outcome: 'threat_found',
    hunt_outcome_label: 'Threat found',
    shadow: false,
    single_signal: false,
    observations: [],
  };
  const parts = (waiting: number) => ({
    total: 2,
    waiting,
    decided: 0,
    authorized: 2 - waiting,
    superseded: 0,
    other: 0,
    campaigns: [],
  });

  it('states the investigations of all time beside the lead line when no true positive waits', async () => {
    vi.mocked(getLeads).mockResolvedValue([decidedLead] as never);
    vi.mocked(listInvestigations).mockResolvedValue({ ...investigations(2, 2), truePositiveParts: parts(0) });
    await work();
    const lines = await screen.findByTestId('host-situation');
    await waitFor(() =>
      expect(lines).toHaveTextContent(
        '2 investigations name this machine. 2 reached a true-positive verdict, and none of them waits.',
      ),
    );
    const items = lines.querySelectorAll('li');
    expect(items[0]).toHaveTextContent('Lead 9 waits on a decision. Its hunt found a threat.');
    expect(items[items.length - 1]).toHaveTextContent('all time');
  });

  // NEGATIVE CONTROL: a true positive that waits keeps its alarm line, and
  // the row states no "none of them waits".
  it('keeps the alarm line of a true positive that waits', async () => {
    vi.mocked(getLeads).mockResolvedValue([decidedLead] as never);
    vi.mocked(listInvestigations).mockResolvedValue({ ...investigations(2, 2), truePositiveParts: parts(1) });
    await work();
    const lines = await screen.findByTestId('host-situation');
    await waitFor(() => expect(lines).toHaveTextContent('1 true positive investigation of this host waits.'));
    expect(lines.textContent).not.toMatch(/none of them waits|name this machine/);
  });
});

describe('HostDetail: the Behavior row after a failed read', () => {
  // Review R40: a failed read of the observations left the row on "soc-ai
  // reads the observations of this machine." with no end. No read was in work.
  it('states that the read failed and claims no read in work', async () => {
    vi.mocked(getObservations).mockRejectedValue(new Error('offline'));
    await work();
    const behavior = screen.getByTestId('host-behavior');
    await waitFor(() => expect(behavior).toHaveAttribute('data-state', 'failed'));
    expect(behavior).toHaveTextContent('soc-ai could not read the observations of this machine.');
    expect(behavior.textContent).not.toMatch(/reads the observations|usual|departure/);
  });

  // NEGATIVE CONTROL: a read in work still states that it reads.
  it('states the read in work while it is in work', async () => {
    vi.mocked(getObservations).mockImplementation(never);
    await work();
    const behavior = screen.getByTestId('host-behavior');
    expect(behavior).toHaveAttribute('data-state', 'loading');
    expect(behavior).toHaveTextContent('soc-ai reads the observations of this machine.');
  });
});
