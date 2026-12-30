// The Work box of a host states one true positive one time (HHC2-06), and the
// page reads what waits again after a press in the chat (HHC2-03).
import { act, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getDossier: vi.fn(),
  getMachine: vi.fn(),
  resolveMachine: vi.fn(),
  getHostActivity: vi.fn(() => new Promise(() => {})),
  getDossierRefreshStatus: vi.fn(() => new Promise(() => {})),
  getDossierSummary: vi.fn().mockResolvedValue({}),
  getMe: vi.fn().mockResolvedValue({ username: 'ana', role: 'analyst', status: '' }),
  getHostChat: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getObservations: vi.fn(),
  getLeads: vi.fn().mockResolvedValue([]),
  getLeadCount: vi.fn().mockResolvedValue({ status: 'open', entity: null, total: 0 }),
  getLeadCounts: vi.fn(() => new Promise(() => {})),
  getNeedsYou: vi.fn(() => new Promise(() => {})),
  listInvestigations: vi.fn(),
  getThreats: vi.fn(),
}));

import {
  emitNeedsYouChanged,
  getDossier,
  getLeads,
  getMachine,
  getObservations,
  getThreats,
  listInvestigations,
} from '../lib/api';
import { emitChatActionDone } from '../lib/chatActions';
import type { MachineDetail, TruePositiveParts } from '../lib/types';
import { HostDetail } from './HostDetail';

const IP = '192.0.2.10';
const at = new Date(Date.now() - 3_600_000).toISOString();
const dossier = {
  ip: IP,
  found: true,
  fields: [],
  first_seen: at,
  last_seen: at,
  last_built_at: at,
  last_observed_at: at,
  event_count: 10,
  identity_rebound_at: null,
  build_error: null,
  override_count: 0,
  conflict_count: 0,
  reporting: false,
};
const machine = {
  key: 'agent:ea2d',
  href: '/hosts/agent%3Aea2d',
  name: 'files01',
  name_source: 'agent',
  names: [],
  primary_ip: IP,
  address_count: 1,
  addresses: [{ ip: IP, kind: 'agent', primary: true, first_seen: at, last_seen: at, events: 10 }],
  container_count: 0,
  containers: [],
  agent: null,
  role: { value: null, label: null, confidence: null, state: 'unknown', guess: null, stale_hours: null },
  events: 10,
  first_seen: at,
  last_seen: at,
  flags: { declared: false, conflict: false, broken: false, new: false, rebound: false },
  macs: [],
  merged_from: [],
  dossier,
} as unknown as MachineDetail;

const PARTS: TruePositiveParts = {
  total: 1,
  waiting: 1,
  decided: 0,
  authorized: 0,
  superseded: 0,
  other: 0,
  campaigns: [],
  waitingInCampaign: 1,
  waitingCampaigns: [{ id: 3, title: 'Campaign 3', investigations: 1 }],
};

const serve = (alerts: number) => {
  vi.mocked(getObservations).mockResolvedValue({
    entity: IP,
    days: 1,
    observations: Array.from({ length: alerts }, (_, i) => ({
      id: i + 1,
      kind: 'alert',
      spec_id: 'alert',
      source: 'alert',
      shadow: false,
      summary: `Rule ${i}`,
      weight_now: 0.5,
      lead_id: null,
      born_at: at,
      occurrences: 1,
      read: true,
      verdict: 'true_positive',
    })),
  } as never);
};
const investigations = {
  rows: [],
  total: 3,
  running: 0,
  truePositives: 1,
  truePositiveParts: PARTS,
  totalAll: 3,
  active: false,
  limit: 3,
  offset: 0,
} as never;

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getDossier).mockResolvedValue(dossier as never);
  vi.mocked(getMachine).mockReset().mockResolvedValue(machine);
  vi.mocked(listInvestigations).mockReset().mockResolvedValue(investigations);
  vi.mocked(getLeads).mockReset().mockResolvedValue([]);
  vi.mocked(getObservations).mockReset();
  vi.mocked(getThreats).mockReset().mockReturnValue(new Promise(() => {}));
});

const mount = () =>
  render(
    <MemoryRouter initialEntries={['/hosts/agent%3Aea2d']}>
      <Routes>
        <Route path="/hosts/:key" element={<HostDetail />} />
      </Routes>
    </MemoryRouter>,
  );
const texts = () => screen.queryAllByTestId('situation-text').map((e) => e.textContent ?? '');

it('states one true positive in one line, with the link to its campaign', async () => {
  serve(1);
  mount();
  await waitFor(() => expect(texts().some((t) => t.includes('is in campaign 3.'))).toBe(true));
  await waitFor(() => expect(getObservations).toHaveBeenCalled());
  await waitFor(() => expect(texts()).toHaveLength(1));
  expect(screen.getAllByTestId('situation-threat')).toHaveLength(1);
  expect(screen.getByTestId('situation-open')).toHaveAttribute('href', '/campaigns/3');
});

it('NEGATIVE CONTROL: 5 alerts and 1 investigation keep both lines', async () => {
  serve(5);
  mount();
  await waitFor(() => expect(texts()).toHaveLength(2));
  expect(texts()[0]).toMatch(/^5 investigated alerts with the verdict True positive\. +last 24 hours$/);
});

it('NEGATIVE CONTROL: the alert line shows while the investigations load', async () => {
  serve(1);
  vi.mocked(listInvestigations).mockReturnValue(new Promise(() => {}));
  mount();
  await waitFor(() => expect(texts()).toHaveLength(1));
  expect(texts()[0]).toMatch(/^1 investigated alert with the verdict True positive\./);
});

describe('the host page after a write', () => {
  const NONE_WAITS = {
    ...(investigations as object),
    truePositives: 0,
    truePositiveParts: { ...PARTS, total: 0, waiting: 0, waitingInCampaign: 0, waitingCampaigns: [] },
  } as never;
  const LEAD = {
    id: 7,
    status: 'open',
    formed_at: at,
    updated_at: at,
    entities: [['host', IP]],
    kinds: ['alert'],
    weight_at_formation: 1,
    scope_count: 1,
    hunt_id: null,
    shadow: false,
    single_signal: false,
    observations: [],
  } as never;
  const openLeadReads = () =>
    vi.mocked(getLeads).mock.calls.filter(([status]) => status === 'open_or_hunting').length;
  const settled = async () => {
    await waitFor(() => expect(texts().some((t) => t.includes('is in campaign 3.'))).toBe(true));
    // The Work box reads all time, and the block reads the window.
    await waitFor(() => expect(listInvestigations).toHaveBeenCalledTimes(4));
    await waitFor(() => expect(getObservations).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(getThreats).toHaveBeenCalledTimes(1));
  };

  it('takes the waiting line out of the Work box and of the block after a press in the chat', async () => {
    serve(0);
    mount();
    await settled();
    expect(screen.getByTestId('host-tp-split').textContent).toContain('waits on the decision of campaign 3.');
    vi.mocked(listInvestigations).mockResolvedValue(NONE_WAITS);
    act(() => emitChatActionDone());
    await waitFor(() => expect(texts().some((t) => t.includes('campaign 3'))).toBe(false));
    await waitFor(() => expect(screen.queryByText(/campaign 3/)).toBeNull());
    await waitFor(() => expect(getObservations).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(getThreats).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(getMachine).toHaveBeenCalledTimes(2));
    expect(openLeadReads()).toBe(2);
  });

  it('brings the line back after an Undo in the chat', async () => {
    serve(0);
    vi.mocked(listInvestigations).mockResolvedValue(NONE_WAITS);
    mount();
    await waitFor(() => expect(listInvestigations).toHaveBeenCalledTimes(2));
    await screen.findByTestId('host-hero');
    vi.mocked(listInvestigations).mockResolvedValue(investigations);
    act(() => emitChatActionDone());
    await waitFor(() => expect(texts().some((t) => t.includes('is in campaign 3.'))).toBe(true));
  });

  it('takes a lead out of the Work box after a decision on the lead', async () => {
    serve(0);
    vi.mocked(getLeads).mockImplementation(async (status) => (status === 'open_or_hunting' ? [LEAD] : []));
    mount();
    await waitFor(() => expect(texts().some((t) => /\blead\b/i.test(t))).toBe(true));
    vi.mocked(getLeads).mockResolvedValue([]);
    // Each write on a lead of the strip sends this event.
    act(() => emitNeedsYouChanged());
    await waitFor(() => expect(texts().some((t) => /\blead\b/i.test(t))).toBe(false));
  });

  it('NEGATIVE CONTROL: another event of the window reads nothing', async () => {
    serve(0);
    mount();
    await settled();
    const before = openLeadReads();
    await act(async () => {
      window.dispatchEvent(new CustomEvent('soc-ai:other'));
      await new Promise((r) => setTimeout(r, 50));
    });
    expect(listInvestigations).toHaveBeenCalledTimes(4);
    expect(getObservations).toHaveBeenCalledTimes(1);
    expect(getThreats).toHaveBeenCalledTimes(1);
    expect(openLeadReads()).toBe(before);
  });
});
