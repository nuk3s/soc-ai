// Panel of 1.6.2, F6: an analyst saw Delete and a red Confirm delete, and the
// server refused only after both. Each Delete of the console reads the role.
// An admin sees it, and so does a visitor of the demo: the demo shows each
// admin control, and the press shows the demo note. A session that the
// console cannot read keeps the control, because the server holds the rule.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { HuntDetailData, HuntRow, Investigation, InvestigationRow } from '../lib/types';

const session = vi.hoisted(() => ({ me: null as null | { role: string } }));
vi.mock('../shell/Session', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../shell/Session')>()),
  useSession: () => ({ me: session.me }),
}));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getInvestigation: vi.fn(),
  listInvestigations: vi.fn(),
  listSavedViews: vi.fn().mockResolvedValue([]),
  getHunt: vi.fn(),
  getHuntChat: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getAbout: vi.fn().mockResolvedValue(null),
  getHunts: vi.fn(),
  getHuntStats: vi.fn().mockResolvedValue([]),
  getHuntTemplates: vi.fn(),
  getHuntComposer: vi.fn().mockResolvedValue(null),
  getHuntSchedules: vi.fn(),
  getShadowHits: vi.fn().mockResolvedValue({ hits: [], unread: 0 }),
  getAnalytics: vi.fn().mockResolvedValue({ analytics: [], counts: {} }),
  getAnalyticHits: vi.fn().mockResolvedValue({ hits: [], counts: { all: 0, unread: 0, live: 0, shadow: 0 } }),
  getNeedsYou: vi.fn().mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0 }),
  getLeads: vi.fn().mockResolvedValue([]),
  getThreats: vi.fn().mockResolvedValue({ window: { since: '', until: '' }, rows: [], authorized: [], total: 0 }),
}));
vi.mock('../lib/investigationCounts', () => ({ countWaitingInWindow: vi.fn().mockResolvedValue(0) }));

// Stand-in for the report body. It renders the menu items that the page hands it.
vi.mock('./Investigation', () => ({
  Investigation: ({ menuItems = [] }: { menuItems?: { key: string; label: string }[] }) => (
    <div data-testid="investigation-report">
      {menuItems.map((m) => (
        <button key={m.key} type="button">
          {m.label}
        </button>
      ))}
    </div>
  ),
}));

import {
  getHunt,
  getHuntSchedules,
  getHuntTemplates,
  getHunts,
  getInvestigation,
  listInvestigations,
} from '../lib/api';
import { NewHuntDrawer } from '../components/NewHuntDrawer';
import { DemoProvider } from '../lib/demo';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';
import { HuntDetail } from './HuntDetail';
import { Hunts } from './Hunts';
import { InvestigationPage } from './InvestigationPage';
import { Investigations } from './Investigations';

const ago = (hours: number) => new Date(Date.now() - hours * 3_600_000).toISOString();

const INV = {
  id: 'INV-1',
  groupId: 'ev-1',
  name: 'ET POLICY Rule A',
  kind: 'suricata',
  host: '192.0.2.10',
  ip: '198.51.100.7',
  verdict: 'true_positive',
  conf: 0.8,
  rationale: '',
  summary: [],
  status: 'complete',
  elapsedLabel: '1m',
  actions: [],
  timeline: [],
  nodes: [],
  edges: [],
  seedChat: [],
} as Investigation;

const invRow = (id: string, over: Partial<InvestigationRow> = {}): InvestigationRow => ({
  id,
  name: 'ET POLICY Rule A',
  kind: 'suricata',
  verdict: 'true_positive',
  conf: 0.8,
  host: '192.0.2.10',
  dst: '198.51.100.7',
  status: 'complete',
  when: '2h',
  ts: ago(2),
  alertId: 'ev-1',
  isPrimary: true,
  fallback: false,
  ranBy: 'scheduler',
  ...over,
});

const HUNT_ROW = {
  id: 'H1',
  objective: 'Hosts beaconing to rare external IPs',
  kind: 'chat',
  status: 'complete',
  findingCount: 0,
  affectedHosts: 0,
  confidence: 0.7,
  startedBy: 'analyst',
  when: '8m',
  ts: ago(1),
  chatCount: 0,
} as HuntRow;

const HUNT = {
  id: 'H1',
  objective: 'Hosts beaconing to rare external IPs',
  kind: 'chat',
  status: 'complete',
  narrative: 'No host beacons.',
  findings: [],
  affectedHosts: [],
  mitreTechniques: [],
  recommendedActions: [],
  confidence: 0.6,
  startedBy: 'analyst',
  elapsedLabel: '6m 0s',
  elapsedSec: 360,
  ts: ago(1),
  timeline: [],
  diff: null,
  leadId: null,
  outcome: 'no_threat',
  outcome_label: 'No threat found',
} as unknown as HuntDetailData;

const template = (id: number, over: object = {}) => ({
  id,
  name: `Starter ${id}`,
  objectiveTemplate: 'Hunt for beacons.',
  requiredDatasets: [],
  defaultWindowMinutes: 1440,
  builtin: false,
  createdBy: 'analyst-1',
  createdAt: '2026-08-01T00:00:00+00:00',
  available: true,
  missingDatasets: [],
  applicable: true,
  missingEnvironment: [],
  ...over,
});

function mount(path: string, pattern: string, element: React.ReactElement) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <DemoProvider demo={session.me?.role === 'demo'}>
        <ToastProvider>
          <ShellProvider>
            <Routes>
              <Route path={pattern} element={element} />
            </Routes>
          </ShellProvider>
        </ToastProvider>
      </DemoProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.mocked(getInvestigation).mockResolvedValue(INV);
  vi.mocked(listInvestigations).mockResolvedValue({
    rows: [invRow('INV-1'), invRow('INV-0', { isPrimary: false, ts: ago(3) })],
    total: 2,
    running: 0,
    truePositives: 1,
    totalAll: 2,
    active: false,
    limit: 50,
    offset: 0,
  });
  vi.mocked(getHunt).mockResolvedValue(HUNT);
  vi.mocked(getHunts).mockResolvedValue([HUNT_ROW]);
  vi.mocked(getHuntSchedules).mockResolvedValue({
    schedules: [
      {
        id: 1,
        objective: 'Nightly beacon sweep',
        intervalMinutes: 1440,
        enabled: true,
        lastRunAt: null,
        createdBy: 'analyst-1',
        createdAt: '2026-09-01T00:00:00+00:00',
      },
    ],
    masterSwitchEnabled: true,
  } as unknown as Awaited<ReturnType<typeof getHuntSchedules>>);
  vi.mocked(getHuntTemplates).mockResolvedValue([
    template(3),
    template(4, { applicable: false, missingEnvironment: ['a Windows domain'] }),
  ] as unknown as Awaited<ReturnType<typeof getHuntTemplates>>);
});

/** Each surface: open it, wait for its content, and count its Delete controls. */
const SURFACES: { name: string; count: number; open: () => Promise<() => number> }[] = [
  {
    name: 'the menu of the investigation page',
    count: 1,
    open: async () => {
      mount('/investigation/INV-1', '/investigation/:id', <InvestigationPage />);
      await screen.findByTestId('investigation-report');
      return () => screen.queryAllByRole('button', { name: 'Delete investigation' }).length;
    },
  },
  {
    name: 'a row of Investigations and its earlier investigation',
    count: 2,
    open: async () => {
      mount('/investigations', '/investigations', <Investigations />);
      await screen.findByTestId('inv-name-INV-1');
      fireEvent.click(screen.getByRole('button', { name: /1 earlier/ }));
      await screen.findByText('superseded investigation');
      return () => screen.queryAllByTitle(/^Delete (this )?investigation$/).length;
    },
  },
  {
    name: 'a row of Hunts',
    count: 1,
    open: async () => {
      mount('/hunts?tab=hunts', '/hunts', <Hunts />);
      await screen.findByText('Hosts beaconing to rare external IPs');
      return () => screen.queryAllByRole('button', { name: /^Delete hunt\b/ }).length;
    },
  },
  {
    name: 'a hunt schedule',
    count: 1,
    open: async () => {
      mount('/hunts?tab=hunts', '/hunts', <Hunts />);
      await screen.findByText('Nightly beacon sweep');
      // The other controls of the schedule follow the same role (HHC-21).
      const edits = screen.queryAllByRole('button', { name: /^Edit schedule: / });
      expect(edits).toHaveLength(session.me?.role === 'analyst' ? 0 : 1);
      return () => screen.queryAllByRole('button', { name: /^Delete schedule\b/ }).length;
    },
  },
  {
    name: 'the starters of a new hunt',
    count: 2,
    open: async () => {
      mount('/hunts', '/hunts', <NewHuntDrawer onClose={() => {}} />);
      await screen.findByText('Starter 3');
      fireEvent.click(screen.getByRole('button', { name: /Not applicable here/ }));
      await screen.findByText('Starter 4');
      return () => screen.queryAllByTitle('Delete this starter').length;
    },
  },
  {
    name: 'the menu of the hunt page',
    count: 1,
    open: async () => {
      mount('/hunts/H1', '/hunts/:id', <HuntDetail />);
      await screen.findByTestId('hunt-title');
      return () => screen.queryAllByTestId('hunt-more').length;
    },
  },
];

describe.each(SURFACES)('Delete on $name', ({ count, open }) => {
  it('does not show for an analyst', async () => {
    session.me = { role: 'analyst' };
    const deletes = await open();
    expect(deletes()).toBe(0);
  });

  it.each([['admin'], ['demo'], [null]])('shows for the role %s', async (role) => {
    session.me = role === null ? null : { role };
    const deletes = await open();
    expect(deletes()).toBe(count);
  });
});

// The bars tested the role "admin" alone, so the demo hid Delete there.
describe('Delete in the bulk bars', () => {
  const bars: [string, () => void, RegExp][] = [
    ['Investigations', () => void mount('/investigations', '/investigations', <Investigations />), /^Select ET POLICY Rule A, /],
    [
      'Hunts',
      () => void mount('/hunts?tab=hunts', '/hunts', <Hunts />),
      /^Select Hosts beaconing to rare external IPs, /,
    ],
  ];

  it.each(bars)('of %s shows in the demo and not for an analyst', async (_name, open, box) => {
    for (const [role, shown] of [
      ['demo', 1],
      ['analyst', 0],
    ] as const) {
      cleanup();
      session.me = { role };
      open();
      fireEvent.click(await screen.findByRole('checkbox', { name: box }));
      await screen.findByTestId('bulk-bar');
      expect(screen.queryAllByRole('button', { name: 'Delete' })).toHaveLength(shown);
    }
  });
});
