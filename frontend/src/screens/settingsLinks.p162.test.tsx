// The links to Settings outside Status, by role (dogfood of 1.6.2, SS-01).
// Only an admin can open Settings, so each of these links led an analyst to a
// refusal. A link stays for an admin, for the demo and for an unknown role.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const session = vi.hoisted(() => ({ me: null as null | { username: string; role: string; status: string } }));
vi.mock('../shell/Session', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../shell/Session')>()),
  useSession: () => ({ status: 'ready', me: session.me, refresh: () => {} }),
}));
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getMe: vi.fn(async () => {
    if (!session.me) throw new Error('502');
    return session.me;
  }),
  getAbout: vi.fn(),
  getAlerts: vi.fn(),
  getAlertGroupEvents: vi.fn().mockResolvedValue([]),
  getAnalyticHits: vi.fn().mockResolvedValue({ hits: [], counts: { all: 0, unread: 0, live: 0, shadow: 0 } }),
  getAnalytics: vi.fn().mockResolvedValue({ analytics: [], counts: {} }),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getDossierConflicts: vi.fn().mockResolvedValue({ pending: 0, rows: [] }),
  getDossierRefreshStatus: vi.fn(),
  getDossierSummary: vi.fn(),
  getHealth: vi.fn().mockResolvedValue({ es: { ok: true }, llm: { ok: true }, so: { ok: true }, pcap: null }),
  getHunt: vi.fn(),
  getHuntChat: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getHuntSchedules: vi.fn(),
  getHuntStats: vi.fn().mockResolvedValue([]),
  getHuntTemplates: vi.fn().mockResolvedValue([]),
  getHunts: vi.fn().mockResolvedValue([]),
  getLeads: vi.fn().mockResolvedValue([]),
  getMachineSummary: vi.fn(),
  getNeedsYou: vi.fn().mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0 }),
  getNotifications: vi.fn(),
  getPreflight: vi.fn().mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-12-25T00:00:00Z' }),
  getShadowHits: vi.fn().mockResolvedValue({ hits: [], unread: 0 }),
  getSweepHealth: vi.fn(),
  getWorkspaces: vi.fn().mockResolvedValue([]),
  listMachines: vi.fn(),
  listSavedViews: vi.fn().mockResolvedValue([]),
}));

import {
  getAbout,
  getAlerts,
  getDossierRefreshStatus,
  getDossierSummary,
  getHunt,
  getHuntSchedules,
  getMachineSummary,
  getNotifications,
  getSweepHealth,
  listMachines,
} from '../lib/api';
import { HostsSummary } from '../components/HostsSummary';
import type { AlertGroup, Investigation as Inv, MachineSummary, Notification } from '../lib/types';
import { ShellProvider } from '../shell/ShellContext';
import { needsAdmin } from '../shell/settingsLinks';
import { Topbar } from '../shell/Topbar';
import { Alerts, GroupPeek } from './Alerts';
import { Hosts } from './Hosts';
import { HuntDetail } from './HuntDetail';
import { Hunts } from './Hunts';
import { Investigation } from './Investigation';
import { Notifications } from './Notifications';

type Role = string | null;
const as = (role: Role) => {
  session.me = role === null ? null : { username: 'ana', role, status: '' };
};
const settingsLinks = () =>
  screen.queryAllByRole('link').filter((a) => a.getAttribute('href')?.startsWith('/config'));
const mount = (ui: React.ReactNode, path = '/') =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <ShellProvider>
        <Routes>
          <Route path="/hunts/:id" element={ui} />
          <Route path="/config" element={<p>The Settings page</p>} />
          <Route path="*" element={ui} />
        </Routes>
      </ShellProvider>
    </MemoryRouter>,
  );

const ANALYST: Role[] = ['analyst', 'token'];
const KEEPS: Role[] = ['admin', null];

beforeEach(() => {
  localStorage.clear();
  vi.mocked(getAbout).mockReset().mockResolvedValue({
    version: '1.0.0',
    repo_url: 'https://example.test/soc-ai',
    license: 'MIT',
    update_check_enabled: false,
    general_chat_enabled: true,
    sigma_authoring_enabled: false,
  });
});

describe('needsAdmin', () => {
  it('names each path of Settings, and not About or another page', () => {
    for (const href of ['/config', '/config#tls', '/config?band=7#tls']) expect(needsAdmin(href)).toBe(true);
    for (const href of ['/config#about', '/configs', '/operate', '', null, undefined]) expect(needsAdmin(href)).toBe(false);
  });
});

describe('Hosts, while the scheduled sweeps are off', () => {
  const summary: MachineSummary = {
    machines: 3, addresses: 3, with_agent: 0, without_agent: 3, new_7d: 0, named: 0, unnamed: 3, roles: {},
    needs_attention: 0, conflicts: 0, never_built: 0, last_sweep_at: null, stale_hours: null,
  };
  const strip = () => mount(<HostsSummary summary={summary} failed={false} linkFor={() => '/hosts'} scheduleEnabled={false} />);

  it.each(ANALYST)('states the switch to the role %s as text', (role) => {
    as(role);
    strip();
    expect(screen.getByText(/automatic sweeps are off/)).toBeInTheDocument();
    expect(settingsLinks()).toEqual([]);
  });
  it.each(KEEPS)('keeps the link for the role %s', (role) => {
    as(role);
    strip();
    expect(screen.getByRole('link', { name: 'automatic sweeps are off' })).toHaveAttribute('href', '/config#host-dossier');
  });

  const empty = async () => {
    vi.mocked(listMachines).mockResolvedValue({ rows: [], total: 0, limit: 50, offset: 0, sort: 'last_seen', dir: 'desc' });
    vi.mocked(getMachineSummary).mockResolvedValue({ ...summary, machines: 0 });
    vi.mocked(getDossierSummary).mockResolvedValue({
      hosts: 0, never_built: 0, named: 0, reporting: 0, conflicts: 0, roles: {}, last_built_at: null, schedule_enabled: false,
    });
    vi.mocked(getSweepHealth).mockResolvedValue({ running: false, last_run: null, degraded: false } as never);
    vi.mocked(getDossierRefreshStatus).mockResolvedValue({ running: false, last_run: null, last_summary: null, note: null });
    mount(<Hosts />, '/hosts');
    await screen.findByTestId('hosts-empty-lead');
  };
  it('gives an analyst no link on the empty list, and names the admin', async () => {
    as('analyst');
    await empty();
    expect(screen.getByText(/An admin can also turn on the schedule\./)).toBeInTheDocument();
    expect(settingsLinks()).toEqual([]);
  });
  it('keeps the link on the empty list for an admin', async () => {
    as('admin');
    await empty();
    expect(screen.getByRole('link', { name: 'Turn on scheduled sweeps' })).toBeInTheDocument();
  });
});

describe('Hunts, while the scheduled hunts are paused', () => {
  const open = async () => {
    vi.mocked(getHuntSchedules).mockResolvedValue({ schedules: [], masterSwitchEnabled: false });
    mount(<Hunts />, '/hunts?tab=hunts');
    await screen.findByText(/Scheduled hunts are paused globally\./);
  };
  it.each(ANALYST)('names the admin and gives the role %s no control', async (role) => {
    as(role);
    await open();
    expect(screen.getByText(/An admin can turn them on in Settings\./)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Turn them on in Settings' })).toBeNull();
  });
  it.each(KEEPS)('keeps the control for the role %s', async (role) => {
    as(role);
    await open();
    fireEvent.click(screen.getByRole('button', { name: 'Turn them on in Settings' }));
    expect(await screen.findByText('The Settings page')).toBeInTheDocument();
  });
});

describe('an investigation', () => {
  const inv = {
    id: 'INV-1', groupId: 'ev-1', name: 'ET SCAN Test', kind: 'hunt', host: '192.168.10.20', ip: '192.168.10.20',
    verdict: 'true_positive', conf: 0.86, rationale: 'The model called suggest_rule_tuning.',
    summary: [{ t: 'text', v: 'evidence' }], status: 'complete', elapsedLabel: '4m', actions: [], timeline: [],
    nodes: [], edges: [], seedChat: [], huntId: 'H-1', huntObjective: 'Sweep',
  } as unknown as Inv;
  const TUNING = 'Review the detection-tuning suggestion for this rule';

  it.each(ANALYST)('names the admin twice and gives the role %s no way to Settings', async (role) => {
    as(role);
    mount(<Investigation inv={inv} layout="page" />);
    expect(await screen.findByText('Sigma export is off. An admin can turn it on in Settings.')).toBeInTheDocument();
    expect(screen.getByText('An admin can review the detection tuning for this rule in Settings.')).toBeInTheDocument();
    expect(settingsLinks()).toEqual([]);
    expect(screen.queryByRole('button', { name: TUNING })).toBeNull();
  });
  it.each(KEEPS)('keeps both for the role %s', async (role) => {
    as(role);
    mount(<Investigation inv={inv} layout="page" />);
    expect(await screen.findByTestId('sigma-settings-link')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: TUNING })).toBeInTheDocument();
  });
});

describe('a confirmed finding of a hunt', () => {
  const open = async () => {
    vi.mocked(getHunt).mockResolvedValue({
      id: 'H-1', objective: 'hunt for beacons', kind: 'chat', status: 'complete', narrative: '',
      findings: [{
        title: 'Confirmed beacon', detail: 'Callbacks.', severity: 'high', category: 'threat', hosts: ['192.168.10.50'],
        citations: ['tel-doc-000006'], investigation: { id: 'inv-tp', status: 'complete', verdict: 'true_positive', conf: 0.9 },
      }],
      affectedHosts: [], mitreTechniques: [], recommendedActions: [], confidence: 0.7, startedBy: 'ana',
      elapsedLabel: '2m', elapsedSec: 130, ts: '2026-08-23T00:00:00Z', timeline: [],
    } as never);
    mount(<HuntDetail />, '/hunts/H-1');
    return screen.findByTestId('finding-sigma-off');
  };
  it.each(ANALYST)('names the admin and gives the role %s no link', async (role) => {
    as(role);
    expect((await open()).textContent).toBe('Sigma export is off. An admin can turn it on in Settings.');
    expect(settingsLinks()).toEqual([]);
  });
  it.each(KEEPS)('keeps the link for the role %s', async (role) => {
    as(role);
    await open();
    expect(screen.getByRole('link', { name: 'Turn it on in Settings' })).toBeInTheDocument();
  });
});

describe('Alerts, for a group that names no rule', () => {
  const group = {
    id: 'g1', name: 'suricata.alert', kind: 'unnamed', sev: 'high', count: 3, verdict: 'untriaged', conf: null,
    latest: '2m ago', inherited: false, events: [],
  } as unknown as AlertGroup;
  const open = async () => {
    vi.mocked(getAlerts).mockResolvedValue({ groups: [group], truncated: false, other_docs: 0 } as never);
    mount(<Alerts />, '/alerts');
    fireEvent.click(await screen.findByRole('button', { name: /^Show the events of/ }));
    await screen.findByTestId('alert-row-more');
  };
  it.each(ANALYST)('shows the role %s no rule link', async (role) => {
    as(role);
    await open();
    expect(settingsLinks()).toEqual([]);
  });
  it.each(KEEPS)('keeps the link to Detection tuning for the role %s', async (role) => {
    as(role);
    await open();
    expect(settingsLinks().map((a) => a.getAttribute('href'))).toEqual(['/config#detection-tuning']);
  });
  it.each([['analyst', 0], ['admin', 1]])('in the drawer of the group, the role %s has %i links', (role, links) => {
    as(role);
    mount(<GroupPeek g={group} pending={false} onInvestigate={() => {}} tuneHref="/config#detection-tuning" />);
    expect(settingsLinks()).toHaveLength(links);
  });
  it('keeps the link to the page of a rule for an analyst', () => {
    as('analyst');
    mount(<GroupPeek g={group} pending={false} onInvestigate={() => {}} tuneHref="/needs-you/rule/x" />);
    expect(screen.getByRole('link', { name: /tune rule/i })).toHaveAttribute('href', '/needs-you/rule/x');
  });
});

describe('a notification that leads to Settings', () => {
  const at = new Date(Date.now() - 300_000).toISOString();
  const TLS = 'TLS certificate expires in 7 days: soc.example.test.';
  const DONE = 'Verdict true_positive: ET MALWARE A';
  const rows = [
    { id: 'tls-expiry:a:7', tone: 'danger', title: TLS, when: '5m', href: '/config#tls', at },
    { id: 'inv-done:A', tone: 'danger', title: DONE, when: '5m', href: '/investigation/A', at },
  ] as Notification[];
  beforeEach(() => {
    vi.mocked(getNotifications).mockReset().mockResolvedValue(rows);
  });

  it.each(ANALYST)('reads as text for the role %s on the page, and the other row keeps its link', async (role) => {
    as(role);
    mount(<Notifications />, '/notifications');
    expect(await screen.findByText(TLS)).toBeInTheDocument();
    expect(settingsLinks()).toEqual([]);
    expect(screen.getAllByRole('link').some((a) => a.getAttribute('href') === '/investigation/A')).toBe(true);
  });
  it.each(KEEPS)('keeps the link for the role %s on the page', async (role) => {
    as(role);
    mount(<Notifications />, '/notifications');
    expect(await screen.findByRole('link', { name: TLS })).toHaveAttribute('href', '/config#tls');
  });

  const bell = async () => {
    mount(<Topbar />, '/alerts');
    await waitFor(() => expect(getNotifications).toHaveBeenCalled());
    fireEvent.click(screen.getByRole('button', { name: /^Notifications/ }));
    return screen.findByText(TLS);
  };
  it('opens nothing for an analyst in the bell', async () => {
    as('analyst');
    const title = await bell();
    expect(title.closest('button')).toBeNull();
    fireEvent.click(title);
    expect(screen.queryByText('The Settings page')).toBeNull();
  });
  it('opens Settings for an admin in the bell', async () => {
    as('admin');
    fireEvent.click((await bell()).closest('button')!);
    expect(await screen.findByText('The Settings page')).toBeInTheDocument();
  });
});
