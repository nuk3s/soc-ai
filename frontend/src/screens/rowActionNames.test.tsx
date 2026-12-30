// Panel of 1.6.2, M16: each row button of a list had one name on every row, so
// a list of controls read "Investigate" 30 times, and a tester deleted the
// wrong investigation. The name of a row control is its visible words, then
// the name of its row. Each list here holds one rule, or one objective, twice.
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AlertEvent, AlertGroup, HuntRow, Investigation, InvestigationRow, WaitingAction } from '../lib/types';

vi.mock('../shell/Session', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../shell/Session')>()),
  useSession: () => ({ me: { username: 'me', role: 'admin', status: '' } }),
}));
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'admin', status: '' }),
  getAlerts: vi.fn(),
  getAlertGroupEvents: vi.fn().mockResolvedValue([]),
  getInvestigation: vi.fn(),
  listInvestigations: vi.fn(),
  listSavedViews: vi.fn().mockResolvedValue([]),
  getActionScope: vi.fn().mockRejectedValue(new Error('not read')),
  getNeedsYouItems: vi.fn(),
  getNeedsYouCount: vi.fn().mockRejectedValue(new Error('not read')),
  getNeedsYou: vi.fn().mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0 }),
  getLeads: vi.fn().mockResolvedValue([]),
  getLeadCounts: vi.fn().mockRejectedValue(new Error('not read')),
  getHunts: vi.fn(),
  getHuntStats: vi.fn().mockResolvedValue([]),
  getHuntTemplates: vi.fn().mockResolvedValue([]),
  getHuntComposer: vi.fn().mockResolvedValue(null),
  getHuntSchedules: vi.fn(),
  getShadowHits: vi.fn().mockResolvedValue({ hits: [], unread: 0 }),
  getAnalytics: vi.fn().mockResolvedValue({ analytics: [], counts: {} }),
  getAnalyticHits: vi.fn().mockResolvedValue({ hits: [], counts: { all: 0, unread: 0, live: 0, shadow: 0 } }),
  getThreats: vi.fn().mockResolvedValue({ window: { since: '', until: '' }, rows: [], authorized: [], total: 0 }),
  getNotifications: vi.fn(),
  dismissAction: vi.fn().mockResolvedValue({}),
  getDismissScope: vi.fn().mockResolvedValue({ leaves: [] }),
  markHandled: vi.fn().mockResolvedValue({ canUndoHandled: true }),
  dismissLead: vi.fn().mockResolvedValue({}),
  reopenLead: vi.fn().mockResolvedValue({}),
}));
vi.mock('../lib/investigationCounts', () => ({ countWaitingInWindow: vi.fn().mockResolvedValue(0) }));

import {
  dismissAction,
  getAlertGroupEvents,
  getAlerts,
  getHuntSchedules,
  getHunts,
  getInvestigation,
  getLeads,
  getNeedsYouItems,
  getNotifications,
  listInvestigations,
  type Lead,
  type NeedsYouItem,
} from '../lib/api';
import { LeadsStrip } from '../components/LeadsStrip';
import { ToastProvider } from '../lib/toast';
import { utcStamp } from '../lib/timeRange';
import { ShellProvider } from '../shell/ShellContext';
import { queueOf } from '../test/alertQueue';
import { confirmDismiss } from '../test/confirmDismiss';
import { Alerts } from './Alerts';
import { Hunts } from './Hunts';
import { Investigations } from './Investigations';
import { NeedsYou } from './NeedsYou';
import { Notifications } from './Notifications';

const RULE = 'ET EXAMPLE Beacon';
const ago = (hours: number) => new Date(Date.now() - hours * 3_600_000).toISOString();

const mount = (path: string, element: React.ReactElement) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <ToastProvider>
        <ShellProvider>{element}</ShellProvider>
      </ToastProvider>
    </MemoryRouter>,
  );

/** The name of a control: its label, else its text, else its title. */
const nameOf = (el: Element) => el.getAttribute('aria-label') ?? (el.textContent?.trim() || el.getAttribute('title') || '');
const namesOf = (roots: HTMLElement[]) =>
  roots.flatMap((root) => [
    ...within(root).queryAllByRole('button'),
    ...within(root).queryAllByRole('link'),
    ...within(root).queryAllByRole('checkbox'),
  ]).map((el) => nameOf(el));
const repeated = (names: string[]) => [...new Set(names.filter((n, i) => names.indexOf(n) !== i))];
const names = (role: 'button' | 'link') => screen.getAllByRole(role).map((el) => nameOf(el));

/** A link that opens the same page from two places is no write. The title of a
 *  row is such a link, so the check leaves the links with these words out. */
const without = (list: string[], ...words: string[]) => list.filter((n) => !words.includes(n));

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getLeads).mockResolvedValue([]);
});
afterEach(cleanup);

describe('Alerts', () => {
  const group = (over: Partial<AlertGroup>): AlertGroup => ({
    id: 'g',
    name: RULE,
    kind: 'suricata',
    sev: 'high',
    count: 2,
    verdict: 'untriaged',
    conf: null,
    latest: '1h ago',
    inherited: false,
    events: [],
    ...over,
  });
  const open = async (groups: AlertGroup[]) => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf(groups));
    mount('/alerts?range=30d', <Alerts />);
    await screen.findAllByText(groups[0].name);
    return [...document.querySelectorAll<HTMLElement>('[data-group-key]')];
  };

  it('names each control of a row by its row, with one rule name on two types', async () => {
    const rows = await open([
      group({ id: 'a', owner: 'me', state: 'owned' }),
      group({ id: 'b', kind: 'sigma', owner: 'me', state: 'owned' }),
      group({ id: 'c', name: 'ET EXAMPLE Scan', invId: 'INV-C', verdict: 'true_positive', lastAttempt: { status: 'error' } as never }),
      group({ id: 'd', name: 'ET EXAMPLE Update', invId: 'INV-D', verdict: 'false_positive', lastAttempt: { status: 'error' } as never }),
    ]);
    expect(rows).toHaveLength(4);
    for (const row of rows) fireEvent.click(within(row).getByText(/^ET EXAMPLE/));
    const all = namesOf(rows);
    expect(repeated(all)).toEqual([]);
    for (const name of [
      'Open investigation: ET EXAMPLE Scan',
      'Retry: ET EXAMPLE Scan',
      'Rule: ET EXAMPLE Scan',
      'Tune rule: ET EXAMPLE Update',
    ]) {
      expect(all).toContain(name);
    }
    expect(all.filter((n) => n.startsWith('Investigate: ET EXAMPLE Beacon, '))).toHaveLength(2);
    expect(all.filter((n) => n.startsWith('Review: ET EXAMPLE Beacon, '))).toHaveLength(2);
    expect(all.filter((n) => n.startsWith('Done: ET EXAMPLE Beacon, '))).toHaveLength(2);
  });

  it('names the controls of two events of one rule by their time', async () => {
    const event = (id: string, hours: number) =>
      ({ id, ts: ago(hours), sev: 'high', src: '192.0.2.10', dst: '198.51.100.7', host: '—' }) as unknown as AlertEvent;
    vi.mocked(getAlertGroupEvents).mockResolvedValue([event('e1', 1), event('e2', 2)]);
    const [row] = await open([group({ id: 'a' })]);
    fireEvent.click(within(row).getByText(RULE));
    await within(row).findAllByTestId('event-time');
    expect(repeated(names('button').filter((n) => /^(Investigate|Open|Acknowledge)/.test(n)))).toEqual([]);
    expect(names('button').filter((n) => n.startsWith(`Investigate: ${RULE}, the event at `))).toHaveLength(2);
  });

  it('names the verdict button of each event, and each control of a row of identical events', async () => {
    const event = (id: string, minutes: number, over: object = {}) =>
      ({
        id,
        ts: ago(minutes / 60),
        sev: 'high',
        src: '192.0.2.10',
        dst: '198.51.100.7',
        host: 'n/a',
        verdict: 'true_positive',
        conf: 0.62,
        investigated: true,
        investigatedAt: '4d',
        invId: 'INV-1',
        ...over,
      }) as unknown as AlertEvent;
    const other = { src: '192.0.2.11' };
    vi.mocked(getAlertGroupEvents).mockResolvedValue([
      ...[1, 2, 3].map((m) => event(`a${m}`, m)),
      ...[4, 5, 6].map((m) => event(`b${m}`, m, other)),
      event('c7', 7),
      event('d8', 8, other),
    ]);
    const [row] = await open([group({ id: 'a', count: 8 })]);
    fireEvent.click(within(row).getByText(RULE));
    const buckets = await screen.findAllByTestId('event-bucket-row');
    expect(buckets).toHaveLength(2);
    const all = [...names('button'), ...names('checkbox' as 'button')];
    const mine = all.filter((n) => /^(True positive|Show each|Select \d|Open)/.test(n));
    expect(repeated(mine)).toEqual([]);
    expect(mine.filter((n) => n.startsWith(`True positive 0.62, verdict 4d ago: ${RULE}, the event at `))).toHaveLength(2);
    expect(mine.filter((n) => n.startsWith(`True positive 0.62, verdict 4d ago: ${RULE}, 3 identical events, `))).toHaveLength(2);
    expect(mine.filter((n) => n.startsWith(`Show each (3): ${RULE}, `))).toHaveLength(2);
  });
});

const action = (over: Partial<WaitingAction> = {}): WaitingAction =>
  ({
    id: 'a0',
    index: 0,
    type: 'escalate',
    label: 'Escalate to case',
    target: RULE,
    targetType: 'alert',
    executable: true,
    reason: null,
    rationale: null,
    ...over,
  }) as WaitingAction;

describe('Investigations', () => {
  const row = (id: string, over: Partial<InvestigationRow> = {}): InvestigationRow => ({
    id,
    name: RULE,
    kind: 'suricata',
    verdict: 'true_positive',
    conf: 0.8,
    host: '192.0.2.10',
    dst: '198.51.100.7',
    status: 'complete',
    when: '2h',
    ts: ago(2),
    alertId: `ev-${id}`,
    isPrimary: true,
    fallback: false,
    ranBy: 'scheduler',
    ...over,
  });
  const open = async (path: string, rows: InvestigationRow[]) => {
    vi.mocked(listInvestigations).mockResolvedValue({
      rows,
      total: rows.length,
      running: 0,
      truePositives: 1,
      totalAll: rows.length,
      active: false,
      limit: 50,
      offset: 0,
    });
    mount(path, <Investigations />);
    await screen.findByTestId(`inv-name-${rows[0].id}`);
  };

  it('names the rule and the time of the investigation on each delete, and on its confirm', async () => {
    const [one, two, three] = [ago(2), ago(3), ago(4)];
    await open('/investigations', [
      row('INV-1', { ts: one }),
      row('INV-2', { ts: two }),
      row('INV-0', { ts: three, alertId: 'ev-INV-1', isPrimary: false }),
    ]);
    fireEvent.click(screen.getByRole('button', { name: /1 earlier/ }));
    await screen.findByText('superseded investigation');
    const deletes = names('button').filter((n) => n.startsWith('Delete investigation'));
    const stamp = (iso: string) => `${RULE}, investigated ${utcStamp(iso, { seconds: true })}`;
    expect(deletes).toEqual([one, three, two].map((t) => `Delete investigation: ${stamp(t)}`));
    // The control shows on focus: it was invisible to the keyboard.
    for (const b of screen.getAllByRole('button', { name: /^Delete investigation/ })) {
      expect(b.className).toContain('focus-visible:opacity-100');
    }
    fireEvent.click(screen.getByRole('button', { name: `Delete investigation: ${stamp(two)}` }));
    expect(screen.getByRole('button', { name: `Confirm delete: ${stamp(two)}` })).toBeInTheDocument();
    // The focus goes to Cancel, which writes nothing, and back to Delete.
    const cancel = screen.getByRole('button', { name: `Cancel delete: ${stamp(two)}` });
    expect(cancel).toHaveFocus();
    fireEvent.click(cancel);
    expect(screen.getByRole('button', { name: `Delete investigation: ${stamp(two)}` })).toHaveFocus();
    expect(names('checkbox' as 'button').filter((n) => n === `Select ${RULE}`)).toEqual([]);
  });

  it('names each control of a waiting action, also with two actions on one row', async () => {
    await open('/investigations?actions=pending', [
      row('INV-1', { waitingActions: [action(), action({ id: 'a1', index: 1, type: 'ack' })] }),
      row('INV-2', { ts: ago(3), waitingActions: [action()] }),
    ]);
    const lines = [...document.querySelectorAll<HTMLElement>('[data-waiting-row]')];
    expect(lines).toHaveLength(2);
    const all = namesOf(lines);
    expect(repeated(all)).toEqual([]);
    expect(all.filter((n) => n.startsWith(`Escalate to case: ${RULE}, investigated `))).toHaveLength(2);
    expect(all.filter((n) => n.startsWith('Dismiss this action: '))).toHaveLength(3);
    // The description still states the consequence.
    for (const b of within(lines[0]).getAllByRole('button')) expect(b).toHaveAttribute('aria-describedby');
  });
});

const lead = (over: Partial<Lead>): Lead => ({
  id: 16,
  status: 'open',
  formed_at: ago(1),
  updated_at: ago(1),
  entities: [['host', '192.0.2.30']],
  kinds: ['alert'],
  weight_at_formation: 0.93,
  scope_count: 1,
  hunt_id: null,
  hunt_status: null,
  hunt_count: 0,
  hunt_outcome: null,
  hunt_threat_count: 0,
  shadow: false,
  single_signal: false,
  observations: [],
  ...over,
});
const HUNTED: Partial<Lead> = {
  status: 'hunting',
  hunt_status: 'complete',
  hunt_count: 1,
  hunt_outcome: 'threats',
  hunt_threat_count: 4,
};
const ASK = {
  investigation_id: 'inv-f2',
  hunt_id: 'H18',
  finding_ordinal: 1,
  finding_title: 'HTTP service runs id as root',
  promoted_by: 'avery',
  promoted_at: ago(1),
  status: 'complete',
  verdict: 'true_positive',
  confidence: 0.75,
};
const LEADS: Lead[] = [
  lead({ id: 14 }),
  lead({ id: 15 }),
  lead({ ...HUNTED, id: 16, hunt_id: 'H16' }),
  lead({ ...HUNTED, id: 17, hunt_id: 'H17' }),
  lead({ ...HUNTED, id: 18, hunt_id: 'H18', verdict_to_decide: ASK }),
  lead({ ...HUNTED, id: 19, hunt_id: 'H19', verdict_to_decide: ASK }),
  lead({ ...HUNTED, id: 20, hunt_id: 'H20', hunt_outcome: 'no_answer', hunt_threat_count: 0 }),
  lead({ ...HUNTED, id: 21, hunt_id: 'H21', hunt_outcome: 'no_answer', hunt_threat_count: 0 }),
];
const LEAD_NAMES = [
  'Hunt this lead: lead 14',
  'Dismiss: lead 14',
  'Read hunt: lead 16',
  'Hunt again: lead 16',
  'Close the lead: lead 18',
  'Keep open: lead 18',
  'View investigation: lead 18',
  'Read hunt: lead 18',
  'Hunt again: lead 20',
  'Read hunt: lead 20',
];

describe('the lead rows', () => {
  it('names each control of the Leads tab by its lead', async () => {
    vi.mocked(getLeads).mockResolvedValue(LEADS);
    mount('/hunts?tab=leads', <LeadsStrip status="all" />);
    const rows = [];
    for (const l of LEADS) rows.push(await screen.findByTestId(`lead-${l.id}`));
    const all = without(namesOf(rows), ...namesOf(rows).filter((n) => n.startsWith('192.0.2.30')));
    for (const name of LEAD_NAMES) expect(all).toContain(name);
    expect(repeated(all)).toEqual([]);
  });

  it('names the lead on the confirm, the form and the undo of a row', async () => {
    const closed = [22, 23].map((id) => lead({ id, status: 'dismissed', dismissed_reason: 'lab_host' }));
    vi.mocked(getLeads).mockResolvedValue([...LEADS, ...closed]);
    mount('/hunts?tab=leads', <LeadsStrip status="all" />);
    const row = (id: number) => screen.findByTestId(`lead-${id}`);
    const press = async (id: number, name: RegExp) =>
      fireEvent.click(await within(await row(id)).findByRole('button', { name }));
    for (const id of [14, 15]) await press(id, /^Dismiss/);
    for (const id of [20, 21]) await press(id, /^Hunt again/);
    for (const [words, id] of [['Confirm dismiss', 14], ['Cancel', 15], ['Start another hunt', 20], ['Cancel', 21]] as const) {
      expect(names('button')).toContain(`${words}: lead ${id}`);
    }
    for (const id of [14, 15]) {
      fireEvent.change(within(await row(id)).getByTestId('dismiss-reason-select'), { target: { value: 'benign_repeat' } });
      await press(id, /^Confirm dismiss/);
    }
    await waitFor(() => expect(names('button')).toContain('Reopen the lead: lead 14'));
    await waitFor(() => expect(names('button')).toContain('Reopen the lead: lead 15'));
    for (const id of [22, 23]) await press(id, /^Reopen/);
    await waitFor(() => expect(names('button')).toContain('Dismiss again: lead 22'));
    await waitFor(() => expect(names('button')).toContain('Dismiss again: lead 23'));
  });
});

describe('Needs you', () => {
  const investigation = (id: string, over: Partial<NeedsYouItem> = {}): NeedsYouItem => ({
    type: 'investigation',
    id,
    title: RULE,
    detail: '1 recommended action waits.',
    since: ago(2),
    eventAt: ago(2),
    href: `/investigation/${id}`,
    stage: null,
    verdict: 'true_positive',
    action: { label: 'Escalate to case', writes: 'Opens a case in Security Onion.' },
    actions: [
      {
        investigationId: id,
        index: 0,
        actionId: 'a0',
        type: 'escalate',
        label: 'Escalate to case',
        writes: 'Opens a case in Security Onion.',
        target: RULE,
        targetType: 'alert',
        alertCount: 1,
        alertCountFromScope: false,
        executable: true,
        reason: null,
      },
    ],
    machines: [{ name: null, address: '192.0.2.10' }],
    part: 'threat',
    ageGroup: 'week',
    ...over,
  });
  const leadItem = (l: Lead): NeedsYouItem => ({
    type: 'lead',
    id: String(l.id),
    title: `Lead ${l.id} on 192.0.2.30`,
    detail: 'Observations: alert.',
    since: ago(1),
    href: `/leads/${l.id}`,
    stage: null,
    machines: null,
    action: { label: 'Decide on the lead', writes: 'The lead page holds the decisions.' },
    part: 'threat',
    ageGroup: 'week',
  });
  const open = async (items: NeedsYouItem[]) => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items, total: items.length });
    mount('/needs-you', <NeedsYou />);
    return await screen.findAllByTestId('needs-you-item');
  };

  it('names each control of a row by its row, and each group box by its group and age', async () => {
    const old = { ageGroup: 'older' as const, eventAt: ago(24 * 20), since: ago(24 * 20) };
    const none = { actions: [], action: { label: 'Mark as handled', writes: '' } };
    await open([
      investigation('run-1'),
      investigation('run-2', { eventAt: ago(3) }),
      investigation('run-3', { eventAt: ago(4), ...none, canMarkHandled: true }),
      investigation('run-4', { eventAt: ago(5), ...none, canMarkHandled: true }),
      investigation('run-5', { eventAt: ago(6), ...none, canCloseNoVerdict: true }),
      investigation('run-6', { eventAt: ago(7), ...none, canCloseNoVerdict: true }),
      investigation('run-7', old),
    ]);
    const list = screen.getByTestId('needs-you-list');
    // The title of a row and its step are links to the page of the row.
    const all = namesOf([list]).filter((n) => /^(Escalate|Dismiss|Show|Select|Mark|Close)/.test(n));
    expect(repeated(all)).toEqual([]);
    for (const words of ['Escalate to case', 'Dismiss', 'Show the evidence', 'Mark as handled', 'Close with no verdict']) {
      expect(all.filter((n) => n.startsWith(`${words}: `)).length).toBeGreaterThan(1);
    }
    expect(all.filter((n) => n.startsWith('Select every row of the group: '))).toHaveLength(2);
  });

  it('names the row on the link of each open evidence panel', async () => {
    vi.mocked(getInvestigation).mockImplementation(async (id) => ({
      id,
      citations: [],
      openQuestions: [],
      related: null,
      summary: [{ t: 'text', v: 'The host asked. The server answered. The client left. The rule fired twice.' }],
    }) as unknown as Investigation);
    const rows = await open([investigation('run-1'), investigation('run-2', { eventAt: ago(3) })]);
    for (const row of rows) {
      fireEvent.click(within(row).getByTestId('needs-you-item-expand'));
      await within(row).findByTestId('needs-you-item-read-more');
    }
    const links = names('link').filter((n) => n.startsWith('Read the whole verdict'));
    expect(links).toHaveLength(2);
    expect(repeated(links)).toEqual([]);
    for (const n of links) expect(n).toContain(`Read the whole verdict: ${RULE}, 192.0.2.10, event `);
  });

  it('names the undo of each decided row, on the row and in the fold', async () => {
    const none = { actions: [], action: { label: 'Mark as handled', writes: '' }, canMarkHandled: true };
    vi.mocked(getLeads).mockResolvedValue(LEADS);
    const [first] = investigation('run-1').actions!;
    const two = [first, { ...first, index: 1, actionId: 'a1', type: 'comment', label: 'Add comment' }];
    const items = [
      investigation('run-1', { actions: two as NeedsYouItem['actions'] }),
      investigation('run-2', { eventAt: ago(3) }),
      investigation('run-3', { eventAt: ago(4), ...none }),
      investigation('run-4', { eventAt: ago(5), ...none }),
      leadItem(LEADS[0]),
      leadItem(LEADS[1]),
    ];
    const rows = await open(items);
    // A later read leaves out each item that the analyst pressed. The page
    // holds its row.
    const pressed = new Set<number>();
    vi.mocked(getNeedsYouItems).mockImplementation(async () => {
      const left = items.filter((_, i) => !pressed.has(i));
      return { items: left, total: left.length } as Awaited<ReturnType<typeof getNeedsYouItems>>;
    });
    const press = async (i: number, name: RegExp) => {
      // A read before the press still lists the item, so the button comes first.
      const button = await within(rows[i]).findByRole('button', { name });
      pressed.add(i);
      fireEvent.click(button);
    };
    for (const i of [4, 5]) {
      fireEvent.click(await within(rows[i]).findByRole('button', { name: /^Dismiss: lead/ }));
      fireEvent.change(within(rows[i]).getByTestId('dismiss-reason-select'), { target: { value: 'benign_repeat' } });
      await press(i, /^Confirm dismiss/);
    }
    // The next read lists an item with the actions that still wait, and it
    // leaves out an item with none.
    vi.mocked(dismissAction).mockImplementation(async (id, index) => {
      const i = items.findIndex((item) => item.id === id);
      const actions = items[i].actions!.filter((a) => a.index !== index);
      items[i] = { ...items[i], actions };
      if (actions.length === 0) pressed.add(i);
      return {} as Awaited<ReturnType<typeof dismissAction>>;
    });
    for (const [i, name] of [[0, /^Dismiss: the escalation/], [0, /^Dismiss: the comment/], [1, /^Dismiss: /]] as const) {
      fireEvent.click(await within(rows[i]).findByRole('button', { name }));
      // A true positive asks first.
      await confirmDismiss();
    }
    await press(2, /^Mark as handled/);
    await press(3, /^Mark as handled/);
    const UNDO = /^(Undo the dismissal|Put back in Needs you|Reopen the lead)/;
    const undos = () => names('button').filter((n) => UNDO.test(n));
    await waitFor(() => expect(undos()).toHaveLength(7));
    expect(repeated(undos())).toEqual([]);
    expect(undos().filter((n) => n.startsWith(`Undo the dismissal: the escalation of ${RULE}, 192.0.2.10, event `))).toHaveLength(2);
    expect(undos().filter((n) => n.startsWith(`Put back in Needs you: ${RULE}, 192.0.2.10, event `))).toHaveLength(2);
    expect(undos()).toContain('Reopen the lead: lead 14');
    const onRows = undos();
    // The next visit: the list holds none of the items, and the fold holds the receipts.
    cleanup();
    mount('/needs-you', <NeedsYou />);
    const fold = await screen.findByTestId('needs-you-decided');
    const folded = namesOf([fold]).filter((n) => UNDO.test(n));
    expect([...folded].sort()).toEqual([...onRows].sort());
  });

  it('names the row on each confirm and each form that opens in a row', async () => {
    vi.mocked(getLeads).mockResolvedValue(LEADS);
    const none = { actions: [], canCloseNoVerdict: true };
    const rows = await open([
      investigation('run-1'),
      investigation('run-2', { eventAt: ago(3) }),
      investigation('run-3', { eventAt: ago(4), ...none }),
      investigation('run-4', { eventAt: ago(5), ...none }),
      leadItem(LEADS[0]),
      leadItem(LEADS[1]),
      leadItem(LEADS[6]),
      leadItem(LEADS[7]),
    ]);
    const words = [/^Escalate to case/, /^Close with no verdict/, /^Dismiss: lead/, /^Hunt again/];
    for (const [i, row] of rows.entries()) {
      fireEvent.click(await within(row).findByRole('button', { name: words[Math.floor(i / 2)] }));
    }
    const all = names('button').filter((n) => /^(Cancel|Confirm|Escalate|Open a case|Close with|Start another)/.test(n));
    expect(all.filter((n) => n.startsWith('Cancel: '))).toHaveLength(8);
    expect(all.filter((n) => n.startsWith('Start another hunt: lead '))).toHaveLength(2);
    expect(all.filter((n) => n.startsWith('Confirm dismiss: lead '))).toHaveLength(2);
    expect(all.filter((n) => n.startsWith(`Close with no verdict: ${RULE}, `))).toHaveLength(2);
    expect(all.filter((n) => !n.includes(': '))).toEqual([]);
  });

  it('names each control of a lead row by its lead', async () => {
    vi.mocked(getLeads).mockResolvedValue(LEADS);
    const rows = await open(LEADS.map(leadItem));
    await screen.findAllByRole('link', { name: /^Read hunt/ });
    const all = without(namesOf(rows), ...namesOf(rows).filter((n) => n.startsWith('192.0.2.30')));
    for (const name of LEAD_NAMES) expect(all).toContain(name);
    expect(repeated(all)).toEqual([]);
  });
});

describe('Hunts', () => {
  it('names the objective and the start time of each hunt and each schedule', async () => {
    const hunt = (id: string, ts: string) =>
      ({
        id,
        objective: 'Beacons to rare addresses',
        kind: 'chat',
        status: 'complete',
        findingCount: 0,
        affectedHosts: 0,
        confidence: 0.7,
        startedBy: 'analyst',
        when: '8m',
        ts,
        chatCount: 0,
      }) as HuntRow;
    vi.mocked(getHunts).mockResolvedValue([hunt('H1', ago(1)), hunt('H2', ago(2))]);
    vi.mocked(getHuntSchedules).mockResolvedValue({
      schedules: [
        { id: 1, objective: 'Nightly sweep', intervalMinutes: 1440, enabled: true, lastRunAt: null, createdBy: 'a', createdAt: ago(900) },
        { id: 2, objective: 'Nightly sweep', intervalMinutes: 60, enabled: true, lastRunAt: null, createdBy: 'a', createdAt: ago(800) },
      ],
      masterSwitchEnabled: true,
    } as unknown as Awaited<ReturnType<typeof getHuntSchedules>>);
    mount('/hunts?tab=hunts', <Hunts />);
    await screen.findAllByTestId('hunt-row');
    await screen.findAllByText('Nightly sweep');
    const all = names('button').filter((n) => /^(Hunt again|Delete|Edit|Pause|Turn|on|paused)/.test(n));
    expect(repeated(all)).toEqual([]);
    expect(all.filter((n) => n.startsWith('Hunt again: Beacons to rare addresses, started '))).toHaveLength(2);
    expect(all.filter((n) => n.startsWith('Delete hunt: Beacons to rare addresses, started '))).toHaveLength(2);
    expect(all).toContain('Edit schedule: Nightly sweep, every 24h');
    expect(all).toContain('Delete schedule: Nightly sweep, every 1h');
    fireEvent.click(screen.getAllByRole('button', { name: /^Delete hunt/ })[1]);
    expect(names('button').filter((n) => /^(Confirm|Cancel) delete: Beacons to rare addresses, started /.test(n))).toHaveLength(2);
    fireEvent.click(screen.getAllByRole('button', { name: /^Delete schedule/ })[0]);
    expect(names('button').filter((n) => /^(Confirm|Cancel) delete: Nightly sweep, every /.test(n))).toHaveLength(2);
    // Two confirms are open. Each one keeps its own focus.
    const cancel = screen.getByRole('button', { name: /^Cancel delete: Nightly sweep/ });
    expect(cancel).toHaveFocus();
    fireEvent.keyDown(cancel, { key: 'Escape' });
    expect(screen.getAllByRole('button', { name: /^Delete schedule/ })[0]).toHaveFocus();
    fireEvent.click(screen.getByRole('button', { name: /^Cancel delete: Beacons/ }));
    expect(screen.getAllByRole('button', { name: /^Delete hunt/ })[1]).toHaveFocus();
  });
});

describe('Notifications', () => {
  it('names the notification on Dismiss and on its box', async () => {
    const notice = (id: string, hours: number) => ({
      id,
      type: 'hunt',
      title: 'Hunt complete',
      when: '1h',
      at: ago(hours),
      tone: 'info',
      href: `/hunts/${id}`,
      dismissible: true,
    });
    vi.mocked(getNotifications).mockResolvedValue([notice('n1', 1), notice('n2', 2)] as never);
    mount('/notifications', <Notifications />);
    const rows = await screen.findAllByTestId('notification-row');
    const all = without(namesOf(rows), 'Hunt complete');
    expect(repeated(all)).toEqual([]);
    expect(all.filter((n) => n.startsWith('Dismiss: Hunt complete, '))).toHaveLength(2);
    expect(all.filter((n) => n.startsWith('Select Hunt complete, '))).toHaveLength(2);
  });
});
