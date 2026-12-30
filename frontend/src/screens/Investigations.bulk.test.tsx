// The bulk bar of the Investigations list (bulk plan, lane C).
//
// The list took a selection for one verb, Dismiss on the pending-action list,
// and the console dismissed each action with its own request. The bar now
// sends the selection to the bulk path, each button states the count of the
// server plan, and the press opens no dialog. "Select all that match the
// filter" sends the filter of the list. The chip "Archived" shows the
// archived investigations, and the bar then offers Restore only.
//
// The negative controls: a filter the server cannot state offers no "Select
// all", the plain list sends no archived option, and an analyst session
// shows no Delete.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../lib/toast';
import { onNeedsYouChanged } from '../lib/api';
import type { BulkPlan, BulkPreview, BulkPress } from '../lib/bulkApi';
import type { InvestigationList, InvestigationRow } from '../lib/types';

const row = (id: string, name: string): InvestigationRow => ({
  id,
  name,
  kind: 'suricata',
  verdict: 'needs_more_info',
  conf: 0.5,
  host: '192.0.2.10',
  dst: '198.51.100.7',
  status: 'complete',
  when: '2h',
  ts: new Date(Date.now() - 2 * 3_600_000).toISOString(),
  alertId: `ev-${id}`,
  isPrimary: true,
  fallback: false,
  ranBy: 'scheduler',
});

const list = (rows: InvestigationRow[], total = rows.length): InvestigationList => ({
  rows,
  total,
  running: 0,
  truePositives: 0,
  totalAll: 40,
  active: false,
  limit: 50,
  offset: 0,
});

const plan = (verb: BulkPlan['verb'], applies: number): BulkPlan => ({
  verb,
  applies,
  alerts: null,
  alerts_known: true,
  writes_so: verb === 'acknowledge',
  can_undo: verb !== 'acknowledge',
  skips: [],
  options: {},
});

const preview = (plans: BulkPlan[], count = 2): BulkPreview => ({
  proposal_id: 1,
  token: 'tok-1',
  expires_at: '2026-12-15T10:15:00Z',
  count,
  total: count,
  cap: 2000,
  by_type: { investigation: count },
  digest: 'd',
  sample: [],
  plans,
});

const press = (extra: Partial<BulkPress> = {}): BulkPress => ({
  press_id: 7,
  state: 'done',
  verb: 'dismiss',
  by: 'casey',
  at: '2026-12-15T10:00:00Z',
  reason: '',
  note: '',
  done: 1,
  skipped: [],
  failed: [],
  held_back: 0,
  unconfirmed: 0,
  cause: null,
  remaining: 0,
  count: 1,
  total: 1,
  alerts: 0,
  alerts_planned: null,
  can_undo: true,
  undo_of: null,
  undone_at: null,
  undone_by: null,
  ...extra,
});

const listInvestigations = vi.hoisted(() => vi.fn());
const listSavedViews = vi.hoisted(() => vi.fn());
const bulk = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
}));
const session = vi.hoisted(() => ({ me: null as null | { role: string } }));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  listInvestigations,
  listSavedViews,
}));
vi.mock('../lib/bulkApi', () => bulk);
vi.mock('../lib/investigationCounts', () => ({ countWaitingInWindow: vi.fn().mockResolvedValue(0) }));
vi.mock('../shell/Session', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../shell/Session')>()),
  useSession: () => ({ me: session.me }),
}));

import { Investigations } from './Investigations';

function Probe() {
  const location = useLocation();
  return <div data-testid="loc">{location.search}</div>;
}

const mount = (url: string) =>
  render(
    <MemoryRouter initialEntries={[url]}>
      <ToastProvider>
        <Investigations />
        <Probe />
      </ToastProvider>
    </MemoryRouter>,
  );

const A = row('INV-A', 'ET POLICY Rule A');
const B = row('INV-B', 'ET POLICY Rule B');

beforeEach(() => {
  listInvestigations.mockReset();
  listInvestigations.mockResolvedValue(list([A, B]));
  listSavedViews.mockReset();
  listSavedViews.mockResolvedValue([]);
  for (const fn of Object.values(bulk)) fn.mockReset();
  bulk.previewBulk.mockResolvedValue(preview([plan('acknowledge', 0), plan('dismiss', 2), plan('archive', 2)]));
  bulk.executeBulk.mockResolvedValue(press({ done: 2, count: 2 }));
  session.me = null;
});

/** Select the rows of the list: the header box is the first checkbox. */
async function selectRows(n: number) {
  await screen.findByTestId('inv-name-INV-A');
  const boxes = screen.getAllByRole('checkbox');
  for (let i = 1; i <= n; i += 1) fireEvent.click(boxes[i]);
}

/** The Dismiss button of the bar, after the operator picked a reason. */
async function dismissReady() {
  fireEvent.change(await screen.findByTestId('bulk-dismiss-reason'), { target: { value: 'expected' } });
  const button = (await screen.findByTestId('bulk-dismiss')) as HTMLButtonElement;
  await waitFor(() => expect(button.disabled).toBe(false));
  return button;
}

describe('the row boxes of the Investigations list', () => {
  // Review F4: each box had the name "Select" from its title, so 25 boxes
  // shared one name. Alerts, Hosts, Leads and Campaigns name the row.
  it('name each box with the name of its row', async () => {
    mount('/investigations');
    await screen.findByTestId('inv-name-INV-A');
    expect(screen.getByRole('checkbox', { name: /^Select ET POLICY Rule A, / })).toBeTruthy();
    expect(screen.getByRole('checkbox', { name: /^Select ET POLICY Rule B, / })).toBeTruthy();
    expect(screen.queryByRole('checkbox', { name: 'Select' })).toBeNull();
  });
});

describe('the bulk bar of the Investigations list', () => {
  it('states the counts of the server plan on each verb, then Investigate again and Delete', async () => {
    mount('/investigations?range=30d');
    await selectRows(2);
    await waitFor(() => expect(bulk.previewBulk).toHaveBeenCalled());
    const req = bulk.previewBulk.mock.calls[0][0];
    expect(req.scope).toBe('investigations');
    expect(req.filter).toBeUndefined();
    expect([...req.ids].sort((a: { id: string }, b: { id: string }) => a.id.localeCompare(b.id))).toEqual([
      { type: 'investigation', id: 'INV-A' },
      { type: 'investigation', id: 'INV-B' },
    ]);
    const bar = await screen.findByTestId('bulk-bar');
    await waitFor(() => expect(within(bar).getByTestId('bulk-dismiss').textContent).toBe('Dismiss 2 investigations'));
    expect(within(bar).getByTestId('bulk-archive').textContent).toBe('Archive 2 investigations');
    expect((within(bar).getByTestId('bulk-acknowledge') as HTMLButtonElement).disabled).toBe(true);
    expect(within(bar).getByRole('button', { name: /Investigate again \(2\)/ })).toBeTruthy();
    expect(within(bar).getByRole('button', { name: 'Delete' })).toBeTruthy();
    // The old client loop is gone.
    expect(screen.queryByRole('button', { name: /Dismiss actions/ })).toBeNull();
  });

  // Dogfood 2026-12-16 (blocker): the selection strip lay over the bulk bar
  // in a holder of no height, and no verb of the bar took a click. The fix
  // gave the strip its own row, and the first tick moved each row down
  // about 115 px (recheck finding 16). The count, the verbs and Clear are
  // now one bar at the bottom of the window (bulk-chat round 2).
  it('states the count, the verbs and Clear in the one bar, and the toolbar draws no strip', async () => {
    mount('/investigations?range=30d');
    await selectRows(1);
    const bar = await screen.findByTestId('inv-bulk-bar');
    expect(bar.hasAttribute('data-selection-bar')).toBe(true);
    const strip = within(bar).getByTestId('list-toolbar-selection');
    expect(strip.textContent).toContain('1 selected');
    expect(within(bar).getByTestId('bulk-dismiss')).toBeTruthy();
    expect(within(bar).getByRole('button', { name: 'Clear' })).toBeTruthy();
    expect(screen.queryByTestId('list-toolbar-selection-holder')).toBeNull();
    expect(screen.getAllByTestId('list-toolbar-selection')).toHaveLength(1);
  });

  // Panel 1.6.2, M1: a bulk Dismiss of investigations asks for a reason.
  it('presses Dismiss after a picked reason with no dialog, and reads the list again', async () => {
    mount('/investigations?range=30d');
    await selectRows(2);
    await screen.findByTestId('bulk-dismiss-reason');
    expect((screen.getByTestId('bulk-dismiss') as HTMLButtonElement).disabled).toBe(true);
    const button = await dismissReady();
    const reads = listInvestigations.mock.calls.length;
    fireEvent.click(button);
    await waitFor(() => expect(bulk.executeBulk).toHaveBeenCalledTimes(1));
    expect(bulk.executeBulk.mock.calls[0][0]).toMatchObject({
      token: 'tok-1',
      verb: 'dismiss',
      expected: 2,
      reason: 'expected',
    });
    expect(screen.queryByRole('dialog')).toBeNull();
    await waitFor(() => expect(listInvestigations.mock.calls.length).toBeGreaterThan(reads));
    expect(await screen.findByText(/Dismissed 2 items\./)).toBeTruthy();
  });

  it('announces a change of Needs you after a press', async () => {
    const heard = vi.fn();
    const off = onNeedsYouChanged(heard);
    try {
      mount('/investigations?range=30d');
      await selectRows(2);
      const button = await dismissReady();
      fireEvent.click(button);
      await waitFor(() => expect(bulk.executeBulk).toHaveBeenCalledTimes(1));
      await waitFor(() => expect(heard).toHaveBeenCalled());
    } finally {
      off();
    }
  });

  it('sends the filter of the list after "Select all that match the filter"', async () => {
    listInvestigations.mockResolvedValue(list([A, B], 340));
    mount('/investigations?range=7d&verdict=needs_more_info&q=beacon');
    await selectRows(2);
    const strip = screen.getByTestId('list-toolbar-selection');
    fireEvent.click(within(strip).getByRole('button', { name: /Select all 340/ }));
    await waitFor(() =>
      expect(bulk.previewBulk.mock.calls.some(([req]) => req.filter !== undefined)).toBe(true),
    );
    const req = bulk.previewBulk.mock.calls.find(([r]) => r.filter !== undefined)![0];
    expect(req.scope).toBe('investigations');
    expect(req.ids).toBeUndefined();
    expect(req.filter).toMatchObject({
      types: ['investigation'],
      newer_than_minutes: 7 * 24 * 60,
      verdicts: ['needs_more_info'],
      q: 'beacon',
      archived: false,
      reasons: [],
    });
    // Re-investigate and Delete act on ids, so they leave the bar.
    expect(screen.queryByRole('button', { name: /Investigate again/ })).toBeNull();
  });

  it('NEGATIVE CONTROL: a filter the server cannot state offers no "Select all"', async () => {
    listInvestigations.mockResolvedValue(list([A, B], 340));
    mount('/investigations?range=7d&status=complete');
    await selectRows(2);
    const strip = screen.getByTestId('list-toolbar-selection');
    expect(within(strip).queryByRole('button', { name: /Select all/ })).toBeNull();
  });

  it('shows the archived investigations under the chip "Archived", with Restore only', async () => {
    bulk.previewBulk.mockResolvedValue(preview([plan('restore', 2)]));
    mount('/investigations?range=30d');
    await screen.findByTestId('inv-name-INV-A');
    // NEGATIVE CONTROL: the plain list asks for no archived option.
    expect(listInvestigations.mock.calls.every(([, opts]) => opts === undefined)).toBe(true);
    fireEvent.click(screen.getByTestId('inv-archived-chip'));
    await waitFor(() =>
      expect(listInvestigations.mock.calls.some(([, opts]) => opts?.archived === 'only')).toBe(true),
    );
    await waitFor(() => expect(screen.getByTestId('loc').textContent).toContain('archived=only'));
    await selectRows(2);
    const bar = await screen.findByTestId('bulk-bar');
    await waitFor(() => expect(within(bar).getByTestId('bulk-restore').textContent).toBe('Restore 2 investigations'));
    expect(within(bar).queryByTestId('bulk-archive')).toBeNull();
  });

  it('NEGATIVE CONTROL: an analyst session shows no Delete', async () => {
    session.me = { role: 'analyst' };
    mount('/investigations?range=30d');
    await selectRows(1);
    await screen.findByTestId('bulk-bar');
    expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
    expect(screen.getByRole('button', { name: /Investigate again \(1\)/ })).toBeTruthy();
  });
});

// Dogfood round 2, R2-BAR-06: an Undo from the toast and a press that wrote
// nothing dropped the selection of the operator. A second try needed a new
// tick.
describe('the selection after a press of the bottom bar', () => {
  // The row boxes after the head box, ticked.
  const checked = () =>
    screen.getAllByRole('checkbox').slice(1).filter((b) => b.getAttribute('aria-checked') === 'true').length;

  it('keeps the selection after a press that wrote nothing', async () => {
    bulk.executeBulk.mockResolvedValue(
      press({ state: 'failed', done: 0, count: 2, failed: [{ type: 'investigation', id: 'INV-A', reason: 'grid', hint: null }] }),
    );
    mount('/investigations?range=30d');
    await selectRows(2);
    const button = await dismissReady();
    fireEvent.click(button);
    await waitFor(() => expect(bulk.executeBulk).toHaveBeenCalledTimes(1));
    await screen.findByText(/Dismissed 0 items\./);
    expect(screen.getByTestId('inv-bulk-bar')).toBeTruthy();
    expect(checked()).toBe(2);
  });

  it('keeps the rows ticked after the press when the Undo of the toast ends', async () => {
    bulk.executeBulk.mockResolvedValue(press({ done: 1, count: 1 }));
    bulk.undoBulkPress.mockResolvedValue(press({ press_id: 8, undo_of: 7, done: 1, count: 1, can_undo: false }));
    mount('/investigations?range=30d');
    await selectRows(1);
    const button = await dismissReady();
    fireEvent.click(button);
    const undo = await screen.findByRole('button', { name: 'Undo' });
    // The press clears its own selection. The operator ticks the next row.
    await waitFor(() => expect(checked()).toBe(0));
    fireEvent.click(screen.getAllByRole('checkbox')[2]);
    expect(checked()).toBe(1);
    fireEvent.click(undo);
    await screen.findByText(/Undid the dismissal of 1 item\./);
    expect(checked()).toBe(1);
    expect(screen.getByTestId('inv-bulk-bar')).toBeTruthy();
  });

  it('control: a press that wrote clears its selection', async () => {
    mount('/investigations?range=30d');
    await selectRows(2);
    const button = await dismissReady();
    fireEvent.click(button);
    await screen.findByText(/Dismissed 2 items\./);
    await waitFor(() => expect(checked()).toBe(0));
  });
});
