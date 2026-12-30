// Bulk decisions on the leads list (owner, 2026-10-20). Every lead decision
// was one lead at a time. The Hunts page now selects leads like the Alerts,
// Investigations and Hosts lists select their rows, and one press dismisses,
// hunts or reopens the selection.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getLeads: vi.fn(),
  getLeadCounts: vi.fn(),
  getNeedsYou: vi.fn(),
  bulkDismissLeads: vi.fn(),
  bulkReopenLeads: vi.fn(),
  bulkHuntLeads: vi.fn(),
  bulkDismissLeadsAgain: vi.fn(),
  getLeadBulkHuntPlan: vi.fn(),
}));
// Dismiss and Archive go through the bulk bar (bulk plan, decision 19).
vi.mock('../lib/bulkApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/bulkApi')>()),
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
}));

import {
  bulkDismissLeads,
  bulkDismissLeadsAgain,
  bulkHuntLeads,
  bulkReopenLeads,
  getLeadBulkHuntPlan,
  getLeadCounts,
  getLeads,
  getNeedsYou,
  type Lead,
} from '../lib/api';
import { executeBulk, previewBulk, type BulkPreview } from '../lib/bulkApi';
import { ToastProvider } from '../lib/toast';
import { SelectionBarProvider, SelectionBarSlot } from './SelectionBar';
import { leadCountsOf } from '../test/leadCounts';
import {
  LEAD_BULK_HUNT_CAP,
  LeadsStrip,
  dismissConfirmText,
  huntConfirmText,
  reopenConfirmText,
} from './LeadsStrip';

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

let nextId = 1;
const lead = (over: Partial<Lead> = {}): Lead => {
  const id = over.id ?? nextId++;
  return {
    id,
    status: 'open',
    formed_at: iso(2 * HOUR),
    updated_at: `2026-10-20T08:00:${String(id).padStart(2, '0')}Z`,
    entities: [['host', `192.0.2.${id}`]],
    kinds: ['novel_destination', 'off_hours'],
    weight_at_formation: 0.9,
    scope_count: 1,
    hunt_id: null,
    shadow: false,
    single_signal: false,
    observations: [],
    hunt_queued: false,
    ...over,
  };
};

const mount = (path = '/hunts') =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/hunts" element={<LeadsStrip paramBound />} />
      </Routes>
    </MemoryRouter>,
  );

const byTab = (rows: Partial<Record<string, Lead[]>>) => {
  vi.mocked(getLeads).mockImplementation(async (status = 'open') => rows[status] ?? []);
  vi.mocked(getLeadCounts).mockImplementation(async () =>
    leadCountsOf((status) => (rows[status] ?? []).length),
  );
};

const bar = () => screen.getByTestId('leads-bulk-bar');
const confirmBox = () => screen.getByRole('dialog');

/** The preview of the server for the selected leads: each verb applies to each lead. */
function leadPreview(n: number): BulkPreview {
  const plan = (verb: 'dismiss' | 'archive') => ({
    verb,
    applies: n,
    alerts: null,
    alerts_known: true,
    writes_so: false,
    can_undo: true,
    skips: [],
    options: verb === 'dismiss' ? { reasons: [{ value: 'lab_host', label: 'Lab or test host' }] } : {},
  });
  return {
    proposal_id: 1,
    token: 'tok',
    expires_at: '2026-12-15T10:15:00Z',
    count: n,
    total: n,
    cap: 2000,
    by_type: { lead: n },
    digest: 'd',
    sample: [],
    plans: [plan('dismiss'), plan('archive')],
  };
}

beforeEach(() => {
  nextId = 1;
  vi.mocked(previewBulk)
    .mockReset()
    .mockImplementation(async (req) => leadPreview(req.ids?.length ?? 0));
  vi.mocked(executeBulk).mockReset();
  vi.mocked(getNeedsYou).mockReset().mockRejectedValue(new Error('offline'));
  vi.mocked(getLeads).mockReset();
  vi.mocked(getLeadCounts).mockReset();
  vi.mocked(bulkDismissLeads).mockReset();
  vi.mocked(bulkReopenLeads).mockReset();
  vi.mocked(bulkHuntLeads).mockReset();
  vi.mocked(bulkDismissLeadsAgain).mockReset();
  vi.mocked(getLeadBulkHuntPlan)
    .mockReset()
    .mockResolvedValue({
      cap: 3,
      typical_run: { lowMin: 5, highMin: 8, medianMin: 6, samples: 20 },
    });
});

afterEach(() => {
  vi.useRealTimers();
});

describe('the selection on the leads list', () => {
  it('selects one lead, then every lead on the list, then none', async () => {
    const rows = [lead(), lead(), lead()];
    byTab({ needs_decision: rows });
    mount();
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Select lead 1' }));
    expect(within(bar()).getByTestId('list-toolbar-selection').textContent).toContain(
      '1 selected',
    );
    // hunt-x12 (review 2026-12-06): the strip of the leads drew taller and
    // with no shadow. Each list now uses the one bar at the bottom of the
    // window (bulk-chat round 2).
    expect(bar().hasAttribute('data-selection-bar')).toBe(true);
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select the 3 leads on this list' }));
    expect(within(bar()).getByTestId('list-toolbar-selection').textContent).toContain(
      '3 selected',
    );
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select the 3 leads on this list' }));
    expect(screen.queryByTestId('leads-bulk-bar')).toBeNull();
  });

  // Review 2026-12-06, hunt-x12: a tick inserted the bar above the list and
  // moved each row down 75 px under the pointer. The bar then lay over the
  // head row and stuck to the top. It is now the one bar at the bottom of the
  // window, in the slot of the shell (bulk-chat round 2).
  it('puts the bar at the bottom of the window, so a tick moves no row', async () => {
    byTab({ needs_decision: [lead(), lead()] });
    render(
      <ToastProvider>
        <SelectionBarProvider>
          <main data-testid="page">
            <MemoryRouter initialEntries={['/hunts']}>
              <Routes>
                <Route path="/hunts" element={<LeadsStrip paramBound />} />
              </Routes>
            </MemoryRouter>
          </main>
          <SelectionBarSlot />
        </SelectionBarProvider>
      </ToastProvider>,
    );
    const box = await screen.findByRole('checkbox', { name: 'Select lead 2' });
    const list = box.closest('ul')!;
    const before = list.previousElementSibling;
    const head = screen.getByTestId('leads-heading').parentElement!;
    fireEvent.click(box);
    expect(await screen.findByTestId('leads-bulk-bar')).toBeTruthy();
    // The bar is out of the page, in the slot, and the list keeps the
    // element before it. The head row does not stick.
    expect(screen.getByTestId('selection-bar-slot')).toContainElement(bar());
    expect(screen.getByTestId('page')).not.toContainElement(bar());
    expect(list.previousElementSibling).toBe(before);
    expect(head.className).not.toContain('sticky');
    // The bulk buttons are the one Button of the console, with no literal colour.
    // The preview of the server fills the first verb that applies.
    const dismiss = () => within(bar()).getByRole('button', { name: /^Dismiss/ });
    await waitFor(() => expect(dismiss().getAttribute('data-variant')).toBe('primary'));
    expect(dismiss().getAttribute('style')).toBeNull();
  });

  it('clears the selection when the tab changes', async () => {
    byTab({ needs_decision: [lead()], closed: [lead({ status: 'dismissed', dismissed_reason: 'lab_host' })] });
    mount();
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Select lead 1' }));
    fireEvent.click(screen.getByRole('button', { name: /^Closed/ }));
    await screen.findByRole('checkbox', { name: 'Select lead 2' });
    expect(screen.queryByTestId('leads-bulk-bar')).toBeNull();
  });

  it('offers the actions of each tab', async () => {
    byTab({
      needs_decision: [lead()],
      closed: [lead({ status: 'dismissed', dismissed_reason: 'lab_host' })],
      in_progress: [lead({ status: 'hunting', hunt_id: 'h-1', hunt_status: 'running' })],
    });
    mount();
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Select lead 1' }));
    // Dismiss and Archive are the verbs of the bulk bar, with the counts of the server.
    expect(await within(bar()).findByRole('button', { name: 'Dismiss 1 lead' })).toBeTruthy();
    expect(within(bar()).getByRole('button', { name: 'Archive 1 lead' })).toBeTruthy();
    expect(within(bar()).getByRole('button', { name: 'Hunt (1)' })).toBeTruthy();
    expect(within(bar()).queryByRole('button', { name: /^Reopen/ })).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /^Closed/ }));
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Select lead 2' }));
    expect(within(bar()).getByRole('button', { name: 'Reopen (1)' })).toBeTruthy();
    expect(within(bar()).queryByRole('button', { name: /^Hunt/ })).toBeNull();

    // A lead under a running hunt takes no Hunt and no Reopen. The server
    // plan of the bulk bar skips its dismissal.
    fireEvent.click(screen.getByRole('button', { name: /^In progress/ }));
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Select lead 3' }));
    expect(within(bar()).queryByRole('button', { name: /^Hunt/ })).toBeNull();
    expect(within(bar()).getByTestId('bulk-archive')).toBeTruthy();
  });

  it('has no checkboxes on a host page', async () => {
    vi.mocked(getLeads).mockResolvedValue([lead()]);
    vi.mocked(getLeadCounts).mockResolvedValue(leadCountsOf(() => 1, { entity: '192.0.2.1' }));
    render(
      <MemoryRouter>
        <LeadsStrip entityKey="192.0.2.1" status="all" />
      </MemoryRouter>,
    );
    await screen.findByTestId('lead-1');
    expect(screen.queryByRole('checkbox')).toBeNull();
  });
});

describe('the keyboard', () => {
  it('reaches the row checkbox with Tab and toggles it with space', async () => {
    const user = userEvent.setup();
    byTab({ needs_decision: [lead(), lead()] });
    mount();
    await screen.findByRole('checkbox', { name: 'Select the 2 leads on this list' });
    // The select-all box, the tabs and the chip of the Archived view sit in
    // the head of the list. The next stop after the chip is the checkbox of
    // the first row.
    screen.getByTestId('leads-archived-chip').focus();
    await user.tab();
    const first = screen.getByRole('checkbox', { name: 'Select lead 1' });
    expect(document.activeElement).toBe(first);
    await user.keyboard(' ');
    expect(first.getAttribute('aria-checked')).toBe('true');
    // The bar is in the tab order too.
    expect(within(bar()).getByTestId('bulk-dismiss').tabIndex).toBe(0);
    await user.keyboard(' ');
    expect(first.getAttribute('aria-checked')).toBe('false');
  });
});

describe('the bulk Dismiss', () => {
  // Bulk plan, decision 19: Dismiss of leads is a press of the bulk bar. The
  // reason sits in the bar, the press opens no dialog, and the server replays
  // the bulk dismiss of the leads.
  it('sends the selected leads with their change tokens and the reason, and opens no dialog', async () => {
    const rows = [lead(), lead()];
    byTab({ needs_decision: rows });
    vi.mocked(executeBulk).mockResolvedValue({
      press_id: 9,
      state: 'done',
      verb: 'dismiss',
      by: 'casey',
      at: '2026-12-15T10:00:00Z',
      reason: 'lab_host',
      note: '',
      done: 2,
      skipped: [],
      failed: [],
      held_back: 0,
      unconfirmed: 0,
      cause: null,
      remaining: 0,
      count: 2,
      total: 2,
      alerts: 0,
      alerts_planned: null,
      can_undo: true,
      undo_of: null,
      undone_at: null,
      undone_by: null,
    });
    mount();
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Select the 2 leads on this list' }));
    const press = await within(bar()).findByRole('button', { name: 'Dismiss 2 leads' });
    expect(vi.mocked(previewBulk).mock.lastCall?.[0]).toEqual({
      scope: 'leads',
      ids: rows.map((r) => ({ type: 'lead', id: String(r.id), seen: r.updated_at })),
    });
    // The reason of the plan is the list of the server, and Dismiss waits on it.
    expect((press as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(within(bar()).getByTestId('bulk-dismiss-reason'), { target: { value: 'lab_host' } });
    fireEvent.click(within(bar()).getByRole('button', { name: 'Dismiss 2 leads' }));
    await waitFor(() =>
      expect(executeBulk).toHaveBeenCalledWith(
        expect.objectContaining({ token: 'tok', verb: 'dismiss', expected: 2, reason: 'lab_host' }),
      ),
    );
    expect(screen.queryByRole('dialog')).toBeNull();
    // The old route of the strip is not called.
    expect(bulkDismissLeads).not.toHaveBeenCalled();
  });
});

describe('the bulk Hunt', () => {
  it('states the cap, the count, the measured time, the skips and the missing Undo', async () => {
    const fresh = [lead(), lead(), lead(), lead(), lead()];
    const inFlight = lead({ status: 'hunting', hunt_id: 'h-6', hunt_status: 'running' });
    const hunted = lead({ status: 'hunting', hunt_id: 'h-7', hunt_status: 'complete' });
    byTab({ all: [...fresh, inFlight, hunted] });
    mount('/hunts?leads=all');
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Select lead 1' }));
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select lead 6' }));
    for (const id of [2, 3, 4, 5, 7]) {
      fireEvent.click(screen.getByRole('checkbox', { name: `Select lead ${id}` }));
    }
    fireEvent.click(within(bar()).getByRole('button', { name: 'Hunt (6)' }));
    await waitFor(() => expect(confirmBox().textContent).toContain('Hunts on this grid take'));
    const text = confirmBox().textContent ?? '';
    expect(text).toContain(`Start ${LEAD_BULK_HUNT_CAP} hunts on leads 1, 2 and 3.`);
    expect(text).toContain('Each hunt is a model run. One press starts at most 3 hunts.');
    expect(text).toContain(
      'Hunts on this grid take 5 to 8 minutes. The time comes from the last 20 finished hunts.',
    );
    expect(text).toContain('Press Hunt again for the other 3 leads.');
    expect(text).toContain('The press skips 1 lead with a hunt in progress.');
    expect(text).toContain('A hunt start has no Undo. You can cancel a hunt on its page.');

    vi.mocked(bulkHuntLeads).mockResolvedValue({
      action: 'hunt',
      done: [
        { id: 1, hunt_id: 'new-1' },
        { id: 2, hunt_id: 'new-2' },
        { id: 3, hunt_id: 'new-3' },
      ],
      skipped: [
        { id: 6, reason: 'hunt_running', hint: 'A hunt runs on this lead.' },
        { id: 4, reason: 'over_cap', hint: 'One press starts at most 3 hunts.' },
        { id: 5, reason: 'over_cap', hint: 'One press starts at most 3 hunts.' },
        { id: 7, reason: 'over_cap', hint: 'One press starts at most 3 hunts.' },
      ],
      failed: [],
      cap: 3,
    });
    fireEvent.click(within(confirmBox()).getByRole('button', { name: 'Start 3 hunts' }));
    const line = await screen.findByTestId('leads-bulk-result');
    expect(line.textContent).toContain('Started 3 hunts.');
    expect(line.textContent).toContain(
      'Skipped 1 lead with a hunt in progress and 3 leads over the cap of 3.',
    );
    expect(within(line).queryByRole('button', { name: /^Undo/ })).toBeNull();
    fireEvent.click(within(line).getByRole('button', { name: 'Show detail' }));
    expect(within(line).getByRole('link', { name: 'Open the hunt of lead 1' }).getAttribute('href')).toBe(
      '/hunts/new-1',
    );
  });

  it('says so when the store holds too few hunts to state a time', async () => {
    vi.mocked(getLeadBulkHuntPlan).mockResolvedValue({ cap: 3, typical_run: null });
    byTab({ needs_decision: [lead()] });
    mount();
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Select lead 1' }));
    fireEvent.click(within(bar()).getByRole('button', { name: 'Hunt (1)' }));
    await waitFor(() =>
      expect(confirmBox().textContent).toContain(
        'soc-ai has too few finished hunts to state a hunt time.',
      ),
    );
    expect(confirmBox().textContent).toContain('Start 1 hunt on lead 1.');
  });
});

describe('the bulk Reopen', () => {
  it('states the Undo and the leads it cannot restore, and Undo dismisses again', async () => {
    const analyst = [
      lead({ status: 'dismissed', dismissed_reason: 'lab_host' }),
      lead({ status: 'dismissed', dismissed_reason: 'known_change' }),
    ];
    const byHunt = lead({ status: 'dismissed', dismissed_reason: 'hunt_clean' });
    const promoted = lead({ status: 'promoted', investigation_id: 'inv-1' });
    byTab({ closed: [...analyst, byHunt, promoted] });
    mount('/hunts?leads=closed');
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Select the 4 leads on this list' }));
    fireEvent.click(within(bar()).getByRole('button', { name: 'Reopen (3)' }));
    const text = confirmBox().textContent ?? '';
    expect(text).toContain('Reopen 3 leads. Each lead goes back to Needs decision.');
    expect(text).toContain('The history of each lead keeps the dismissal.');
    expect(text).toContain('The press skips 1 lead closed by an investigation.');
    expect(text).toContain(
      'You can undo the reopen from the result line for 2 minutes. Undo dismisses each lead again with its last reason.',
    );
    expect(text).toContain('Undo leaves open 1 lead that soc-ai closed after a clean hunt.');

    vi.mocked(bulkReopenLeads).mockResolvedValue({
      action: 'reopen',
      done: [
        { id: 1, updated_at: 't1', previous_reason: 'lab_host' },
        { id: 2, updated_at: 't2', previous_reason: 'known_change' },
        { id: 3, updated_at: 't3', previous_reason: 'hunt_clean' },
      ],
      skipped: [{ id: 4, reason: 'promoted', hint: 'An investigation closed this lead.' }],
      failed: [],
    });
    vi.mocked(bulkDismissLeadsAgain).mockResolvedValue({
      action: 'dismiss_again',
      done: [{ id: 1 }, { id: 2 }],
      skipped: [],
      failed: [],
    });
    fireEvent.click(within(confirmBox()).getByRole('button', { name: 'Reopen 3 leads' }));
    const line = await screen.findByTestId('leads-bulk-result');
    expect(line.textContent).toContain('Reopened 3 of 4 leads.');
    fireEvent.click(within(line).getByRole('button', { name: 'Undo (2)' }));
    await waitFor(() => expect(bulkDismissLeadsAgain).toHaveBeenCalledTimes(1));
    expect(vi.mocked(bulkDismissLeadsAgain).mock.calls[0][0]).toEqual({
      ids: [1, 2],
      expected: 2,
      seen: { '1': 't1', '2': 't2' },
    });
    await waitFor(() =>
      expect(screen.getByTestId('leads-bulk-result').textContent).toContain(
        'Undid the reopen of 2 leads. Each lead has its last reason again.',
      ),
    );
  });
});

describe('the words of the confirms', () => {
  it('names where to reopen a lead that an investigation closed', () => {
    const text = reopenConfirmText({
      action: 'reopen',
      act: [lead({ status: 'dismissed' })],
      skip: [{ lead: lead({ status: 'promoted' }), code: 'promoted' }],
    }).join(' ');
    expect(text).toContain('To reopen a lead that an investigation closed, use the row of that lead.');
  });

  it('names each lead whose earlier hunt found a threat', () => {
    const threat = (id: number) =>
      lead({
        id,
        status: 'hunting',
        hunt_id: `h-${id}`,
        hunt_status: 'complete',
        hunt_outcome: 'threats',
        hunt_threat_count: 1,
      });
    expect(
      dismissConfirmText({ action: 'dismiss', act: [threat(8)], skip: [] }).join(' '),
    ).toContain('An earlier hunt of lead 8 found a threat.');
    expect(
      dismissConfirmText({ action: 'dismiss', act: [threat(8), threat(9)], skip: [] }).join(' '),
    ).toContain('Earlier hunts of leads 8 and 9 found a threat.');
  });

  it('starts hunts on the named leads with no comma', () => {
    const plan = { cap: 3, typical_run: null };
    expect(
      huntConfirmText({ action: 'hunt', act: [lead({ id: 21 }), lead({ id: 16 })], skip: [] }, plan)[0],
    ).toBe('Start 2 hunts on leads 21 and 16.');
    expect(huntConfirmText({ action: 'hunt', act: [lead({ id: 21 })], skip: [] }, plan)[0]).toBe(
      'Start 1 hunt on lead 21.',
    );
  });
});
