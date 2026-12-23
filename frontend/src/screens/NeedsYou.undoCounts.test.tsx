// Round 3, Q1 and Q2: the counts of Needs you split during an undo. 300 ms
// after the key u restored a dismissal, the sidebar, the bell and the type
// filter read 12, while the page header read 11 and the group heading read
// "3 wait · 1 decided on this page". After "Put back" in the fold "Decided in
// this session" the fold row vanished at once, and nothing confirmed the
// undo until the row came back about 3 s later.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { FOLD_PUT_BACK_LINE, NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getNeedsYouItems: vi.fn(),
    getNeedsYouCount: vi.fn(),
    getActionScope: vi.fn(),
    dismissAction: vi.fn(),
    restoreAction: vi.fn(),
    getDismissScope: vi.fn(),
    undoHandled: vi.fn(),
  };
});
import {
  dismissAction,
  emitNeedsYouChanged,
  getActionScope,
  getDismissScope,
  getNeedsYouCount,
  getNeedsYouItems,
  restoreAction,
  undoHandled,
  type NeedsYouCount,
  type NeedsYouItem,
} from '../lib/api';
import { readReceipts, writeReceipts, type StoredReceipt } from '../lib/sessionReceipts';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';

/** The key d on a true positive row opens the confirm of the Dismiss (review
 *  2 B5). The test confirms it. */
async function confirmKeyDismiss() {
  const confirm = await screen.findByRole('button', { name: 'Confirm dismiss' });
  await waitFor(() => expect(confirm).toBeEnabled());
  fireEvent.click(confirm);
}

const ESCALATE = {
  investigationId: 'run-tp',
  index: 0,
  actionId: 'a0',
  type: 'escalate',
  label: 'Escalate to case',
  writes: 'Opens a case in Security Onion.',
  target: 'ET EXPLOIT Example Upload Request',
  targetType: 'alert',
  alertCount: 1,
  alertCountFromScope: false,
  executable: true,
  reason: null,
};

const TP: NeedsYouItem = {
  type: 'investigation',
  id: 'run-tp',
  title: 'ET EXPLOIT Example Upload Request',
  detail: '1 recommended action waits.',
  since: '2026-08-12T10:00:00Z',
  eventAt: '2026-08-12T10:00:00Z',
  href: '/investigation/run-tp',
  stage: null,
  verdict: 'true_positive',
  action: { label: 'Escalate to case', writes: 'Opens a case in Security Onion.' },
  actions: [ESCALATE],
  part: 'threat',
  ageGroup: 'older',
};

const OTHER: NeedsYouItem = {
  ...TP,
  id: 'run-two',
  title: 'ET POLICY Example Download',
  href: '/investigation/run-two',
  actions: [{ ...ESCALATE, investigationId: 'run-two', target: 'ET POLICY Example Download' }],
};

/** Two investigations wait, and one rule: the header shows its part counts. */
const TWO: NeedsYouCount = {
  leads_needing_decision: 0,
  campaigns: 0,
  unread_shadow_hits: 0,
  untriaged_groups: 0,
  needs_more_info: 0,
  pending_actions: 2,
  investigations_waiting: 2,
  rules_waiting: 1,
  decisions: 3,
  threat_decisions: 2,
  housekeeping_decisions: 1,
  review: 0,
  total: 3,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
};
const ONE: NeedsYouCount = { ...TWO, investigations_waiting: 1, decisions: 2, threat_decisions: 1, total: 2 };

/** The answers of the server by the phase of the test. Each read of one
 *  phase gets the same answer: the page can read more than once for one
 *  write. */
function phased<T>(answers: Record<string, T | Promise<T>>, phase: { now: string }) {
  return () => Promise.resolve(answers[phase.now]);
}

function deferred<T>() {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

function mount() {
  return render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ShellProvider>
        <ToastProvider>
          <NeedsYou />
        </ToastProvider>
      </ShellProvider>
    </MemoryRouter>,
  );
}

const press = (key: string) => act(() => void fireEvent.keyDown(window, { key }));

/** Every count of the page and of the shell, as one record. */
function counts() {
  return {
    total: screen.getByTestId('needs-you-total').textContent,
    threat: screen.getByTestId('needs-you-count-threat').textContent,
    filter: screen.getByTestId('needs-you-filter-investigation').textContent,
    heading: screen.getAllByTestId('needs-you-group-heading').map((h) => h.textContent),
    timeline: screen.getByTestId('queue-timeline-older').firstElementChild?.textContent,
  };
}

const WAITS_TWO = {
  total: '2 decisions wait on you.',
  threat: '2Threat decisions',
  filter: 'Investigations2',
  heading: ['True positive investigations'],
  timeline: 'Older · 2',
};

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getDismissScope).mockResolvedValue({ leaves: ['run-tp'] });
  vi.mocked(getActionScope).mockResolvedValue({ tool: 'escalate', scope: 'alert', count: 1, hosts: 1, held: 0, rangeLabel: '', sentence: '', cases: [] } as never);
  // The writes of the console announce the change after the server stored
  // it, as lib/api.ts does.
  vi.mocked(dismissAction).mockImplementation(async () => {
    emitNeedsYouChanged();
    return { dismissed: true, by: 'analyst', at: '2026-11-23T08:37:00Z' } as never;
  });
  vi.mocked(restoreAction).mockImplementation(async () => {
    emitNeedsYouChanged();
    return { dismissed: false, by: 'analyst', at: '2026-11-23T08:38:00Z' } as never;
  });
  vi.mocked(undoHandled).mockImplementation(async () => {
    emitNeedsYouChanged();
    return { needsYouHandled: null, canUndoHandled: false } as never;
  });
});

afterEach(() => {
  cleanup();
  sessionStorage.clear();
  for (const fn of [getNeedsYouItems, getNeedsYouCount, getActionScope, dismissAction, restoreAction, getDismissScope, undoHandled]) {
    vi.mocked(fn).mockReset();
  }
});

describe('every count moves in the frame of an undo by the key u (Q1)', () => {
  it('puts the item back on the header, the group heading, the type filter and the part count at once', async () => {
    const phase = { now: 'start' };
    const countAfterUndo = deferred<NeedsYouCount>();
    vi.mocked(getNeedsYouCount).mockImplementation(
      phased({ start: TWO, dismissed: ONE, undone: countAfterUndo.promise, landed: TWO }, phase),
    );
    const listAfterUndo = deferred<{ items: NeedsYouItem[]; total: number }>();
    const both = { items: [TP, OTHER], total: 2 };
    vi.mocked(getNeedsYouItems).mockImplementation(
      // The read after the Dismiss leaves the item out: the page holds its row.
      phased({ start: both, dismissed: { items: [OTHER], total: 1 }, undone: listAfterUndo.promise, landed: both }, phase),
    );
    vi.mocked(dismissAction).mockImplementation(async () => {
      phase.now = 'dismissed';
      emitNeedsYouChanged();
      return { dismissed: true, by: 'analyst', at: '2026-11-23T08:37:00Z' } as never;
    });
    vi.mocked(restoreAction).mockImplementation(async () => {
      phase.now = 'undone';
      emitNeedsYouChanged();
      return { dismissed: false, by: 'analyst', at: '2026-11-23T08:38:00Z' } as never;
    });
    mount();
    await waitFor(() => expect(counts()).toEqual(WAITS_TWO));
    press('j');
    press('d');
    await confirmKeyDismiss();
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-tp', 0));
    const row = screen.getAllByTestId('needs-you-item')[0];
    await within(row).findByTestId('needs-you-item-dismissed');
    await waitFor(() => expect(row).toHaveAttribute('data-held', 'true'));
    // NEGATIVE CONTROL: after the Dismiss every count takes the item off.
    await waitFor(() =>
      expect(counts()).toEqual({
        total: '1 decision waits on you.',
        threat: '1Threat decisions',
        filter: 'Investigations1',
        heading: ['True positive investigations · 1 waits · 1 decided on this page'],
        timeline: 'Older · 1',
      }),
    );
    press('u');
    await waitFor(() => expect(restoreAction).toHaveBeenCalledWith('run-tp', 0));
    // The count read and the list read of the Undo have not landed. Every
    // count of the page and of the shell holds the item again.
    await waitFor(() => expect(counts()).toEqual(WAITS_TWO));
    // The row keeps its receipt with the busy Undo until the list read lands.
    expect(within(row).getByRole('button', { name: 'Undo the dismissal' })).toHaveAttribute('aria-busy', 'true');
    // The reads land with the item in them: no count adds it a second time.
    phase.now = 'landed';
    await act(async () => countAfterUndo.resolve(TWO));
    await act(async () => listAfterUndo.resolve(both));
    await screen.findByTestId('waiting-action-run-tp-0');
    expect(counts()).toEqual(WAITS_TWO);
  });
});

/** The receipt of a mark of an item that the list no longer shows. */
const STORED: StoredReceipt = {
  key: 'investigation:run-tp',
  row: 'investigation:run-tp',
  headline: 'ET EXPLOIT Example Upload Request',
  href: '/investigation/run-tp',
  sentence: 'analyst marked this investigation as handled at 2026-11-23 08:37 UTC.',
  at: new Date().toISOString(),
  undo: { kind: 'handled', id: 'run-tp' },
  place: {
    type: 'investigation',
    id: 'run-tp',
    title: TP.title,
    detail: TP.detail,
    since: TP.since,
    href: TP.href,
    stage: null,
    verdict: 'true_positive',
    part: 'threat',
    ageGroup: 'older',
    eventAt: TP.eventAt,
  },
};

describe('a put back from the fold "Decided in this session" (Q1, Q2)', () => {
  it('keeps one status line in place of the fold row, and every count takes the item back at the press', async () => {
    writeReceipts([STORED]);
    const phase = { now: 'start' };
    const countAfterUndo = deferred<NeedsYouCount>();
    vi.mocked(getNeedsYouCount).mockImplementation(
      phased({ start: ONE, undone: countAfterUndo.promise, landed: TWO }, phase),
    );
    const listAfterUndo = deferred<{ items: NeedsYouItem[]; total: number }>();
    const both = { items: [TP, OTHER], total: 2 };
    vi.mocked(getNeedsYouItems).mockImplementation(
      phased({ start: { items: [OTHER], total: 1 }, undone: listAfterUndo.promise, landed: both }, phase),
    );
    vi.mocked(undoHandled).mockImplementation(async () => {
      phase.now = 'undone';
      emitNeedsYouChanged();
      return { needsYouHandled: null, canUndoHandled: false } as never;
    });
    mount();
    const fold = await screen.findByTestId('needs-you-decided');
    // NEGATIVE CONTROL: before the press the item counts nowhere.
    await waitFor(() =>
      expect(counts()).toEqual({
        total: '1 decision waits on you.',
        threat: '1Threat decisions',
        filter: 'Investigations1',
        heading: ['True positive investigations'],
        timeline: 'Older · 1',
      }),
    );
    expect(within(fold).queryByRole('status')).toBeNull();
    fireEvent.click(within(fold).getByText('Decided in this session · 1'));
    fireEvent.click(within(fold).getByRole('button', { name: 'Put back in Needs you' }));
    await waitFor(() => expect(undoHandled).toHaveBeenCalledWith('run-tp'));
    // The fold stays with one status line at the place of the row.
    const line = await within(fold).findByRole('status');
    expect(line).toHaveTextContent(FOLD_PUT_BACK_LINE);
    expect(within(fold).queryByTestId('needs-you-decided-item')).toBeNull();
    // The page writes the session store in an effect of the render.
    await waitFor(() => expect(readReceipts()).toEqual([]));
    // The reads of the undo have not landed: every count holds the item.
    await waitFor(() => expect(counts()).toEqual(WAITS_TWO));
    expect(within(fold).getByRole('status')).toHaveTextContent(FOLD_PUT_BACK_LINE);
    // The list read lands: the row is in the list, the line and the fold go,
    // and no count adds the item a second time.
    phase.now = 'landed';
    await act(async () => countAfterUndo.resolve(TWO));
    await act(async () => listAfterUndo.resolve(both));
    await screen.findByTestId('waiting-action-run-tp-0');
    expect(screen.queryByTestId('needs-you-decided')).toBeNull();
    expect(counts()).toEqual(WAITS_TWO);
  });
});
