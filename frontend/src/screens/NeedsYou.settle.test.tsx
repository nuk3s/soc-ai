// How a decision settles on Needs you (review of the queue lane,
// 2026-12-06). After a press the header, the type filters, the sidebar and
// the bell kept the old total for 1 to 3 s (rq-4). A decided row shrank, and
// the next headline moved under the pointer (rq-3). After an Undo the row was
// a blank dimmed line for about 1 s (rq-5). The expand of the evidence said
// "The verdict cites no field with a stored value." on every range row
// (rq-2).
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou, citedToolWords, leadSentences } from './NeedsYou';
import { withMarks } from '../lib/needsYou';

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
    getInvestigation: vi.fn(),
  };
});
import {
  dismissAction,
  emitNeedsYouChanged,
  getActionScope,
  getDismissScope,
  getInvestigation,
  getNeedsYouCount,
  getNeedsYouItems,
  restoreAction,
  type NeedsYouCount,
  type NeedsYouItem,
} from '../lib/api';
import { ToastProvider } from '../lib/toast';
import type { Investigation } from '../lib/types';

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

const COUNT: NeedsYouCount = {
  leads_needing_decision: 0,
  campaigns: 0,
  unread_shadow_hits: 0,
  untriaged_groups: 0,
  needs_more_info: 0,
  pending_actions: 2,
  investigations_waiting: 2,
  rules_waiting: 0,
  decisions: 2,
  threat_decisions: 2,
  housekeeping_decisions: 0,
  review: 0,
  total: 2,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
};

/** COUNT with one rule that waits too. The header shows its part counts
 *  only when both parts hold items (seams 2026-12-06, S7). */
const COUNT_BOTH: NeedsYouCount = { ...COUNT, rules_waiting: 1, housekeeping_decisions: 1, decisions: 3, total: 3 };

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
      <ToastProvider>
        <NeedsYou />
      </ToastProvider>
    </MemoryRouter>,
  );
}

const rows = () => screen.getAllByTestId('needs-you-item');

async function dismissFirst() {
  const line = await screen.findByTestId('waiting-action-run-tp-0');
  fireEvent.click(within(line).getByRole('button', { name: /Dismiss/ }));
  await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-tp', 0));
}

beforeEach(() => {
  vi.mocked(getDismissScope).mockResolvedValue({ leaves: ['run-tp'] });
  vi.mocked(dismissAction).mockResolvedValue({ dismissed: true, by: 'analyst', at: '2026-11-23T08:37:00Z' } as never);
  vi.mocked(restoreAction).mockResolvedValue({ dismissed: false, by: 'analyst', at: '2026-11-23T08:38:00Z' } as never);
  vi.mocked(getActionScope).mockResolvedValue({ tool: 'escalate', scope: 'alert', count: 1, hosts: 1, held: 0, rangeLabel: '', sentence: '', cases: [] } as never);
});

afterEach(() => {
  cleanup();
  vi.mocked(getNeedsYouItems).mockReset();
  vi.mocked(getNeedsYouCount).mockReset();
  vi.mocked(getActionScope).mockReset();
  vi.mocked(dismissAction).mockReset();
  vi.mocked(restoreAction).mockReset();
  vi.mocked(getDismissScope).mockReset();
  vi.mocked(getInvestigation).mockReset();
});

describe('the count moves at the press on every surface (rq-4)', () => {
  it('takes the decided item off its part, its sum and its type filter before the read lands', async () => {
    const countRead = deferred<NeedsYouCount>();
    vi.mocked(getNeedsYouCount).mockResolvedValueOnce(COUNT_BOTH).mockReturnValueOnce(countRead.promise).mockResolvedValue({
      ...COUNT_BOTH,
      investigations_waiting: 1,
      decisions: 2,
      threat_decisions: 1,
      total: 2,
    });
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TP, OTHER], total: 2 })
      .mockResolvedValue({ items: [OTHER], total: 1 });
    // The write of the console announces the change after the server
    // stored it, as lib/api.ts does.
    vi.mocked(dismissAction).mockImplementation(async () => {
      emitNeedsYouChanged();
      return { dismissed: true, by: 'analyst', at: '2026-11-23T08:37:00Z' } as never;
    });
    mount();
    await waitFor(() => expect(screen.getByTestId('needs-you-count-threat')).toHaveTextContent(/^2Threat decisions/));
    expect(screen.getByTestId('needs-you-filter-investigation')).toHaveTextContent('2');
    await dismissFirst();
    // The count read after the write started and has not landed. Every
    // number moves.
    await waitFor(() => expect(getNeedsYouCount).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getByTestId('needs-you-count-threat')).toHaveTextContent(/^1Threat decisions/));
    expect(screen.getByTestId('needs-you-filter-investigation')).toHaveTextContent('1');
    expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.');
    // NEGATIVE CONTROL: the read lands with the decision in it. The count
    // does not take the item off a second time.
    await act(async () => countRead.resolve({ ...COUNT_BOTH, investigations_waiting: 1, decisions: 2, threat_decisions: 1, total: 2 }));
    await waitFor(() => expect(screen.getByTestId('needs-you-count-threat')).toHaveTextContent(/^1Threat decisions/));
    expect(screen.getByTestId('needs-you-filter-investigation')).toHaveTextContent('1');
  });

  // NEGATIVE CONTROL from the range walk: the read of the Undo landed before
  // the list showed the row again. The mark of the Undo then added 1 to a
  // count that already held it, and the header read 13 of 12.
  it('adds no item back when the read of the Undo landed first', async () => {
    const one = { ...COUNT_BOTH, investigations_waiting: 1, decisions: 2, threat_decisions: 1, total: 2 };
    vi.mocked(getNeedsYouCount)
      .mockResolvedValueOnce(COUNT_BOTH)
      .mockResolvedValueOnce(one)
      .mockResolvedValue(COUNT_BOTH);
    const back = deferred<{ items: NeedsYouItem[]; total: number }>();
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TP, OTHER], total: 2 })
      .mockResolvedValueOnce({ items: [OTHER], total: 1 })
      .mockReturnValueOnce(back.promise)
      .mockResolvedValue({ items: [TP, OTHER], total: 2 });
    vi.mocked(dismissAction).mockImplementation(async () => {
      emitNeedsYouChanged();
      return { dismissed: true, by: 'analyst', at: '2026-11-23T08:37:00Z' } as never;
    });
    vi.mocked(restoreAction).mockImplementation(async () => {
      emitNeedsYouChanged();
      return { dismissed: false, by: 'analyst', at: '2026-11-23T08:38:00Z' } as never;
    });
    mount();
    await waitFor(() => expect(screen.getByTestId('needs-you-count-threat')).toHaveTextContent(/^2Threat decisions/));
    await dismissFirst();
    await waitFor(() => expect(getNeedsYouCount).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getByTestId('needs-you-count-threat')).toHaveTextContent(/^1Threat decisions/));
    const receipt = await within(rows()[0]).findByTestId('needs-you-item-dismissed');
    fireEvent.click(within(receipt).getByRole('button', { name: 'Undo the dismissal' }));
    // The count read of the Undo lands first, with the item in it.
    await waitFor(() => expect(getNeedsYouCount).toHaveBeenCalledTimes(3));
    await waitFor(() => expect(screen.getByTestId('needs-you-count-threat')).toHaveTextContent(/^2Threat decisions/));
    // Then the list shows the row again.
    await act(async () => back.resolve({ items: [TP, OTHER], total: 2 }));
    await screen.findByTestId('waiting-action-run-tp-0');
    expect(screen.getByTestId('needs-you-count-threat')).toHaveTextContent(/^2Threat decisions/);
    expect(screen.getByTestId('needs-you-filter-investigation')).toHaveTextContent('2');
  });

  it('changes the part, the sum and the threat part, and leaves an unknown part unknown', () => {
    const out = withMarks(COUNT, [{ part: 'investigations_waiting', delta: -1 }]);
    expect([out.investigations_waiting, out.decisions, out.threat_decisions, out.housekeeping_decisions]).toEqual([1, 1, 1, 0]);
    const rules = withMarks({ ...COUNT, rules_waiting: 1, decisions: 3, housekeeping_decisions: 1 }, [{ part: 'rules_waiting', delta: -1 }]);
    expect([rules.rules_waiting, rules.decisions, rules.housekeeping_decisions, rules.threat_decisions]).toEqual([0, 2, 0, 2]);
    const unknown = withMarks({ ...COUNT, campaigns: null }, [{ part: 'campaigns', delta: -1 }]);
    expect([unknown.campaigns, unknown.decisions]).toEqual([null, 2]);
    expect(withMarks(COUNT, [{ part: 'campaigns', delta: -1 }]).campaigns).toBe(0);
  });
});

describe('a decided row keeps its place and its height', () => {
  it('keeps the height of the row before the decision (rq-3)', async () => {
    vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TP, OTHER], total: 2 })
      .mockResolvedValue({ items: [OTHER], total: 1 });
    const height = vi.spyOn(HTMLElement.prototype, 'offsetHeight', 'get').mockImplementation(function (this: HTMLElement) {
      return this.dataset.decided ? 128 : 179;
    });
    try {
      mount();
      await dismissFirst();
      await within(rows()[0]).findByTestId('needs-you-item-dismissed');
      expect(rows()[0]).toHaveAttribute('data-decided', 'true');
      expect(rows()[0].style.minHeight).toBe('179px');
      // NEGATIVE CONTROL: a row that waits takes no fixed height.
      expect(rows()[1].style.minHeight).toBe('');
    } finally {
      height.mockRestore();
    }
  });

  it('keeps the receipt with a busy Undo until the list shows the action again (rq-5)', async () => {
    vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
    const back = deferred<{ items: NeedsYouItem[]; total: number }>();
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TP, OTHER], total: 2 })
      .mockResolvedValueOnce({ items: [OTHER], total: 1 })
      .mockReturnValueOnce(back.promise)
      .mockResolvedValue({ items: [TP, OTHER], total: 2 });
    mount();
    await dismissFirst();
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    const receipt = await within(rows()[0]).findByTestId('needs-you-item-dismissed');
    await waitFor(() => expect(rows()[0]).toHaveAttribute('data-held', 'true'));
    fireEvent.click(within(receipt).getByRole('button', { name: 'Undo the dismissal' }));
    await waitFor(() => expect(restoreAction).toHaveBeenCalledWith('run-tp', 0));
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(3));
    // The read after the Undo has not landed: the row keeps its receipt, and
    // the Undo shows that it works. The row is never a blank line.
    const held = within(rows()[0]).getByTestId('needs-you-item-dismissed');
    expect(within(held).getByRole('button', { name: 'Undo the dismissal' })).toHaveAttribute('aria-busy', 'true');
    expect(rows()[0]).toHaveAttribute('data-decided', 'true');
    // The read lands: the action line replaces the receipt in one step.
    await act(async () => back.resolve({ items: [TP, OTHER], total: 2 }));
    const line = await screen.findByTestId('waiting-action-run-tp-0');
    expect(within(line).getByRole('button', { name: /Escalate to case/ })).toBeEnabled();
    expect(screen.queryByTestId('needs-you-item-dismissed')).toBeNull();
    expect(rows()[0]).not.toHaveAttribute('data-decided');
  });
});

describe('the expand of a row shows evidence (rq-2)', () => {
  it('shows the first three sentences of the reasoning when the row holds no rest of the text', async () => {
    vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
    const one = { ...TP, headline: 'Payload wJnSaKABrLbNECWi6VwJ confirms root id output.' };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [one], total: 1 });
    vi.mocked(getInvestigation).mockResolvedValue({
      id: 'run-tp',
      citations: [],
      openQuestions: [],
      related: null,
      summary: [
        {
          t: 'text',
          v: 'The server returned "uid=0(root) gid=0(root)". That is the output of id. The client came over Tor. The rule fired twice. Telemetry is thin.',
        },
      ],
    } as unknown as Investigation);
    mount();
    const row = (await screen.findAllByTestId('needs-you-item'))[0];
    fireEvent.click(within(row).getByTestId('needs-you-item-expand'));
    const rest = await within(row).findByTestId('needs-you-item-rest');
    expect(rest).toHaveTextContent('The server returned "uid=0(root) gid=0(root)". That is the output of id. The client came over Tor.');
    expect(rest).not.toHaveTextContent('The rule fired twice.');
    expect(within(rest).getByTestId('needs-you-item-read-more')).toHaveAttribute('href', '/investigation/run-tp');
    expect(within(row).getByTestId('needs-you-item-evidence')).toHaveTextContent(
      'The verdict cites no evidence that the console can show.',
    );
  });

  it('takes whole sentences and leaves out the line of the row', () => {
    expect(leadSentences('One. Two. Three. Four.', 3)).toEqual({ text: 'One. Two. Three.', more: true });
    expect(leadSentences('One. Two.', 3, 'One.')).toEqual({ text: 'Two.', more: false });
    expect(leadSentences('', 3)).toEqual({ text: '', more: false });
  });

  it('states a cited check in words with its result', () => {
    expect(citedToolWords({ text: 'tool t_origin_chain:10.1.10.40', target: 't_origin_chain' }).result).toBe('10.1.10.40');
    const prevalence = citedToolWords({
      text: 'tool t_rule_prevalence: GPL ATTACK_RESPONSE id check returned root',
      target: 't_rule_prevalence',
    });
    expect(prevalence.result).toBe('GPL ATTACK_RESPONSE id check returned root');
    expect(prevalence.words).not.toMatch(/t_|^the /);
    expect(citedToolWords({ text: 'z', target: 't_enrich_ip' }).result).toBe('z');
  });
});
