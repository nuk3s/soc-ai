// Dogfood 2026-12-25, NY-06: the receipt of an escalate named soc-ai and no
// person. soc-ai also acts with no person, so the line read as an automatic
// action. The row receipt and the stored receipt now name who decided.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

const session = vi.hoisted(() => ({ me: null as { username: string } | null }));
vi.mock('../shell/Session', async () => {
  const actual = await vi.importActual<typeof import('../shell/Session')>('../shell/Session');
  return { ...actual, useSession: () => ({ status: 'ready', me: session.me, refresh: () => {} }) };
});
vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getNeedsYouItems: vi.fn(),
    getNeedsYouCount: vi.fn(),
    getActionScope: vi.fn(),
    executeAction: vi.fn(),
    getInvestigation: vi.fn(),
  };
});
import { executeAction, getActionScope, getInvestigation, getNeedsYouCount, getNeedsYouItems, type NeedsYouItem } from '../lib/api';
import { ToastProvider } from '../lib/toast';
import { onRow } from '../test/rowNames';

const LINE = 'soc-ai created case c-1. The alert is attached to it and marked escalated.';
const TP: NeedsYouItem = {
  type: 'investigation',
  id: 'run-tp',
  title: 'ET EXPLOIT Example Upload Request',
  detail: '1 recommended action waits.',
  since: '2026-11-22T10:00:00Z',
  href: '/investigation/run-tp',
  stage: null,
  verdict: 'true_positive',
  actions: [
    {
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
    },
  ],
  part: 'threat',
  ageGroup: 'older',
};

function mount() {
  return render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ToastProvider>
        <NeedsYou />
      </ToastProvider>
    </MemoryRouter>,
  );
}

/** Escalate on the row, and return its receipt. */
async function escalate() {
  mount();
  const row = await screen.findByTestId('needs-you-item');
  fireEvent.click(within(row).getByRole('button', { name: /Escalate to case/ }));
  const confirm = await within(row).findByTestId('waiting-action-confirm');
  // The list read after the write leaves the item out.
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0 });
  fireEvent.click(within(confirm).getByRole('button', { name: onRow('Open the case') }));
  return within(row).findByTestId('needs-you-item-written');
}

/** Open the page again, and return the receipt of the fold. */
async function reloaded() {
  await waitFor(() => expect(vi.mocked(getNeedsYouItems).mock.calls.length).toBeGreaterThan(1));
  cleanup();
  mount();
  return screen.findByTestId('needs-you-decided-receipt');
}

beforeEach(() => {
  sessionStorage.clear();
  localStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP], total: 1 });
  vi.mocked(getActionScope).mockResolvedValue({ tool: 'escalate', scope: 'alert', count: 1, hosts: 1, held: 0, rangeLabel: '', sentence: '', cases: [] } as never);
  vi.mocked(executeAction).mockResolvedValue({ status: 'executed', detail: LINE, count: 1 } as never);
});

afterEach(() => {
  cleanup();
  session.me = null;
  vi.mocked(getNeedsYouItems).mockReset();
  vi.mocked(getNeedsYouCount).mockReset();
  vi.mocked(getActionScope).mockReset();
  vi.mocked(executeAction).mockReset();
  vi.mocked(getInvestigation).mockReset();
});

describe('the person on the receipt of an escalate', () => {
  it('names the person on the row, and in the fold after a reload', async () => {
    session.me = { username: 'casey' };
    const words = /marked escalated\. Decided by casey \d{4}-\d\d-\d\d \d\d:\d\d UTC/;
    const receipt = await escalate();
    expect(receipt).toHaveTextContent(LINE);
    expect(receipt).toHaveTextContent(words);
    const stored = await reloaded();
    expect(stored).toHaveTextContent(LINE);
    expect(stored).toHaveTextContent(words);
    // One time, stated once.
    expect(stored.textContent?.match(/UTC/g)).toHaveLength(1);
  });

  it('NEGATIVE CONTROL: with no user name the receipt keeps "Decided" and the time', async () => {
    const words = /marked escalated\. Decided \d{4}-\d\d-\d\d \d\d:\d\d UTC/;
    expect(await escalate()).toHaveTextContent(words);
    expect(await reloaded()).toHaveTextContent(words);
  });
});

// Review 1 of the lane, finding 1: the server answers `executed` also for a
// press that wrote nothing. The receipt then named this analyst for the
// decision of a colleague.
describe('the receipt of a press that wrote nothing', () => {
  const REPEAT = 'Already executed. soc-ai did not repeat it.';
  const ON_CASE = 'This alert is already on Security Onion case c-9. soc-ai opened no second case.';
  const answer = (detail: string, count?: number) =>
    vi.mocked(executeAction).mockResolvedValue({ status: 'executed', detail, count } as never);
  const record = (fields: object) =>
    vi.mocked(getInvestigation).mockResolvedValue({ id: 'run-tp', actions: [{ id: 'a0', tag: 'escalate', ...fields }] } as never);

  /** The reload shows no receipt of this press in the fold. */
  async function noStoredReceipt() {
    await waitFor(() => expect(vi.mocked(getNeedsYouItems).mock.calls.length).toBeGreaterThan(1));
    const reads = vi.mocked(getNeedsYouItems).mock.calls.length;
    cleanup();
    mount();
    await waitFor(() => expect(vi.mocked(getNeedsYouItems).mock.calls.length).toBeGreaterThan(reads));
    await act(async () => {
      await Promise.resolve();
    });
    expect(screen.queryByTestId('needs-you-decided-receipt')).toBeNull();
  }

  beforeEach(() => {
    session.me = { username: 'casey' };
  });

  it('names the colleague of the stored record on a repeat', async () => {
    answer(REPEAT);
    record({ applied: true, appliedBy: 'robin', appliedAt: '2026-11-22T11:05:00Z' });
    const receipt = await escalate();
    await waitFor(() => expect(receipt).toHaveTextContent(`${REPEAT} Decided by robin 2026-11-22 11:05 UTC`));
    expect(receipt).not.toHaveTextContent('casey');
    // The heading above the receipt names no page: robin decided on another one (NY-05).
    expect(screen.getAllByTestId('needs-you-group-heading').map((h) => h.textContent)).toEqual([
      'True positive investigations · 0 wait · 1 decided',
    ]);
    await noStoredReceipt();
  });

  it.each([
    ['the read fails', () => vi.mocked(getInvestigation).mockRejectedValue(new Error('no answer'))],
    ['the record names no person', () => record({ applied: true, appliedBy: null, appliedAt: null })],
  ])('states no person and no time on a repeat when %s', async (_name, read) => {
    answer(REPEAT);
    read();
    const receipt = await escalate();
    await waitFor(() => expect(getInvestigation).toHaveBeenCalledWith('run-tp'));
    await act(async () => {
      await Promise.resolve();
    });
    expect(receipt).toHaveTextContent(REPEAT);
    expect(receipt).not.toHaveTextContent('Decided');
  });

  // The record of this answer holds the name of this press, so no read helps.
  it.each([
    ['the alert of the investigation', undefined],
    ['the case of a finding', 0],
  ])('states no person when the alert is on a case already: %s', async (_name, count) => {
    answer(ON_CASE, count);
    const receipt = await escalate();
    expect(receipt).toHaveTextContent(ON_CASE);
    expect(receipt).not.toHaveTextContent('Decided');
    expect(getInvestigation).not.toHaveBeenCalled();
    await noStoredReceipt();
  });

  // A comment has no count, so its line alone tells a repeat from a write.
  describe('of a comment', () => {
    beforeEach(() => {
      vi.mocked(getActionScope).mockResolvedValue({ scope: 'case', sentence: '', held: 0, commentText: 'The host is ws-1.' } as never);
      const comment = { ...TP.actions![0], type: 'comment', label: 'Add comment', target: '42', targetType: 'case' };
      vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [{ ...TP, actions: [comment] } as NeedsYouItem], total: 1 });
    });

    async function comment() {
      mount();
      const row = await screen.findByTestId('needs-you-item');
      fireEvent.click(within(row).getByRole('button', { name: /^Add (the )?comment/i }));
      const confirm = await within(row).findByTestId('waiting-action-confirm');
      const write = within(confirm).getByRole('button', { name: /^Add (the )?comment/i });
      // CI-31: the press waits for the read of the text of the comment.
      await waitFor(() => expect(write).toBeEnabled());
      fireEvent.click(write);
      return within(row).findByTestId('needs-you-item-written');
    }

    it('names the colleague of the stored record on a repeat', async () => {
      answer(REPEAT);
      record({ applied: true, appliedBy: 'robin', appliedAt: '2026-11-22T11:05:00Z' });
      const receipt = await comment();
      await waitFor(() => expect(receipt).toHaveTextContent('Decided by robin 2026-11-22 11:05 UTC'));
    });

    it('NEGATIVE CONTROL: names this analyst when the press wrote', async () => {
      answer('soc-ai added the comment to case 42.');
      expect(await comment()).toHaveTextContent(/Decided by casey \d{4}-/);
      expect(getInvestigation).not.toHaveBeenCalled();
    });
  });
});
