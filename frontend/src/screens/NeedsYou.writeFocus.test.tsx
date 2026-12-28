// Panel of 1.6.2, M4 on Needs you: a write takes its button away or turns it
// off, and the browser dropped the focus on the body. The next Tab then started
// at the top of the page. The row takes the focus, never another write button.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { anyRow, onRow } from '../test/rowNames';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getNeedsYouItems: vi.fn(),
    getNeedsYouCount: vi.fn(),
    getLeads: vi.fn(),
    getLeadCounts: vi.fn(),
    getNeedsYou: vi.fn(),
    dismissLead: vi.fn(),
    reopenLead: vi.fn(),
    closeLeadAsPromoted: vi.fn(),
    keepLeadOpen: vi.fn(),
    huntLead: vi.fn(),
    markHandled: vi.fn(),
    dismissAction: vi.fn(),
    restoreAction: vi.fn(),
    getActionScope: vi.fn(() => new Promise(() => {})),
  };
});
vi.mock('../lib/bulkApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/bulkApi')>()),
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  listBulkPresses: vi.fn(() => new Promise(() => {})),
}));
import { executeBulk, previewBulk } from '../lib/bulkApi';
import {
  closeLeadAsPromoted,
  dismissAction,
  dismissLead,
  huntLead,
  markHandled,
  getLeadCounts,
  getLeads,
  getNeedsYou,
  getNeedsYouCount,
  getNeedsYouItems,
  reopenLead,
  restoreAction,
  type Lead,
  type NeedsYouCount,
  type NeedsYouItem,
} from '../lib/api';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';

const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

/** A lead record as the list route sends it. */
const lead = (over: Partial<Lead>): Lead => ({
  id: 16,
  status: 'open',
  formed_at: iso(3_600_000),
  updated_at: iso(3_600_000),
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
  hunt_id: 'H16',
  hunt_status: 'complete',
  hunt_count: 1,
  hunt_outcome: 'threats',
  hunt_threat_count: 4,
};

const ASK = {
  investigation_id: 'inv-f2',
  hunt_id: 'H16',
  finding_ordinal: 1,
  finding_title: 'HTTP service runs id as root',
  promoted_by: 'avery',
  promoted_at: iso(3_600_000),
  status: 'complete',
  verdict: 'true_positive',
  confidence: 0.75,
};

const ITEM: NeedsYouItem = {
  type: 'lead',
  id: '16',
  title: 'Lead 16 on 192.0.2.30',
  detail: 'Observations: alert.',
  why: 'The hunt of the lead ended, and the lead has no decision.',
  since: '2026-11-10T09:00:00Z',
  href: '/leads/16',
  stage: null,
  machines: null,
  action: { label: 'Decide on the lead', writes: 'The lead page holds the decisions.' },
  part: 'threat',
  ageGroup: 'older',
};

const COUNT: NeedsYouCount = {
  leads_needing_decision: 1,
  campaigns: 0,
  unread_shadow_hits: 0,
  untriaged_groups: 0,
  needs_more_info: 0,
  pending_actions: 0,
  investigations_waiting: 0,
  rules_waiting: 0,
  decisions: 1,
  threat_decisions: 1,
  housekeeping_decisions: 0,
  review: 0,
  total: 1,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
};

function mountQueue() {
  return render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ShellProvider>
        <ToastProvider>
          <Routes>
            <Route path="/needs-you" element={<NeedsYou />} />
            <Route path="/leads/:id" element={<p>lead page</p>} />
          </Routes>
        </ToastProvider>
      </ShellProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockResolvedValue(COUNT);
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [ITEM], total: 1 });
  vi.mocked(getLeadCounts).mockRejectedValue(new Error('not asked'));
  vi.mocked(getNeedsYou).mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0, lead_auto_hunt: false } as never);
});

afterEach(() => {
  cleanup();
  sessionStorage.clear();
  for (const fn of [getNeedsYouItems, getNeedsYouCount, getLeads, getLeadCounts, getNeedsYou, dismissLead, reopenLead, closeLeadAsPromoted, huntLead, markHandled, dismissAction, restoreAction, previewBulk, executeBulk]) {
    vi.mocked(fn).mockReset();
  }
});

/** The row of the lead, when its decision line has landed. */
async function rowWith(button: string) {
  mountQueue();
  const [row] = await screen.findAllByTestId('needs-you-item');
  return { row, press: await within(row).findByRole('button', { name: anyRow(button) }) };
}

/** A press of the keyboard: the button holds the focus. */
function pressWithFocus(button: HTMLElement) {
  act(() => button.focus());
  expect(button).toHaveFocus();
  fireEvent.click(button);
}

describe('the focus after a write on Needs you', () => {
  it('goes to the row after a Dismiss of a lead, and stays there with the receipt', async () => {
    vi.mocked(getLeads).mockResolvedValue([lead(HUNTED)]);
    vi.mocked(dismissLead).mockResolvedValue({} as never);
    const { row, press } = await rowWith('Dismiss');
    pressWithFocus(press);
    expect(within(row).getByLabelText('Reason')).toHaveFocus();
    fireEvent.change(within(row).getByLabelText('Reason'), { target: { value: 'benign_repeat' } });
    pressWithFocus(within(row).getByRole('button', { name: onRow('Confirm dismiss') }));
    const receipt = await within(row).findByTestId('needs-you-item-closed');
    expect(row).toHaveFocus();
    // The undo of the receipt is a write too.
    vi.mocked(reopenLead).mockResolvedValue({} as never);
    pressWithFocus(within(receipt).getByRole('button', { name: onRow('Reopen the lead') }));
    await waitFor(() => expect(within(row).queryByTestId('needs-you-item-closed')).toBeNull());
    expect(row).toHaveFocus();
  });

  it('goes back to Dismiss after Cancel, because Cancel writes nothing', async () => {
    vi.mocked(getLeads).mockResolvedValue([lead(HUNTED)]);
    const { row, press } = await rowWith('Dismiss');
    pressWithFocus(press);
    pressWithFocus(within(row).getByRole('button', { name: onRow('Cancel') }));
    expect(within(row).getByRole('button', { name: /^Dismiss: / })).toHaveFocus();
    expect(dismissLead).not.toHaveBeenCalled();
  });

  it('goes to the row after Close the lead', async () => {
    vi.mocked(getLeads).mockResolvedValue([lead({ ...HUNTED, verdict_to_decide: ASK })]);
    vi.mocked(closeLeadAsPromoted).mockResolvedValue({} as never);
    const { row, press } = await rowWith('Close the lead');
    pressWithFocus(press);
    await within(row).findByTestId('needs-you-item-closed');
    expect(row).toHaveFocus();
  });

  it('goes to the row when a hunt does not start', async () => {
    vi.mocked(getLeads).mockResolvedValue([lead({})]);
    vi.mocked(huntLead).mockRejectedValue(new Error('refused'));
    const { row, press } = await rowWith('Hunt this lead');
    pressWithFocus(press);
    expect(await within(row).findByText('The hunt did not start. Try again.')).toBeTruthy();
    expect(row).toHaveFocus();
  });

  it('goes to the row after Mark as handled', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [
        {
          ...ITEM,
          type: 'investigation',
          id: 'inv-1',
          title: 'ET SCAN probe',
          href: '/investigation/inv-1',
          verdict: 'true_positive',
          canMarkHandled: true,
        },
      ],
      total: 1,
    });
    vi.mocked(markHandled).mockReturnValue(new Promise(() => {}));
    const { row, press } = await rowWith('Mark as handled');
    pressWithFocus(press);
    expect(row).toHaveFocus();
  });

  const RULE: NeedsYouItem = {
    ...ITEM,
    type: 'rule',
    id: 'ET POLICY Example TLS client',
    title: 'ET POLICY Example TLS client',
    href: '/rules/example',
    verdict: 'false_positive',
    count: 25,
    acknowledges: 25,
    action: { label: 'Decide on the rule', writes: 'The rule page holds the decisions.' },
    part: 'housekeeping',
  };
  const ackPlan = (alerts: number) =>
    ({ token: 't', plans: [{ verb: 'acknowledge', applies: 25, alerts, alerts_known: true, skips: [], options: {} }] }) as never;

  async function ruleRow() {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [RULE], total: 1 });
    mountQueue();
    fireEvent.click(await screen.findByTestId('needs-you-rules-show'));
    const [row] = await screen.findAllByTestId('needs-you-item');
    return { row, press: within(row).getByTestId('needs-you-rule-ack') };
  }

  it('goes to the row after Acknowledge on a rule', async () => {
    vi.mocked(previewBulk).mockResolvedValue(ackPlan(25));
    vi.mocked(executeBulk).mockReturnValue(new Promise(() => {}));
    const { row, press } = await ruleRow();
    pressWithFocus(press);
    await waitFor(() => expect(executeBulk).toHaveBeenCalledTimes(1));
    expect(row).toHaveFocus();
  });

  it('goes back to Acknowledge when the count changed and the press wrote nothing', async () => {
    vi.mocked(previewBulk).mockResolvedValue(ackPlan(30));
    const { row, press } = await ruleRow();
    pressWithFocus(press);
    expect(row).toHaveFocus();
    expect(await within(row).findByTestId('needs-you-rule-ack-line')).toHaveTextContent('Press again to acknowledge them in Security Onion.');
    await waitFor(() => expect(press).toHaveFocus());
    expect(executeBulk).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: takes the focus from no other control after a press that wrote nothing', async () => {
    let answer: (value: never) => void = () => {};
    vi.mocked(previewBulk).mockReturnValue(new Promise((resolve) => { answer = resolve; }));
    const { row, press } = await ruleRow();
    pressWithFocus(press);
    const other = within(row).getByRole('link', { name: onRow('Decide on the rule') });
    act(() => other.focus());
    await act(async () => answer(ackPlan(30)));
    await waitFor(() => expect(press).toBeEnabled());
    expect(other).toHaveFocus();
  });

  it('goes to the row after the undo in the receipt of one action', async () => {
    const act0 = {
      investigationId: 'inv-1',
      index: 0,
      actionId: 'a0',
      type: 'escalate',
      label: 'Escalate to case',
      writes: 'Opens a case in Security Onion.',
      target: 'ET SCAN probe',
      targetType: 'alert',
      alertCount: 1,
      alertCountFromScope: false,
      executable: true,
      reason: null,
    };
    const item: NeedsYouItem = {
      ...ITEM,
      type: 'investigation',
      id: 'inv-1',
      title: 'ET SCAN probe',
      href: '/investigation/inv-1',
      verdict: 'needs_more_info',
      actions: [act0, { ...act0, index: 1, actionId: 'a1', type: 'comment', label: 'Add comment' }] as NeedsYouItem['actions'],
    };
    // The read after the Dismiss lists the action that still waits.
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [item], total: 1 })
      .mockResolvedValue({ items: [{ ...item, actions: item.actions!.slice(1) }], total: 1 });
    vi.mocked(dismissAction).mockResolvedValue({ dismissed: true, by: 'analyst', at: iso(0) } as never);
    vi.mocked(restoreAction).mockReturnValue(new Promise(() => {}));
    mountQueue();
    const [row] = await screen.findAllByTestId('needs-you-item');
    fireEvent.click(within(await within(row).findByTestId('waiting-action-inv-1-0')).getByRole('button', { name: /^Dismiss: / }));
    await within(row).findByRole('button', { name: onRow('Undo the dismissal') });
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    await act(async () => {});
    // The other action still waits, so the receipt is one line of the row.
    expect(within(row).getByTestId('waiting-action-inv-1-1')).toBeInTheDocument();
    pressWithFocus(within(row).getByRole('button', { name: onRow('Undo the dismissal') }));
    expect(restoreAction).toHaveBeenCalledTimes(1);
    expect(row).toHaveFocus();
  });

  it('NEGATIVE CONTROL: a press outside a write moves no focus', async () => {
    vi.mocked(getLeads).mockResolvedValue([lead({ ...HUNTED, hunt_outcome: 'no_answer', hunt_threat_count: 0 })]);
    const { row, press } = await rowWith('Hunt again');
    pressWithFocus(press);
    // The confirm takes the focus on Cancel, the button that writes nothing.
    expect(within(row).getByRole('button', { name: onRow('Cancel') })).toHaveFocus();
  });
});
