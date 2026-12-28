// The decision bar of the rule page (round 3, RC3). Each button states what
// it writes before the press. After the press the bar states the progress and
// then the result. A failed result states the failure and keeps the buttons.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { RuleDecision } from '../../screens/RuleDecision';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../../lib/api')>('../../lib/api');
  return {
    ...actual,
    getRuleDecision: vi.fn(),
    postRuleDecision: vi.fn(),
    endRuleDecision: vi.fn(),
    muteRule: vi.fn(),
    unmuteRule: vi.fn(),
    // The next step after a decision reads the queue (finding queue-14).
    getNeedsYouItems: vi.fn().mockResolvedValue({ items: [], total: 0 }),
  };
});
const session = vi.hoisted(() => ({ role: 'admin' as 'admin' | 'analyst' }));
vi.mock('../../shell/Session', async () => {
  const actual = await vi.importActual<typeof import('../../shell/Session')>('../../shell/Session');
  return { ...actual, useSession: () => ({ ...actual.useSession(), me: { username: 'ana', role: session.role } }) };
});
import {
  ApiError,
  endRuleDecision,
  getRuleDecision,
  muteRule,
  postRuleDecision,
  unmuteRule,
  type RuleDecisionRecord,
} from '../../lib/api';
import { RULE_WAY_OUT, endCauseWords, historyWords, leaveOpenLabel, standingLabel, standingTerm } from '../../lib/ruleDecision';
import { forbiddenWords } from '../../test/analystWords';
import { RULE_KEY, ruleDetail } from '../../test/ruleDecision';

const RECORD: RuleDecisionRecord = {
  id: 9,
  decision: 'acknowledge',
  by: 'ana',
  at: '2026-11-14T12:00:00Z',
  note: 'Vendor update traffic.',
  state: 'acknowledging',
  alerts: null,
  failed: null,
  endedAt: null,
  endCause: null,
};

function mount() {
  return render(
    <MemoryRouter initialEntries={[`/needs-you/rule/${RULE_KEY}`]}>
      <Routes>
        <Route path="/needs-you/rule/:ruleKey" element={<RuleDecision />} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  session.role = 'admin';
  vi.mocked(getRuleDecision).mockReset().mockResolvedValue(ruleDetail());
  vi.mocked(postRuleDecision).mockReset().mockResolvedValue(RECORD);
  vi.mocked(endRuleDecision).mockReset();
  vi.mocked(muteRule).mockReset();
  vi.mocked(unmuteRule).mockReset();
});

describe('RuleDecisionBar', () => {
  it('states what the main button writes before the press, with the weak ones off', async () => {
    mount();
    const main = await screen.findByTestId('rule-acknowledge');
    expect(main).toHaveTextContent('Acknowledge the 470 false positives with checked evidence');
    expect(screen.getByTestId('rule-acknowledge-writes')).toHaveTextContent(
      'Writes: soc-ai acknowledges the alerts of 470 investigations and the alerts that inherit their verdict in Security Onion.',
    );
    const box = screen.getByTestId('rule-include-weak') as HTMLInputElement;
    expect(box.checked).toBe(false);
    expect(box.closest('label')).toHaveTextContent('Also the 1 with weak evidence');
    // The second choice is a short label, and the line under it states the
    // scope and what stays guarded (finding queue-15).
    expect(screen.getByTestId('rule-standing-choice')).toHaveTextContent(/^Acknowledge for 30 days$/);
    expect(screen.getByTestId('rule-standing-writes')).toHaveTextContent(
      'Writes: soc-ai acknowledges the alerts of 470 investigations now.',
    );
    expect(screen.getByTestId('rule-standing-writes')).toHaveTextContent(
      'A later verdict with weak evidence still waits on you. A true positive verdict on the rule ends the decision.',
    );
  });

  it('wraps the label of the main button on a narrow page', async () => {
    mount();
    const main = await screen.findByTestId('rule-acknowledge');
    expect(main).toHaveClass('!whitespace-normal', '!h-auto', 'max-w-full');
  });

  it('states the term that the server sends in the second choice', async () => {
    // The setting rule_decision_days is 7 on this server. The console wrote
    // "30 days" for each term before this change.
    vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail({ standingDays: 7 }));
    mount();
    expect(await screen.findByTestId('rule-standing-choice')).toHaveTextContent(/^Acknowledge for 7 days$/);
    expect(screen.getByTestId('rule-standing-writes')).toHaveTextContent(
      'For 7 days, soc-ai also acknowledges each later false positive of this rule.',
    );
    expect(screen.getByTestId('rule-standing-choice')).not.toHaveTextContent('30 days');
  });

  it('states a term of one day in the singular', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail({ standingDays: 1 }));
    mount();
    expect(await screen.findByTestId('rule-standing-choice')).toHaveTextContent(/^Acknowledge for 1 day$/);
    expect(screen.getByTestId('rule-standing-writes')).toHaveTextContent('For 1 day, soc-ai also acknowledges');
  });

  it('reads a term that is no whole number of 1 or more as the default', () => {
    // Negative controls: an older server sends no term, and a wrong value
    // must not print "0 days" or "NaN days" on a button that writes.
    for (const days of [undefined, null, 0, -3, 2.5, Number.NaN]) {
      expect(standingTerm(days)).toBe('30 days');
      expect(standingLabel(days)).toBe('Acknowledge for 30 days');
    }
    expect(standingTerm(365)).toBe('365 days');
  });

  it('states the end of a term with no day count, because a record holds no term', () => {
    expect(endCauseWords('expired')).toBe('The term of the decision ended.');
  });

  it('names the whole count when the analyst adds the weak ones', async () => {
    mount();
    fireEvent.click(await screen.findByTestId('rule-include-weak'));
    expect(screen.getByTestId('rule-acknowledge')).toHaveTextContent('Acknowledge the 471 false positives');
    expect(screen.getByTestId('rule-acknowledge-writes')).toHaveTextContent('the alerts of 471 investigations');
    fireEvent.click(screen.getByTestId('rule-acknowledge'));
    await waitFor(() =>
      expect(postRuleDecision).toHaveBeenCalledWith(RULE_KEY, { decision: 'acknowledge', includeWeak: true, note: '' }),
    );
  });

  it('states the progress after the press and then the result', async () => {
    vi.mocked(getRuleDecision)
      .mockResolvedValueOnce(ruleDetail())
      .mockResolvedValueOnce(ruleDetail({ history: [{ ...RECORD, alerts: 300 }] }))
      .mockResolvedValue(
        ruleDetail({
          confident: { ...ruleDetail().confident, count: 0, reasons: [] },
          history: [{ ...RECORD, state: 'done', alerts: 1204, failed: 0 }],
        }),
      );
    mount();
    fireEvent.change(await screen.findByTestId('rule-note'), { target: { value: ' Vendor update traffic. ' } });
    fireEvent.click(screen.getByTestId('rule-acknowledge'));
    await waitFor(() =>
      expect(postRuleDecision).toHaveBeenCalledWith(RULE_KEY, {
        decision: 'acknowledge',
        includeWeak: false,
        note: 'Vendor update traffic.',
      }),
    );
    const result = await screen.findByTestId('rule-decision-result');
    await waitFor(() => expect(result).toHaveTextContent('soc-ai acknowledges the alerts in Security Onion.'));
    // The buttons wait while soc-ai writes.
    expect(screen.getByTestId('rule-acknowledge')).toBeDisabled();
    await waitFor(
      // The result is a receipt: who, what and when in UTC. No count of
      // failed writes shows when none failed (finding rq-8).
      () =>
        expect(screen.getByTestId('rule-decision-result')).toHaveTextContent(
          'ana acknowledged 1,204 alerts in Security Onion at 2026-11-14 12:00 UTC.',
        ),
      { timeout: 8000 },
    );
    expect(screen.getByTestId('rule-decision-result')).not.toHaveTextContent('failed');
    expect(screen.getByTestId('rule-decision-result')).toHaveAttribute('data-state', 'done');
    expect(screen.getByTestId('rule-history')).toHaveTextContent('ana acknowledged the false positives at 2026-11-14 12:00 UTC.');
    // The done decision offers the way on: the next decision and the way
    // back to Needs you (finding queue-14).
    const done = screen.getByTestId('rule-decision-result');
    expect(await within(done).findByTestId('rule-back-to-needs-you')).toHaveAttribute('href', '/needs-you');
  });

  // Panel 1.6.2, F1: after the write, the focus stayed on the main button,
  // which now offered the alerts with weak evidence. Enter then wrote them.
  describe('the focus after a write', () => {
    const weakLeft = ruleDetail({
      confident: { ...ruleDetail().confident, count: 0, reasons: [] },
      history: [{ ...RECORD, state: 'done', alerts: 1204, failed: 0 }],
    });
    const pressMain = async () => {
      let end: (d: typeof weakLeft) => void = () => {};
      vi.mocked(getRuleDecision)
        .mockResolvedValueOnce(ruleDetail())
        .mockResolvedValueOnce(ruleDetail({ history: [RECORD] }))
        .mockImplementation(() => new Promise((r) => { end = r; }));
      mount();
      const main = await screen.findByTestId('rule-acknowledge');
      main.focus();
      fireEvent.click(main);
      await waitFor(() => expect(getRuleDecision).toHaveBeenCalledTimes(3), { timeout: 8000 });
      return { main, end: () => end(weakLeft) };
    };
    const weakOffered = () => screen.findByTestId('rule-weak-first');

    it('goes to the result line, and the button of the weak group is a new one', async () => {
      const { main, end } = await pressMain();
      end();
      await weakOffered();
      expect(screen.getByTestId('rule-acknowledge')).not.toBe(main);
      await waitFor(() => expect(screen.getByTestId('rule-decision-result')).toHaveFocus());
    });

    it('goes to the result line when the same button offers the rest of the checked alerts', async () => {
      const { main, end } = await pressMain();
      weakLeft.confident.count = 12;
      try {
        end();
        await waitFor(() => expect(screen.getByTestId('rule-decision-result')).toHaveAttribute('data-state', 'done'));
        expect(screen.getByTestId('rule-acknowledge')).toBe(main);
        expect(screen.getByTestId('rule-decision-result')).toHaveFocus();
      } finally {
        weakLeft.confident.count = 0;
      }
    });

    it('NEGATIVE CONTROL: stays in the control that the analyst went to', async () => {
      const { end } = await pressMain();
      const other = document.body.appendChild(document.createElement('button'));
      try {
        other.focus();
        end();
        await weakOffered();
        expect(other).toHaveFocus();
      } finally {
        other.remove();
      }
    });
  });

  // NEGATIVE CONTROL: a failed result states the failure and keeps the buttons.
  it('states a failed result and keeps the buttons', async () => {
    vi.mocked(postRuleDecision).mockResolvedValue({ ...RECORD, state: 'failed', alerts: 0, failed: 12 });
    vi.mocked(getRuleDecision)
      .mockResolvedValueOnce(ruleDetail())
      .mockResolvedValue(ruleDetail({ history: [{ ...RECORD, state: 'failed', alerts: 0, failed: 12 }] }));
    mount();
    fireEvent.click(await screen.findByTestId('rule-acknowledge'));
    const result = await screen.findByTestId('rule-decision-result');
    await waitFor(() => expect(result).toHaveAttribute('data-state', 'failed'));
    expect(within(result).getByRole('alert')).toHaveTextContent(
      'The decision failed. Acknowledged 0 alerts. 12 failed. Press a button to try again.',
    );
    await waitFor(() => expect(screen.getByTestId('rule-acknowledge')).toBeEnabled());
    expect(screen.getByTestId('rule-standing-choice')).toBeEnabled();
  });

  // NEGATIVE CONTROL: a refused write states the reason and keeps the buttons.
  it('states the reason of a refused write and keeps the buttons', async () => {
    vi.mocked(postRuleDecision).mockRejectedValue(
      new ApiError('The rule holds a standing true positive verdict.', 409, 'rule_has_true_positive'),
    );
    mount();
    fireEvent.click(await screen.findByTestId('rule-standing-choice'));
    expect(await screen.findByTestId('rule-decision-error')).toHaveTextContent(
      'The rule holds a standing true positive verdict.',
    );
    expect(postRuleDecision).toHaveBeenCalledWith(RULE_KEY, { decision: 'standing', includeWeak: false, note: '' });
    expect(screen.getByTestId('rule-acknowledge')).toBeEnabled();
    expect(screen.queryByTestId('rule-decision-result')).toBeNull();
  });

  it('states the progress of a decision that soc-ai still writes after a reload, and holds the buttons', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail({ history: [{ ...RECORD, alerts: 40 }] }));
    mount();
    const result = await screen.findByTestId('rule-decision-result');
    expect(result).toHaveTextContent('soc-ai acknowledges the alerts in Security Onion. 40 acknowledged so far.');
    expect(screen.getByTestId('rule-acknowledge')).toBeDisabled();
  });

  // NEGATIVE CONTROL: a rule with 0 weak shows no check box.
  it('shows no check box for a rule with no weak evidence', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({ weak: { count: 0, reasons: [], sources: 0, destinations: 0, firstEvent: null, lastEvent: null } }),
    );
    mount();
    expect(await screen.findByTestId('rule-acknowledge')).toHaveTextContent('Acknowledge the 470 false positives with checked evidence');
    expect(screen.queryByTestId('rule-include-weak')).toBeNull();
  });

  // NEGATIVE CONTROL: canStanding false hides the second choice and states why.
  it('hides the second choice with the reason when the server refuses it', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({ canStanding: false, canStandingWhy: 'The rule holds a standing true positive verdict.' }),
    );
    mount();
    expect(await screen.findByTestId('rule-standing-refused')).toHaveTextContent(
      'soc-ai offers no standing decision for this rule. The rule holds a standing true positive verdict.',
    );
    expect(screen.queryByTestId('rule-standing-choice')).toBeNull();
    expect(screen.getByTestId('rule-acknowledge')).toBeEnabled();
  });

  it('shows a standing decision in force with its end date, its count and the end button', async () => {
    vi.mocked(getRuleDecision)
      .mockResolvedValueOnce(
        ruleDetail({
          standing: { id: 4, by: 'ana', at: '2026-11-10T08:00:00Z', endsAt: '2026-12-10T08:00:00Z', acknowledged: 37 },
        }),
      )
      .mockResolvedValue(ruleDetail());
    vi.mocked(endRuleDecision).mockResolvedValue({ ...RECORD, decision: 'standing', state: 'done', endedAt: '2026-11-14T12:00:00Z', endCause: 'analyst' });
    mount();
    const standing = await screen.findByTestId('rule-standing');
    expect(standing).toHaveTextContent(
      'A standing decision is in force until 2026-12-10 08:00 UTC. ana made it at 2026-11-10 08:00 UTC. soc-ai acknowledged 37 later false positives under it.',
    );
    expect(screen.getByTestId('rule-end-writes')).toHaveTextContent(
      'Writes: soc-ai ends the standing decision. Each later false positive of this rule waits on you again.',
    );
    // A decision in force offers no second standing decision, and no refusal.
    expect(screen.queryByTestId('rule-standing-choice')).toBeNull();
    expect(screen.queryByTestId('rule-standing-refused')).toBeNull();
    fireEvent.click(within(standing).getByRole('button', { name: 'End the standing decision' }));
    await waitFor(() => expect(endRuleDecision).toHaveBeenCalledWith(RULE_KEY));
    await waitFor(() => expect(screen.queryByTestId('rule-standing')).toBeNull());
  });

  it('cuts no text and holds no banned word', async () => {
    const { container } = mount();
    await screen.findByTestId('rule-acknowledge');
    expect(container.querySelector('.truncate, [class*="line-clamp"], .text-ellipsis')).toBeNull();
    expect(forbiddenWords(container)).toEqual([]);
  });
});

// Round 3, part 2 (F3): the button states how many alerts the press closes.
describe('RuleDecisionBar: the plan of each choice', () => {
  const plans = [
    { includeWeak: false, investigations: 470, alerts: 486, inherit: 844, held: 12, capped: false },
    { includeWeak: true, investigations: 471, alerts: 487, inherit: 844, held: 11, capped: false },
  ];

  it('states the alerts of the investigations, the alerts that inherit and the alerts that stay open', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail({ plans, planKnown: true, scanMax: 2000 }));
    mount();
    expect(await screen.findByTestId('rule-acknowledge-writes')).toHaveTextContent(
      'Writes: soc-ai acknowledges 486 alerts of the 470 false positives with checked evidence and 844 alerts that inherit their verdict ' +
        'in Security Onion. 12 alerts of this rule stay open: a verdict of their own holds them.',
    );
    fireEvent.click(screen.getByTestId('rule-include-weak'));
    expect(screen.getByTestId('rule-acknowledge-writes')).toHaveTextContent('acknowledges 487 alerts of the 471 false positives');
    expect(screen.getByTestId('rule-acknowledge-writes')).toHaveTextContent('11 alerts of this rule stay open');
  });

  it('states that the scan of the grid stopped at its limit', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({ plans: plans.map((p) => ({ ...p, capped: true })), planKnown: true, scanMax: 2000 }),
    );
    mount();
    expect(await screen.findByTestId('rule-acknowledge-writes')).toHaveTextContent(
      'The scan of the grid stopped at 2,000 alerts. More alerts can inherit the verdict.',
    );
  });

  // NEGATIVE CONTROL: a grid that did not answer gives no count.
  it('states that the count of the alerts is unknown when the grid did not answer', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail({ plans: [], planKnown: false }));
    mount();
    expect(await screen.findByTestId('rule-acknowledge-writes')).toHaveTextContent(
      'The grid did not answer, so the count of the alerts is unknown.',
    );
  });

  it('offers the group with weak evidence on the main button when no false positive has checked evidence', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({
        confident: { count: 0, reasons: [], sources: 0, destinations: 0, firstEvent: null, lastEvent: null },
        weak: {
          count: 28,
          reasons: [{ code: 'below_threshold', label: 'The confidence is below the threshold.', count: 28 }],
          sources: 1,
          destinations: 1,
          firstEvent: '2026-11-10T00:00:00Z',
          lastEvent: '2026-11-14T00:00:00Z',
        },
        plans: [{ includeWeak: true, investigations: 28, alerts: 28, inherit: 3, held: 0, capped: false }],
        planKnown: true,
      }),
    );
    mount();
    const main = await screen.findByTestId('rule-acknowledge');
    // The label states the full count of the write: 28 alerts and 3 that inherit.
    expect(main).toHaveTextContent('Acknowledge 31 alerts in Security Onion');
    expect(main).not.toHaveTextContent('Acknowledge the 0');
    expect(screen.getByTestId('rule-weak-first')).toHaveTextContent('Read the samples first.');
    expect(screen.queryByTestId('rule-include-weak')).toBeNull();
    // One line names the false positives that the press takes and the
    // alerts that it writes (finding queue-15).
    expect(screen.getByTestId('rule-acknowledge-writes')).toHaveTextContent(
      'acknowledges 28 alerts of the 28 false positives with weak evidence and 3 alerts that inherit their verdict',
    );
    fireEvent.click(main);
    await waitFor(() =>
      expect(postRuleDecision).toHaveBeenCalledWith(RULE_KEY, { decision: 'acknowledge', includeWeak: true, note: '' }),
    );
  });

  it('states the window of the count of the open alerts', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail({ openAlerts: 0, openAlertsDays: 30 }));
    mount();
    expect(await screen.findByTestId('rule-open-alerts')).toHaveTextContent(
      'The grid holds 0 open alerts of this rule in the last 30 days.',
    );
  });
});

// Round 3, part 2 (F4): the false positives on the machines of a true positive.
describe('RuleDecisionBar: the machines of a true positive', () => {
  const tpDetail = () =>
    ruleDetail({
      truePositives: [{ id: 'inv-tp', eventAt: '2026-11-12T08:00:00Z', title: 'ET POLICY Example TLS client' }],
      truePositivePairs: { confident: 20, weak: 0 },
      plans: [
        { includeWeak: false, includeTruePositivePairs: false, investigations: 450, alerts: 450, inherit: 9, held: 3, capped: false },
        { includeWeak: false, includeTruePositivePairs: true, investigations: 470, alerts: 470, inherit: 30, held: 2, capped: false },
        { includeWeak: true, includeTruePositivePairs: false, investigations: 451, alerts: 451, inherit: 9, held: 2, capped: false },
        { includeWeak: true, includeTruePositivePairs: true, investigations: 471, alerts: 471, inherit: 30, held: 1, capped: false },
      ],
      planKnown: true,
      canStanding: false,
      canStandingWhy: 'This rule holds a true positive verdict that stands.',
    });

  it('leaves the false positives on the machines of the true positive out of the main button', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(tpDetail());
    mount();
    const main = await screen.findByTestId('rule-acknowledge');
    expect(main).toHaveTextContent('Acknowledge 459 alerts in Security Onion');
    expect(screen.getByTestId('rule-acknowledge-writes')).toHaveTextContent(
      'acknowledges 450 alerts of the 450 false positives with checked evidence',
    );
    const box = screen.getByTestId('rule-include-true-positive-pairs') as HTMLInputElement;
    // NEGATIVE CONTROL: the third choice is off by default.
    expect(box.checked).toBe(false);
    expect(box.closest('label')).toHaveTextContent('Also the 20 on the machines of the true positive');
    fireEvent.click(main);
    await waitFor(() =>
      expect(postRuleDecision).toHaveBeenCalledWith(RULE_KEY, { decision: 'acknowledge', includeWeak: false, note: '' }),
    );
  });

  it('adds them when the analyst selects the third choice', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(tpDetail());
    mount();
    fireEvent.click(await screen.findByTestId('rule-include-true-positive-pairs'));
    expect(screen.getByTestId('rule-acknowledge')).toHaveTextContent('Acknowledge 500 alerts in Security Onion');
    expect(screen.getByTestId('rule-acknowledge-writes')).toHaveTextContent(
      'acknowledges 470 alerts of the 470 false positives with checked evidence',
    );
    fireEvent.click(screen.getByTestId('rule-acknowledge'));
    await waitFor(() =>
      expect(postRuleDecision).toHaveBeenCalledWith(RULE_KEY, {
        decision: 'acknowledge',
        includeWeak: false,
        note: '',
        includeTruePositivePairs: true,
      }),
    );
  });

  // NEGATIVE CONTROL: no false positive on the machines of a true positive, no third choice.
  it('offers no third choice for a rule with no false positive on the machines of a true positive', async () => {
    mount();
    await screen.findByTestId('rule-acknowledge');
    expect(screen.queryByTestId('rule-include-true-positive-pairs')).toBeNull();
  });
});

// Review 2 B3: the only open false positive had weak evidence and lay on the
// machines of a true positive. The bar subtracted it first, so both check
// boxes hid, the button acknowledged 0 alerts, and the rule waited in Needs
// you with no way to finish it on its page.
describe('RuleDecisionBar: a weak false positive on the machines of a true positive', () => {
  const NONE = { count: 0, reasons: [], sources: 0, destinations: 0, firstEvent: null, lastEvent: null };
  const weakTpDetail = (plans: Array<Record<string, unknown>>) =>
    ruleDetail({
      confident: NONE,
      weak: {
        count: 1,
        reasons: [{ code: 'below_threshold', label: 'The confidence is under the limit', count: 1 }],
        sources: 1,
        destinations: 1,
        firstEvent: '2026-11-13T07:00:00Z',
        lastEvent: '2026-11-13T07:00:00Z',
      },
      truePositives: [{ id: 'inv-tp', eventAt: '2026-11-12T08:00:00Z', title: 'ET POLICY Example TLS client' }],
      truePositivePairs: { confident: 0, weak: 1 },
      plans,
      planKnown: true,
      canStanding: false,
      canStandingWhy: 'Automatic acknowledge is off.',
      canLeaveOpen: false,
    } as never);
  const PLANS = [
    { includeWeak: false, includeTruePositivePairs: false, investigations: 0, alerts: 0, inherit: 0, held: 0, capped: false },
    { includeWeak: false, includeTruePositivePairs: true, investigations: 0, alerts: 0, inherit: 0, held: 0, capped: false },
    { includeWeak: true, includeTruePositivePairs: false, investigations: 0, alerts: 0, inherit: 0, held: 0, capped: false },
    { includeWeak: true, includeTruePositivePairs: true, investigations: 1, alerts: 1, inherit: 0, held: 0, capped: false },
  ];

  it('offers the check box of the true positive pair behind its danger hint, and the press sends both groups', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(weakTpDetail(PLANS));
    mount();
    const box = (await screen.findByTestId('rule-include-true-positive-pairs')) as HTMLInputElement;
    expect(box.checked).toBe(false);
    expect(box.closest('label')).toHaveTextContent('Also the 1 on the machines of the true positive');
    // NEGATIVE CONTROL: off by default, the press takes nothing.
    expect(screen.getByTestId('rule-acknowledge')).toBeDisabled();
    fireEvent.click(box);
    expect(screen.getByTestId('rule-acknowledge')).toBeEnabled();
    expect(screen.getByTestId('rule-acknowledge')).toHaveTextContent('Acknowledge 1 alert in Security Onion');
    fireEvent.click(screen.getByTestId('rule-acknowledge'));
    await waitFor(() =>
      expect(postRuleDecision).toHaveBeenCalledWith(RULE_KEY, {
        decision: 'acknowledge',
        includeWeak: true,
        note: '',
        includeTruePositivePairs: true,
      }),
    );
    // A plan with a write states no way out.
    expect(screen.queryByTestId('rule-way-out')).toBeNull();
  });

  it('states the way out when no choice acknowledges an alert', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      weakTpDetail(PLANS.map((p) => ({ ...p, investigations: 0, alerts: 0, inherit: 0 }))),
    );
    mount();
    expect(await screen.findByTestId('rule-way-out')).toHaveTextContent(RULE_WAY_OUT);
  });
});

// RU1: the third decision takes the rule out of Needs you and writes nothing.
describe('RuleDecisionBar: leave open', () => {
  const LEFT: RuleDecisionRecord = { ...RECORD, id: 12, decision: 'leave_open', state: 'done', alerts: 0, failed: 0, note: '' };

  it('states the write on the button, with the term that the server sends', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail({ canLeaveOpen: true, standingDays: 30 }));
    mount();
    // A short label, and the line under it states the write (finding queue-15).
    expect(await screen.findByTestId('rule-leave-open')).toHaveTextContent(/^Leave open for 30 days$/);
    expect(screen.getByTestId('rule-leave-open-writes')).toHaveTextContent(
      'Writes nothing to Security Onion. soc-ai takes this rule out of Needs you for 30 days. Each alert stays open, and no verdict changes.',
    );
    expect(leaveOpenLabel(7)).toBe('Leave open for 7 days');
    expect(leaveOpenLabel(1)).toBe('Leave open for 1 day');
  });

  it('sends the decision with no group, and states a result with no count of alerts', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail({ canLeaveOpen: true }));
    vi.mocked(postRuleDecision).mockResolvedValue(LEFT);
    mount();
    // The check box of the weak group is on: the press still sends no group.
    fireEvent.click(await screen.findByTestId('rule-include-weak'));
    fireEvent.click(screen.getByTestId('rule-leave-open'));
    await waitFor(() =>
      expect(postRuleDecision).toHaveBeenCalledWith(RULE_KEY, { decision: 'leave_open', includeWeak: false, note: '' }),
    );
    const result = await screen.findByTestId('rule-decision-result');
    expect(result).toHaveTextContent('The rule is out of Needs you. soc-ai wrote nothing to Security Onion.');
    // NEGATIVE CONTROL: the result of an acknowledge is not the result here.
    expect(result).not.toHaveTextContent('Acknowledged');
  });

  it('shows the decision in force with its end date and the button that ends it', async () => {
    vi.mocked(getRuleDecision)
      .mockResolvedValueOnce(
        ruleDetail({
          leftOpen: { id: 12, by: 'ana', at: '2026-11-14T12:00:00Z', endsAt: '2026-12-14T12:00:00Z' },
          canLeaveOpen: false,
          canLeaveOpenWhy: 'An analyst left this rule open. The decision is in force until 2026-12-14 12:00 UTC.',
        }),
      )
      .mockResolvedValue(ruleDetail({ canLeaveOpen: true }));
    vi.mocked(endRuleDecision).mockResolvedValue({ ...LEFT, endedAt: '2026-11-15T09:00:00Z', endCause: 'analyst' });
    mount();
    const left = await screen.findByTestId('rule-left-open');
    expect(left).toHaveTextContent(
      'ana left this rule open at 2026-11-14 12:00 UTC. The rule is out of Needs you until 2026-12-14 12:00 UTC. ' +
        'soc-ai wrote nothing to Security Onion.',
    );
    expect(screen.getByTestId('rule-end-leave-open-writes')).toHaveTextContent('This writes nothing to Security Onion.');
    // A rule that is left open offers no second "Leave open", and no refusal.
    expect(screen.queryByTestId('rule-leave-open')).toBeNull();
    expect(screen.queryByTestId('rule-leave-open-refused')).toBeNull();
    // NEGATIVE CONTROL: the acknowledge stays offered, and no standing block shows.
    expect(screen.getByTestId('rule-acknowledge')).toBeEnabled();
    expect(screen.queryByTestId('rule-standing')).toBeNull();
    fireEvent.click(screen.getByTestId('rule-end-leave-open'));
    await waitFor(() => expect(endRuleDecision).toHaveBeenCalledWith(RULE_KEY, 'leave_open'));
    await waitFor(() => expect(screen.queryByTestId('rule-left-open')).toBeNull());
  });

  // NEGATIVE CONTROL: the server refuses the choice, and the console states why.
  it('hides the choice with the reason when the server refuses it', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({ canLeaveOpen: false, canLeaveOpenWhy: 'This rule holds a true positive verdict that stands.' }),
    );
    mount();
    expect(await screen.findByTestId('rule-leave-open-refused')).toHaveTextContent(
      'soc-ai offers no "Leave open" for this rule. This rule holds a true positive verdict that stands.',
    );
    expect(screen.queryByTestId('rule-leave-open')).toBeNull();
  });

  // NEGATIVE CONTROL: an older server sends no field, and the console offers no choice.
  it('offers no choice when the server sends no field', async () => {
    mount();
    await screen.findByTestId('rule-acknowledge');
    expect(screen.queryByTestId('rule-leave-open')).toBeNull();
    expect(screen.queryByTestId('rule-leave-open-refused')).toBeNull();
  });

  it('states the record in the history with no count of alerts', () => {
    const words = historyWords({ ...LEFT, endedAt: '2026-11-15T09:00:00Z', endCause: 'analyst' });
    expect(words).toBe(
      'ana left the rule open at 2026-11-14 12:00 UTC. soc-ai wrote nothing to Security Onion. ' +
        'It ended at 2026-11-15 09:00 UTC. An analyst ended it.',
    );
    expect(words).not.toContain('Acknowledged');
  });

  it('states the Undo of the bulk press as the end, with the mark Undone (dogfood round 2, U-7)', async () => {
    const undone = { ...LEFT, id: 31, endedAt: '2026-12-19T19:58:00Z', endCause: 'undone' };
    expect(historyWords(undone)).toBe(
      'ana left the rule open at 2026-11-14 12:00 UTC. soc-ai wrote nothing to Security Onion. ' +
        'It ended at 2026-12-19 19:58 UTC. The Undo of the bulk press ended it.',
    );
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({ history: [undone, { ...LEFT, id: 32, endedAt: '2026-11-15T09:00:00Z', endCause: 'analyst' }] }),
    );
    mount();
    const rows = within(await screen.findByTestId('rule-history')).getAllByRole('listitem');
    expect(within(rows[0]).getByTestId('rule-history-undone')).toHaveTextContent('Undone');
    // NEGATIVE CONTROL: the end of the analyst has no mark.
    expect(within(rows[1]).queryByTestId('rule-history-undone')).toBeNull();
  });

  // A mute and an unmute are lines of the record (range walk 2026-11-22, w9).
  it('states a mute and an unmute in the history with no count of alerts', () => {
    expect(historyWords({ ...LEFT, decision: 'mute', by: 'admin1' })).toBe(
      'admin1 muted the rule at 2026-11-14 12:00 UTC. soc-ai hides its alerts and writes nothing to Security Onion.',
    );
    const unmute = historyWords({ ...LEFT, decision: 'unmute', by: 'admin2' });
    expect(unmute).toBe('admin2 unmuted the rule at 2026-11-14 12:00 UTC. The Alerts list shows its alerts again.');
    // NEGATIVE CONTROL: a record of a mute states no acknowledge.
    expect(unmute).not.toContain('cknowledged');
  });
});

// RU2: mute and the rule decision are one place.
describe('RuleDecisionBar: mute', () => {
  const MUTE = { id: 7, by: 'admin1', at: '2026-11-14T12:00:00Z', reason: 'Known update traffic.' };
  const EMPTY = { count: 0, reasons: [], sources: 0, destinations: 0, firstEvent: null, lastEvent: null };

  it('states that the rule is not muted, and what a mute does', async () => {
    vi.mocked(muteRule).mockResolvedValue({
      id: 7,
      rule_name: 'ET POLICY Example TLS client',
      action: 'mute',
      reason: null,
      created_by: 'ana',
      created_at: '2026-11-14T12:00:00Z',
      active: true,
    });
    mount();
    const block = await screen.findByTestId('rule-mute');
    // The block sits in the decision bar: one place for the rule.
    expect(screen.getByTestId('rule-decision-bar')).toContainElement(block);
    expect(block).toHaveAttribute('data-muted', 'false');
    expect(screen.getByTestId('rule-mute-state')).toHaveTextContent('This rule is not muted.');
    // The plain speaker for a rule that is not muted: the crossed speaker
    // states a mute (review 2026-12-06, decide-f12).
    expect(block.querySelector('[data-icon="not-muted"]')).not.toBeNull();
    expect(block.querySelector('[data-icon="muted"]')).toBeNull();
    expect(screen.getByTestId('rule-mute-about')).toHaveTextContent(
      'Mute hides the alerts of this rule in soc-ai. Mute writes nothing to Security Onion.',
    );
    fireEvent.click(within(block).getByRole('button', { name: 'Mute' }));
    await waitFor(() => expect(muteRule).toHaveBeenCalledWith('ET POLICY Example TLS client'));
    // NEGATIVE CONTROL: a mute is no rule decision, so the press posts none.
    expect(postRuleDecision).not.toHaveBeenCalled();
  });

  it('states the mute of a muted rule and offers Unmute with the id of the mute', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail({ confident: EMPTY, weak: EMPTY, mute: MUTE }));
    vi.mocked(unmuteRule).mockResolvedValue({ removed: true });
    mount();
    const block = await screen.findByTestId('rule-mute');
    expect(block).toHaveAttribute('data-muted', 'true');
    expect(block).toHaveTextContent('admin1 muted this rule at 2026-11-14 12:00 UTC. Reason: Known update traffic.');
    expect(block).toHaveTextContent('A muted rule gives no item in Needs you');
    // The page of a muted rule counts no false positive, and it still shows
    // the mute. The header states the sentence once: the bar does not repeat
    // it (finding queue-14).
    expect(screen.getByTestId('rule-summary')).toHaveTextContent('No open false positive of this rule waits on you.');
    expect(screen.queryByTestId('rule-nothing-open')).toBeNull();
    fireEvent.click(within(block).getByRole('button', { name: 'Unmute' }));
    await waitFor(() => expect(unmuteRule).toHaveBeenCalledWith(7));
    expect(muteRule).not.toHaveBeenCalled();
  });

  // NEGATIVE CONTROL: the mute routes take an admin. An analyst reads the state and gets no button.
  it('shows the state and no button to an analyst', async () => {
    session.role = 'analyst';
    vi.mocked(getRuleDecision).mockResolvedValue(ruleDetail({ mute: MUTE }));
    mount();
    const block = await screen.findByTestId('rule-mute');
    expect(screen.getByTestId('rule-mute-state')).toHaveTextContent('admin1 muted this rule at 2026-11-14 12:00 UTC.');
    expect(block.querySelector('[data-icon="muted"]')).not.toBeNull();
    expect(within(block).queryByRole('button')).toBeNull();
    expect(screen.getByTestId('rule-mute-admin-only')).toHaveTextContent('Only an admin can mute or unmute a rule.');
    // The decision of an analyst stays offered.
    expect(screen.getByTestId('rule-acknowledge')).toBeEnabled();
  });

  it('states the reason when the server refuses the press', async () => {
    vi.mocked(muteRule).mockRejectedValue(new ApiError('Only an admin can change detection tuning.', 403, 'forbidden'));
    mount();
    const block = await screen.findByTestId('rule-mute');
    fireEvent.click(within(block).getByRole('button', { name: 'Mute' }));
    expect(await screen.findByTestId('rule-mute-error')).toHaveTextContent('Only an admin can change detection tuning.');
  });
});

// RU3a and RU3f: the label states the full count of the write, and the form
// states that soc-ai has no undo.
describe('RuleDecisionBar: the count of the write', () => {
  // Production, 2026-11-22: 15 investigations, 19 alerts that inherit, and a
  // grid count of 32. Two alerts of the write were older than 30 days.
  const plans = [{ includeWeak: false, investigations: 15, alerts: 15, inherit: 19, held: 0, capped: false, older: 2 }];
  const detail = () =>
    ruleDetail({
      confident: { ...ruleDetail().confident, count: 15 },
      weak: { count: 0, reasons: [], sources: 0, destinations: 0, firstEvent: null, lastEvent: null },
      plans,
      planKnown: true,
      openAlerts: 32,
      openAlertsDays: 30,
    });

  it('states the alerts of the investigations plus the alerts that inherit on the button', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(detail());
    mount();
    const main = await screen.findByTestId('rule-acknowledge');
    expect(main).toHaveTextContent(/^Acknowledge 34 alerts in Security Onion$/);
    // The label named the 15 investigations before, and a line below added 19.
    expect(main).not.toHaveTextContent('15 false positives');
    expect(screen.getByTestId('rule-acknowledge-writes')).toHaveTextContent(
      'of the 15 false positives with checked evidence',
    );
    // The bar has no second line for the same count (finding queue-15).
    expect(screen.queryByTestId('rule-acknowledge-takes')).toBeNull();
  });

  it('states why the write exceeds the count of the grid', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(detail());
    mount();
    expect(await screen.findByTestId('rule-open-alerts')).toHaveTextContent(
      'The grid holds 32 open alerts of this rule in the last 30 days.',
    );
    expect(screen.getByTestId('rule-acknowledge-writes')).toHaveTextContent(
      '2 of these alerts are older than 30 days. The count of the grid reads the last 30 days and leaves them out.',
    );
  });

  // NEGATIVE CONTROL: with no older alert the two counts agree, and the page states no difference.
  it('states no difference when no alert is older than the window', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue({ ...detail(), plans: [{ ...plans[0], older: 0 }] });
    mount();
    expect(await screen.findByTestId('rule-acknowledge-writes')).not.toHaveTextContent('older than');
  });

  // NEGATIVE CONTROL: with no plan the count of the alerts is unknown, and the label states no number of alerts.
  it('names the false positives when the grid gave no plan', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue({ ...detail(), plans: [], planKnown: false });
    mount();
    const main = await screen.findByTestId('rule-acknowledge');
    expect(main).toHaveTextContent('Acknowledge the 15 false positives with checked evidence');
    expect(main).not.toHaveTextContent('alerts in Security Onion');
    expect(screen.queryByTestId('rule-acknowledge-takes')).toBeNull();
  });

  it('states that soc-ai has no undo for the acknowledge', async () => {
    mount();
    expect(await screen.findByTestId('rule-acknowledge-undo')).toHaveTextContent(
      'soc-ai has no undo for this write. Change it in Security Onion.',
    );
    // NEGATIVE CONTROL: a mute has an undo and writes nothing to Security Onion.
    expect(screen.getByTestId('rule-mute')).not.toHaveTextContent('no undo');
  });

  it('keeps the button with no confirm: the press posts at once', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(detail());
    mount();
    fireEvent.click(await screen.findByTestId('rule-acknowledge'));
    await waitFor(() =>
      expect(postRuleDecision).toHaveBeenCalledWith(RULE_KEY, { decision: 'acknowledge', includeWeak: false, note: '' }),
    );
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});

// The plan behind the label can be minutes old, and an acknowledge has no undo.
describe('RuleDecisionBar: the alerts that the label counted', () => {
  const NOTE =
    '3 more alerts stay open, because the button did not count them. To acknowledge them, select them on the Alerts page and press Acknowledge.';
  const plan = (includeWeak: boolean, countedAlerts: string[]) => ({
    includeWeak,
    investigations: 1,
    alerts: 1,
    inherit: countedAlerts.length - 1,
    held: 0,
    capped: false,
    countedAlerts,
  });
  beforeEach(() => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({ planKnown: true, plans: [plan(false, ['ev-1', 'ev-2']), plan(true, ['ev-1', 'ev-2', 'ev-3'])] }),
    );
  });

  it('sends the alerts of the plan of its label', async () => {
    mount();
    const main = await screen.findByTestId('rule-acknowledge');
    expect(main).toHaveTextContent('Acknowledge 2 alerts in Security Onion');
    fireEvent.click(screen.getByTestId('rule-include-weak'));
    expect(main).toHaveTextContent('Acknowledge 3 alerts in Security Onion');
    fireEvent.click(main);
    await waitFor(() =>
      expect(postRuleDecision).toHaveBeenCalledWith(RULE_KEY, {
        decision: 'acknowledge',
        includeWeak: true,
        note: '',
        countedAlerts: ['ev-1', 'ev-2', 'ev-3'],
      }),
    );
  });

  // NEGATIVE CONTROL: a standing decision covers the later alerts too.
  it('sends no list with a standing decision', async () => {
    mount();
    fireEvent.click(await screen.findByTestId('rule-standing-choice'));
    await waitFor(() =>
      expect(postRuleDecision).toHaveBeenCalledWith(RULE_KEY, { decision: 'standing', includeWeak: false, note: '' }),
    );
  });

  it('states the alerts that stay open in the result and in the history', async () => {
    vi.mocked(postRuleDecision).mockResolvedValue({
      ...RECORD,
      state: 'done',
      alerts: 2,
      notCounted: 3,
      notCountedNote: NOTE,
    });
    mount();
    fireEvent.click(await screen.findByTestId('rule-acknowledge'));
    expect(await screen.findByTestId('rule-result-not-counted')).toHaveTextContent(NOTE);
    const done = { ...RECORD, state: 'done' as const, alerts: 2 };
    expect(historyWords({ ...done, notCounted: 3 })).toContain(
      'It left 3 more alerts open, because the button did not count them.',
    );
    expect(historyWords({ ...done, notCounted: 0 })).not.toContain('left');
  });
});

// Answer 15 of the owner: no rule decision acknowledges an alert that a
// blocklist or a MISP event lists. The bar offers no write that the server
// refuses, and it states the fact and the way out.
describe('RuleDecisionBar: a blocklist or a MISP hit', () => {
  const NONE = { count: 0, reasons: [], sources: 0, destinations: 0, firstEvent: null, lastEvent: null };
  const NOTE_1 =
    'soc-ai leaves 1 alert of this rule open, because a blocklist or a MISP event lists an indicator of the alert. To acknowledge it, select it on the Alerts page and press Acknowledge.';
  const NOTE_3 =
    'soc-ai leaves 3 alerts of this rule open, because a blocklist or a MISP event lists an indicator of each one. To acknowledge one of them, select it on the Alerts page and press Acknowledge.';
  const plan = (includeWeak: boolean, investigations: number, writes: number, heldFeed: number, note: string) => ({
    includeWeak,
    investigations,
    alerts: writes,
    inherit: 0,
    held: 0,
    capped: false,
    heldFeed,
    heldFeedNote: note,
  });
  const only = (over = {}) =>
    ruleDetail({
      confident: NONE,
      weak: { ...ruleDetail().weak, count: 1 },
      plans: [plan(false, 0, 0, 1, NOTE_1), plan(true, 0, 0, 1, NOTE_1)],
      planKnown: true,
      ...over,
    });

  it('offers no acknowledge for a rule whose alerts a feed lists, and names the Alerts page', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(only());
    mount();
    expect(await screen.findByTestId('rule-feed-hold')).toHaveTextContent(
      `No choice on this page acknowledges an alert. ${NOTE_1}`,
    );
    for (const id of ['rule-acknowledge', 'rule-acknowledge-writes', 'rule-way-out', 'rule-include-weak', 'rule-weak-first']) {
      expect(screen.queryByTestId(id)).toBeNull();
    }
    // The standing decision still acts on the later false positives.
    expect(screen.getByTestId('rule-standing-writes')).toHaveTextContent(
      'Writes: soc-ai acknowledges no alert now. For 30 days, soc-ai also acknowledges each later false positive of this rule.',
    );
    fireEvent.click(screen.getByTestId('rule-standing-choice'));
    await waitFor(() =>
      expect(postRuleDecision).toHaveBeenCalledWith(RULE_KEY, { decision: 'standing', includeWeak: false, note: '' }),
    );
  });

  it('counts no listed false positive in the check box, the button and the standing text', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({
        weak: { ...ruleDetail().weak, count: 3 },
        plans: [plan(false, 470, 480, 3, NOTE_3), plan(true, 472, 482, 3, NOTE_3)],
        planKnown: true,
      }),
    );
    mount();
    expect(await screen.findByTestId('rule-acknowledge')).toHaveTextContent('Acknowledge 480 alerts in Security Onion');
    expect(screen.getByTestId('rule-feed-hold')).toHaveTextContent(NOTE_3);
    expect(screen.getByTestId('rule-feed-hold')).not.toHaveTextContent('No choice');
    const box = screen.getByTestId('rule-include-weak');
    expect(box.closest('label')).toHaveTextContent('Also the 2 with weak evidence');
    fireEvent.click(box);
    expect(screen.getByTestId('rule-acknowledge-writes')).toHaveTextContent('482 alerts of the 472 false positives');
    expect(screen.getByTestId('rule-standing-writes')).toHaveTextContent('the alerts of 472 investigations now');
  });

  it('shows no check box when each false positive with weak evidence is listed', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({ plans: [plan(false, 470, 480, 1, NOTE_1), plan(true, 470, 480, 1, NOTE_1)], planKnown: true }),
    );
    mount();
    expect(await screen.findByTestId('rule-acknowledge')).toBeEnabled();
    expect(screen.queryByTestId('rule-include-weak')).toBeNull();
  });

  // NEGATIVE CONTROL: with no feed hit the counts of the groups stay.
  it('states no feed hold for a plan with none', async () => {
    vi.mocked(getRuleDecision).mockResolvedValue(
      ruleDetail({ plans: [plan(false, 470, 480, 0, ''), plan(true, 471, 481, 0, '')], planKnown: true }),
    );
    mount();
    expect(await screen.findByTestId('rule-include-weak')).toBeInTheDocument();
    expect(screen.queryByTestId('rule-feed-hold')).toBeNull();
  });

  it('states the alerts that a decision left open in the result and in the history', async () => {
    vi.mocked(postRuleDecision).mockResolvedValue({ ...RECORD, state: 'done', alerts: 5, heldFeed: 3, heldFeedNote: NOTE_3 });
    mount();
    fireEvent.click(await screen.findByTestId('rule-acknowledge'));
    expect(await screen.findByTestId('rule-result-feed-hold')).toHaveTextContent(NOTE_3);
    const done = { ...RECORD, state: 'done' as const, alerts: 5 };
    expect(historyWords({ ...done, heldFeed: 3 })).toContain(
      'It left 3 alerts open, because a blocklist or a MISP event lists an indicator of each one.',
    );
    expect(historyWords({ ...done, heldFeed: 0 })).not.toContain('left');
  });
});
