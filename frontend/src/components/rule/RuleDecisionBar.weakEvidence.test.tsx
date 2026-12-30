// The page of a rule with weak evidence only (NY2-06, decision E-06). The
// page told the analyst to read the samples first, and its one filled button
// was the write with no undo. The acknowledge is a secondary button there, and
// the warning with the link to the samples stands above it.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { RuleDecision } from '../../screens/RuleDecision';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../../lib/api')>('../../lib/api');
  return {
    ...actual,
    getRuleDecision: vi.fn(),
    postRuleDecision: vi.fn(),
    getNeedsYouItems: vi.fn().mockResolvedValue({ items: [], total: 0 }),
  };
});
import { getRuleDecision, postRuleDecision, type RuleDecisionDetail } from '../../lib/api';
import { INCLUDE_WEAK_HINT } from '../../lib/ruleDecision';
import { RULE_KEY, ruleDetail } from '../../test/ruleDecision';

const NONE = { count: 0, reasons: [], sources: 0, destinations: 0, firstEvent: null, lastEvent: null };
const FILLED = 'bg-accent-deep';

function mount(detail: RuleDecisionDetail) {
  vi.mocked(getRuleDecision).mockResolvedValue(detail);
  return render(
    <MemoryRouter initialEntries={[`/needs-you/rule/${RULE_KEY}`]}>
      <Routes>
        <Route path="/needs-you/rule/:ruleKey" element={<RuleDecision />} />
      </Routes>
    </MemoryRouter>,
  );
}

const filledButtons = () => screen.getAllByRole('button').filter((b) => b.classList.contains(FILLED));

beforeEach(() => {
  vi.mocked(getRuleDecision).mockReset();
  vi.mocked(postRuleDecision).mockReset().mockReturnValue(new Promise(() => {}));
});

describe('RuleDecisionBar: weak evidence only', () => {
  it('fills no button, and the warning stands above the acknowledge', async () => {
    mount(ruleDetail({ confident: NONE }));
    const main = await screen.findByTestId('rule-acknowledge');
    expect(filledButtons()).toEqual([]);
    const warning = screen.getByTestId('rule-weak-first');
    expect(warning).toHaveTextContent(INCLUDE_WEAK_HINT);
    expect(warning.compareDocumentPosition(main) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('links the warning to the samples of the weak group', async () => {
    mount(ruleDetail({ confident: NONE }));
    const link = await screen.findByRole('link', { name: 'Read the samples first.' });
    const target = document.getElementById(link.getAttribute('href')!.slice(1))!;
    expect(target).toContainElement(screen.getByTestId('rule-group-weak-samples'));
    const scroll = vi.fn();
    target.scrollIntoView = scroll;
    fireEvent.click(link);
    expect(scroll).toHaveBeenCalledWith({ block: 'start' });
    // The next Tab goes to the first link of the samples.
    expect(target).toHaveFocus();
  });

  it('keeps plain text when the rule has no sample', async () => {
    mount(ruleDetail({ confident: NONE, samples: [] }));
    expect(await screen.findByTestId('rule-weak-first')).toHaveTextContent(INCLUDE_WEAK_HINT);
    expect(screen.queryByRole('link', { name: 'Read the samples first.' })).toBeNull();
  });

  it('writes at the first press, with no question', async () => {
    mount(ruleDetail({ confident: NONE }));
    fireEvent.click(await screen.findByTestId('rule-acknowledge'));
    await waitFor(() =>
      expect(postRuleDecision).toHaveBeenCalledWith(RULE_KEY, { decision: 'acknowledge', includeWeak: true, note: '' }),
    );
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('fills no button when the only weak ones are on the machines of a true positive', async () => {
    mount(
      ruleDetail({
        confident: NONE,
        truePositives: [{ id: 'inv-tp', eventAt: '2026-11-12T08:00:00Z', title: 'ET POLICY Example TLS client' }],
        truePositivePairs: { confident: 0, weak: 1 },
      }),
    );
    fireEvent.click(await screen.findByTestId('rule-include-true-positive-pairs'));
    expect(screen.getByTestId('rule-acknowledge')).toBeEnabled();
    expect(filledButtons()).toEqual([]);
    expect(screen.getByRole('link', { name: 'Read the samples first.' })).toBeInTheDocument();
  });

  // NEGATIVE CONTROL: checked evidence keeps the one filled button.
  it('keeps the filled button for checked evidence, also with the weak ones added', async () => {
    mount(ruleDetail());
    const main = await screen.findByTestId('rule-acknowledge');
    expect(filledButtons()).toEqual([main]);
    expect(screen.queryByTestId('rule-weak-first')).toBeNull();
    fireEvent.click(screen.getByTestId('rule-include-weak'));
    expect(filledButtons()).toEqual([main]);
  });
});
