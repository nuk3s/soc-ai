// @vitest-environment jsdom
// The time limit in each sentence about the same two machines (AL2-02, WK2-01,
// AL-20, WK-14, CI2-09, decision E-02). Two rows of one pair of machines state
// different counts, because soc-ai counts the alert groups near the alerts of
// the row in time. Each sentence and each chip now states that limit.
import '@testing-library/jest-dom/vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { AlertSibling } from '../lib/types';
import { SameFlowChip, moreSentence, oppositeVerdictSentence, shareSentence } from './SameFlowChip';
import { SameFlowBlock } from './SameFlowPanel';

afterEach(cleanup);

const sib = (n: number, verdict = 'false_positive', signals: AlertSibling['signals'] = ['hosts']): AlertSibling => ({
  name: `ET TEST rule ${n}`,
  kind: 'suricata',
  verdict,
  conf: 0.7,
  invId: `inv-${n}`,
  signals,
});

/** `fp` false positives, then untriaged groups up to `count`. */
const list = (fp: number, count: number) =>
  Array.from({ length: count }, (_, i) => sib(i, i < fp ? 'false_positive' : 'untriaged'));

function chip(verdict: string, siblings: AlertSibling[], partial = false, count = siblings.length) {
  render(
    <SameFlowChip verdict={verdict} siblings={siblings} count={count} partial={partial} onShow={vi.fn()} onOpen={vi.fn()} />,
  );
  return screen.getByTestId('same-flow-chip');
}

const LIMIT = 'at about the same time.';

describe('each sentence states the time limit', () => {
  it.each([
    ['one opposite verdict', oppositeVerdictSentence('false_positive', [sib(1, 'true_positive')])],
    ['two opposite verdicts', oppositeVerdictSentence('true_positive', [sib(1), sib(2)])],
    ['a floor', oppositeVerdictSentence('true_positive', [sib(1), sib(2)], true)],
    ['one other group', shareSentence(1, false)],
    ['a cut read', shareSentence(8, true)],
    ['the pair of the panel', shareSentence(7, false, 'the two machines of this alert')],
    ['the groups that the list leaves out', moreSentence(3)],
    ['one group that the list leaves out', moreSentence(1)],
  ])('%s', (_label, text) => {
    expect(text).toMatch(/ (is|are) between the (same )?two machines( of this alert)? at about the same time\.$/);
  });
});

describe('the amber chip (E-02)', () => {
  it('states the opposite verdicts alone, and the hover and the box keep the other groups', () => {
    const el = chip('true_positive', list(6, 8));
    expect(el.textContent).toBe(`6 false positives are between the same two machines ${LIMIT}`);
    expect(el.title).toBe(`${el.textContent} 8 other alert groups are between the same two machines ${LIMIT}`);
    fireEvent.click(el);
    expect(screen.getByTestId('same-flow-popover')).toHaveTextContent(
      `8 other alert groups are between the same two machines ${LIMIT}`,
    );
  });
});

describe('the grey chip (E-02, AL-20, WK-14)', () => {
  it.each([
    [1, false, 'Same two machines, about the same time: 1 other alert group'],
    [7, false, 'Same two machines, about the same time: 7 other alert groups'],
    [9, true, 'Same two machines, about the same time: at least 9 other alert groups'],
  ])('prints %i with its noun and the limit, partial: %s', (count, partial, text) => {
    expect(chip('untriaged', list(0, count), partial).textContent).toBe(text);
  });
});

describe('the panel (CI2-09)', () => {
  it('states the limit in each sentence, and no number with no noun', () => {
    render(
      <MemoryRouter>
        <SameFlowBlock
          read={{ siblings: [sib(1), sib(2, 'false_positive', ['flow'])], siblingCount: 7, reason: null, partial: false }}
          verdict="true_positive"
        />
      </MemoryRouter>,
    );
    const panel = screen.getByTestId('same-flow-panel');
    expect(panel.textContent).toMatch(
      /^Same two machines7 other alert groups are between the two machines of this alert at about the same time\./,
    );
    expect(panel).toHaveTextContent(`At least 2 false positives are between the same two machines ${LIMIT}`);
    expect(panel).toHaveTextContent(`5 more alert groups are between the same two machines ${LIMIT}`);
    // The exact limits stay on each row and in the fold.
    const rows = within(panel).getAllByTestId('same-flow-sibling');
    expect(rows[0]).toHaveTextContent('Same two machines within 5 minutes');
    expect(rows[1]).toHaveTextContent('Same connection within 1 hour');
    expect(panel).toHaveTextContent('within 1 hour of this alert');
    expect(panel).toHaveTextContent('within 5 minutes of this alert');
  });
});
