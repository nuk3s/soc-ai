// The chip and the panel of the other alert groups between the same two
// machines (visual dogfood of 1.6.2: AL-10, AL-15, AL-20, WK-14, WK-35,
// CI-15, CI-37). The names "flow", "session" and "two hosts" stood for one
// connection and also for alerts that share no connection.
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { AlertSibling } from '../lib/types';
import { SameFlowChip, oppositeVerdictSentence, shareSentence, signalWords } from './SameFlowChip';
import { SameFlowBlock } from './SameFlowPanel';

const sib = (n: number, o: Partial<AlertSibling> = {}): AlertSibling => ({
  name: `ET TEST rule ${n}`,
  kind: 'suricata',
  verdict: 'true_positive',
  conf: 0.7,
  invId: `inv-${n}`,
  signals: ['hosts'],
  ...o,
});

function chip(over: Partial<Parameters<typeof SameFlowChip>[0]> = {}) {
  render(
    <SameFlowChip verdict="false_positive" siblings={[sib(1)]} count={1} onShow={vi.fn()} onOpen={vi.fn()} {...over} />,
  );
  return screen.getByTestId('same-flow-chip');
}

function panel(verdict: string, siblings: AlertSibling[], siblingCount: number, partial = false) {
  render(
    <MemoryRouter>
      <SameFlowBlock read={{ siblings, siblingCount, reason: null, partial }} verdict={verdict} />
    </MemoryRouter>,
  );
  return screen.getByTestId('same-flow-panel');
}

/** The names that CI-15, AL-15 and the term table retire on this chip. */
const OLD_WORDS = /\bflow\b|\bsessions?\b|two hosts|\bdetections?\b|community ID/i;

describe('the words of the chip and of the panel (CI-15, AL-15)', () => {
  it('names the two signals', () => {
    expect(signalWords(['flow', 'hosts'])).toBe('Same connection within 1 hour');
    expect(signalWords(['hosts'])).toBe('Same two machines within 5 minutes');
  });

  it('has no retired name on the chip, on its hover and in its box', () => {
    const el = chip({ siblings: [sib(1), sib(2, { signals: ['flow'] })], count: 5, partial: true });
    fireEvent.click(el);
    const box = screen.getByRole('dialog', { name: 'Alert groups between the same two machines' });
    expect(box.textContent).toContain('3 more alert groups are between the same two machines at about the same time.');
    for (const text of [el.textContent, el.title, el.getAttribute('aria-label'), box.textContent]) {
      expect(text).not.toMatch(OLD_WORDS);
    }
  });

  it('has no retired name in the panel', () => {
    const el = panel('false_positive', [sib(1), sib(2, { signals: ['flow'] })], 5);
    expect(el.textContent).toMatch(/^Same two machines5 other alert groups are /);
    expect(el.textContent).toContain('5 other alert groups are between the two machines of this alert at about the same time.');
    expect(el.textContent).toContain('3 more alert groups are between the same two machines at about the same time.');
    expect(el.textContent).not.toMatch(OLD_WORDS);
  });
});

describe('the count of the opposite verdicts (CI-37)', () => {
  const fp = { verdict: 'false_positive' };

  it('counts each opposite verdict of a whole list', () => {
    expect(oppositeVerdictSentence('false_positive', [sib(1)])).toBe(
      'A true positive is between the same two machines at about the same time.',
    );
    expect(oppositeVerdictSentence('true_positive', [sib(1, fp), sib(2), sib(3, fp)])).toBe(
      '2 false positives are between the same two machines at about the same time.',
    );
  });

  it('writes "At least" on a list that is not whole', () => {
    expect(oppositeVerdictSentence('true_positive', [sib(1, fp), sib(2, fp)], true)).toBe(
      'At least 2 false positives are between the same two machines at about the same time.',
    );
    // One is proven, and the sentence states no total.
    expect(oppositeVerdictSentence('false_positive', [sib(1)], true)).toBe(
      'A true positive is between the same two machines at about the same time.',
    );
  });

  it.each([
    ['a partial read', 2, true],
    ['a list shorter than the count', 4, false],
  ])('the panel writes "At least" for %s', (_label, count, partial) => {
    expect(panel('true_positive', [sib(1, fp), sib(2, fp)], count, partial).textContent).toContain(
      'At least 2 false positives are between the same two machines at about the same time.',
    );
  });

  it('NEGATIVE CONTROL: the panel states the exact number of a whole list', () => {
    const text = panel('true_positive', [sib(1, fp), sib(2, fp)], 2).textContent;
    expect(text).toContain('2 false positives are between the same two machines at about the same time.');
    expect(text).not.toContain('At least');
  });
});

describe('the counts of the chip (AL-20, WK-14, E-02)', () => {
  it.each([
    [1, false, 'A true positive is between the same two machines at about the same time.'],
    [9, false, 'A true positive is between the same two machines at about the same time.'],
    [9, true, 'A true positive is between the same two machines at about the same time.'],
  ])('the amber chip states no count of the other groups: %i, partial %s', (count, partial, text) => {
    expect(chip({ count, partial }).textContent).toBe(text);
  });

  it('the neutral chip states its count with the noun, and so does its hover', () => {
    const el = chip({ verdict: 'untriaged', count: 9 });
    expect(el.textContent).toBe('Same two machines, about the same time: 9 other alert groups');
    expect(el.title).toBe(shareSentence(9, false));
    expect(el.title).toBe('9 other alert groups are between the same two machines at about the same time.');
  });
});
