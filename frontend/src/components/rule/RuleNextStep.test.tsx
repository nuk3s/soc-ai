import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../../lib/api')>('../../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn() };
});
import { getNeedsYouItems, type NeedsYouItem } from '../../lib/api';
import { NOTHING_ELSE_WAITS, RuleNextStep, nextItemAfterRule } from './RuleNextStep';

const item = (over: Partial<NeedsYouItem>): NeedsYouItem => ({
  type: 'investigation',
  id: 'run-1',
  title: 'ET EXPLOIT Example Upload Request',
  detail: '',
  since: null,
  href: '/investigation/run-1',
  ...over,
});
const RULE = item({ type: 'rule', id: 'k1', title: 'ET POLICY Example', href: '/needs-you/rule/k1' });
const LEAD = item({ type: 'lead', id: 'l1', title: 'Lead 11 on 10.99.0.40', href: '/hunts/leads/l1' });

describe('the step after a decision on a rule', () => {
  it('finds the first item of the queue that is not this rule', () => {
    expect(nextItemAfterRule([RULE, LEAD], 'k1')).toBe(LEAD);
    expect(nextItemAfterRule([RULE], 'k1')).toBeNull();
    // NEGATIVE CONTROL: another rule is a next decision.
    const other = { ...RULE, id: 'k2', href: '/needs-you/rule/k2' };
    expect(nextItemAfterRule([RULE, other], 'k1')).toBe(other);
  });

  it('links the next decision and the way back to Needs you', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [RULE, LEAD], total: 2 });
    render(
      <MemoryRouter>
        <RuleNextStep ruleKey="k1" />
      </MemoryRouter>,
    );
    const next = await screen.findByTestId('rule-next-item');
    expect(next).toHaveAttribute('href', '/hunts/leads/l1');
    expect(next).toHaveTextContent('Next decision: Lead 11 on 10.99.0.40');
    expect(screen.getByTestId('rule-back-to-needs-you')).toHaveAttribute('href', '/needs-you');
  });

  it('states that no other decision waits, and keeps the way back', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [RULE], total: 1 });
    render(
      <MemoryRouter>
        <RuleNextStep ruleKey="k1" />
      </MemoryRouter>,
    );
    expect(await screen.findByText(NOTHING_ELSE_WAITS)).toBeInTheDocument();
    expect(screen.queryByTestId('rule-next-item')).toBeNull();
    expect(screen.getByTestId('rule-back-to-needs-you')).toBeInTheDocument();
  });
});
