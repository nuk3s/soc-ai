// The rules that a Dismiss leaves out (visual dogfood, NY-29). The bar read
// "Dismiss 9 rules" beside 11 selected rules, with no reason.
import { describe, expect, it } from 'vitest';
import type { BulkPlan } from './bulkApi';
import { bulkEffectLine } from './bulkWords';

function plan(verb: BulkPlan['verb'], applies: number, extra: Partial<BulkPlan> = {}): BulkPlan {
  return { verb, applies, alerts: null, alerts_known: true, writes_so: false, can_undo: true, skips: [], options: {}, ...extra };
}

describe('the rules that a Dismiss leaves out (NY-29)', () => {
  const line = (skips: BulkPlan['skips']) => bulkEffectLine('dismiss', plan('dismiss', 9, { skips }), { rule: 11 });
  const none = line([]);

  it.each([
    ['rule_has_true_positive', 2, 'This button leaves out 2 rules that hold a true positive verdict that stands.'],
    ['rule_has_true_positive', 1, 'This button leaves out 1 rule that holds a true positive verdict that stands.'],
    ['rule_left_open', 2, 'This button leaves out 2 rules that are left open already.'],
    ['rule_left_open', 1, 'This button leaves out 1 rule that is left open already.'],
  ])('states the count and the reason %s for %i', (reason, count, words) => {
    expect(line([{ reason, count }])).toBe(`${none} ${words}`);
  });

  it('states each reason', () => {
    expect(line([{ reason: 'rule_has_true_positive', count: 1 }, { reason: 'rule_left_open', count: 1 }])).toBe(
      `${none} This button leaves out 1 rule that holds a true positive verdict that stands. This button leaves out 1 rule that is left open already.`,
    );
  });

  it('NEGATIVE CONTROL: no skip and the cap add no such sentence', () => {
    expect(none).not.toContain('leaves out');
    expect(line([{ reason: 'over_cap', count: 3 }])).toBe(`${none} Press again for the rest.`);
    expect(bulkEffectLine('archive', plan('archive', 9, { skips: [{ reason: 'rule_left_open', count: 1 }] }), { rule: 9 })).not.toContain('leaves out');
  });
});
