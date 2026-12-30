// The true positives of an Archive (visual dogfood, HHC-24). The line did not
// count them.
import { describe, expect, it } from 'vitest';
import type { BulkPlan } from './bulkApi';
import { bulkEffectLine } from './bulkWords';

function plan(verb: BulkPlan['verb'], applies: number, extra: Partial<BulkPlan> = {}): BulkPlan {
  return { verb, applies, alerts: null, alerts_known: true, writes_so: false, can_undo: true, skips: [], options: {}, ...extra };
}

describe('the true positives of an Archive (HHC-24)', () => {
  const line = (n: number, tps: number, byType = { investigation: n }) =>
    bulkEffectLine('archive', plan('archive', n, { options: { true_positives: tps } }), byType);

  it.each([
    [46, 6, 'Takes 46 investigations out of the lists, 6 of them true positives. Those that wait leave Needs you too.'],
    [46, 1, 'Takes 46 investigations out of the lists, 1 of them a true positive. Those that wait leave Needs you too.'],
    [3, 3, 'Takes 3 investigations, all true positives, out of the lists. Those that wait leave Needs you too.'],
    [1, 1, 'Takes 1 investigation, a true positive, out of the lists. If it waits, it leaves Needs you too.'],
  ])('counts them: %i with %i', (n, tps, words) => {
    expect(line(n, tps)).toBe(`${words} Writes nothing to Security Onion.`);
  });

  it('names a mix of types as items', () => {
    expect(bulkEffectLine('archive', plan('archive', 8, { options: { true_positives: 2 } }), { investigation: 5, lead: 3 })).toBe(
      'Takes 8 items out of the lists, 2 of them true positives. Those that wait leave Needs you too. Writes nothing to Security Onion.',
    );
  });

  // An archived record that waited on nothing was not in Needs you: the menu
  // went from 20 to 3 after an archive of 31 investigations.
  it('says of one record that it leaves Needs you only if it waits', () => {
    expect(bulkEffectLine('archive', plan('archive', 1), { campaign: 1 })).toBe(
      'Takes 1 item out of the lists. If it waits, it leaves Needs you too. Writes nothing to Security Onion.',
    );
  });

  it('NEGATIVE CONTROL: no true positive keeps the line', () => {
    expect(bulkEffectLine('archive', plan('archive', 21), { investigation: 21 })).toBe(
      'Takes 21 items out of the lists. Those that wait leave Needs you too. Writes nothing to Security Onion.',
    );
  });
});
