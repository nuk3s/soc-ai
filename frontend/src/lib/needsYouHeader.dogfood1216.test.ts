// The header sentence of Needs you after the dogfood (2026-12-16). The plan
// asks for one sentence with both numbers. The header stated the sum only,
// "At least 142 decisions wait on you.", and the two parts stood in the
// count block at the right edge.
import { describe, expect, it } from 'vitest';
import { needsYouHeaderWords } from './needsYouItems';

describe('needsYouHeaderWords', () => {
  it('states both parts, with the floor of a part', () => {
    expect(needsYouHeaderWords(36, 106, { housekeeping: true })).toBe(
      '36 threat decisions and at least 106 housekeeping decisions wait on you.',
    );
    expect(needsYouHeaderWords(1, 1)).toBe('1 threat decision and 1 housekeeping decision wait on you.');
    expect(needsYouHeaderWords(1_200, 3, { threat: true })).toBe(
      'At least 1,200 threat decisions and 3 housekeeping decisions wait on you.',
    );
  });
});
