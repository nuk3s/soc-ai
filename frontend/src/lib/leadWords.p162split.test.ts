// The verdicts over a hunt answer that they oppose (visual dogfood of 1.6.2, HHC-01).
import { describe, expect, it } from 'vitest';
import { leadSplitVerdicts } from './leadWords';

describe('the verdicts of a split answer (HHC-01)', () => {
  it('credits no investigation, because a person can set a verdict', () => {
    expect(leadSplitVerdicts('threats_confirmed')).toBe('A hunt finding has a true positive verdict.');
    expect(leadSplitVerdicts('no_threat_confirmed')).toBe('Each threat finding of the hunt is a false positive.');
  });
});
