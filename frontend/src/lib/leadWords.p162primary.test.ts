// The primary of a lead of a campaign (visual dogfood of 1.6.2, HHC-37).
import { describe, expect, it } from 'vitest';
import { leadPrimary } from './leadWords';

describe('the primary of a hunted lead of a campaign (HHC-37, D-21)', () => {
  it('is the campaign while the campaign waits on a decision', () => {
    for (const huntOutcome of ['no_answer', 'could_not_run', 'threats_confirmed']) {
      expect(leadPrimary({ state: 'hunted', held: true, campaignWaits: true, huntOutcome })).toBe('campaign');
    }
    expect(leadPrimary({ state: 'hunted', held: true, campaignWaits: true, verdictToDecide: true })).toBe('campaign');
  });

  it('NEGATIVE CONTROL: is Read hunt for a campaign with a decision, and nothing on a new lead', () => {
    expect(leadPrimary({ state: 'hunted', held: true, campaignWaits: false, huntOutcome: 'no_answer' })).toBe('read-hunt');
    expect(leadPrimary({ state: 'new', held: true, campaignWaits: true })).toBeNull();
    // A closed lead keeps its campaign chip. It asks for nothing.
    expect(leadPrimary({ state: 'promoted', held: false, campaignWaits: true })).toBeNull();
    expect(leadPrimary({ state: 'hunted', held: false, campaignWaits: true, huntOutcome: 'no_answer' })).toBe('hunt-again');
  });
});
