// Review 2026-12-06, hunt-x13: the Dismiss form said "The hunt of this lead
// found a threat" on lead 8, whose newest hunt found none. An earlier hunt
// found it.
import { describe, expect, it } from 'vitest';
import { dismissThreatText, leadThreatIsEarlier } from './leadState';

describe('the threat note of the Dismiss form', () => {
  it('names an earlier hunt when only an earlier hunt found the threat', () => {
    const lead = { hunt_outcome: 'clean', hunt_threat_count: 1 };
    expect(leadThreatIsEarlier(lead)).toBe(true);
    expect(dismissThreatText({ huntId: 'H-8', titles: [], earlier: leadThreatIsEarlier(lead) })).toMatch(
      /^An earlier hunt of this lead found a threat\. Dismiss closes the lead\./,
    );
  });

  it('NEGATIVE CONTROL: a newest hunt that found the threat keeps the words of the hunt', () => {
    for (const outcome of ['threat_found', 'threats_confirmed', 'not_confirmed']) {
      const lead = { hunt_outcome: outcome, hunt_threat_count: 1 };
      expect(leadThreatIsEarlier(lead)).toBe(false);
      expect(dismissThreatText({ huntId: 'H-8', titles: [], earlier: leadThreatIsEarlier(lead) })).toMatch(
        /^The hunt of this lead found a threat\./,
      );
    }
    expect(leadThreatIsEarlier({ hunt_outcome: 'clean', hunt_threat_count: 0 })).toBe(false);
  });
});
