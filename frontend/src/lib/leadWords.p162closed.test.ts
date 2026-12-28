// The row sentence of a lead that soc-ai closed (visual dogfood of 1.6.2, HHC-04).
import { describe, expect, it } from 'vitest';
import { leadHuntResult, leadRowSentence } from './leadWords';

type RowLead = Parameters<typeof leadRowSentence>[0] & Parameters<typeof leadHuntResult>[0];

const lead = (over: Partial<RowLead> = {}): RowLead => ({
  hunt_id: 'H-1',
  hunt_status: 'complete',
  hunt_outcome: 'not_confirmed',
  hunt_outcome_label: 'Did not confirm a threat · 1 finding needs more info',
  hunt_answer: 'Malicious: the traffic of 192.0.2.10 to 192.0.2.20 answers the question of the hunt.',
  entities: [['host', '192.0.2.10']],
  kinds: ['alert'],
  observations: [],
  ...over,
});

const closed = (over: Partial<RowLead> = {}) => {
  const l = lead(over);
  return leadRowSentence(l, leadHuntResult(l), { closedBySocAi: true });
};

describe('the row sentence of a lead that soc-ai closed (HHC-04)', () => {
  it('starts with the result when the hunt stated a threat that no verdict confirmed', () => {
    expect(closed()).toBe('The hunt did not confirm a threat. 1 finding needs more info. Hunt answer: malicious.');
    expect(closed({ hunt_answer: 'Suspicious: the traffic answers the question.' })).toBe(
      'The hunt did not confirm a threat. 1 finding needs more info. Hunt answer: suspicious.',
    );
  });

  it('starts with the verdicts when they are false positives over a stated suspicion', () => {
    expect(
      closed({ hunt_outcome: 'no_threat_confirmed', hunt_answer: 'Suspicious: the traffic answers the question.' }),
    ).toBe('Each threat finding of the hunt is a false positive. Hunt answer: suspicious.');
  });

  it('keeps an earlier threat in the sentence', () => {
    expect(closed({ hunt_threat_count: 1 })).toBe(
      'The hunt did not confirm a threat. 1 finding needs more info. An earlier hunt found a threat. Hunt answer: malicious.',
    );
  });

  it('NEGATIVE CONTROL: an open lead, whose chip states the result, keeps the answer', () => {
    const l = lead();
    expect(leadRowSentence(l, leadHuntResult(l))).toBe(l.hunt_answer);
  });

  it('NEGATIVE CONTROL: a closed lead with an answer that states no threat keeps the answer', () => {
    const answer = 'The host is a backup server.';
    expect(closed({ hunt_answer: answer })).toBe(answer);
  });
});
