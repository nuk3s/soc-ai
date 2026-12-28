// Walk 3 2026-12-06, decide-x5: a lead row said "Hunt result: found a
// threat." under the chip "Threat found", and the hunt answer did not fit.
// The sentence repeated the chip and stated no finding. The row now drops a
// sentence that only states the hunt result when the lead holds an answer.
// Round 5 merge: the hunt lane made leadRowSentence state the first sentence
// of the answer alone at up to 240 characters (a116510a, hunt-x5). A lead
// with an answer no longer gets a sentence that only states the hunt result,
// so the row states the answer and never the words of the chip.
import { describe, expect, it } from 'vitest';
import { leadRowWords } from './NeedsYou';

const LONG_ANSWER =
  'The objective host 10.99.0.30 is the victim of an internal reconnaissance and command execution attack from ' +
  '10.99.0.40, and the attacker ran commands over SMB on the host.';

function lead(over: Record<string, unknown> = {}) {
  return {
    hunt_id: 'h1',
    hunt_status: 'completed',
    hunt_outcome: 'threat_found',
    hunt_answer: LONG_ANSWER,
    entities: [['ip', '10.99.0.30']] as const,
    kinds: ['alert'],
    observations: [{ kind: 'alert', born_at: '2026-12-06T00:00:00Z' }],
    ...over,
  };
}

describe('the sentence of a lead row on Needs you', () => {
  it('states the long answer and not a sentence that only states the hunt result', () => {
    const words = leadRowWords(lead());
    expect(words).toBe(LONG_ANSWER);
    expect(words).not.toContain('Hunt result');
  });

  it('NEGATIVE CONTROL: a lead with no answer keeps the hunt result', () => {
    expect(leadRowWords(lead({ hunt_answer: '' }))).toBe('Hunt result: found a threat.');
  });

  // The chip of the row states "Hunt stopped" (visual dogfood 2026-12-25,
  // NY-25 and decision D-22).
  it('drops the words of a stopped hunt that repeat the chip, and keeps a second fact', () => {
    const failed = { hunt_status: 'error', hunt_outcome: 'could_not_run', hunt_answer: '' };
    expect(leadRowWords(lead(failed))).toBe('');
    expect(leadRowWords(lead({ ...failed, hunt_threat_count: 1 }))).toBe(
      'The hunt stopped before it finished. An earlier hunt found a threat.',
    );
    const newest_hunt = {
      id: 'h1',
      status: 'error',
      outcome: 'failed',
      started_at: null,
      steps: 5,
      cause: 'The hunt could not read the grid.',
    };
    expect(leadRowWords(lead({ ...failed, newest_hunt }))).toBe(
      'Stopped with an error after 5 steps. The hunt could not read the grid.',
    );
  });

  it('NEGATIVE CONTROL: an answer that fits stays with the result', () => {
    const words = leadRowWords(lead({ hunt_answer: 'The host ran a reverse shell.' }));
    expect(words).toContain('The host ran a reverse shell.');
  });
});
