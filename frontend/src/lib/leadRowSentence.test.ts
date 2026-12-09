// The one sentence of a lead row (review 2026-12-05, hunt-2 and hunt-1). The
// row holds two lines of 80 characters, and the lead page holds the rest. The
// row never cuts a sentence: the owner forbids a cut label.
import { describe, expect, it } from 'vitest';
import {
  ROW_SENTENCE_MAX,
  answerOpposesOutcome,
  answerSetsTone,
  leadAnswerSplit,
  leadHuntResult,
  leadRowSentence,
  opposesVerdicts,
} from './leadWords';

const lead = (over: Record<string, unknown> = {}) => ({
  entities: [['host', '192.0.2.10']] as string[][],
  kinds: ['alert'],
  observations: [{ kind: 'alert', born_at: '2026-11-20T10:00:00Z' }],
  hunt_outcome: null as string | null,
  hunt_answer: '' as string,
  ...over,
});
const hunted = { key: 'no_threat', words: 'found no threat' };

describe('the sentence of a lead row', () => {
  it('states the first sentence of the answer', () => {
    expect(leadRowSentence(lead({ hunt_answer: 'The host is a backup server. It copies files at night.' }), hunted)).toBe(
      'The host is a backup server.',
    );
  });

  it('states the head of a long answer before its colon, whole', () => {
    const long = `No malicious indication: ${'the host sent one packet to a known address and nothing more '.repeat(4).trim()}.`;
    const out = leadRowSentence(lead({ hunt_answer: long }), hunted);
    expect(out).toBe('No malicious indication.');
    expect(out.length).toBeLessThanOrEqual(ROW_SENTENCE_MAX);
  });

  it('states a long answer with no short head whole, with no cut (hunt-x5)', () => {
    const long = 'The host '.repeat(30).trim() + '.';
    expect(long.length).toBeGreaterThan(ROW_SENTENCE_MAX);
    expect(leadRowSentence(lead({ hunt_answer: long }), hunted)).toBe(long);
  });

  it('states the head of a long answer before its semicolon (hunt-x5)', () => {
    const long = `The router answered a scan from 10.1.10.5; ${'the scan touched each port of the router once '.repeat(5).trim()}.`;
    expect(leadRowSentence(lead({ hunt_answer: long }), hunted)).toBe('The router answered a scan from 10.1.10.5.');
  });

  // Review 2026-12-07, hunt-y4: the row cut the answer at the semicolon and
  // dropped the clause that explains the amber chip Suspicious.
  it('keeps the whole sentence when the part after the semicolon holds the word of the chip', () => {
    const long =
      "The lead's alert shows routine Ubuntu package management on 10.99.0.50 and does not show malicious activity by itself; " +
      'the entity stays suspicious because a known true-positive reconnaissance campaign targets it and it ships no host telemetry.';
    expect(long.length).toBeGreaterThan(ROW_SENTENCE_MAX);
    expect(leadRowSentence(lead({ hunt_answer: long }), { key: 'suspicious', words: 'stated a suspicion' })).toBe(long);
    // NEGATIVE CONTROL: a clean result keeps the head before the semicolon.
    expect(leadRowSentence(lead({ hunt_answer: long }), hunted)).toBe(
      "The lead's alert shows routine Ubuntu package management on 10.99.0.50 and does not show malicious activity by itself.",
    );
  });

  it('states what soc-ai saw on a lead with no hunt', () => {
    expect(leadRowSentence(lead(), { key: 'not_hunted', words: 'not hunted' })).toMatch(/^soc-ai saw 1 /);
  });

  it('names an earlier threat after a clean answer', () => {
    expect(
      leadRowSentence(lead({ hunt_answer: 'The host is quiet.' }), {
        key: 'threat',
        words: 'found no threat. An earlier hunt found a threat',
      }),
    ).toBe('The host is quiet. An earlier hunt found a threat.');
  });

  it('names both sources when the verdicts oppose the answer', () => {
    const row = lead({ hunt_outcome: 'threats_confirmed', hunt_answer: 'No malicious indication: one failed login.' });
    expect(leadAnswerSplit(row)).toBe(true);
    // The verdicts come first, and the model sentence follows, named
    // (review 2026-12-06, hunt-x1).
    expect(leadRowSentence(row, { key: 'threat', words: 'confirmed a threat' })).toBe(
      'An investigation of a hunt finding confirmed a threat. Hunt answer: no malicious indication.',
    );
  });

  it('states a confirmed threat of the newest hunt before an answer that names no assessment (hunt-r1)', () => {
    const row = lead({
      hunt_outcome: 'threats_confirmed',
      hunt_answer: 'No evidence of compromise was found on the host. The login came from a known admin.',
    });
    expect(leadRowSentence(row, { key: 'threat', words: 'confirmed a threat' })).toBe(
      'Hunt result: confirmed a threat. No evidence of compromise was found on the host.',
    );
  });

  // Review 2026-12-06, hunt-x5 and decide-x5: 5 of 7 threat rows fell to
  // "Hunt result: found a threat.", which repeats the chip, because the
  // answer did not fit beside that head. The answer now stands alone.
  it('states the answer of a threat alone, with no result head (hunt-x5)', () => {
    const answer =
      'A malicious GeoServer RCE attempt reached sr-linux01 (10.1.10.42) from an external address, and the host answered it with HTTP 200 twice.';
    for (const outcome of ['threats', 'threat_found', 'threats_confirmed']) {
      const row = lead({ hunt_outcome: outcome, hunt_answer: `${answer} More text follows.` });
      expect(leadRowSentence(row, { key: 'threat', words: 'found a threat' })).toBe(answer);
    }
  });

  it('NEGATIVE CONTROL: a threat with no answer states the result', () => {
    const row = lead({ hunt_outcome: 'threats', hunt_answer: '' });
    expect(leadRowSentence(row, { key: 'threat', words: 'found a threat' })).toBe('Hunt result: found a threat.');
  });

  // Skeptic round 4, hunt-r1: a found threat with an answer that names no
  // assessment printed the answer alone under a red "Threat found" pill.
  it('states a found threat of the newest hunt before an answer that names no assessment', () => {
    for (const outcome of ['threats', 'threat_found']) {
      const row = lead({ hunt_outcome: outcome, hunt_answer: 'No evidence of compromise was found on the host.' });
      expect(leadRowSentence(row, { key: 'threat', words: 'found a threat' })).toBe(
        'Hunt result: found a threat. No evidence of compromise was found on the host.',
      );
    }
  });

  // Skeptic round 4: the newest hunt investigates its findings, and an older
  // hunt found a threat. The pill read "Earlier threat" and the sentence
  // named no earlier threat.
  it('names an earlier threat while the newest hunt investigates its findings', () => {
    const row = { ...lead(), hunt_id: 'H-2', hunt_status: 'investigating', hunt_threat_count: 1 };
    const result = leadHuntResult(row);
    expect(result.key).toBe('threat');
    expect(leadRowSentence(row, result)).toBe(
      'Hunt result: the hunt investigates its findings. An earlier hunt found a threat.',
    );
    const answered = { ...row, hunt_answer: 'The host is a backup server.' };
    expect(leadRowSentence(answered, leadHuntResult(answered))).toBe(
      'The host is a backup server. An earlier hunt found a threat.',
    );
  });

  it('NEGATIVE CONTROL: a hunt that investigates with no earlier threat names none', () => {
    const row = { ...lead(), hunt_id: 'H-2', hunt_status: 'investigating', hunt_threat_count: 0 };
    expect(leadHuntResult(row)).toEqual({ key: 'running', words: 'the hunt investigates its findings' });
  });

  it('names the hunt answer after a found threat that it opposes (hunt-w3)', () => {
    const row = lead({ hunt_outcome: 'threats', hunt_answer: 'No malicious indication.' });
    expect(leadRowSentence(row, { key: 'threat', words: 'found a threat' })).toBe(
      'Hunt result: found a threat. Hunt answer: no malicious indication.',
    );
    expect(answerOpposesOutcome('threats', 'no_malicious_indication')).toBe(true);
    expect(answerOpposesOutcome('threat_found', 'no_malicious_indication')).toBe(true);
    // Display only: the answer does not take the tone (LEAD RULING hunt-w3).
    expect(answerSetsTone('threats', 'no_malicious_indication')).toBe(false);
  });

  it('NEGATIVE CONTROL: an answer that agrees with the threat reads as the answer', () => {
    const row = lead({ hunt_outcome: 'threats', hunt_answer: 'Malicious beaconing to 203.0.113.9. It repeats.' });
    expect(leadRowSentence(row, { key: 'threat', words: 'found a threat' })).toBe('Malicious beaconing to 203.0.113.9.');
    expect(answerOpposesOutcome('threats', 'malicious')).toBe(false);
    expect(answerOpposesOutcome('threats', 'suspicious')).toBe(false);
    expect(answerOpposesOutcome('no_threat', 'malicious')).toBe(false);
  });

  it('NEGATIVE CONTROL: no split for an outcome of the report or an answer that agrees', () => {
    expect(opposesVerdicts('threat_found', 'no_malicious_indication')).toBe(false);
    expect(opposesVerdicts('threats_confirmed', 'malicious')).toBe(false);
    expect(opposesVerdicts('threats_confirmed', 'suspicious')).toBe(false);
    expect(opposesVerdicts('no_threat_confirmed', 'malicious')).toBe(true);
  });
});
