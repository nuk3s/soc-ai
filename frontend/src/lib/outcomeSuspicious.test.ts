// The outcome "Suspicious" on every reader of the console (design 2026-11-24).
// The server sends the code `suspicious` for a hunt that states a suspicion
// and holds no threat finding (soc_ai/hunting/outcome.py). One label, one
// tone and one set of words read it on the list, the hunt page, the lead row,
// the lead page, the host page and the bell.
import { describe, expect, it } from 'vitest';
import type { Lead } from './api';
import { leadLines, openLeads } from './hostSituation';
import { COUNTED, TESTED, outcomeChipLabel } from './huntBrief';
import { OUTCOME_LABELS, TONE, huntOutcome, outcomeLabel, outcomeMeta } from './labels';
import { LEAD_OUTCOME_WORDS, huntRecordSentence, leadHuntResult } from './leadWords';
import { huntOutcomeChip } from './notifications';
import { DISPOSITION_TITLE } from './tooltips';

const lead = (id: number, over: Partial<Lead> = {}): Lead => ({
  id,
  status: 'open',
  formed_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
  entities: [['host', '192.0.2.10']],
  kinds: ['alert'],
  weight_at_formation: 1,
  scope_count: 1,
  hunt_id: null,
  shadow: false,
  single_signal: false,
  observations: [],
  ...over,
});

const decided = (id: number, outcome: string, label: string, over: Partial<Lead> = {}) =>
  lead(id, { hunt_id: `h${id}`, hunt_status: 'complete', hunt_outcome: outcome, hunt_outcome_label: label, ...over });

describe('the code suspicious', () => {
  it('has one label and the amber tone', () => {
    expect(OUTCOME_LABELS.suspicious.label).toBe('Suspicious');
    expect(OUTCOME_LABELS.suspicious.tone).toBe('warn');
    expect(outcomeMeta('suspicious').color).toBe(TONE.warn.color);
    expect(huntOutcome({ status: 'complete', outcome: 'suspicious' })).toBe('suspicious');
    // One label for one code.
    const labels = Object.values(OUTCOME_LABELS).map((m) => m.label);
    expect(new Set(labels).size).toBe(labels.length);
  });

  it('reads the label on the chip of the hunt page, and the four assessment words never', () => {
    expect(outcomeChipLabel('suspicious', 'Suspicious')).toBe('Suspicious');
    expect(outcomeChipLabel('suspicious', null)).toBe('Suspicious');
    for (const word of ['No malicious indication', 'Malicious', 'Cannot determine']) {
      expect(labels()).not.toContain(word);
    }
  });

  it('carries a confidence ring and no threat count sentence', () => {
    expect(TESTED.has('suspicious')).toBe(true);
    expect(COUNTED.has('suspicious')).toBe(false);
    // NEGATIVE CONTROL: a hunt that did not test its objective keeps no ring.
    expect(TESTED.has('no_answer')).toBe(false);
  });

  it('has a hover text that states its source', () => {
    expect(DISPOSITION_TITLE.suspicious).toBe(
      'What the hunt concluded. The hunt states a suspicion. No finding of the hunt claims a threat.',
    );
    expect(DISPOSITION_TITLE.no_answer).toBe(
      'The hunt ran and did not test its objective. Every finding is a visibility gap, a query ' +
        'failed, or the hunt states that it cannot determine an answer.',
    );
  });

  it('reads one chip on the bell', () => {
    expect(huntOutcomeChip('suspicious')).toEqual({ label: 'Suspicious', color: TONE.warn.color });
  });
});

function labels(): string[] {
  return Object.keys(OUTCOME_LABELS).map((k) => outcomeLabel(k as keyof typeof OUTCOME_LABELS));
}

describe('the lead words of the code suspicious', () => {
  it('reads one sentence tail on the lead row, the lead page and the host page', () => {
    expect(LEAD_OUTCOME_WORDS.suspicious).toBe('found the activity suspicious');
    expect(
      leadHuntResult({ hunt_id: 'H1', hunt_status: 'complete', hunt_outcome: 'suspicious', hunt_outcome_label: 'Suspicious' }),
    ).toEqual({ key: 'suspicious', words: 'found the activity suspicious' });
    // An earlier threat stays on the record.
    expect(
      leadHuntResult({ hunt_id: 'H1', hunt_status: 'complete', hunt_outcome: 'suspicious', hunt_threat_count: 1 }).key,
    ).toBe('threat');
  });

  it('names the newest hunt in the record sentence', () => {
    expect(
      huntRecordSentence([
        { status: 'complete', outcome: 'suspicious' },
        { status: 'complete', outcome: 'clean' },
      ]),
    ).toBe('0 of 2 hunts found a threat. The newest lead hunt found the activity suspicious.');
    // NEGATIVE CONTROL: a clean newest hunt keeps its words.
    expect(
      huntRecordSentence([
        { status: 'complete', outcome: 'clean' },
        { status: 'complete', outcome: 'suspicious' },
      ]),
    ).toBe('0 of 2 hunts found a threat. The newest lead hunt found none.');
  });

  it('ranks a suspicious hunt with a finding that needs more info on the host page', () => {
    const clean = decided(12, 'clean', 'No threat found');
    const noAnswer = decided(11, 'no_answer', 'No answer');
    const suspicious = decided(10, 'suspicious', 'Suspicious');
    const threat = decided(5, 'threats', 'Threat found');
    expect(openLeads([clean, noAnswer, suspicious, threat]).map((l) => l.id)).toEqual([5, 10, 11, 12]);
    expect(leadLines([clean, suspicious])[0]).toMatchObject({
      text: 'Lead 10 waits on a decision. Its hunt found the activity suspicious.',
      tone: 'info',
    });
  });
});
