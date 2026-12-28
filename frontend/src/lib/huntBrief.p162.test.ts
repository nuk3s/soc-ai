// The words of the hunt brief after the visual dogfood of 2026-12-25 (lane
// hunt-brief). Every address is a documentation address.
import { describe, expect, it } from 'vitest';
import { type FlowFinding, type FlowHunt, huntFlow } from './flowSteps';
import {
  catalogSentence,
  clearedSentence,
  confirmedVerdict,
  narrativeHasMore,
  narrativeLead,
  narrativeOpening,
  nextLines,
  notConfirmedVerdict,
  personVerdictLines,
  splitWindowLine,
  stopSentence,
  windowParagraph,
  statedAssessment,
} from './huntBrief';
import { answerSetsTone, opposesVerdicts } from './leadWords';

const inv = (verdict: string | null, over: Record<string, unknown> = {}) =>
  ({
    title: 'Beacon',
    category: 'threat',
    severity: 'high',
    citations: ['doc-1'],
    investigationId: 'INV-1',
    investigationStatus: 'complete',
    verdict,
    ...over,
  }) as unknown as FlowFinding;
const bare = () => ({ title: 'Scan', category: 'threat', severity: 'high', citations: ['doc-2'] }) as unknown as FlowFinding;

// The line that soc_ai/hunting/earlier.py all_clear_line writes.
const WINDOW =
  '**Confirmed activity in the window.** soc-ai holds 1 true positive verdict from the window of this hunt that this ' +
  'report does not name: "ET EXPLOIT Example Attempt" on "192.0.2.30". Read the report below against them.';
const BANNER = '**No grid reads. The hunt did not query the network.** No grid query ran.';
const ANSWER = 'No malicious indication: 192.0.2.10 sent no data to a rare address. The records name 2 peers.';

describe('HHC-01: the verdicts set the chip (decision D-39)', () => {
  it('gives the chip to verdicts that found no threat, and keeps the contradiction on record', () => {
    expect(answerSetsTone('no_threat_confirmed', 'malicious')).toBe(false);
    expect(opposesVerdicts('no_threat_confirmed', 'malicious')).toBe(true);
  });

  it('states the hunt answer and the verdicts in one line', () => {
    expect(clearedSentence('malicious', [inv('false_positive')])).toBe(
      'The hunt stated malicious. The investigation found a false positive.',
    );
    expect(clearedSentence('malicious', [inv('false_positive'), inv('false_positive', { investigationId: 'INV-2' })])).toBe(
      'The hunt stated malicious. The investigations found false positives.',
    );
    // Two findings can share one investigation.
    expect(clearedSentence('suspicious', [inv('false_positive'), inv('false_positive')])).toBe(
      'The hunt stated suspicious. The investigation found false positives.',
    );
  });
});

// A person can replace the verdict of an investigation. The brief said that
// the investigation found the false positive (review 1).
describe('HHC-09: a verdict of a person is no result of the investigation', () => {
  const person = { verdictBy: 'avery', verdictAt: '2026-12-25T21:40:12Z' };
  const second = { investigationId: 'INV-2' };
  it.each([
    ['one finding', [inv('false_positive', person)], 'The verdict of the finding is false positive.'],
    ['a person set both', [inv('false_positive', person), inv('false_positive', { ...person, ...second })], 'The verdicts of the findings are false positive.'],
    ['a person and soc-ai', [inv('false_positive'), inv('false_positive', { ...person, ...second })], 'The verdicts of the findings are false positive.'],
    ['one investigation for two findings', [inv('false_positive', person), inv('false_positive', person)], 'The verdicts of the findings are false positive.'],
    // NEGATIVE CONTROLS: a person who judged an observation, and a server that sends null.
    ['an observation', [inv('false_positive'), inv('false_positive', { ...person, ...second, category: 'observation' })], 'The investigation found a false positive.'],
    ['a verdict of soc-ai', [inv('false_positive', { verdictBy: null, verdictAt: null })], 'The investigation found a false positive.'],
  ])('false positive, %s', (_name, findings, words) => {
    expect(clearedSentence('malicious', findings)).toBe(`The hunt stated malicious. ${words}`);
  });
  it.each([
    ['one finding', [inv('true_positive', person)], 'The verdict of finding F1 is true positive.', 'INV-1'],
    ['a person and soc-ai', [inv('true_positive'), inv('true_positive', { ...person, ...second })], 'The verdicts of findings F1 and F2 are true positive.', null],
    ['one investigation for two findings', [inv('true_positive', person), inv('true_positive', person)], 'The verdicts of findings F1 and F2 are true positive.', 'INV-1'],
    // NEGATIVE CONTROLS: the person judged another finding, and a verdict of soc-ai.
    ['another finding', [inv('true_positive'), inv('false_positive', { ...person, ...second })], 'The investigation of finding F1 confirmed a threat.', 'INV-1'],
    ['a verdict of soc-ai', [inv('true_positive', { verdictBy: null })], 'The investigation of finding F1 confirmed a threat.', 'INV-1'],
  ])('true positive, %s', (_name, findings, sentence, investigationId) => {
    expect(confirmedVerdict(findings)).toMatchObject({ sentence, investigationId });
  });
});

describe('HHC-03: the verdict sentence of a hunt that did not confirm a threat', () => {
  it.each([
    [[inv('needs_more_info')], 'The investigation of finding F1 needs more info.', 'INV-1'],
    [[inv('false_positive'), inv('inconclusive', { investigationId: 'INV-2' })], 'The investigation of finding F2 needs more info.', 'INV-2'],
    [[inv('needs_more_info'), inv('needs_more_info')], 'The investigation of findings F1 and F2 needs more info.', 'INV-1'],
    [
      [inv('needs_more_info'), inv('needs_more_info', { investigationId: 'INV-2' })],
      'The investigations of findings F1 and F2 need more info.',
      null,
    ],
    [[inv('needs_more_info'), bare()], 'The investigation of finding F1 needs more info. Finding F2 has no verdict yet.', 'INV-1'],
    [[bare(), bare()], 'Findings F1 and F2 have no verdict yet.', null],
    // The counts of the server decide, and the cards name no open finding.
    [[], 'The investigations of the threat findings did not confirm a threat.', null],
  ])('case %#', (findings, sentence, investigationId) => {
    expect(notConfirmedVerdict(findings as FlowFinding[])).toEqual({ sentence, investigationId, severity: '' });
  });
});

describe('HHC-09: the verdict of a person', () => {
  const at = '2026-12-25T21:40:12Z';
  it('names the person, the finding, the verdict and the time', () => {
    expect(personVerdictLines([inv('true_positive', { verdictBy: 'avery', verdictAt: at })])).toEqual([
      'avery set the verdict of finding F1 to true positive at 2026-12-25 21:40 UTC.',
    ]);
    expect(personVerdictLines([inv('false_positive', { verdictBy: 'avery' })])).toEqual([
      'avery set the verdict of finding F1 to false positive.',
    ]);
  });
  it('states one line for one act on an investigation that two findings share', () => {
    const f = inv('true_positive', { verdictBy: 'avery', verdictAt: at });
    expect(personVerdictLines([f, f])).toEqual([
      'avery set the verdict of findings F1 and F2 to true positive at 2026-12-25 21:40 UTC.',
    ]);
  });
  it('NEGATIVE CONTROL: a verdict of soc-ai and an older server state no person', () => {
    expect(personVerdictLines([inv('true_positive'), inv('true_positive', { verdictBy: null }), bare()])).toEqual([]);
  });
});

describe('HHC-02: the window line of the gate', () => {
  it('splits the line from the answer of the model', () => {
    expect(splitWindowLine(`${WINDOW}\n\n${ANSWER}`)).toEqual({
      window: 'Also in this time range: 1 true positive verdict. "ET EXPLOIT Example Attempt" on "192.0.2.30".',
      answer: ANSWER,
    });
  });
  it('keeps each name and the count of the rest', () => {
    const line =
      '**Confirmed activity in the window.** soc-ai holds 5 true positive verdicts from the window of this hunt that this ' +
      'report does not name: "A. Rule: x" on "192.0.2.1"; "B" on "192.0.2.2"; and 3 more. Read the report below against them.';
    expect(splitWindowLine(line)).toEqual({
      window: 'Also in this time range: 5 true positive verdicts. "A. Rule: x" on "192.0.2.1"; "B" on "192.0.2.2"; and 3 more.',
      answer: '',
    });
  });
  it('keeps the words of a line that has another form', () => {
    expect(splitWindowLine('**Confirmed activity in the window.** soc-ai holds 1 true positive.\n\nThe host is quiet.')).toEqual({
      window: 'Also in this time range: soc-ai holds 1 true positive.',
      answer: 'The host is quiet.',
    });
  });
  it('reads the answer of the model in each function of the narrative', () => {
    const text = `${WINDOW}\n\n${ANSWER}`;
    expect(narrativeOpening(text)).toBe(ANSWER);
    expect(narrativeLead(text)).toBe('No malicious indication: 192.0.2.10 sent no data to a rare address.');
    expect(narrativeHasMore(text)).toBe(false);
    expect(narrativeHasMore(`${text} A third sentence.`)).toBe(true);
    expect(statedAssessment({ assessment: null, narrative: text })).toBe('no_malicious_indication');
  });
  it('finds the line after the banner of a stopped hunt, and keeps the banner in the answer', () => {
    const text = `${BANNER}\n\n${WINDOW}\n\n${ANSWER}`;
    expect(splitWindowLine(text)).toEqual({
      window: 'Also in this time range: 1 true positive verdict. "ET EXPLOIT Example Attempt" on "192.0.2.30".',
      answer: `${BANNER}\n\n${ANSWER}`,
    });
    expect(windowParagraph(text)).toBe(WINDOW);
    expect(windowParagraph(`${BANNER}\n\n${ANSWER}`)).toBe('');
    // The stop sentence for a server that sends no headline.
    expect(stopSentence('error', text)).toBe(`${BANNER}\n\n${ANSWER}`);
    expect(stopSentence('error', WINDOW)).toBe('The hunt ended in an error. The server recorded no reason.');
  });
  it('NEGATIVE CONTROL: a narrative with no window line stays whole', () => {
    for (const text of [ANSWER, 'The model writes: **Confirmed activity in the window.** It is text.', `${BANNER}\n\n${ANSWER}`, '']) {
      expect(splitWindowLine(text)).toEqual({ window: null, answer: text });
    }
    expect(splitWindowLine(null)).toEqual({ window: null, answer: '' });
  });
});

describe('what waits on you', () => {
  const lines = (findings: FlowFinding[], over: Record<string, unknown> = {}, hunt: Record<string, unknown> = {}) => {
    const data = { id: 'H-1', status: 'complete', outcome: 'not_confirmed', findings, findingsTotal: findings.length, findingsInvestigated: findings.length, threatFindingCount: findings.length, ...hunt };
    return nextLines({
      status: data.status as 'complete',
      findings,
      flow: huntFlow(data as unknown as FlowHunt, 4, { leadClosed: over.leadClosed === true }),
      leadDecision: false,
      leadState: null,
      ...over,
    });
  };
  const CLOSED = 'soc-ai closed the lead. It waits on nothing.';

  it('HHC-05: puts the finding that waits first, and the close last with no claim about waits', () => {
    const got = lines([inv('needs_more_info')], { leadClosed: true, leadState: CLOSED });
    expect(got.map((l) => ('text' in l ? l.text : l.key))).toEqual(['Finding F1 needs more info.', 'soc-ai closed the lead.']);
  });
  it('HHC-05: does the same for an action that waits', () => {
    const got = lines([inv('true_positive', { pendingActions: 1 })], { leadClosed: true, leadState: CLOSED }, { outcome: 'threats_confirmed', findingsConfirmed: 1 });
    expect(got.map((l) => l.key)).toEqual(['actions', 'lead-state']);
    expect(got[1]).toEqual({ key: 'lead-state', text: 'soc-ai closed the lead.' });
  });
  it('HHC-05 NEGATIVE CONTROL: a finding with no verdict waits on nothing, so the close stays first', () => {
    const got = lines([bare()], { leadClosed: true, leadState: CLOSED }, { findingsInvestigated: 0, outcome: 'threat_found' });
    expect(got[0]).toEqual({ key: 'lead-state', text: CLOSED });
  });

  it('HHC-06: links the newer hunt in place of Hunt again', () => {
    const newerHunt = { id: 'H-2', leadId: 13 };
    const stopped = { status: 'error', outcome: 'could_not_run' };
    expect(lines([], { leadClosed: true, leadState: CLOSED, newerHunt }, stopped)).toEqual([
      { key: 'lead-state', text: CLOSED },
      { key: 'newer-hunt', text: 'Lead 13 has a newer hunt.', huntId: 'H-2' },
    ]);
    // A hunt with no answer and a suspicion ask for Hunt again too.
    expect(lines([], { outcome: 'no_answer', newerHunt }, { outcome: 'no_answer' }).map((l) => l.key)).toEqual(['newer-hunt']);
    expect(lines([], { outcome: 'suspicious', newerHunt }, { outcome: 'suspicious' }).map((l) => l.key)).toEqual(['newer-hunt']);
    // The lead decision links the newest hunt, so no second link follows it.
    expect(lines([], { leadDecision: true, newerHunt }, stopped).map((l) => l.key)).toEqual(['lead-decision']);
    // NEGATIVE CONTROL: the newest hunt keeps Hunt again.
    expect(lines([], { newerHunt: null }, stopped).map((l) => l.key)).toEqual(['hunt-again']);
  });

  it('HHC-08 and CI-25: names no control that the investigation does not have', () => {
    const got = (n: number) => lines([inv('true_positive', { pendingActions: n })], {}, { outcome: 'threats_confirmed', findingsConfirmed: 1 })[0];
    expect(got(1)).toEqual({
      key: 'actions',
      text: '1 action waits on you for finding F1.',
      hint: 'Open the investigation and decide.',
      investigationId: 'INV-1',
    });
    expect(got(2)).toMatchObject({ text: '2 actions wait on you for finding F1.' });
  });
});

describe('HHC-52: the window of a catalog hunt', () => {
  it.each([
    ['now-60m', 'the last hour'],
    ['now-1h', 'the last hour'],
    ['now-1m', 'the last minute'],
    // NEGATIVE CONTROLS: more than one unit keeps its count.
    ['now-120m', 'the last 2 h'],
    ['now-1440m', 'the last 24 h'],
    ['now-30m', 'the last 30 min'],
  ])('%s reads %s', (since, words) => {
    expect(catalogSentence(`[catalog] spec-1: Kerberoasting (${since} → now)`)).toBe(
      `The catalog analytic "Kerberoasting" ran for ${words}.`,
    );
  });
});
