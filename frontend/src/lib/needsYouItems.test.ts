import { describe, expect, it } from 'vitest';
import type { NeedsYouItem } from './api';
import {
  NEEDS_YOU_LIMIT,
  NEEDS_YOU_SCOPE,
  needsYouAgeOf,
  needsYouGroupHeading,
  needsYouPartOf,
  needsYouSections,
  isDocumentId,
  needsYouHeadline,
  repeatsRowLine,
  rulesSelectWords,
  ruleSpanWords,
  waitAge,
  WAIT_AGE_MAX_CHARS,
  WAIT_UNDER_A_MINUTE,
  leadFormedWords,
  NEEDS_YOU_SINGLE_AGE,
  needsYouSingleAgeWords,
  autoAckFailedWords,
  ruleReasonLabel,
  foldEqualLines,
  foldHeadline,
  foldRuleWords,
  foldSeverity,
  sweepAddedWords,
} from './needsYouItems';

const NOW = Date.parse('2026-11-14T12:00:00Z');

describe('NEEDS_YOU_SCOPE', () => {
  it('states the order of the list in one line', () => {
    // QU2: two parts, and in each part this week before the older items.
    expect(NEEDS_YOU_SCOPE).toContain('in two parts: threat decisions, then housekeeping.');
    expect(NEEDS_YOU_SCOPE).toContain('the items of this week come first, then the older items.');
    expect(NEEDS_YOU_SCOPE).toContain('An item of this week has an event in the last 7 days.');
    // R44: the worst verdict of an activity leads across the age groups.
    expect(NEEDS_YOU_SCOPE).toContain('An investigation with another verdict shows after the true positive of its activity.');
    expect(NEEDS_YOU_SCOPE).toContain('the most important come first');
    expect(NEEDS_YOU_SCOPE).toContain('campaigns, true positives, leads, other investigations, rules with open false positives, then alert groups');
    expect(NEEDS_YOU_SCOPE).toContain('impact, severity and newest event');
    // The rules sort by another key on the server (needs_you_facts.order_key).
    expect(NEEDS_YOU_SCOPE).toContain(
      'The rules sort by the count with checked evidence, the largest first, and then by newest event.',
    );
  });
});

describe('the part and the age group of an older server', () => {
  it('derives the part from the type and the age from the event, by the rule of the server', () => {
    expect(needsYouPartOf({ type: 'rule' })).toBe('housekeeping');
    expect(needsYouPartOf({ type: 'lead' })).toBe('threat');
    // The server value wins.
    expect(needsYouPartOf({ type: 'lead', part: 'housekeeping' })).toBe('housekeeping');
    expect(needsYouAgeOf({ type: 'investigation', eventAt: '2026-11-07T12:00:00Z' }, NOW)).toBe('week');
    expect(needsYouAgeOf({ type: 'investigation', eventAt: '2026-11-07T11:59:00Z' }, NOW)).toBe('older');
    // NEGATIVE CONTROL: no event time is no event of this week.
    expect(needsYouAgeOf({ type: 'lead', eventAt: null }, NOW)).toBe('older');
  });
});

describe('waitAge', () => {
  it('states the age in one phrase, and marks an age past 30 days', () => {
    expect(waitAge('2026-11-14T11:48:00Z', NOW)).toEqual({ text: 'Waits for 12 minutes', old: false });
    expect(waitAge('2026-11-14T07:00:00Z', NOW)).toEqual({ text: 'Waits for 5 hours', old: false });
    expect(waitAge('2026-11-13T12:00:00Z', NOW)).toEqual({ text: 'Waits for 1 day', old: false });
    expect(waitAge('2026-10-15T12:00:00Z', NOW)).toEqual({ text: 'Waits for 30 days', old: false });
    expect(waitAge('2026-10-14T11:00:00Z', NOW)).toEqual({ text: 'Waits for 31 days', old: true });
    expect(waitAge('2026-11-14T11:59:40Z', NOW)).toEqual({ text: 'Waits under 1 minute', old: false });
  });

  // Walk 2 2026-12-06, decide-w3: "Waits for less than a minute" wrapped to
  // two lines in the right column of the row.
  it('states each age in a label that holds one line of the right column', () => {
    const ages = [
      '2026-11-14T11:59:40Z',
      '2026-11-14T11:01:00Z',
      '2026-11-13T12:01:00Z',
      '2024-01-01T00:00:00Z',
    ].map((since) => waitAge(since, NOW)!.text);
    expect(ages).toContain(WAIT_UNDER_A_MINUTE);
    for (const text of ages) expect(text.length).toBeLessThanOrEqual(WAIT_AGE_MAX_CHARS);
    // NEGATIVE CONTROL: the old label is longer than the column.
    expect('Waits for less than a minute'.length).toBeGreaterThan(WAIT_AGE_MAX_CHARS);
  });

  it('states no age for an item with no time', () => {
    expect(waitAge(null, NOW)).toBeNull();
    expect(waitAge('not a time', NOW)).toBeNull();
  });

  it('caps the list at the limit of the server', () => {
    expect(NEEDS_YOU_LIMIT).toBe(200);
  });
});

// Review 2026-11-23, R44: the server sorts by the age group first. A "needs
// more info" verdict of this week then led the true positive of its activity,
// 9 days old, from the other age group.
describe('the items of one activity in the age groups', () => {
  type Row = Pick<NeedsYouItem, 'type' | 'id' | 'verdict' | 'part' | 'ageGroup' | 'eventAt' | 'relatedGroupId'>;
  const row = (id: string, over: Partial<Row>): Row => ({
    type: 'investigation',
    id,
    verdict: 'needs_more_info',
    part: 'threat',
    ageGroup: 'week',
    eventAt: '2026-11-12T09:00:00Z',
    relatedGroupId: null,
    ...over,
  });
  const ids = (rows: { items: Row[] }) => rows.items.map((r) => r.id);

  it('shows the other verdicts of an activity in the age group of its true positive, after it', () => {
    const nmi = row('nmi', { relatedGroupId: 'g1' });
    const alone = row('alone', {});
    const campaign = row('campaign', { type: 'campaign', verdict: null, ageGroup: 'older' });
    const tp = row('tp', { verdict: 'true_positive', ageGroup: 'older', eventAt: '2026-11-05T09:00:00Z', relatedGroupId: 'g1' });
    const otherOld = row('other-old', { ageGroup: 'older', eventAt: '2026-11-01T09:00:00Z' });
    // The order of the server: this week first.
    const [threat] = needsYouSections([nmi, alone, campaign, tp, otherOld], NOW);
    expect(ids(threat.ages[0])).toEqual(['alone']);
    expect(ids(threat.ages[1])).toEqual(['campaign', 'tp', 'nmi', 'other-old']);
  });

  it('NEGATIVE CONTROL: keeps the order of the server inside one age group, and the age of each true positive', () => {
    const tpWeek = row('tp-week', { verdict: 'true_positive', relatedGroupId: 'g1' });
    const nmiWeek = row('nmi-week', { relatedGroupId: 'g1' });
    const noTp = row('no-tp', { relatedGroupId: 'g2' });
    const tpOld = row('tp-old', { verdict: 'true_positive', ageGroup: 'older', relatedGroupId: 'g1' });
    const nmiOld = row('nmi-old', { ageGroup: 'older', relatedGroupId: 'g1' });
    const [threat] = needsYouSections([tpWeek, nmiWeek, noTp, tpOld, nmiOld], NOW);
    // A true positive of this week leads its activity already. An item of an
    // activity with no true positive keeps its age group.
    expect(ids(threat.ages[0])).toEqual(['tp-week', 'nmi-week', 'no-tp']);
    // A second true positive of the activity and an older item keep theirs.
    expect(ids(threat.ages[1])).toEqual(['tp-old', 'nmi-old']);
  });

  // Finding queue-7: "This week · 0" stated a zero above the first row.
  it('leaves out an age group with no item', () => {
    const old = row('old', { ageGroup: 'older' });
    const [threat] = needsYouSections([old], NOW);
    expect(threat.ages.map((a) => a.age)).toEqual(['older']);
    expect(ids(threat.ages[0])).toEqual(['old']);
  });
});

// Second walk on the range 2026-11-23, K6: the heading read "Other
// investigations · 0" over the row that the page holds for a close with no
// verdict. The heading counts the items that wait and names the held rows.
describe('needsYouGroupHeading', () => {
  it('counts the items that wait and names the decided rows that the page holds', () => {
    expect(needsYouGroupHeading('other', 0, false, 1)).toBe('Other investigations · 0 wait · 1 decided');
    expect(needsYouGroupHeading('true_positive', 1, false, 2)).toBe(
      'True positive investigations · 1 waits · 2 decided',
    );
  });

  it('NEGATIVE CONTROL: keeps the short heading when the page holds no row', () => {
    expect(needsYouGroupHeading('other', 3)).toBe('Other investigations · 3');
    expect(needsYouGroupHeading('alerts', 200, true)).toBe('Alert groups with no verdict · 200+');
    expect(needsYouGroupHeading('alerts', null)).toBe('Alert groups with no verdict');
  });
});

// A held row can be the decision of a colleague (visual dogfood 2026-12-25, NY-05).
describe('rulesSelectWords', () => {
  it('counts the decided rules and names no page', () => {
    expect(rulesSelectWords(true, 2)).toBe('Select the rules · 2 decided');
    expect(rulesSelectWords(true, 0)).toBe('Select the rules');
  });
});

describe('needsYouHeadline', () => {
  it('drops a parenthesised list of document ids, with "cites"', () => {
    expect(
      needsYouHeadline(
        'Confirmed DCSync signature from a non-machine account (cites sQlrbKABrLbNECWiIyA5, pwlrbKABrLbNECWiIyK-, FwlrbKABrLbNECWiJCVA).',
      ),
    ).toBe('Confirmed DCSync signature from a non-machine account.');
  });
  it('drops a bare document id and a context key', () => {
    expect(needsYouHeadline('Payload wJnSaKABrLbNECWi6VwJ confirms root id output returned to a Tor exit node (host_alert_profile).')).toBe(
      'Payload confirms root id output returned to a Tor exit node.',
    );
    expect(needsYouHeadline('RC4 TGS for a service SPN is a confirmed Kerberoasting signature (yQRpbKABrLbNECWivgi1).')).toBe(
      'RC4 TGS for a service SPN is a confirmed Kerberoasting signature.',
    );
  });
  // Panel of 1.6.2, L14: "(citations: 4d6cTp8BwxVkvmc70vqw, ..." stood on a row.
  it('drops a list of ids after "citations", also ids with two turns of case', () => {
    expect(
      needsYouHeadline(
        'This warrants incident response escalation (citations: 4d6cTp8BwxVkvmc70vqw, 4t6cTp8BwxVkvmc70vqy, 496cTp8BwxVkvmc70vq0).',
      ),
    ).toBe('This warrants incident response escalation.');
    expect(needsYouHeadline('The host is infected (citation: 5N6cTp8BwxVkvmc70vq1).')).toBe('The host is infected.');
  });
  it('NEGATIVE CONTROL: keeps the words after "citations", and a long word with no such word before it', () => {
    for (const text of [
      'The alert is routine (citations: the DNS log and the vendor page).',
      'The match holds (ConfirmedSignature12).',
    ]) {
      expect(needsYouHeadline(text)).toBe(text);
    }
  });
  // "(id 9d6cTp8BwxVkvmc70vru)" stood in the headline of a true positive
  // (visual dogfood 2026-12-25, NY-10).
  it('drops an id list after the word "id" or "ids"', () => {
    expect(needsYouHeadline('The host is infected (id 5N6cTp8BwxVkvmc70vq1), and the rule confirms it.')).toBe(
      'The host is infected, and the rule confirms it.',
    );
    expect(needsYouHeadline('The host is infected (ids 4d6cTp8BwxVkvmc70vqw, 5N6cTp8BwxVkvmc70vq1).')).toBe('The host is infected.');
    // NEGATIVE CONTROL: a number, a word and an account name are facts.
    for (const text of ['The rule fired (id 7).', 'The command ran (id svc_backup).', 'A login (ids admin, root).']) {
      expect(needsYouHeadline(text)).toBe(text);
    }
  });
  // An account name has the form of a context key. plainHeadline keeps a name
  // of two words, and this rule removed it (review 1 of the lane).
  it('NEGATIVE CONTROL: keeps the account names in a parenthesis', () => {
    for (const text of ['Two accounts signed in (svc_backup, svc_web).', `A login succeeded (svc_backup, FwlrbKABrLbNECWiJCVA).`]) {
      expect(needsYouHeadline(text)).toBe(text);
    }
  });
  it('NEGATIVE CONTROL: keeps a bare id when the sentence is broken without it', () => {
    for (const text of [
      'See ids 4d6cTp8BwxVkvmc70vqw and sQlrbKABrLbNECWiIyA5.',
      'Events sQlrbKABrLbNECWiIyA5 and FwlrbKABrLbNECWiJCVA hold the command.',
      'Events sQlrbKABrLbNECWiIyA5, FwlrbKABrLbNECWiJCVA hold the command.',
      'The command is in sQlrbKABrLbNECWiIyA5.',
      'sQlrbKABrLbNECWiIyA5 holds the command.',
    ]) {
      expect(needsYouHeadline(text)).toBe(text);
    }
  });
  // "The command is in event." says nothing (review 2 of needs-you-header, NY-10).
  it('keeps the id after "event", "document" or "payload" when a preposition or "as" leads to it', () => {
    for (const text of [
      'The command is in event sQlrbKABrLbNECWiIyA5.',
      'The host ran whoami, as event sQlrbKABrLbNECWiIyA5 shows.',
      'The answer is in document FwlrbKABrLbNECWiJCVA.',
      'The root id comes from payload wJnSaKABrLbNECWi6VwJ.',
    ]) {
      expect(needsYouHeadline(text)).toBe(text);
      // The open evidence compares the sentence with the line of the row.
      expect(repeatsRowLine(text, needsYouHeadline(text))).toBe(true);
      expect(repeatsRowLine(text, text.replace(/ [\w-]{20}/, ''))).toBe(false);
    }
    // NEGATIVE CONTROL: the noun alone is the subject, and "The" before it reads well.
    expect(needsYouHeadline('Payload wJnSaKABrLbNECWi6VwJ confirms root.')).toBe('Payload confirms root.');
    expect(needsYouHeadline('The event sQlrbKABrLbNECWiIyA5 confirms root.')).toBe('The event confirms root.');
  });
  it('keeps a parenthesis with words, a hash and an address', () => {
    const text = 'Beacon to 185.220.101.45 (a Tor exit) with hash d41d8cd98f00b204e980 and user Administrator1234567890.';
    expect(needsYouHeadline(text)).toBe(text);
    expect(isDocumentId('d41d8cd98f00b204e980')).toBe(false);
    expect(isDocumentId('ConfirmedSignature12')).toBe(false);
    expect(isDocumentId('FwlrbKABrLbNECWiJCVA')).toBe(true);
    expect(isDocumentId('sQlrbKABrLbNECWiIyA5')).toBe(true);
  });
});

// Panel of 1.6.2, L9: the chip read "Automatic acknowledge off 8" after the
// switch was on. The reason is a fact of the time when the investigation ended.
describe('ruleReasonLabel', () => {
  it('states the reason of the automatic acknowledge in the past tense', () => {
    expect(ruleReasonLabel('auto_ack_off')).toBe('Automatic acknowledge was off');
  });
});

describe('ruleSpanWords', () => {
  it('states a span, and nothing for one event: the right column holds its time', () => {
    expect(ruleSpanWords('2026-11-14T09:00:00Z', '2026-11-14T09:00:00Z')).toBeNull();
    expect(ruleSpanWords(null, '2026-11-14T09:00:00Z')).toBeNull();
    expect(ruleSpanWords('2026-11-13T09:00:00Z', '2026-11-14T09:00:00Z')).toBe(
      'Events from 2026-11-13 09:00 UTC to 2026-11-14 09:00 UTC',
    );
  });
});

describe('leadFormedWords (decide-y10)', () => {
  const o = (kind: string, kind_label: string | null = null) => ({ kind, kind_label });
  it('names the alerts that formed a lead in a whole sentence', () => {
    expect(leadFormedWords([o('alert')])).toBe('Formed from 1 alert.');
    expect(leadFormedWords([o('alert'), o('alert')])).toBe('Formed from 2 alerts.');
  });
  it('names the types of other observations once each', () => {
    expect(leadFormedWords([o('below_baseline'), o('off_hours'), o('off_hours')])).toBe(
      'Formed from 3 observations: rate collapsed and off hours.',
    );
  });
  it('names the types of a record that holds no observation rows', () => {
    expect(leadFormedWords([], ['alert'])).toBe('Formed from alert observations.');
  });
  it('NEGATIVE CONTROL: a lead with no observation states nothing', () => {
    expect(leadFormedWords([])).toBeNull();
    expect(leadFormedWords([], [])).toBeNull();
  });
});

// Recheck of round 2, WALK-21: in the 24 hour window the heading of a part
// with one age read "Each item has an event in the last 7 days."
describe('needsYouSingleAgeWords', () => {
  it('names the span of a window of 7 days or less', () => {
    expect(needsYouSingleAgeWords('week', '24h')).toBe('Each item has an event in the last 24 hours.');
    expect(needsYouSingleAgeWords('week', '7d')).toBe('Each item has an event in the last 7 days.');
  });

  it('keeps the sentence of the week with no window or a longer one (control)', () => {
    expect(needsYouSingleAgeWords('week', 'all')).toBe(NEEDS_YOU_SINGLE_AGE.week);
    expect(needsYouSingleAgeWords('week', '30d')).toBe(NEEDS_YOU_SINGLE_AGE.week);
    expect(needsYouSingleAgeWords('older', '24h')).toBe(NEEDS_YOU_SINGLE_AGE.older);
  });
});

// Final review F15: "it" for one failed automatic acknowledge.
describe('autoAckFailedWords', () => {
  it('uses "it" for one write and "them" for more', () => {
    expect(autoAckFailedWords({ alerts: 1, rules: 1, first: '2026-12-08T01:00:00Z', last: '2026-12-08T02:00:00Z' })).toBe(
      '1 automatic acknowledge failed on 2026-12-08. soc-ai does not try it again.',
    );
    expect(autoAckFailedWords({ alerts: 2, rules: 1, first: '2026-12-08T01:00:00Z', last: '2026-12-09T02:00:00Z' })).toBe(
      '2 automatic acknowledges failed from 2026-12-08 to 2026-12-09. soc-ai does not try them again.',
    );
  });
});

// Panel of 1.6.2, O5: about 20 rows with one sentence made the page 5 to 7
// windows tall after a sweep.
describe('foldEqualLines', () => {
  type Item = Pick<NeedsYouItem, 'type' | 'id' | 'title' | 'verdict' | 'headline' | 'authorization'>;
  const inv = (id: string, headline: string | null, over: Partial<Item> = {}): Item => ({
    type: 'investigation',
    id,
    title: `Rule of ${id}`,
    verdict: 'needs_more_info',
    headline,
    ...over,
  });
  const shape = (items: readonly Item[]) =>
    foldEqualLines(items, (i) => i.headline ?? '').map((e) => (e.fold ? e.items.map((i) => i.id) : e.item.id));

  it('folds three equal sentences at the place of the first one, and keeps the order in the fold', () => {
    expect(shape([inv('x', 'Other.'), inv('a', 'Same.'), inv('y', 'Else.'), inv('b', 'Same.'), inv('c', 'Same.')])).toEqual([
      'x',
      ['a', 'b', 'c'],
      'y',
    ]);
  });

  it('NEGATIVE CONTROL: two equal sentences keep their rows', () => {
    expect(shape([inv('a', 'Same.'), inv('b', 'Same.'), inv('c', 'Other.')])).toEqual(['a', 'b', 'c']);
  });

  it('NEGATIVE CONTROL: a true positive, a campaign and a lead keep a row of their own', () => {
    const tp = { verdict: 'true_positive' };
    expect(shape([inv('a', 'Same.', tp), inv('b', 'Same.', tp), inv('c', 'Same.', tp)])).toEqual(['a', 'b', 'c']);
    for (const type of ['campaign', 'lead', 'rule'] as const) {
      expect(shape(['a', 'b', 'c'].map((id) => inv(id, 'Same.', { type, verdict: null })))).toEqual(['a', 'b', 'c']);
    }
  });

  it('NEGATIVE CONTROL: no sentence, another verdict, or an activity beyond its authorization makes no fold', () => {
    expect(shape([inv('a', null), inv('b', null), inv('c', null)])).toEqual(['a', 'b', 'c']);
    expect(shape([inv('a', 'Same.'), inv('b', 'Same.'), inv('c', 'Same.', { verdict: 'inconclusive' })])).toEqual(['a', 'b', 'c']);
    const beyond = { authorization: { label: 'Red team', beyond: true } } as Partial<Item>;
    expect(shape([inv('a', 'Same.'), inv('b', 'Same.'), inv('c', 'Same.', beyond)])).toEqual(['a', 'b', 'c']);
  });

  // The general sentence of a lowered verdict states nothing of the alert, so
  // Cobalt Strike Beacon and phpMyAdmin stood under one checkbox (NY-01, review 2).
  it.each([
    'The evidence does not support the answer of the model',
    'The evidence does not support the answer of the model.',
    'Before ana set the verdict, soc-ai wrote: The evidence does not support the answer of the model.',
  ])('folds the investigations of one rule only under the general sentence: %s', (line) => {
    const of = (title: string, ...ids: string[]) => ids.map((id) => inv(id, line, { title }));
    // Three rules with one investigation each.
    expect(shape(['a', 'b', 'c'].flatMap((id) => of(`ET ${id}`, id)))).toEqual(['a', 'b', 'c']);
    // Three rules, and one of them has three investigations.
    const [a1, a2, a3] = of('ET Beacon', 'a1', 'a2', 'a3');
    const [b1, b2] = of('ET phpMyAdmin', 'b1', 'b2');
    expect(shape([a1, b1, a2, ...of('ET Nmap', 'c1'), b2, a3])).toEqual([['a1', 'a2', 'a3'], 'b1', 'c1', 'b2']);
    // Two rules with three each make two folds with two keys.
    const two = foldEqualLines([...of('ET A', '1', '2', '3'), ...of('ET B', '4', '5', '6')], (i) => i.headline ?? '');
    expect(two.map((e) => e.fold && e.items.length)).toEqual([3, 3]);
    expect(new Set(two.map((e) => e.fold && e.key)).size).toBe(2);
  });

  it('NEGATIVE CONTROL: a sentence about the alert folds the investigations of three rules', () => {
    expect(shape([inv('a', 'Same.'), inv('b', 'Same.'), inv('c', 'Same.')])).toEqual([['a', 'b', 'c']]);
  });

  it('states the count, the rules and the highest severity of a fold', () => {
    const rows: Pick<NeedsYouItem, 'title' | 'severity'>[] = [
      ...Array.from({ length: 3 }, () => ({ title: 'ET POLICY curl', severity: 'low' as const })),
      ...Array.from({ length: 4 }, () => ({ title: 'ET SCAN Nmap', severity: 'high' as const })),
      { title: 'ET INFO A', severity: null },
      { title: 'ET INFO B', severity: 'medium' },
    ];
    expect(foldHeadline(9)).toBe('9 investigations with the same result');
    expect(foldHeadline(9, 1)).toBe('9 investigations with the same result · 1 decided');
    expect(foldRuleWords(rows)).toBe('Rules: ET SCAN Nmap (4), ET POLICY curl (3), and 2 more rules');
    expect(foldRuleWords(rows.slice(0, 7))).toBe('Rules: ET SCAN Nmap (4) and ET POLICY curl (3)');
    expect(foldRuleWords(rows.slice(0, 8))).toBe('Rules: ET SCAN Nmap (4), ET POLICY curl (3), and 1 more rule');
    expect(foldRuleWords(rows.slice(0, 3))).toBe('Rule: ET POLICY curl (3)');
    expect(foldSeverity(rows)).toBe('high');
    expect(foldSeverity([{ severity: null }, {}])).toBeNull();
  });
});

describe('sweepAddedWords', () => {
  it('states the count of the sweeps, and a floor as a floor', () => {
    const at = (rest: string) => `In the last 24 hours, sweeps of Alerts added ${rest}`;
    expect(sweepAddedWords(24, 27)).toBe(at('24 of the 27 investigations that wait.'));
    expect(sweepAddedWords(1, 27)).toBe(at('1 of the 27 investigations that wait.'));
    expect(sweepAddedWords(1, 1)).toBe(at('the 1 investigation that waits.'));
    expect(sweepAddedWords(200, 1260, true)).toBe(at('at least 200 of the 1,260 investigations that wait.'));
    // The count of the investigations is not known.
    expect(sweepAddedWords(24, null)).toBe(at('24 investigations that wait.'));
    expect(sweepAddedWords(1, null)).toBe(at('1 investigation that waits.'));
    // NEGATIVE CONTROL: no sweep, no sentence.
    expect(sweepAddedWords(0, 5)).toBeNull();
  });
});
