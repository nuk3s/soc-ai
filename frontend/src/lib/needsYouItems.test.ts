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
  ruleSpanWords,
  waitAge,
  WAIT_AGE_MAX_CHARS,
  WAIT_UNDER_A_MINUTE,
  leadFormedWords,
  NEEDS_YOU_SINGLE_AGE,
  needsYouSingleAgeWords,
  autoAckFailedWords,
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
  it('counts the items that wait and names the rows that the analyst decided on this page', () => {
    expect(needsYouGroupHeading('other', 0, false, 1)).toBe('Other investigations · 0 wait · 1 decided on this page');
    expect(needsYouGroupHeading('true_positive', 1, false, 2)).toBe(
      'True positive investigations · 1 waits · 2 decided on this page',
    );
  });

  it('NEGATIVE CONTROL: keeps the short heading when the page holds no row', () => {
    expect(needsYouGroupHeading('other', 3)).toBe('Other investigations · 3');
    expect(needsYouGroupHeading('alerts', 200, true)).toBe('Alert groups with no verdict · 200+');
    expect(needsYouGroupHeading('alerts', null)).toBe('Alert groups with no verdict');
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
  it('keeps a parenthesis with words, a hash and an address', () => {
    const text = 'Beacon to 185.220.101.45 (a Tor exit) with hash d41d8cd98f00b204e980 and user Administrator1234567890.';
    expect(needsYouHeadline(text)).toBe(text);
    expect(isDocumentId('d41d8cd98f00b204e980')).toBe(false);
    expect(isDocumentId('ConfirmedSignature12')).toBe(false);
    expect(isDocumentId('FwlrbKABrLbNECWiJCVA')).toBe(true);
    expect(isDocumentId('sQlrbKABrLbNECWiIyA5')).toBe(true);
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
