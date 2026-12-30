// Review 2, E2: the campaign page buried its story in the stage ladder under
// the two charts. The story states each reached stage in the order of time,
// with the two machines of the investigation that proves it.
import { describe, expect, it } from 'vitest';
import type { CampaignDetail } from './api';
import { CAMPAIGN, CAMPAIGN_AUTHORIZED, CAMPAIGN_ONE_ALERT, MEMBER } from '../test/campaign';
import { campaignStory, gapWords, isOneAlert } from './campaignStory';

describe('campaignStory', () => {
  it('orders the reached stages by time and names the machines of the proof', () => {
    const steps = campaignStory(CAMPAIGN);
    expect(steps.map((s) => s.stage)).toEqual(['reconnaissance', 'attempt', 'action']);
    expect(steps[0].text).toMatch(/^2026-10-24 00:40 UTC: Reconnaissance/);
    expect(steps[1].text.startsWith('31 minutes later: ')).toBe(true);
    // A gap of a day and more states the time.
    expect(steps[2].text.startsWith('2026-10-28 22:44 UTC: ')).toBe(true);
    for (const s of steps) expect(s.text).not.toContain('...');
  });

  it('orders by time and not by the rank of the stage', () => {
    const ladder = CAMPAIGN.ladder.map((s) =>
      s.stage === 'action' ? { ...s, firstAt: '2026-10-24T00:10:00Z' } : s,
    );
    const steps = campaignStory({ ...CAMPAIGN, ladder });
    expect(steps[0].stage).toBe('action');
  });

  it('marks a stage that a later proof shows after a higher stage as the first proof', () => {
    // The step states the proof and not the start of the stage. The Timeline
    // infers an earlier time for Access only.
    const ladder = CAMPAIGN.ladder.map((s) =>
      s.stage === 'action' ? { ...s, firstAt: '2026-10-24T00:34:00Z' } : s,
    );
    const texts = campaignStory({ ...CAMPAIGN, ladder }).map((s) => s.text);
    expect(texts[0]).toMatch(/^2026-10-24 00:34 UTC: Action on the target/);
    expect(texts[1]).toMatch(/^6 minutes later: first proof of Reconnaissance/);
    expect(texts[2]).toMatch(/^31 minutes later: first proof of Attempt/);
    // NEGATIVE CONTROL: a story in the order of the stages holds no such words.
    expect(campaignStory(CAMPAIGN).some((s) => s.text.includes('first proof of'))).toBe(false);
  });

  it('names the machines of the proof investigation by their party names', () => {
    const steps = campaignStory(CAMPAIGN);
    const shell = steps.find((s) => s.runId === 'run-shell');
    expect(shell?.text).toContain('from actor-a to web-1');
  });

  it('NEGATIVE CONTROL: a stage with no proof investigation names no machine, and an unreached stage is out', () => {
    const ladder = CAMPAIGN.ladder.map((s) => ({ ...s, proofRunId: null }));
    const steps = campaignStory({ ...CAMPAIGN, ladder });
    expect(steps.every((s) => !s.text.includes(' from '))).toBe(true);
    expect(steps.some((s) => s.stage === 'access')).toBe(false);
  });
});

describe('gapWords', () => {
  it('states minutes and hours, and a time for a day or more', () => {
    expect(gapWords('2026-12-21T08:47:00Z', '2026-12-21T08:53:00Z')).toBe('6 minutes later');
    expect(gapWords('2026-12-21T08:47:00Z', '2026-12-21T08:48:00Z')).toBe('1 minute later');
    expect(gapWords('2026-12-21T08:47:00Z', '2026-12-21T08:47:20Z')).toBe('In the same minute');
    expect(gapWords('2026-12-21T08:00:00Z', '2026-12-21T11:00:00Z')).toBe('3 hours later');
    expect(gapWords('2026-12-21T08:00:00Z', '2026-12-23T08:00:00Z')).toBe('2026-12-23 08:00 UTC');
  });
});

// Panel of 1.6.2, item O8: the timeline, the graph and the ladder stated one
// alert three times.
describe('isOneAlert', () => {
  const one = CAMPAIGN_ONE_ALERT;
  const events = one.events!;

  it('is true for one confirmed investigation of one alert of the grid', () => {
    expect(isOneAlert(one)).toBe(true);
    // An earlier server sends no list of the activity beyond the authorization.
    expect(isOneAlert({ ...one, beyond: undefined, sinceDecision: undefined })).toBe(true);
    // A decision does not change the size of the campaign.
    expect(isOneAlert({ ...one, status: 'ended' } as CampaignDetail)).toBe(true);
  });

  // Dogfood 2, CI2-13: Open again and Revoke brought the timeline and the ladder
  // back with no new activity.
  it('stays true after a reopen with no new activity', () => {
    const since = (over: object) => ({ sinceDecision: { runIds: [], investigations: 0, ...over } as unknown as CampaignDetail['sinceDecision'] });
    expect(isOneAlert({ ...one, ...since({ laterAlerts: 0 }) })).toBe(true);
    // An older server sends no count of later alerts.
    expect(isOneAlert({ ...one, ...since({}) })).toBe(true);
  });

  const cases: [string, Partial<CampaignDetail>][] = [
    ['no investigation', { members: [] }],
    ['two investigations', { members: [MEMBER, { ...MEMBER, runId: 'run-2' }] }],
    ['a second investigation with another verdict', { members: [MEMBER, { ...MEMBER, runId: 'run-2', verdictDiffers: true }] }],
    ['one finding', { members: [{ ...MEMBER, kind: 'finding' }] }],
    ['one investigation with another verdict', { members: [{ ...MEMBER, verdict: 'false_positive', verdictDiffers: true }] }],
    ['two alert events', { events: { ...events, alerts: 2 } }],
    ['no alert event', { events: { ...events, alerts: 0 } }],
    // The timeline states that soc-ai could not read the grid, and the count
    // can then be lower than the count of the grid.
    ['a count that is not from the grid', { events: { ...events, source: 'stored' } }],
    ['no events', { events: undefined }],
    ['activity beyond the authorization', { beyond: CAMPAIGN_AUTHORIZED.beyond }],
    [
      'activity since the earlier decision',
      { sinceDecision: { boundary: '2026-10-24T01:00:00Z', runIds: ['run-new'], investigations: 1 } as unknown as CampaignDetail['sinceDecision'] },
    ],
    [
      'a later alert since the earlier decision',
      { sinceDecision: { investigations: 0, laterAlerts: 2 } as unknown as CampaignDetail['sinceDecision'] },
    ],
    [
      'two stages with proof',
      { ladder: one.ladder.map((s) => (s.stage === 'access' ? { ...s, reached: true } : s)) },
    ],
    [
      'a stage that a later stage holds',
      { ladder: one.ladder.map((s) => (s.stage === 'access' ? { ...s, heldBy: { at: '2026-10-24T01:11:05Z', stage: 'action' as const } } : s)) },
    ],
    // The graph then draws no arrow, so it cannot state the alert.
    ['no arrow on the graph', { graph: { edges: [] } }],
  ];
  it.each(cases)('NEGATIVE CONTROL: is false with %s', (_name, over) => {
    expect(isOneAlert({ ...one, ...over })).toBe(false);
  });
});
