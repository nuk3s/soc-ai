// Review 2, E2: the campaign page buried its story in the stage ladder under
// the two charts. The story states each reached stage in the order of time,
// with the two machines of the investigation that proves it.
import { describe, expect, it } from 'vitest';
import { CAMPAIGN } from '../test/campaign';
import { campaignStory, gapWords } from './campaignStory';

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
