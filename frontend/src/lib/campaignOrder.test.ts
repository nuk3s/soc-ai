// The order line of the campaign header (design refresh 2026-11-22). Access
// showed after Action on the target (usability study 2026-11-22, C6): the
// line takes the inferred time of a stage that a later stage holds.
import { describe, expect, it } from 'vitest';
import type { CampaignChange } from './api';
import { activityStateWord, compactOrder, orderOfEvents, orderStepWords } from './campaignWords';

const LADDER = [
  { stage: 'reconnaissance' as const, reached: false, firstAt: null, heldBy: null },
  { stage: 'attempt' as const, reached: false, firstAt: null, heldBy: null },
  // Access has its own proof at 09:49. Action on the target proves it by 09:43.
  {
    stage: 'access' as const,
    reached: true,
    firstAt: '2026-11-22T09:49:39Z',
    heldBy: { at: '2026-11-22T09:43:38Z', stage: 'action' as const },
  },
  { stage: 'action' as const, reached: true, firstAt: '2026-11-22T09:43:38Z', heldBy: null },
  { stage: 'movement' as const, reached: false, firstAt: null, heldBy: null },
];

const CHANGES: CampaignChange[] = [
  { id: 3, type: 'reopened', at: '2026-11-23T08:00:00Z', detail: { cause: 'activity' } },
  { id: 2, type: 'decided', at: '2026-11-22T12:00:00Z', detail: { decision: 'closed', reason: 'accepted_risk', by: 'a' } },
  { id: 1, type: 'formed', at: '2026-11-22T10:00:00Z', detail: {} },
];

describe('orderOfEvents', () => {
  it('puts an inferred stage at its earlier time, before the stage that holds it', () => {
    const steps = orderOfEvents({ ladder: LADDER });
    expect(steps.map((s) => [s.label, s.inferred])).toEqual([
      ['Access', true],
      ['Action on the target', false],
    ]);
    expect(steps[0].at).toBe('2026-11-22T09:43:38.000Z');
    expect(orderStepWords(steps[0])).toBe('Access by 2026-11-22 09:43 UTC, inferred from a later stage.');
    expect(orderStepWords(steps[1])).toBe('Action on the target at 2026-11-22 09:43 UTC.');
  });

  it('adds each decision, each reopen and the newest hunt in the order of the times', () => {
    const steps = orderOfEvents({
      ladder: LADDER,
      changes: CHANGES,
      answers: [
        { huntId: 'H2', huntAt: '2026-11-22T15:55:00Z', outcome: 'new_activity' },
        { huntId: 'H1', huntAt: '2026-11-22T11:00:00Z', outcome: 'new_activity' },
      ],
    });
    expect(steps.map((s) => s.type)).toEqual(['stage', 'stage', 'decision', 'hunt', 'decision']);
    expect(steps.map((s) => s.label)).toEqual([
      'Access',
      'Action on the target',
      'Closed',
      'Hunt: new activity',
      'Opened again',
    ]);
  });

  // NEGATIVE CONTROL. A stage that no investigation proves and that no later
  // stage holds is no step. The change "formed" is no step.
  it('leaves out a stage with no time and a change that is no decision', () => {
    const steps = orderOfEvents({ ladder: LADDER.slice(0, 2), changes: [CHANGES[2]] });
    expect(steps).toEqual([]);
  });
});

// Review 2026-12-06, objects-7: each close and each reopen added two steps,
// and the line of campaign 1 held 9 steps that repeated the Changes fold.
describe('compactOrder', () => {
  const decisions: CampaignChange[] = Array.from({ length: 7 }, (_, i) => ({
    id: 10 + i,
    type: i % 2 === 0 ? 'decided' : 'reopened',
    at: `2026-12-06T0${i}:00:00Z`,
    detail: i % 2 === 0 ? { decision: 'closed', reason: 'test_over', by: 'a' } : { cause: 'analyst', by: 'a' },
  }));

  it('cuts a run of four or more decisions to the first, a count and the last', () => {
    const steps = compactOrder(orderOfEvents({ ladder: LADDER, changes: decisions }));
    expect(steps.map((s) => s.type)).toEqual(['stage', 'stage', 'decision', 'more', 'decision']);
    const more = steps[3];
    expect(more.label).toBe('5 more decisions');
    expect(more.count).toBe(5);
    expect(orderStepWords(more)).toBe('5 more decisions. The Changes fold lists each one.');
    expect(steps[4].at).toBe('2026-12-06T06:00:00Z');
  });

  // NEGATIVE CONTROL: a run of three decisions stays whole.
  it('keeps a run of three decisions', () => {
    const steps = compactOrder(orderOfEvents({ ladder: LADDER, changes: decisions.slice(0, 3) }));
    expect(steps.map((s) => s.type)).toEqual(['stage', 'stage', 'decision', 'decision', 'decision']);
  });
});

describe('activityStateWord', () => {
  it('names the status of the activity, with no decision in it', () => {
    expect(['open', 'ended', 'merged', 'withdrawn'].map(activityStateWord)).toEqual([
      'Open',
      'Ended',
      'Merged',
      'Withdrawn',
    ]);
  });
});
