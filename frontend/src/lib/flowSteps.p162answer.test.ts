// The step Actions of a hunt whose investigations hold open actions (dogfood
// 2026-12-24, HHC-08, HHC-32 and CI-25).
import { describe, expect, it } from 'vitest';
import { huntFlow, investigationFlow, type FlowHunt } from './flowSteps';

const hunt = (pending: number[]): FlowHunt =>
  ({
    id: 'HUNT-1',
    status: 'complete',
    kind: 'chat',
    objective: 'Look for a scan.',
    findingsTotal: pending.length,
    findingsInvestigated: pending.length,
    findings: pending.map((pendingActions, i) => ({
      title: `Finding ${i}`,
      assessment: 'malicious',
      severity: 'high',
      citations: ['doc-1'],
      investigationId: `I-${i}`,
      investigationStatus: 'complete',
      verdict: 'true_positive',
      pendingActions,
    })),
  }) as unknown as FlowHunt;

const actions = (pending: number[]) => huntFlow(hunt(pending), null).find((s) => s.key === 'actions');

describe('the step Actions of a hunt', () => {
  it.each([
    [[1], '1 action waits on you'],
    [[1, 1], '2 actions wait on you'],
  ])('with the open actions %j it reads "%s" and names the investigation', (pending, note) => {
    expect(actions(pending)).toMatchObject({ state: 'next', note, control: 'View investigation' });
  });

  it('NEGATIVE CONTROL: with no open action the step is done', () => {
    expect(actions([0])).toMatchObject({ state: 'done', note: 'none waiting' });
  });
});

describe('the step Verdict of a failed investigation with an analyst verdict (CI-36)', () => {
  const inv = (over: object = {}) =>
    ({
      id: 'INV-1',
      kind: 'suricata',
      status: 'error',
      verdict: 'false_positive',
      actions: [],
      resolution: { resolved_via: 'manual', resolved_by: 'analyst1', original_verdict: null },
      ...over,
    }) as unknown as Parameters<typeof investigationFlow>[0];
  const step = (key: string, over: object = {}) =>
    investigationFlow(inv(over), { failed: true }).find((s) => s.key === key);

  it.each(['manual', 'chat'])('is done after a verdict by %s', (via) => {
    const over = { resolution: { resolved_via: via, resolved_by: 'analyst1' } };
    expect(step('verdict', over)).toMatchObject({ state: 'done', note: 'false positive' });
    expect(step('investigation', over)).toMatchObject({ complete: false, note: 'did not finish' });
  });

  it('names no new investigation when the cause is permanent', () => {
    const open = { verdict: 'needs_more_info' };
    expect(step('verdict', open)).toMatchObject({ state: 'next', note: 'needs more info', control: 'Investigate again' });
    const permanent = step('verdict', { ...open, failure: { cause: 'x', permanent: true } });
    expect(permanent).toMatchObject({ state: 'next', note: 'needs more info' });
    expect(permanent?.control).toBeUndefined();
  });

  it('NEGATIVE CONTROL: with no analyst verdict the step waits', () => {
    const none = { verdict: 'untriaged', resolution: null };
    expect(step('verdict', none)).toMatchObject({ state: 'next', control: 'Investigate again' });
    expect(step('verdict', none)?.note).toBeUndefined();
    expect(step('investigation', none)).toMatchObject({ note: 'no verdict' });
  });

  it('names the verdict of a report that came before the failure, and no action', () => {
    const kept = { resolution: null };
    expect(step('verdict', kept)).toMatchObject({ state: 'next', note: 'false positive', control: 'Investigate again' });
    expect(step('investigation', kept)).toMatchObject({ complete: false, note: 'did not finish' });
    expect(step('action', kept)?.control).toBeUndefined();
  });
});
