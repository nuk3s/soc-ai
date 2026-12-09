// An open action that waits on no one is no next step (review 2026-12-05,
// triage-f2). The strip named "Acknowledge" as the next step beside the head
// "No action waits on you." of the same page.
import { describe, expect, it } from 'vitest';
import { investigationFlow } from './flowSteps';
import type { Investigation, RecommendedAction } from './types';

const ack = (over: Partial<RecommendedAction> = {}): RecommendedAction => ({
  id: 'a0',
  tag: 'ack',
  title: 'Acknowledge',
  rationale: '',
  applied: false,
  ...over,
});

const actionStep = (actions: RecommendedAction[], verdict = 'false_positive') =>
  investigationFlow(
    { id: 'INV-1', kind: 'suricata', status: 'complete', verdict, actions, alertAcked: false } as unknown as Investigation,
    {},
  ).find((s) => s.key === 'action');

describe('the action step and the rule of Needs you', () => {
  it('names no next step for an open acknowledge that waits on no one', () => {
    const step = actionStep([ack({ waits: false })]);
    expect(step?.state).not.toBe('next');
    expect(step?.control).toBeUndefined();
    expect(step?.note).toBe('none waits');
  });

  it('NEGATIVE CONTROL: an action that waits stays the next step', () => {
    const step = actionStep([ack({ id: 'e0', tag: 'escalate', title: 'Escalate to case', waits: true })], 'true_positive');
    expect(step?.state).toBe('next');
    expect(step?.control).toBeTruthy();
  });

  it('NEGATIVE CONTROL: an older server sends no waits, and the open action stays the next step', () => {
    const step = actionStep([ack()]);
    expect(step?.state).toBe('next');
    expect(step?.control).toBeTruthy();
  });
});
