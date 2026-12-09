// "Mark as handled" in the flow strip (owner decision 2026-11-23). A true
// positive with text actions only read "Add comment" as the next step: the
// text action takes the tag of a comment, and the page offers no comment
// write for it. The strip now names the control that the page offers.
import { describe, expect, it } from 'vitest';
import { MARK_HANDLED_CONTROL, WORK_BY_HAND_STEP, investigationFlow } from './flowSteps';
import type { Investigation } from './types';

const textOnly = {
  id: 'INV-1',
  kind: 'suricata',
  status: 'complete',
  verdict: 'true_positive',
  actions: [
    {
      id: 'a0',
      tag: 'comment',
      title: 'Isolate host',
      rationale: 'Isolate the host.',
      applied: false,
      blockedReason: 'soc-ai cannot execute this action type.',
    },
  ],
  alertAcked: false,
} as unknown as Investigation;

const promotedLead = {
  ...textOnly,
  kind: 'lead',
  actions: [],
  subject: { type: 'hunt', hunt_id: 'HUNT-1', lead_id: 7 },
} as unknown as Investigation;

const LINE =
  'casey marked this investigation as handled at 2026-11-23 14:02 UTC. The verdict stays true positive. soc-ai wrote nothing to Security Onion.';

const actionStep = (inv: Investigation, opts: Parameters<typeof investigationFlow>[1] = {}) =>
  investigationFlow(inv, opts).find((s) => s.key === 'action');

describe('the action step of a true positive with no step that the console can write', () => {
  it('names Add comment today with no mark field, the case of an older server', () => {
    expect(actionStep(textOnly)?.control).toBe('Add comment');
  });

  it('names Mark as handled as the next step of a text-only true positive', () => {
    const step = actionStep(textOnly, { markHandled: true });
    expect(step?.state).toBe('next');
    expect(step?.control).toBe(MARK_HANDLED_CONTROL);
    expect(step?.control).toBe('Mark as handled');
    expect(step?.title).toBe(
      'soc-ai cannot execute an action for this investigation. Mark it as handled after the work by hand.',
    );
  });

  it('names Mark as handled for a promoted lead with no action', () => {
    expect(actionStep(promotedLead)?.note).toBe('none recommended');
    const step = actionStep(promotedLead, { markHandled: true });
    expect(step?.state).toBe('next');
    expect(step?.control).toBe('Mark as handled');
  });

  it('reads done with the note handled and the line as the title after the mark', () => {
    const step = actionStep(textOnly, { handled: LINE });
    expect(step?.state).toBe('done');
    expect(step?.note).toBe('handled');
    expect(step?.title).toBe(LINE);
    expect(step?.control).toBeUndefined();
    // The step names the work by hand. "Action in Security Onion" claimed a
    // write that soc-ai did not make (review 2026-12-06, decide-w7).
    expect(step?.label).toBe(WORK_BY_HAND_STEP);
  });

  it('NEGATIVE CONTROL: the step keeps its label with no mark', () => {
    expect(actionStep(textOnly, { markHandled: true })?.label).toBe('Action in Security Onion');
  });

  // Review of 2026-11-23. The analyst did the work in Security Onion, so the
  // alert reads acknowledged, and then marked the investigation. The strip
  // named "Add comment", a control that the page does not offer.
  it('reads done after the mark on an alert that Security Onion holds as acknowledged', () => {
    const step = actionStep({ ...textOnly, alertAcked: true }, { handled: LINE });
    expect(step?.state).toBe('done');
    expect(step?.note).toBe('handled');
    expect(step?.control).toBeUndefined();
  });

  it('NEGATIVE CONTROL: a superseded investigation names no mark', () => {
    const step = actionStep({ ...textOnly, supersededBy: 'INV-2' } as Investigation, { markHandled: true });
    expect(step?.control).not.toBe(MARK_HANDLED_CONTROL);
  });

  it('NEGATIVE CONTROL: an open escalate keeps its write as the next step', () => {
    const escalate = {
      ...textOnly,
      actions: [{ id: 'a0', tag: 'escalate', title: 'Escalate to case', rationale: '', applied: false }],
    } as unknown as Investigation;
    expect(actionStep(escalate, { markHandled: false })?.control).toBe('Escalate to case');
  });
});

// Range walk 2026-11-23, F1. The strip of a promoted lead named the disabled
// "Action in Security Onion · Escalate to case" as the next step. The page
// offers Mark as handled for it now, and the strip names that control.
describe('the action step of a promoted lead whose escalate the promotion blocks', () => {
  const blockedLead = {
    ...promotedLead,
    actions: [
      {
        id: 'a0',
        tag: 'escalate',
        title: 'Escalate to case',
        rationale: 'Open a case.',
        applied: false,
        blockedReason: 'A promoted lead has no Security Onion alert to act on.',
        blockedCode: 'hunt_kind_no_so_target',
      },
    ],
  } as unknown as Investigation;

  it('names Mark as handled and not the blocked escalate', () => {
    const step = actionStep(blockedLead, { markHandled: true });
    expect(step?.state).toBe('next');
    expect(step?.control).toBe(MARK_HANDLED_CONTROL);
  });

  it('reads done with the note handled after the mark', () => {
    const step = actionStep(blockedLead, { handled: LINE });
    expect(step?.state).toBe('done');
    expect(step?.note).toBe('handled');
    expect(step?.title).toBe(LINE);
    expect(step?.control).toBeUndefined();
  });

  it('NEGATIVE CONTROL: a mark line with no put back names no handled step', () => {
    // The page passes the line only while the mark holds the investigation
    // out of Needs you (`canUndoHandled`).
    const step = actionStep(blockedLead, { handled: null });
    expect(step?.note).not.toBe('handled');
  });
});
