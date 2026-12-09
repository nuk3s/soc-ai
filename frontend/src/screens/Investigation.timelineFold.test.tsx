// triage-9: the timeline steps are one line each, the unmatched template is a
// "Route" step and no second "Verdict", and a run of follow-up queries folds
// into one line that opens on a press or on a jump to one of its steps.
import { describe, expect, it } from 'vitest';
import type { TimelineStep } from '../lib/types';
import { CANCEL_TITLE, FOLD_QUERIES_AT, foldTimeline, stepGroup, stepTitle } from './Investigation';

const step = (id: string, group: TimelineStep['group'], title = id): TimelineStep => ({
  id,
  group,
  title,
  time: '',
  detail: '',
});

describe('stepGroup', () => {
  it('reads the unmatched template of an older server as a route', () => {
    expect(stepGroup(step('a', 'Decision', 'No pattern matched: a full investigation ran'))).toBe('Routing');
    expect(stepGroup(step('b', 'Routing', 'No pattern matched: a full investigation ran'))).toBe('Routing');
  });
  // Review 2026-12-05, triage-f14: each step reads the group of its content.
  it('reads the load of the alert as context, a skipped template as a route, and an acknowledge as an action', () => {
    expect(stepGroup(step('a', 'Indicator enrichment', 'soc-ai loaded the alert and its enrichments'))).toBe('Prefetch & pivots');
    expect(stepGroup(step('b', 'Indicator enrichment', 'Loaded the hunt subject: 2 findings, 5 documents'))).toBe('Prefetch & pivots');
    expect(stepGroup(step('c', 'Decision', 'Templates do not run on a hunt subject'))).toBe('Routing');
    expect(stepGroup(step('d', 'Decision', 'Auto-acknowledge skipped: confidence below the threshold'))).toBe('Action');
    expect(stepGroup(step('e', 'Decision', 'Auto-acknowledged in Security Onion'))).toBe('Action');
    expect(stepGroup(step('f', 'Decision', 'Acknowledged 3 sibling alerts from this verdict'))).toBe('Action');
  });
  it('NEGATIVE CONTROL: an intel look-up stays an intel look-up', () => {
    expect(stepGroup(step('a', 'Indicator enrichment', 'Threat intel: 198.51.100.7 is on no list'))).toBe('Indicator enrichment');
  });
  it('keeps a verdict step and a matched template as a verdict (negative control)', () => {
    expect(stepGroup(step('a', 'Decision', 'Verdict: true positive (0.85)'))).toBe('Decision');
    expect(stepGroup(step('b', 'Decision', 'Matched pattern: port scan'))).toBe('Decision');
  });
});

describe('foldTimeline', () => {
  it('folds a run of follow-up queries into one item', () => {
    const items = foldTimeline([
      step('s1', 'Prefetch & pivots'),
      ...Array.from({ length: 4 }, (_, i) => step(`q${i}`, 'Tool calls')),
      step('v', 'Validators'),
    ]);
    expect(items.map((i) => i.kind)).toEqual(['step', 'queries', 'step']);
    const run = items[1];
    expect(run.kind === 'queries' && run.steps.map((s) => s.id)).toEqual(['q0', 'q1', 'q2', 'q3']);
  });
  it('leaves a short run as single steps (negative control)', () => {
    const short = Array.from({ length: FOLD_QUERIES_AT - 1 }, (_, i) => step(`q${i}`, 'Tool calls'));
    expect(foldTimeline([...short, step('v', 'Validators')]).every((i) => i.kind === 'step')).toBe(true);
  });
  it('starts a new run after a step of another group', () => {
    const items = foldTimeline([
      ...Array.from({ length: 3 }, (_, i) => step(`a${i}`, 'Tool calls')),
      step('d', 'Decision'),
      ...Array.from({ length: 3 }, (_, i) => step(`b${i}`, 'Tool calls')),
    ]);
    expect(items.map((i) => i.kind)).toEqual(['queries', 'step', 'queries']);
  });
});

// triage-21: an old row stores the cancel text with its mechanics in a
// parenthesis. The page states the plain form the runner writes now.
describe('stepTitle', () => {
  it('states the old cancel text in the plain form', () => {
    const old =
      'Error: investigation cancelled before reaching a verdict (client disconnect, shutdown, or an outer wall-clock cap)';
    expect(stepTitle({ title: old })).toBe(CANCEL_TITLE);
  });
  it('keeps every other title (negative control)', () => {
    expect(stepTitle({ title: 'Error: the model gateway answered 502' })).toBe('Error: the model gateway answered 502');
  });
});
