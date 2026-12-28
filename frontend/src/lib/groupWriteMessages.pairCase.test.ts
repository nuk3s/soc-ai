// Panel of 1.6.2, M8: one case holds the alerts of one rule and machine pair.
// The message counted one case for each alert.
import { describe, expect, it } from 'vitest';
import type { EscalateGroupResult } from './api';
import { escalateLinks, escalateManyToast, escalateMessage, escalateNamesCase } from './groupWriteMessages';

const X = 'ET SCAN Test';
const c = (id: string) => ({ id, url: `https://so.example.test/#/case/${id}` });
const esc = (o: Partial<EscalateGroupResult>): EscalateGroupResult => ({
  escalated: 0,
  failed: 0,
  total: 0,
  capped: false,
  remaining: 0,
  ...o,
});

describe('an escalate that puts more than one alert on a case', () => {
  it('counts the cases and then the alerts on them', () => {
    expect(escalateMessage(esc({ escalated: 4, cases: [c('case-1')] }), X)).toBe(
      `soc-ai opened 1 case for ${X}: case-1. The case holds 4 alerts.`,
    );
    expect(escalateMessage(esc({ escalated: 5, cases: [c('case-1'), c('case-2')] }), X)).toBe(
      `soc-ai opened 2 cases for ${X}: case-1, case-2. The cases hold 5 alerts.`,
    );
  });

  it('names the open case that took the alerts, and claims no new case', () => {
    const r = esc({ escalated: 3, joined: 3, joined_cases: [c('case-7')], cases: [] });
    expect(escalateMessage(r, X)).toBe(`soc-ai added 3 alerts of ${X} to open case case-7.`);
    expect(escalateLinks(r).map((l) => l.label)).toEqual(['Open case case-7']);
    expect(escalateNamesCase(r)).toBe(true);
    const many = escalateManyToast([{ name: X, result: r }]);
    // The toast has a link for the case (visual dogfood, AL-36).
    expect(many.message).toBe(`soc-ai added 3 alerts of ${X} to 1 open case.`);
    expect(many.tone).toBe('success');
  });

  it('states a new case and an open case apart', () => {
    const r = esc({ escalated: 3, joined: 2, joined_cases: [c('case-7')], cases: [c('case-8')] });
    expect(escalateMessage(r, X)).toBe(
      `soc-ai opened 1 case for ${X}: case-8. soc-ai added 2 alerts of ${X} to open case case-7.`,
    );
  });

  it('asks for no new press when the lost attaches of one case are all the failures', () => {
    const r = esc({ escalated: 1, failed: 2, cases: [c('case-1')], unconfirmed_cases: ['case-1'], unconfirmed_attaches: 2 });
    const text = escalateMessage(r, X);
    expect(text).toContain('the attach of 2 alerts got no answer.');
    expect(text).not.toContain('Press Escalate');
    // NEGATIVE CONTROL: a third alert failed for another reason.
    expect(escalateMessage({ ...r, failed: 3 }, X)).toContain('Press Escalate to try again.');
  });

  it('names the case that soc-ai could not read, and the next step', () => {
    const r = esc({ case_unread: 2, unread_cases: ['case-1'] });
    expect(escalateMessage(r, X)).toBe(
      `soc-ai could not read case case-1. It opened no new case for 2 alerts of ${X}. Press Escalate again, or attach them to case case-1 in Security Onion.`,
    );
    // The case number is something to copy, so the toast stays.
    expect(escalateNamesCase(r)).toBe(true);
    // The read of the alerts failed, so soc-ai knows no case number.
    expect(escalateMessage(esc({ case_unread: 1 }), X)).toContain(
      `soc-ai could not read the earlier cases of the same machines. It opened no new case for 1 alert of ${X}. Press Escalate again for it.`,
    );
    const many = escalateManyToast([{ name: X, result: { ...r, escalated: 1, total: 1, cases: [c('case-2')] } }]);
    expect(many.message).toContain('could not read case case-1');
  });

  it('states an earlier escalate with no confirmed case, and when to press again', () => {
    const r = esc({ case_waits: 1, case_wait_titles: ['T'], case_wait_until: '2026-12-01T15:42:00Z' });
    const text = escalateMessage(r, X);
    expect(text).toBe(
      `Security Onion did not confirm the case of an earlier escalate on the same machines. soc-ai opened no new case for 1 alert of ${X}. Look in the Cases page of Security Onion for the title "T". Attach the alert to that case, or press Escalate again after 15:42 UTC.`,
    );
    expect(text).not.toContain('could not read');
    expect(escalateNamesCase(r)).toBe(true);
    // The title is in the sentence of the held alerts, and it shows one time.
    const both = escalateMessage({ ...r, case_waits: 2, case_wait_titles: [], unresolved: 1, held: 1, held_titles: ['T'] }, X);
    expect(both.split('"T"')).toHaveLength(2);
    expect(both).toContain('Attach each alert to the case of its machines, or press Escalate again after 15:42 UTC.');
    const many = escalateManyToast([{ name: X, result: { ...r, escalated: 1, total: 1, cases: [c('case-2')] } }]);
    expect(many.message).toContain('after 15:42 UTC');
  });

  it('asks for a new press while the earlier escalate still works', () => {
    expect(escalateMessage(esc({ case_waits: 2, case_wait_until: null }), X)).toBe(
      `An earlier escalate on the same machines has no result yet. soc-ai opened no new case for 2 alerts of ${X}. Press Escalate again for them.`,
    );
  });

  it('gives no plain order to attach to a case that only its title matches', () => {
    const r = esc({ case_unsure: 2, unsure_cases: ['case-4'] });
    expect(escalateMessage(r, X)).toBe(
      `soc-ai opened no new case for 2 alerts of ${X}. soc-ai matched case case-4 to an earlier escalate by its title only. If the case is for the same machines, attach the alerts to it in Security Onion. If it is not, open a case for them in Security Onion. soc-ai opens none while case case-4 is open.`,
    );
    expect(escalateNamesCase(r)).toBe(true);
    const held = escalateMessage(esc({ unresolved: 1, held: 1, found_cases: ['case-4', 'case-5'], unsure_cases: ['case-4'] }), X);
    expect(held).not.toContain('to case case-4 in Security Onion, or close');
    expect(held).toContain('to case case-5 in Security Onion, or close');
    expect(held).toContain('If the case is for the same machines, attach the alert to it');
    const two = escalateMessage({ ...r, unsure_cases: ['case-4', 'case-5'] }, X);
    expect(two).toContain('soc-ai matched cases case-4, case-5 to earlier escalates by their titles only.');
    const many = escalateManyToast([{ name: X, result: { ...r, escalated: 1, total: 1, cases: [c('case-2')] } }]);
    expect(many.message).toContain('case case-4');
  });

  it('counts the held alerts of one case', () => {
    expect(escalateMessage(esc({ unresolved: 2, held: 2, held_cases: ['c-1'] }), X)).toContain('to check for the alerts.');
    expect(escalateMessage(esc({ unresolved: 2, held: 2, found_cases: ['c-1'] }), X)).toContain('Attach its alerts to case c-1');
  });

  it('counts the cases of a press on more than one group', () => {
    const many = escalateManyToast([
      { name: X, result: esc({ escalated: 4, cases: [c('case-1')] }) },
      { name: 'ET INFO Other', result: esc({ escalated: 2, cases: [c('case-2')] }) },
    ]);
    expect(many.message).toBe('soc-ai opened 2 cases for 2 alert groups.');
  });

  it('NEGATIVE CONTROL: an older server names no case and opened one for each alert', () => {
    expect(escalateMessage(esc({ escalated: 2 }), X)).toBe(`soc-ai opened 2 cases for ${X}.`);
  });
});
