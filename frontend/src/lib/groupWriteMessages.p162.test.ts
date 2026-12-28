// The case ids of an escalate result (visual dogfood of 1.6.2, AL-36), and the
// words of a case that Security Onion opened (CI-25).
import { describe, expect, it } from 'vitest';
import type { EscalateGroupResult } from './api';
import { escalateLinks, escalateManyToast, escalateMessage } from './groupWriteMessages';

const X = 'ET MALWARE Emotet';
const linked = (id: string) => ({ id, url: `https://so.example.test/#/case/${id}` });
const bare = (id: string) => ({ id, url: null });
const esc = (over: Partial<EscalateGroupResult>): EscalateGroupResult => ({
  escalated: 0,
  failed: 0,
  total: 5,
  capped: false,
  ...over,
});

describe('the case ids of an escalate result (AL-36)', () => {
  it('leaves the ids to the links when each case has one', () => {
    const r = esc({ escalated: 5, cases: [linked('case-1'), linked('case-2')] });
    expect(escalateMessage(r, X, { links: true })).toBe(`soc-ai opened 2 cases for ${X}. The cases hold 5 alerts.`);
    expect(escalateLinks(r).map((l) => l.label)).toEqual(['Open case case-1', 'Open case case-2']);
  });

  it('states the count of the open cases that took alerts', () => {
    const r = esc({ escalated: 3, joined: 3, cases: [], joined_cases: [linked('case-7'), linked('case-8')] });
    expect(escalateMessage(r, X, { links: true })).toBe(`soc-ai added 3 alerts of ${X} to 2 open cases.`);
    expect(escalateMessage({ ...r, joined_cases: [linked('case-7')] }, X, { links: true })).toBe(
      `soc-ai added 3 alerts of ${X} to 1 open case.`,
    );
  });

  it('NEGATIVE CONTROL: keeps the ids when one case has no link', () => {
    expect(escalateMessage(esc({ escalated: 5, cases: [linked('case-1'), bare('case-2')] }), X, { links: true })).toBe(
      `soc-ai opened 2 cases for ${X}: case-1, case-2. The cases hold 5 alerts.`,
    );
    expect(escalateMessage(esc({ escalated: 3, joined: 3, cases: [], joined_cases: [bare('case-7')] }), X, { links: true })).toBe(
      `soc-ai added 3 alerts of ${X} to open case case-7.`,
    );
  });

  it('NEGATIVE CONTROL: keeps the ids for the investigation page, which makes a link of each id', () => {
    const r = esc({ escalated: 5, cases: [linked('case-1'), linked('case-2')] });
    expect(escalateMessage(r, X)).toBe(`soc-ai opened 2 cases for ${X}: case-1, case-2. The cases hold 5 alerts.`);
  });
});

describe('the words of the messages (AL-15, CI-25)', () => {
  it('counts the alert groups of a press on many', () => {
    const many = escalateManyToast([
      { name: X, result: esc({ escalated: 1, cases: [linked('case-1')] }) },
      { name: 'ET INFO Other', result: esc({ escalated: 1, cases: [linked('case-2')] }) },
    ]);
    expect(many.message).toBe('soc-ai opened 2 cases for 2 alert groups.');
  });

  it('says that Security Onion opened the case', () => {
    expect(escalateMessage(esc({ failed: 1, empty_cases: ['case-9'] }), X)).toContain(
      'Security Onion opened the case case-9 with no alert on it. The empty case stays in Security Onion.',
    );
    expect(escalateMessage(esc({ failed: 2, empty_cases: ['case-8', 'case-9'] }), X)).toContain(
      'Security Onion opened 2 cases with no alert on them: case-8, case-9.',
    );
    for (const [cases, alerts] of [[['case-9'], 1], [['case-9'], 2], [['case-8', 'case-9'], 2]] as const) {
      const text = escalateMessage(esc({ failed: alerts, unconfirmed_cases: [...cases], unconfirmed_attaches: alerts }), X);
      expect(text).toMatch(/Security Onion opened (the case case-9|2 cases), and the attach of/);
      expect(text).not.toContain('created');
    }
  });
});
