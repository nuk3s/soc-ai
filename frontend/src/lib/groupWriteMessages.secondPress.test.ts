// Dogfood 2026-10-19, R2-D15 and STE items 21 and 22: a second press did not
// say what remained. "Acknowledged 0 alerts across 1 group" wore a green check,
// and "Opened no cases for ET TOR ..." named no case. The server now counts the
// handled alerts on a second press and lists the cases they are on, so the
// sentence can name them.
import { describe, expect, it } from 'vitest';
import type { AckGroupResult, EscalateGroupResult } from './api';
import {
  ackMessage,
  ackWroteNothing,
  escalateLinks,
  escalateManyToast,
  escalateMessage,
  escalateNamesCase,
  escalateWroteNothing,
} from './groupWriteMessages';

const ack = (o: Partial<AckGroupResult>): AckGroupResult => ({
  acked: 0,
  failed: 0,
  total: 0,
  capped: false,
  already_acked: 0,
  remaining: 0,
  ...o,
});

const esc = (o: Partial<EscalateGroupResult>): EscalateGroupResult => ({
  escalated: 0,
  failed: 0,
  total: 0,
  capped: false,
  already_escalated: 0,
  already_acked: 0,
  unresolved: 0,
  remaining: 0,
  ...o,
});

describe('a second acknowledge press', () => {
  it('says the alerts are already acknowledged and that soc-ai wrote nothing', () => {
    const r = ack({ already_acked: 2 });
    expect(ackWroteNothing(r)).toBe(true);
    expect(ackMessage(r, 'ET INFO Java')).toBe(
      'The 2 alerts of ET INFO Java are already acknowledged. soc-ai wrote nothing.',
    );
  });

  it('uses the singular for one alert', () => {
    expect(ackMessage(ack({ already_acked: 1 }), 'ET INFO Java')).toBe(
      'The alert of ET INFO Java is already acknowledged. soc-ai wrote nothing.',
    );
  });

  it('says why the rows stay when the index of the detection cannot hide them', () => {
    expect(ackMessage(ack({ already_acked: 17 }), 'Curl', { unhidable: true })).toBe(
      'The 17 alerts of Curl are already acknowledged. soc-ai wrote nothing. ' +
        'The index of these alerts cannot hide them. They stay listed.',
    );
  });

  it('says so when nothing waits and nothing was handled', () => {
    expect(ackMessage(ack({}), 'ET INFO Java')).toBe(
      'No alert of ET INFO Java waits for an acknowledge. soc-ai wrote nothing.',
    );
  });

  it('NEGATIVE CONTROL: a press that wrote keeps the old sentence', () => {
    const r = ack({ acked: 12, total: 12 });
    expect(ackWroteNothing(r)).toBe(false);
    expect(ackMessage(r, 'ET INFO Java')).toBe('Acknowledged 12 alerts in ET INFO Java');
  });

  it('NEGATIVE CONTROL: a press where every write failed is not "wrote nothing"', () => {
    expect(ackWroteNothing(ack({ failed: 2, total: 2 }))).toBe(false);
  });
});

describe('a second escalate press', () => {
  it('names the case the alert is already on', () => {
    const r = esc({ already_escalated: 1, existing_cases: [{ id: 'case-tor-1', url: null }] });
    expect(escalateWroteNothing(r)).toBe(true);
    expect(escalateMessage(r, 'ET TOR Known Tor Exit Node')).toBe(
      'The alert of ET TOR Known Tor Exit Node is already on case case-tor-1. soc-ai opened no case.',
    );
  });

  it('names the cases of a group of several alerts without pinning each alert to one', () => {
    const r = esc({
      already_escalated: 3,
      existing_cases: [
        { id: 'c-1', url: null },
        { id: 'c-2', url: null },
      ],
    });
    expect(escalateMessage(r, 'ET TOR')).toBe(
      'The 3 alerts of ET TOR are already on a case. soc-ai found cases c-1, c-2. soc-ai opened no case.',
    );
  });

  // The id can come from the case links of Security Onion, and the ledger can
  // hold no row for it. One alert of the three can have a case with no id here.
  it('claims no source and no full list for one case of several alerts', () => {
    const r = esc({ already_escalated: 3, existing_cases: [{ id: 'case-so', url: null }] });
    expect(escalateMessage(r, 'ET TOR')).toBe(
      'The 3 alerts of ET TOR are already on a case. soc-ai found case case-so. soc-ai opened no case.',
    );
  });

  it('says "a case" when the answer has no case id', () => {
    expect(escalateMessage(esc({ already_escalated: 1 }), 'ET TOR')).toBe(
      'The alert of ET TOR is already on a case. soc-ai opened no case.',
    );
  });

  it('keeps the escalated and the acknowledged alerts apart', () => {
    expect(
      escalateMessage(
        esc({ already_escalated: 1, already_acked: 17, existing_cases: [{ id: 'c-9', url: null }] }),
        'ET TOR',
      ),
    ).toBe(
      '1 alert of ET TOR is already on case c-9. 17 alerts of ET TOR are already acknowledged. soc-ai opened no case.',
    );
  });

  it('says what remains for a further press', () => {
    expect(escalateMessage(esc({ already_acked: 2, remaining: 30, capped: true }), 'ET TOR')).toBe(
      '2 alerts of ET TOR are already acknowledged. soc-ai opened no case. 30 alerts left. Press again to continue.',
    );
  });

  it('says so when no alert waits for a case', () => {
    expect(escalateMessage(esc({}), 'ET TOR')).toBe(
      'No alert of ET TOR waits for a case. soc-ai opened no case.',
    );
  });

  it('links the existing case when Security Onion gives a URL', () => {
    const r = esc({
      already_escalated: 1,
      existing_cases: [{ id: 'case-tor-1', url: 'https://so.example.test/#/case/case-tor-1' }],
    });
    expect(escalateLinks(r)).toEqual([
      { label: 'Open case case-tor-1', href: 'https://so.example.test/#/case/case-tor-1' },
    ]);
  });

  it('names the existing case beside a press that opened another', () => {
    const r = esc({
      escalated: 1,
      total: 1,
      already_escalated: 2,
      cases: [{ id: 'c-new', url: null }],
      existing_cases: [{ id: 'c-old', url: null }],
    });
    expect(escalateWroteNothing(r)).toBe(false);
    expect(escalateMessage(r, 'ET TOR')).toBe(
      'soc-ai opened 1 case for ET TOR: c-new. 2 alerts of ET TOR are already on a case. ' +
        'soc-ai found case c-old. soc-ai opened no second case.',
    );
  });

  it('NEGATIVE CONTROL: an empty case is a failure, not "wrote nothing"', () => {
    const r = esc({ failed: 1, total: 1, empty_cases: ['case-9f3'] });
    expect(escalateWroteNothing(r)).toBe(false);
    expect(escalateMessage(r, 'ET TOR')).toMatch(/^soc-ai opened no case for ET TOR\. The escalation of 1 alert failed\./);
  });

  it('NEGATIVE CONTROL: a clean press says only what happened', () => {
    expect(escalateMessage(esc({ escalated: 2, total: 2 }), 'GPL ICMP')).toBe('soc-ai opened 2 cases for GPL ICMP.');
  });

  it('states the acknowledged and the unresolved alerts of a clean press as sentences', () => {
    expect(escalateMessage(esc({ escalated: 1, total: 1, already_acked: 17, unresolved: 2 }), 'ET TOR')).toBe(
      'soc-ai opened 1 case for ET TOR. 17 alerts of ET TOR are already acknowledged. ' +
        '2 alerts of ET TOR have an earlier escalate with an unknown outcome. soc-ai left them alone.',
    );
  });
});

// Cloud review 3, Q6: a press waited on the claim of another press, and that
// press freed the claim or ended with no case id. The other escalate has a
// result, and a new press works at once.
describe('an escalate press after the other escalate ended', () => {
  it('asks for a new press and opened no case', () => {
    const r = esc({ retry_now: 1 });
    expect(escalateWroteNothing(r)).toBe(true);
    expect(escalateMessage(r, 'ET TOR')).toBe(
      'The other escalate of 1 alert of ET TOR ended with no case id. Press Escalate again for it. ' +
        'soc-ai opened no case.',
    );
  });

  it('states the alert of a second press in the one toast of many groups', () => {
    const toast = escalateManyToast([
      { name: 'ET TOR', result: esc({ escalated: 1, total: 1, retry_now: 1, cases: [{ id: 'c-1', url: null }] }) },
      { name: 'GPL ICMP', result: esc({ escalated: 1, total: 1, cases: [{ id: 'c-2', url: null }] }) },
    ]);
    expect(toast.message).toContain('The other escalate of 1 alert of ET TOR ended with no case id. Press Escalate again for it.');
    // NEGATIVE CONTROL: a group with a clean answer gets no sentence of its own.
    expect(toast.message).not.toContain('GPL ICMP');
  });

  it('uses the plural next to a case that the press opened', () => {
    expect(
      escalateMessage(esc({ escalated: 1, total: 1, retry_now: 2, cases: [{ id: 'c-1', url: null }] }), 'ET TOR'),
    ).toBe(
      'soc-ai opened 1 case for ET TOR: c-1. ' +
        'The other escalate of 2 alerts of ET TOR ended with no case id. Press Escalate again for them.',
    );
  });
});

// Cloud review 3, Q16c: the attach of the alert got no answer. The attach can
// still land, so the case is not called empty and gets no order to close it.
describe('an escalate press whose attach got no answer', () => {
  it('names the case and asks the reader to check it', () => {
    expect(escalateMessage(esc({ failed: 1, total: 1, unconfirmed_cases: ['case-1'] }), 'ET TOR')).not.toContain(
      'no alert on it',
    );
    expect(escalateMessage(esc({ failed: 1, total: 1, unconfirmed_cases: ['case-1'] }), 'ET TOR')).toContain(
      'Security Onion opened the case case-1, and the attach of the alert got no answer. ' +
        'Open case case-1 in Security Onion to check for the alert.',
    );
  });

  it('keeps the toast, because the case id is something to copy', () => {
    expect(escalateNamesCase(esc({ failed: 1, total: 1, unconfirmed_cases: ['case-1'] }))).toBe(true);
  });

  it('lists more than one case', () => {
    expect(
      escalateMessage(esc({ failed: 2, total: 2, unconfirmed_cases: ['case-1', 'case-2'] }), 'ET TOR'),
    ).toContain(
      'Security Onion opened 2 cases, and the attach of each alert got no answer: case-1, case-2. ' +
        'Open each case in Security Onion to check for its alert.',
    );
  });

  // Review 2026-12-22, ESC-2: the claim of the alert stays in flight for 15
  // minutes, so a new press opens no case. The toast does not ask for one.
  it('does not ask for a new press when each failed alert has an unconfirmed case', () => {
    for (const r of [
      esc({ failed: 1, total: 1, unconfirmed_cases: ['case-1'] }),
      esc({ failed: 2, total: 2, unconfirmed_cases: ['case-1', 'case-2'] }),
    ]) {
      expect(escalateMessage(r, 'ET TOR')).not.toContain('Press Escalate to try again');
    }
  });

  // Audit 2026-12-22, sem-writes-2: a create with no answer can have opened a
  // case, and a new press opens none for 15 minutes.
  it('says that a case can exist when the create got no answer, and asks for no new press', () => {
    const r = esc({ failed: 1, total: 1, failed_cause: 'grid', unconfirmed_creates: 1, case_title: 'ET TOR' });
    expect(escalateMessage(r, 'ET TOR')).toBe(
      'Security Onion did not confirm a case for ET TOR. A case can exist. ' +
        'Look in the Cases page of Security Onion for the title "ET TOR". ' +
        'Open Status to see the state of Security Onion.',
    );
    expect(escalateNamesCase(r)).toBe(true);
  });

  it('tells a second press where to look for the case of the first press', () => {
    const r = esc({ unresolved: 1, held: 1, held_titles: ['ET TOR'] });
    expect(escalateWroteNothing(r)).toBe(true);
    expect(escalateMessage(r, 'ET TOR')).toBe(
      'An earlier escalate of 1 alert of ET TOR got no answer from Security Onion. ' +
        'soc-ai opened no second case for it. A case can exist. ' +
        'Look in the Cases page of Security Onion for the title "ET TOR".',
    );
  });

  it('names the case of a held alert, and keeps the other unresolved alerts apart', () => {
    const text = escalateMessage(esc({ unresolved: 3, held: 1, held_cases: ['case-1'] }), 'ET TOR');
    expect(text).toContain('Open case case-1 in Security Onion to check for the alert.');
    expect(text).toContain('2 alerts of ET TOR have an earlier escalate with an unknown outcome.');
  });

  it('NEGATIVE CONTROL: states the result when another alert is skipped for another reason', () => {
    for (const r of [esc({ unresolved: 3, held: 1 }), esc({ unresolved: 1, held: 1, already_acked: 2 })]) {
      expect(escalateMessage(r, 'ET TOR')).toContain('soc-ai opened no case.');
    }
  });

  // Audit 2026-12-22, S-escalate-6: the case that soc-ai found never holds the
  // alert, so a look at the case alone changes nothing.
  it('gives the way out for a case that does not hold the alert', () => {
    const r = esc({ unresolved: 1, held: 1, found_cases: ['case-2'] });
    expect(escalateMessage(r, 'ET TOR')).toBe(
      'An earlier escalate of 1 alert of ET TOR got no answer from Security Onion. ' +
        'soc-ai opened no second case for it. ' +
        'Attach the alert to case case-2 in Security Onion, or close that case. Then escalate again.',
    );
    expect(escalateNamesCase(r)).toBe(true);
  });

  it('NEGATIVE CONTROL: asks for a new press when another alert failed too', () => {
    expect(
      escalateMessage(esc({ failed: 2, total: 2, unconfirmed_cases: ['case-1'] }), 'ET TOR'),
    ).toContain('Press Escalate to try again.');
  });
});
