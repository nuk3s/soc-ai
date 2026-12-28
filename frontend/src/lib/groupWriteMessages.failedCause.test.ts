// Walk 2026-12-12, state C: every acknowledge aborted because the audit trail
// refused each write. The API answered {acked: 0, failed: 5}. The row got the
// green check "Acknowledged", and the toast read "Acknowledged 0 alerts in ...
// · 5 events failed" with no reason and no next step.
import { describe, expect, it } from 'vitest';
import type { AckGroupResult, EscalateGroupResult } from './api';
import { ackMarkState, ackMessage, escalateMessage } from './groupWriteMessages';
import { AUDIT_CHECK, AUDIT_FAILING, AUDIT_STOPS } from './writeWords';

// Review 2026-12-12, round 3: the toast of a failed acknowledge held five
// sentences and wrapped to 11 lines in 360 px. The sentence of what a failing
// audit trail stops is on the situation strip and the bell, so the toast and
// the card give the cause and the next step only.

const ack = (o: Partial<AckGroupResult>): AckGroupResult => ({
  acked: 0,
  failed: 0,
  total: 0,
  capped: false,
  already_acked: 0,
  remaining: 0,
  ...o,
});

const G = 'SURICATA STREAM excessive retransmissions';

describe('an acknowledge where every write failed', () => {
  it('says that soc-ai acknowledged no alert, why, and the next step', () => {
    expect(ackMessage(ack({ failed: 5, total: 5, failed_cause: 'audit' }), G)).toBe(
      `soc-ai acknowledged no alert of ${G}. The acknowledge of 5 alerts failed. ` +
        `${AUDIT_FAILING} ${AUDIT_CHECK}`,
    );
    expect(ackMessage(ack({ failed: 5, total: 5, failed_cause: 'audit' }), G)).not.toContain(AUDIT_STOPS);
  });

  it('names Security Onion when Security Onion did not accept the writes', () => {
    expect(ackMessage(ack({ failed: 1, total: 1, failed_cause: 'grid' }), G)).toBe(
      `soc-ai acknowledged no alert of ${G}. The acknowledge of 1 alert failed. ` +
        'Security Onion did not accept the acknowledge. Open Status to see the state of Security Onion.',
    );
  });

  // Recheck of round 2, RC-CON-05: the press of a grid with no answer read
  // "did not accept", while "Acknowledge this alert" on the same grid read
  // "did not answer the acknowledge".
  it('says that Security Onion did not answer when the write that stopped the press got no answer', () => {
    const r = ack({ failed: 5, total: 5, failed_cause: 'grid', failed_no_answer: true, held_back: 4, unconfirmed: 1 });
    expect(ackMessage(r, G)).toBe(
      `soc-ai acknowledged no alert of ${G}. The acknowledge of 5 alerts failed. ` +
        'Security Onion did not answer the acknowledge. Open Status to see the state of Security Onion.',
    );
    expect(ackMessage(r, G)).not.toContain('did not accept');
  });

  it('gives the press again as the next step when the answer names no shared cause', () => {
    expect(ackMessage(ack({ failed: 2, total: 2 }), G)).toBe(
      `soc-ai acknowledged no alert of ${G}. The acknowledge of 2 alerts failed. Press Acknowledge to try again.`,
    );
  });

  it('gets no mark on the row', () => {
    expect(ackMarkState(ack({ failed: 5, total: 5, failed_cause: 'audit' }))).toBeNull();
  });
});

describe('an acknowledge where some writes failed', () => {
  it('says how many of how many', () => {
    expect(ackMessage(ack({ acked: 3, failed: 2, total: 5, failed_cause: 'grid' }), G)).toBe(
      `soc-ai acknowledged 3 of 5 alerts of ${G}. The acknowledge of 2 alerts failed. ` +
        'Security Onion did not accept the acknowledge. Open Status to see the state of Security Onion.',
    );
  });

  it('keeps the tail of the alerts left as sentences', () => {
    expect(ackMessage(ack({ acked: 1, failed: 1, total: 2, remaining: 4, capped: true }), G)).toBe(
      `soc-ai acknowledged 1 of 2 alerts of ${G}. The acknowledge of 1 alert failed. ` +
        'Press Acknowledge to try again. 4 alerts left. Press again to continue.',
    );
  });

  it('gets the partial mark, with the counts of the press', () => {
    expect(ackMarkState(ack({ acked: 3, failed: 2, total: 5 }))).toBe('partial');
  });
});

describe('NEGATIVE CONTROL: an acknowledge where no write failed', () => {
  it('keeps the sentence of a clean press', () => {
    expect(ackMessage(ack({ acked: 7, total: 7 }), G)).toBe(`Acknowledged 7 alerts in ${G}`);
  });

  it('gets the done mark', () => {
    expect(ackMarkState(ack({ acked: 7, total: 7 }))).toBe('done');
  });

  it('a press that wrote nothing gets no mark', () => {
    expect(ackMarkState(ack({ already_acked: 3 }))).toBeNull();
  });
});

describe('an escalate where every write failed', () => {
  const esc = (o: Partial<EscalateGroupResult>): EscalateGroupResult => ({
    escalated: 0,
    failed: 0,
    total: 0,
    capped: false,
    ...o,
  });

  // Walk 2026-12-12, round 4, state C: the toast read "Opened no cases for X
  // · 5 alerts failed. soc-ai cannot write the audit trail. ..." It started
  // with the done word "Opened" in an error and joined fragments with a
  // middle dot. It now has the form of the acknowledge toast.
  it('says that soc-ai opened no case, why, and the next step, in sentences', () => {
    expect(escalateMessage(esc({ failed: 5, total: 5, failed_cause: 'audit' }), G)).toBe(
      `soc-ai opened no case for ${G}. The escalation of 5 alerts failed. ` +
        `${AUDIT_FAILING} ${AUDIT_CHECK}`,
    );
  });

  it('names Security Onion for the grid cause', () => {
    expect(escalateMessage(esc({ failed: 1, total: 1, failed_cause: 'grid' }), G)).toBe(
      `soc-ai opened no case for ${G}. The escalation of 1 alert failed. ` +
        'Security Onion did not accept the escalation. Open Status to see the state of Security Onion.',
    );
  });

  it('claims no refusal for a create that got a 5xx or no answer', () => {
    // A 502 on the create can follow a case that Security Onion made.
    expect(
      escalateMessage(esc({ failed: 1, total: 1, unconfirmed_creates: 1, case_title: G, failed_cause: 'grid' }), G),
    ).toBe(
      `Security Onion did not confirm a case for ${G}. A case can exist. ` +
        `Look in the Cases page of Security Onion for the title "${G}". ` +
        'Open Status to see the state of Security Onion.',
    );
  });

  it('states the cases that opened beside a create with no confirm', () => {
    expect(
      escalateMessage(
        esc({
          escalated: 1,
          failed: 2,
          total: 3,
          unconfirmed_creates: 1,
          case_title: G,
          cases: [{ id: 'c-1', url: null }],
        }),
        G,
      ),
    ).toBe(
      `soc-ai opened 1 case for ${G}: c-1. Security Onion did not confirm a case for ${G}. ` +
        `A case can exist. Look in the Cases page of Security Onion for the title "${G}". ` +
        'The escalation of 1 alert failed. Press Escalate to try again.',
    );
  });

  it('gives the press again as the next step when the answer names no shared cause', () => {
    expect(escalateMessage(esc({ failed: 2, total: 2 }), G)).toBe(
      `soc-ai opened no case for ${G}. The escalation of 2 alerts failed. Press Escalate to try again.`,
    );
  });

  it('NEGATIVE CONTROL: a clean escalate names no cause', () => {
    const text = escalateMessage(esc({ escalated: 2, total: 2 }), G);
    expect(text).not.toContain('Open Status');
    expect(text).not.toContain('failed');
  });
});

describe('an escalate where some writes failed', () => {
  const esc = (o: Partial<EscalateGroupResult>): EscalateGroupResult => ({
    escalated: 0,
    failed: 0,
    total: 0,
    capped: false,
    ...o,
  });

  it('names the cases that it opened, then the failure, the cause and the alerts left', () => {
    expect(
      escalateMessage(
        esc({
          escalated: 2,
          failed: 1,
          total: 3,
          capped: true,
          remaining: 40,
          failed_cause: 'grid',
          cases: [
            { id: 'c-1', url: null },
            { id: 'c-2', url: null },
          ],
        }),
        G,
      ),
    ).toBe(
      `soc-ai opened 2 cases for ${G}: c-1, c-2. The escalation of 1 alert failed. ` +
        'Security Onion did not accept the escalation. Open Status to see the state of Security Onion. ' +
        '40 alerts left. Press again to continue.',
    );
  });

  it('names the empty case in a sentence, before the next step', () => {
    expect(escalateMessage(esc({ failed: 1, total: 1, empty_cases: ['case-9f3'] }), G)).toBe(
      `soc-ai opened no case for ${G}. The escalation of 1 alert failed. ` +
        'Security Onion opened the case case-9f3 with no alert on it. The empty case stays in Security Onion. ' +
        'Press Escalate to try again.',
    );
    expect(escalateMessage(esc({ failed: 2, total: 2, empty_cases: ['e-1', 'e-2'] }), G)).toBe(
      `soc-ai opened no case for ${G}. The escalation of 2 alerts failed. ` +
        'Security Onion opened 2 cases with no alert on them: e-1, e-2. The empty cases stay in Security Onion. ' +
        'Press Escalate to try again.',
    );
  });

  it('states the skipped alerts as sentences after the next step', () => {
    expect(
      escalateMessage(
        esc({
          escalated: 1,
          failed: 1,
          total: 2,
          already_escalated: 1,
          already_acked: 3,
          unresolved: 1,
          existing_cases: [{ id: 'c-old', url: null }],
        }),
        G,
      ),
    ).toBe(
      `soc-ai opened 1 case for ${G}. The escalation of 1 alert failed. Press Escalate to try again. ` +
        `1 alert of ${G} is already on case c-old. soc-ai opened no second case. ` +
        `3 alerts of ${G} are already acknowledged. ` +
        `1 alert of ${G} has an earlier escalate with an unknown outcome. soc-ai left it alone.`,
    );
  });

  it('holds no middle dot and no fragment in any branch', () => {
    for (const r of [
      esc({ failed: 3, total: 3, failed_cause: 'audit', remaining: 4, capped: true }),
      esc({ escalated: 1, failed: 2, total: 3, empty_cases: ['e-1'], already_escalated: 2 }),
      esc({ escalated: 2, total: 2, already_acked: 5, unresolved: 2 }),
    ]) {
      const text = escalateMessage(r, G);
      expect(text).not.toContain(' · ');
      expect(text).not.toMatch(/^Opened/);
      expect(text.endsWith('.')).toBe(true);
    }
  });
});
