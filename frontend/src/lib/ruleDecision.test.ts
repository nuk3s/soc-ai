import { describe, expect, it } from 'vitest';
import { doneReceiptWords, historyWords, reasonLabel, resultWords } from './ruleDecision';

const DONE = { decision: 'acknowledge', by: 'ana', at: '2026-11-14T12:00:00Z', alerts: 4, failed: 0 };

// Finding rq-8: the closure of a rule decision read "Acknowledged 4 alerts.
// 0 failed." with no person and no time.
describe('the receipt of a rule decision', () => {
  it('states who, what and when in UTC', () => {
    expect(doneReceiptWords(DONE)).toBe('ana acknowledged 4 alerts in Security Onion at 2026-11-14 12:00 UTC.');
  });

  it('states a standing decision and the alerts that it acknowledged', () => {
    expect(doneReceiptWords({ ...DONE, decision: 'standing', alerts: 1 })).toBe(
      'ana made a standing decision at 2026-11-14 12:00 UTC. soc-ai acknowledged 1 alert in Security Onion.',
    );
  });

  // NEGATIVE CONTROL: a failed write is a fact, and the receipt states it.
  it('states the failed writes only when one failed', () => {
    expect(doneReceiptWords({ ...DONE, failed: 2 })).toBe(
      'ana acknowledged 4 alerts in Security Onion at 2026-11-14 12:00 UTC. 2 writes failed.',
    );
    expect(doneReceiptWords(DONE)).not.toContain('failed');
  });

  it('keeps the count of a failed decision, also at 0', () => {
    expect(resultWords({ state: 'done', alerts: 4, failed: 0 })).toBe('Acknowledged 4 alerts.');
    expect(resultWords({ state: 'failed', alerts: 0, failed: 0 })).toBe(
      'The decision failed. Acknowledged 0 alerts. 0 failed. Press a button to try again.',
    );
  });
});

// Recheck of round 2, WALK-14: the line of a failed acknowledge read "admin
// acknowledged the false positives", then "The decision failed" and "0
// failed" together.
describe('the history line of a failed decision', () => {
  const FAILED = {
    decision: 'acknowledge',
    by: 'admin',
    at: '2026-12-21T12:49:00Z',
    state: 'failed',
    alerts: 0,
    failed: 0,
    endedAt: null,
    endCause: null,
    since: '2026-12-20T12:48:00Z',
  };

  it('states the failed try first and no count of zero failed writes', () => {
    expect(historyWords(FAILED)).toBe(
      'admin tried to acknowledge the false positives at 2026-12-21 12:49 UTC. The try failed. ' +
        'It took the false positives with an event time from 2026-12-20 12:48 UTC on. ' +
        'Acknowledged 0 alerts. Press a button to try again.',
    );
  });

  it('states the failed writes when one failed', () => {
    expect(historyWords({ ...FAILED, since: null, alerts: 3, failed: 2 })).toBe(
      'admin tried to acknowledge the false positives at 2026-12-21 12:49 UTC. The try failed. ' +
        'Acknowledged 3 alerts. 2 writes failed. Press a button to try again.',
    );
  });

  it('keeps the line of a decision that worked (control)', () => {
    expect(historyWords({ ...FAILED, state: 'done', alerts: 4, since: null })).toBe(
      'admin acknowledged the false positives at 2026-12-21 12:49 UTC. Acknowledged 4 alerts.',
    );
  });
});

// Lane B, edit 9 (integration 2026-12-15): a decision of a bulk press acts on
// the window of the page, and the history states that window.
describe('the window of a decision in the history', () => {
  const ROW = {
    ...DONE,
    state: 'done',
    endedAt: null,
    endCause: null,
  };

  it('states the window and the hold reasons of a windowed acknowledge', () => {
    expect(
      historyWords({ ...ROW, since: '2026-12-01T00:00:00Z', until: '2026-12-08T00:00:00Z', reasons: ['weak'] }),
    ).toBe(
      'ana acknowledged the false positives at 2026-11-14 12:00 UTC. It took the false positives with an event ' +
        'time from 2026-12-01 00:00 UTC to 2026-12-08 00:00 UTC. It took only these hold reasons: Weak evidence. ' +
        resultWords(ROW),
    );
  });

  it('states an open end of the window', () => {
    expect(historyWords({ ...ROW, until: '2026-11-01T00:00:00Z' })).toContain(
      'It took the false positives with an event time up to 2026-11-01 00:00 UTC.',
    );
  });

  // NEGATIVE CONTROL: a decision on the whole rule states no window.
  it('states no window for a decision on the whole rule', () => {
    const words = historyWords({ ...ROW, since: null, until: null, reasons: [] });
    expect(words).not.toContain('event time');
    expect(words).not.toContain('hold reasons');
  });
});

describe('reasonLabel', () => {
  // Panel of 1.6.2, L9: the server label has the past tense too.
  it('states an automatic acknowledge that was off in the past tense', () => {
    expect(reasonLabel('auto_ack_off', [])).toBe('The automatic acknowledge was off');
  });

  it('names the hold of a blocklist or MISP hit when the server sends no label', () => {
    expect(reasonLabel('ioc_hit', [])).toBe('An indicator of the alert matched a blocklist or a MISP event');
  });

  it('names the hold of unread blocklist and MISP results when the server sends no label', () => {
    expect(reasonLabel('ioc_unread', [])).toBe(
      'soc-ai could not read the blocklist and MISP results of the alert',
    );
  });

  it('names a flow that soc-ai did not read when the server sends no label', () => {
    expect(reasonLabel('flow_unread', [])).toBe(
      'soc-ai could not read the records of the connection of the alert. Investigate the alert again',
    );
  });

  it('names unread earlier investigations in the words of the server', () => {
    expect(reasonLabel('earlier_runs_unread', [])).toBe(
      'soc-ai could not read the earlier investigations of the alert',
    );
  });

  it('names an Oracle answer of another verdict when the server sends no label', () => {
    expect(reasonLabel('oracle_other_verdict', [])).toBe(
      'The Oracle gave a verdict that is not a false positive',
    );
  });
});
