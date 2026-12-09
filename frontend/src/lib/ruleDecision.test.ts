import { describe, expect, it } from 'vitest';
import { doneReceiptWords, resultWords } from './ruleDecision';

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
