// The sentences of a dependency row (dogfood 2, SS-17 and SS2-13).
import { describe, expect, it } from 'vitest';
import type { Health } from './api';
import { depRows, healthPanelRows } from './depRows';

const UP = { ok: true, detail: '' };
const health = (over: Record<string, unknown>) => ({ es: UP, so: UP, llm: UP, audit: UP, pcap: null, ...over }) as unknown as Health;
const row = (key: string, leg: Record<string, unknown>) =>
  healthPanelRows(health({ [key]: { ok: false, detail: 'text of the probe', ...leg } })).find((r) => r.key === key)!;

describe('the recovered audit trail (SS-17, E-20)', () => {
  it('states the failure that explains "Degraded" first', () => {
    const r = row('audit', { kind: 'recovered' });
    expect(r.state).toBe('degraded');
    expect(r.reason).toBe('An audit write failed in the last hour. The audit writes succeed again.');
    expect(r.detail).toBe('text of the probe');
  });
});

describe('what stops while the grid is down (SS2-13)', () => {
  it.each(['refused', 'timeout'])('names it for both rows, kind %s', (kind) => {
    expect(row('es', { kind }).effect).toBe('soc-ai cannot read alerts or investigate until Elasticsearch answers.');
    expect(row('so', { kind }).effect).toBe(
      'soc-ai cannot acknowledge, escalate or comment until Security Onion answers.',
    );
  });

  // A refused password is an answer, so "until it answers" would be false.
  it('names no end when the check does not say that the answer is absent', () => {
    expect(row('so', { kind: '', detail: 'the API rejected the configured credentials' }).effect).toBe(
      'soc-ai cannot acknowledge, escalate or comment.',
    );
    expect(row('es', { kind: '' }).effect).toBe('soc-ai cannot read alerts or investigate.');
  });

  // NEGATIVE CONTROL. Elasticsearch answers in the state "unreadable".
  it.each([
    ['es', 'unreadable'],
    ['es', 'overloaded'],
    ['es', 'slow'],
    ['so', 'writes_refused'],
  ])('gives no effect for %s %s', (key, kind) => {
    expect(row(key, { kind }).effect).toBeUndefined();
  });

  it('gives no effect for a row that is up and for a failed read', () => {
    for (const read of [{ ok: true, health: health({}) } as const, { ok: false } as const]) {
      expect(depRows(read).map((r) => r.effect)).toEqual([undefined, undefined, undefined, undefined]);
    }
  });
});
