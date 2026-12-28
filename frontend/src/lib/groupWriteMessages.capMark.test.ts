// Final review F7: a capped press took 199 of 230 alerts. The row then read
// "Acknowledged" with the green check and the hover "Security Onion
// acknowledged the alerts of this group", while the same row showed 31 open
// alerts. When the toast closed, nothing on the row said that 31 were left.
import { describe, expect, it } from 'vitest';
import type { AckGroupResult } from './api';
import { ackMarkState, ackMarkWords } from './groupWriteMessages';

const ack = (o: Partial<AckGroupResult>): AckGroupResult => ({
  acked: 0,
  failed: 0,
  total: 0,
  capped: false,
  already_acked: 0,
  remaining: 0,
  ...o,
});

describe('the mark of a capped acknowledge', () => {
  it('is partial when alerts are left', () => {
    expect(ackMarkState(ack({ acked: 199, total: 230, remaining: 31, capped: true }))).toBe('partial');
  });

  it('states the acknowledged count and the count that is left', () => {
    const words = ackMarkWords('partial', { acked: 199, tried: 199, left: 31 });
    expect(words.text).toBe('Acknowledged 199. 31 left.');
    expect(words.title).toBe(
      'Security Onion acknowledged 199 alerts of this alert group. 31 alerts are left. Press Acknowledge again to continue.',
    );
    expect(words.tone).toBe('warn');
  });

  it('states the failed writes and the alerts that are left together', () => {
    const words = ackMarkWords('partial', { acked: 3, tried: 5, left: 4 });
    expect(words.text).toBe('Acknowledged 3 of 5. 4 left.');
  });
});

describe('NEGATIVE CONTROL: a press that took each alert', () => {
  it('keeps the done mark and its words', () => {
    expect(ackMarkState(ack({ acked: 7, total: 7 }))).toBe('done');
    const words = ackMarkWords('done', { acked: 7, tried: 7, left: 0 });
    expect(words.text).toBe('Acknowledged');
    expect(words.tone).toBe('success');
  });

  it('keeps the words of a press with failed writes and nothing left', () => {
    expect(ackMarkWords('partial', { acked: 3, tried: 5, left: 0 }).text).toBe('Acknowledged 3 of 5');
  });
});
