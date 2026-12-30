// X-05: a press whose read left out a part of the grid is no complete
// acknowledge. The mark and the message state it.
import { describe, expect, it } from 'vitest';

import type { AckGroupResult } from './api';
import { ackMarkState, ackMarkWords, ackMessage } from './groupWriteMessages';

const RULE = 'ET SCAN Example sweep';
const PARTIAL = 'soc-ai did not read every alert of this alert group. Some alerts can still be open.';
const ack = (o: Partial<AckGroupResult> = {}): AckGroupResult => ({
  acked: 5,
  failed: 0,
  total: 5,
  capped: false,
  already_acked: 0,
  remaining: 0,
  read_incomplete: true,
  ...o,
});

describe('X-05: an acknowledge whose read was incomplete', () => {
  it('gives the row a partial mark', () => {
    expect(ackMarkState(ack())).toBe('partial');
    const words = ackMarkWords('partial', { acked: 5, tried: 5, left: 0 });
    expect(words).toEqual({
      text: 'Acknowledged 5. Some can still be open.',
      title: `Security Onion acknowledged 5 alerts of this alert group. ${PARTIAL}`,
      tone: 'warn',
    });
  });

  it.each([
    ['a press that wrote each alert it read', {}, `Acknowledged 5 alerts in ${RULE}. ${PARTIAL}`],
    [
      'a press with a tail',
      { already_acked: 2 },
      `Acknowledged 5 alerts in ${RULE} · 2 alerts already acknowledged in Security Onion. This index cannot hide them, so they stay listed. ${PARTIAL}`,
    ],
    ['a press with nothing to write', { acked: 0, total: 0 }, `soc-ai found no alert of ${RULE} to acknowledge. soc-ai wrote nothing. ${PARTIAL}`],
    [
      'a press on alerts that are acknowledged',
      { acked: 0, total: 0, already_acked: 3 },
      `3 alerts of ${RULE} are already acknowledged. soc-ai wrote nothing. ${PARTIAL}`,
    ],
  ])('states it after %s', (_what, over, text) => {
    expect(ackMessage(ack(over), RULE)).toBe(text);
  });

  it('states it after a failed write too', () => {
    expect(ackMessage(ack({ acked: 4, failed: 1, failed_cause: 'grid' }), RULE).endsWith(PARTIAL)).toBe(true);
  });

  it.each([{ read_incomplete: false }, { read_incomplete: undefined }])(
    'NEGATIVE CONTROL: %o is a complete acknowledge',
    (over) => {
      expect(ackMarkState(ack(over))).toBe('done');
      expect(ackMessage(ack(over), RULE)).toBe(`Acknowledged 5 alerts in ${RULE}`);
      expect(ackMessage(ack({ ...over, acked: 0, total: 0, already_acked: 3 }), RULE)).toBe(
        `The 3 alerts of ${RULE} are already acknowledged. soc-ai wrote nothing.`,
      );
    },
  );

  it('NEGATIVE CONTROL: a failed write and a count left keep their words', () => {
    expect(ackMarkWords('partial', { acked: 3, tried: 5, left: 0 }).text).toBe('Acknowledged 3 of 5');
    expect(ackMarkWords('partial', { acked: 3, tried: 3, left: 2 }).text).toBe('Acknowledged 3. 2 left.');
  });
});
