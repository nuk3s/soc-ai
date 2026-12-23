// The count left on the mark of a capped Acknowledge stood at its value of the
// press. A press left 806 alerts, 9 of them were acknowledged in Security
// Onion, and the row showed 797 beside "806 left".
import { describe, expect, it } from 'vitest';
import type { AlertGroup } from '../lib/types';
import { wroteNow } from './Alerts';

const group = (count: number, ackedCount?: number | null) => ({ count, ackedCount }) as AlertGroup;
const wrote = { acked: 199, tried: 199, left: 806 };

describe('the count left of a capped Acknowledge', () => {
  it('falls with the open count of the row', () => {
    expect(wroteNow(wrote, group(797))?.left).toBe(797);
    // With the acknowledged alerts shown, the count of the row holds them too.
    expect(wroteNow(wrote, group(996, 199))?.left).toBe(797);
  });

  it('NEGATIVE CONTROL: keeps the count of the press before the list reads again, and under new alerts', () => {
    expect(wroteNow(wrote, group(1005))?.left).toBe(806);
    expect(wroteNow(wrote, group(850))?.left).toBe(806);
    expect(wroteNow(undefined, group(797))).toBeUndefined();
  });
});
