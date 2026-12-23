// The line "1 investigation is older than 30 days. Show them." named one item as
// "them".
import { describe, expect, it } from 'vitest';
import type { NeedsYouOlder } from './api';
import { olderShowWords } from './needsYouItems';

const older = (investigations: number, false_positives: number) =>
  ({ days: 30, investigations, false_positives }) as NeedsYouOlder;

describe('the control of the line of the old items', () => {
  it('says "it" for one item, also under a type filter', () => {
    expect(olderShowWords(older(1, 0))).toBe('Show it.');
    expect(olderShowWords(older(1, 7), 'investigation')).toBe('Show it.');
  });

  it('NEGATIVE CONTROL: says "them" for more than one item', () => {
    expect(olderShowWords(older(1, 1))).toBe('Show them.');
    expect(olderShowWords(older(21, 1207))).toBe('Show them.');
  });
});
