// A repeated press by the field of the server (second visual dogfood, NY2-04).
import { describe, expect, it } from 'vitest';
import { isRepeat, pressWrote } from './repeatedWrite';

const REPEAT = {
  detail:
    'This investigation is escalated already. soc-ai created case case-1 and linked the alert. soc-ai did not open a second case.',
  count: null,
  repeated: true,
};

describe('isRepeat', () => {
  it('reads the field of the server', () => {
    expect(isRepeat(REPEAT)).toBe(true);
    expect(pressWrote('escalate', REPEAT)).toBe(false);
    // A comment has no count, so the field alone says that it wrote nothing.
    expect(pressWrote('comment', REPEAT)).toBe(false);
  });

  it('reads the words of an older server that sends no field', () => {
    expect(isRepeat({ detail: 'Already executed. soc-ai did not repeat it.' })).toBe(true);
  });

  it('NEGATIVE CONTROL: a press that wrote is no repeat', () => {
    const wrote = { detail: 'soc-ai created case case-1 and linked the alert.', count: 1, repeated: false };
    expect(isRepeat(wrote)).toBe(false);
    expect(pressWrote('escalate', wrote)).toBe(true);
    expect(isRepeat({ detail: wrote.detail })).toBe(false);
  });
});
