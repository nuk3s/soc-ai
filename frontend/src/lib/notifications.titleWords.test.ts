// Walk 3 2026-12-06, decide-x12: a hunt row said "Hunt finished:
// suspicious." beside the chip "Suspicious". With the chip, the title drops
// the words of the outcome.
import { describe, expect, it } from 'vitest';
import { notificationTitleWords } from './notifications';

describe('notificationTitleWords', () => {
  it('drops the outcome words of a hunt title that shows its outcome chip', () => {
    expect(notificationTitleWords('Hunt finished: suspicious. Lead 23 hunt: 10.99.0.50', 'suspicious')).toBe(
      'Hunt finished. Lead 23 hunt: 10.99.0.50',
    );
  });

  it('NEGATIVE CONTROL: a title with no chip keeps its outcome words', () => {
    expect(notificationTitleWords('Hunt finished: suspicious. Lead 23 hunt', null)).toBe(
      'Hunt finished: suspicious. Lead 23 hunt',
    );
  });

  it('NEGATIVE CONTROL: a title with a count holds more than the chip and stays whole', () => {
    expect(notificationTitleWords('Hunt finished, 2 threat findings: sweep', 'threat_found')).toBe(
      'Hunt finished, 2 threat findings: sweep',
    );
  });
});
