import { describe, expect, it } from 'vitest';
import { sweepLeftOutSentences } from './sweepLeftOut';

describe('sweepLeftOutSentences (review 3, Q11)', () => {
  it('states the alerts that the plan did not read and the pairs that the cap left out', () => {
    expect(sweepLeftOutSentences({ events_not_read: 40, pairs_over_cap: 3 })).toEqual([
      'The plan did not read 40 alerts of these rules. It reads the newest 20 alerts of each rule.',
      'The cap of one sweep left out 3 alert pairs. The next sweep can take them.',
    ]);
  });

  it('uses the singular for one', () => {
    expect(sweepLeftOutSentences({ events_not_read: 1, pairs_over_cap: 1 })).toEqual([
      'The plan did not read 1 alert of these rules. It reads the newest 20 alerts of each rule.',
      'The cap of one sweep left out 1 alert pair. The next sweep can take it.',
    ]);
  });

  it('states nothing for zero counts or an older server', () => {
    expect(sweepLeftOutSentences({ events_not_read: 0, pairs_over_cap: 0 })).toEqual([]);
    expect(sweepLeftOutSentences({})).toEqual([]);
  });
});
