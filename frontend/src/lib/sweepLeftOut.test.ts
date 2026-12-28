import { describe, expect, it } from 'vitest';
import { sweepLeftOutSentences } from './sweepLeftOut';

describe('sweepLeftOutSentences (review 3, Q11)', () => {
  it('states the older alerts and the alerts past the limit that the sweep left out', () => {
    expect(sweepLeftOutSentences({ events_not_read: 40, pairs_over_cap: 3 })).toEqual([
      'This sweep left out 40 older alerts of these rules. A sweep reads the newest 20 alerts of each rule.',
      'The limit of one sweep left out 3 alerts, one for each rule and pair of machines. The next sweep can take them.',
    ]);
  });

  it('uses the singular for one', () => {
    expect(sweepLeftOutSentences({ events_not_read: 1, pairs_over_cap: 1 })).toEqual([
      'This sweep left out 1 older alert of these rules. A sweep reads the newest 20 alerts of each rule.',
      'The limit of one sweep left out 1 alert. The next sweep can take it.',
    ]);
  });

  it('states nothing for zero counts or an older server', () => {
    expect(sweepLeftOutSentences({ events_not_read: 0, pairs_over_cap: 0 })).toEqual([]);
    expect(sweepLeftOutSentences({})).toEqual([]);
  });
});
