// The result line of a press with writes that Security Onion did not answer
// (recheck 2026-12-16, finding 21). ``unconfirmed`` counts items, and one alert
// group holds many writes: the line read "did not confirm 1 write" for 6.
import { describe, expect, it } from 'vitest';
import type { BulkPress } from './bulkApi';
import { bulkResultLine } from './bulkWords';

function press(extra: Partial<BulkPress> = {}): BulkPress {
  return {
    press_id: 21,
    state: 'failed',
    verb: 'acknowledge',
    by: 'admin',
    at: '2026-12-16T06:10:00Z',
    reason: '',
    note: '',
    done: 0,
    skipped: [],
    failed: [],
    held_back: 0,
    unconfirmed: 1,
    cause: 'grid',
    remaining: 0,
    count: 1,
    total: 1,
    alerts: 0,
    alerts_planned: 6,
    can_undo: false,
    undo_of: null,
    undone_at: null,
    undone_by: null,
    ...extra,
  };
}

describe('the result line of an unconfirmed press', () => {
  it('counts the items whose writes Security Onion did not confirm', () => {
    const line = bulkResultLine(press());
    expect(line).toContain('Security Onion did not confirm the writes of 1 item.');
    expect(line).not.toContain('1 write.');
  });

  it('names more items in the plural', () => {
    expect(bulkResultLine(press({ unconfirmed: 3, count: 3, total: 3 }))).toContain(
      'Security Onion did not confirm the writes of 3 items.',
    );
  });
});
