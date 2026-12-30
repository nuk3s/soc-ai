// Review 1 of the lane: a bulk acknowledge with an incomplete read ends as
// `partial` with no failed group. No row then gets the green mark (X-05).
import { expect, it } from 'vitest';

import { bulkAckWhole } from '../screens/Alerts';
import type { BulkPress } from './bulkApi';
import { bulkTone } from './bulkWords';

const press = (over: Partial<BulkPress>): BulkPress => ({
  press_id: 1,
  state: 'done',
  verb: 'acknowledge',
  by: 'me',
  at: '2026-12-27T00:00:00Z',
  reason: '',
  note: '',
  done: 2,
  skipped: [],
  failed: [],
  held_back: 0,
  unconfirmed: 0,
  cause: null,
  remaining: 0,
  count: 2,
  total: 2,
  alerts: 4,
  alerts_failed: 0,
  alerts_unconfirmed: 0,
  alerts_no_write: 0,
  alerts_planned: 4,
  can_undo: false,
  undo_of: null,
  undone_at: null,
  undone_by: null,
  ...over,
});

it('gives no green mark and an amber message after an incomplete read', () => {
  const p = press({ state: 'partial', read_incomplete: true });
  expect(bulkAckWhole(p, 2)).toBe(false);
  expect(bulkTone(p)).toBe('warn');
});

it('NEGATIVE CONTROL: a whole press keeps the green mark', () => {
  expect(bulkAckWhole(press({}), 2)).toBe(true);
  expect(bulkTone(press({}))).toBe('success');
});
