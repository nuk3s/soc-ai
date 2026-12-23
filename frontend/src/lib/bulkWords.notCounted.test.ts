import { describe, expect, it } from 'vitest';
import type { BulkPress } from './bulkApi';
import { bulkResultLine, bulkTone } from './bulkWords';

// An Acknowledge of rules writes the alerts that its button counted. An alert
// that opened after the count stays open, and the result states it.

const NOTE =
  '4 more alerts stay open, because the button did not count them. To acknowledge them, select them on the Alerts page and press Acknowledge.';

const press: BulkPress = {
  press_id: 1,
  state: 'done',
  verb: 'acknowledge',
  by: 'analyst',
  at: '2026-12-22T00:00:00Z',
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
};

describe('the alerts that the button did not count', () => {
  it('states them after the acknowledged alerts, in the tone of a warning', () => {
    const left = { ...press, not_counted: 4, not_counted_note: NOTE };
    expect(bulkResultLine(left)).toBe(`Acknowledged 4 alerts. ${NOTE}`);
    expect(bulkTone(left)).toBe('warn');
  });

  it('CONTROL: a press that left none is a success', () => {
    expect(bulkResultLine({ ...press, not_counted: 0, not_counted_note: '' })).toBe('Acknowledged 4 alerts.');
    expect(bulkTone(press)).toBe('success');
  });
});
