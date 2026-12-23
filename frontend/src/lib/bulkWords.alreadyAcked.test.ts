// Final review F8, walker D6. (a) An analyst acknowledged the 4 alerts of a
// group in Security Onion behind the console, then pressed the bulk
// Acknowledge. A green toast said "Acknowledged 0 of 4 alerts. 4 alerts got no
// write. soc-ai left 1 item. Security Onion holds no open alert of the group in
// the window." and read like a failure. The row press says that no alert waits
// and that soc-ai wrote nothing, in the info tone. (b) A chat card of 5 groups
// acknowledged one and left 4 with no open alert, and the line said "of the
// group" after "4 groups".
import { describe, expect, it } from 'vitest';
import type { BulkPress } from './bulkApi';
import { bulkResultLine, bulkTone } from './bulkWords';

const NO_OPEN = 'Security Onion holds no open alert of the group in the window.';

function press(extra: Partial<BulkPress> = {}): BulkPress {
  return {
    press_id: 9,
    state: 'done',
    verb: 'acknowledge',
    by: 'admin',
    at: '2026-12-22T08:00:00Z',
    reason: '',
    note: '',
    done: 0,
    skipped: [{ type: 'alert_group', id: 'suricata|ET MALWARE Quasar', reason: 'no_open_alerts', hint: NO_OPEN }],
    failed: [],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    remaining: 0,
    count: 1,
    total: 1,
    alerts: 0,
    alerts_failed: 0,
    alerts_unconfirmed: 0,
    alerts_no_write: 4,
    alerts_planned: 4,
    can_undo: false,
    undo_of: null,
    undone_at: null,
    undone_by: null,
    ...extra,
  };
}

describe('an Acknowledge of groups that hold no open alert', () => {
  it('says that no alert waits and that soc-ai wrote nothing, in the info tone', () => {
    const p = press();
    expect(bulkResultLine(p)).toBe(
      'No alert of the group waits for an acknowledge. soc-ai wrote nothing. ' + NO_OPEN,
    );
    expect(bulkTone(p)).toBe('info');
  });

  it('counts the groups when the press held more than one', () => {
    const skipped = ['A', 'B', 'C'].map((n) => ({
      type: 'alert_group' as const,
      id: `suricata|ET ${n}`,
      reason: 'no_open_alerts',
      hint: NO_OPEN,
    }));
    const p = press({ skipped, count: 3, total: 3, alerts_planned: 0, alerts_no_write: 0 });
    expect(bulkResultLine(p, 'alert_group')).toBe(
      'No alert of the 3 groups waits for an acknowledge. soc-ai wrote nothing. ' +
        'Security Onion holds no open alert of those groups in the window.',
    );
  });
});

describe('a press that wrote and left groups with no open alert', () => {
  it('names "those groups" after a count of more than one', () => {
    const skipped = ['A', 'B', 'C', 'D'].map((n) => ({
      type: 'alert_group' as const,
      id: `suricata|ET ${n}`,
      reason: 'no_open_alerts',
      hint: NO_OPEN,
    }));
    const p = press({ skipped, done: 1, count: 5, total: 5, alerts: 75, alerts_planned: 75, alerts_no_write: 0 });
    expect(bulkResultLine(p, 'alert_group')).toBe(
      'Acknowledged 75 alerts. soc-ai left 4 groups. Security Onion holds no open alert of those groups in the window.',
    );
    expect(bulkTone(p)).toBe('success');
  });

  it('NEGATIVE CONTROL: keeps the hint of the server for one group', () => {
    const p = press({ done: 1, count: 2, total: 2, alerts: 6, alerts_planned: 6, alerts_no_write: 0 });
    expect(bulkResultLine(p, 'alert_group')).toBe(`Acknowledged 6 alerts. soc-ai left 1 group. ${NO_OPEN}`);
  });
});

// The bar gave one item type name to nothing, so the line read "Acknowledged 1
// of 6 alerts. 5 alerts got no write. soc-ai left 2 items. Security Onion holds
// no open alert of those groups in the window."
describe('a press of one open group and two handled groups', () => {
  const skipped = ['A', 'B'].map((n) => ({
    type: 'alert_group' as const,
    id: `suricata|ET ${n}`,
    reason: 'no_open_alerts',
    hint: NO_OPEN,
  }));

  it('names the groups with one word and counts no alert as a missed write', () => {
    const p = press({ skipped, done: 1, count: 3, total: 3, alerts: 1, alerts_planned: 6, alerts_no_write: 5 });
    expect(bulkResultLine(p)).toBe(
      'Acknowledged 1 alert. soc-ai left 2 groups. Security Onion holds no open alert of those groups in the window.',
    );
  });

  it('NEGATIVE CONTROL: a press that stopped keeps the alerts with no write', () => {
    const p = press({
      skipped, state: 'partial', cause: 'stopped', done: 1, count: 4, total: 4, alerts: 1, alerts_planned: 6, alerts_no_write: 5,
    });
    expect(bulkResultLine(p)).toContain('Acknowledged 1 of 6 alerts. 5 alerts got no write.');
  });
});
