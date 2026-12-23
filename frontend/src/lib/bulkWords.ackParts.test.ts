// The result line of an Acknowledge press states alerts in four parts that add
// up to the alerts of its plan (round 2 of the bulk-chat release, lane 2).
//
// Dogfood 2026-12-16, F13: "the numbers do not add up". The toast counted
// alerts for the acknowledge and items for the trouble: "Acknowledged 0
// alerts. 1 item failed. 32 items got no write." The range, 2026-12-18: a
// press of 6 alerts acknowledged 2 in Security Onion and stated 0.
//
// The server now states ``alerts``, ``alerts_failed``, ``alerts_unconfirmed``
// and ``alerts_no_write``. The toast, the fold of Needs you and the card of
// the chat read this one line.
import { describe, expect, it } from 'vitest';
import type { BulkPress } from './bulkApi';
import { bulkResultLine } from './bulkWords';

function press(extra: Partial<BulkPress> = {}): BulkPress {
  return {
    press_id: 7,
    state: 'failed',
    verb: 'acknowledge',
    by: 'admin',
    at: '2026-12-18T10:00:00Z',
    reason: '',
    note: '',
    done: 0,
    skipped: [],
    failed: [{ type: 'alert_group', id: 'suricata|ET A', reason: 'grid', hint: 'soc-ai acknowledged 2 alerts of the group.' }],
    held_back: 0,
    unconfirmed: 0,
    cause: 'grid',
    remaining: 0,
    count: 1,
    total: 1,
    alerts: 2,
    alerts_failed: 1,
    alerts_unconfirmed: 0,
    alerts_no_write: 3,
    alerts_planned: 6,
    can_undo: false,
    undo_of: null,
    undone_at: null,
    undone_by: null,
    ...extra,
  };
}

/** The acknowledged and planned alerts of a line, and each other alert count. */
function numbers(line: string): { acked: number; planned: number; rest: number[] } {
  const head = /^Acknowledged (\d[\d,]*) of (\d[\d,]*) alerts?\./.exec(line);
  if (!head) throw new Error(`no head in ${line}`);
  const tail = line.slice(head[0].length);
  const rest = [...tail.matchAll(/(\d[\d,]*) alerts?\b/g)].map((m) => Number(m[1].replace(/,/g, '')));
  const n = (text: string) => Number(text.replace(/,/g, ''));
  return { acked: n(head[1]), planned: n(head[2]), rest };
}

describe('bulkResultLine: the words of a grid failure', () => {
  it('states "did not accept" for an HTTP answer and "did not answer" for none', () => {
    expect(bulkResultLine(press({ cause_answered: true }))).toContain('Security Onion did not accept the write.');
    expect(bulkResultLine(press({ cause_answered: true }))).not.toContain('did not answer');
    expect(bulkResultLine(press({ cause_answered: false }))).toContain('Security Onion did not answer.');
  });
});

describe('bulkResultLine: the alerts of an Acknowledge add up', () => {
  it('states the press of the range in alerts that add up to the plan', () => {
    const line = bulkResultLine(press());
    expect(line).toBe(
      'Acknowledged 2 of 6 alerts. 1 alert failed. 3 alerts got no write. Security Onion did not answer.',
    );
    const { acked, planned, rest } = numbers(line);
    expect(acked + rest.reduce((a, b) => a + b, 0)).toBe(planned);
  });

  it('states the alerts that Security Onion did not confirm', () => {
    const line = bulkResultLine(press({ alerts_failed: 0, alerts_unconfirmed: 1, unconfirmed: 1 }));
    expect(line).toBe(
      'Acknowledged 2 of 6 alerts. Security Onion did not confirm the acknowledge of 1 alert. ' +
        '3 alerts got no write. Security Onion did not answer.',
    );
    expect(line).not.toMatch(/item/);
  });

  it('counts the rules of the banner press in alerts, with no count of items', () => {
    // The first rule failed on the grid, and 32 rules got no write.
    const banner = press({
      failed: [{ type: 'rule', id: 'ET A', reason: 'grid', hint: 'Security Onion did not answer.' }],
      held_back: 32,
      count: 33,
      alerts: 0,
      alerts_failed: 0,
      alerts_no_write: 384,
      alerts_planned: 384,
    });
    expect(bulkResultLine(banner)).toBe('Acknowledged 0 of 384 alerts. 384 alerts got no write. Security Onion did not answer.');
  });

  it('states a full press with no count of the plan', () => {
    const full = press({
      state: 'done',
      failed: [],
      cause: null,
      done: 2,
      alerts: 6,
      alerts_failed: 0,
      alerts_no_write: 0,
    });
    expect(bulkResultLine(full)).toBe('Acknowledged 6 alerts.');
  });

  it('keeps the sentence of a skip, which counts items', () => {
    const skipped = press({
      state: 'partial',
      failed: [],
      cause: null,
      done: 1,
      alerts: 4,
      alerts_failed: 0,
      alerts_no_write: 2,
      skipped: [
        {
          type: 'alert_group',
          id: 'suricata|ET B',
          reason: 'no_open_alerts',
          hint: 'Security Onion holds no open alert of the group in the window.',
        },
      ],
    });
    expect(bulkResultLine(skipped)).toBe(
      'Acknowledged 4 of 6 alerts. 2 alerts got no write. soc-ai left 1 item. ' +
        'Security Onion holds no open alert of the group in the window.',
    );
  });

  it('states the progress of a running press as before', () => {
    expect(bulkResultLine(press({ state: 'running', cause: null, failed: [] }))).toBe('Acknowledged 2 of 6 alerts.');
  });

  // The hint of the server repeated the count: "1 alert failed. 1 alert
  // failed." The hint now holds the cause only (tests/test_ack_rule_counts.py).
  it('states the failed count one time, and then the cause', () => {
    const refused = (hint: string | null) =>
      press({
        failed: [{ type: 'rule', id: 'ET A', reason: null, hint }],
        cause: null,
        alerts: 0,
        alerts_failed: 1,
        alerts_no_write: 0,
        alerts_planned: 1,
      });
    expect(bulkResultLine(refused('Security Onion did not accept the write.'))).toBe(
      'Acknowledged 0 of 1 alert. 1 alert failed. Security Onion did not accept the write.',
    );
    expect(bulkResultLine(refused(null))).toBe('Acknowledged 0 of 1 alert. 1 alert failed.');
  });

  // The toast took the hint of the first failed record and stated it for the
  // whole press, also when the cause of another failure is not known.
  describe('states a hint only for a cause that each failed record shares', () => {
    const REFUSED = 'Security Onion did not accept the write.';
    const REFUSED_MANY = 'Security Onion did not accept the writes.';
    const rules = (hints: (string | null)[], failed = hints.length) =>
      press({
        failed: hints.map((hint, i) => ({ type: 'rule', id: `ET ${i}`, reason: null, hint })),
        cause: null,
        count: hints.length,
        alerts: 0,
        alerts_failed: failed,
        alerts_no_write: 0,
        alerts_planned: failed,
      });

    it('states no cause when one failed rule has no known cause', () => {
      const bare = 'Acknowledged 0 of 2 alerts. 2 alerts failed.';
      expect(bulkResultLine(rules([REFUSED, null]))).toBe(bare);
      expect(bulkResultLine(rules([null, REFUSED]))).toBe(bare);
      expect(bulkResultLine(rules([REFUSED, 'The audit trail did not take the record.']))).toBe(bare);
    });

    it('states the writes when Security Onion refused more than one', () => {
      expect(bulkResultLine(rules([REFUSED, REFUSED]))).toBe(
        `Acknowledged 0 of 2 alerts. 2 alerts failed. ${REFUSED_MANY}`,
      );
      // One rule with one refused alert, and one rule with two.
      expect(bulkResultLine(rules([REFUSED, REFUSED_MANY], 3))).toBe(
        `Acknowledged 0 of 3 alerts. 3 alerts failed. ${REFUSED_MANY}`,
      );
    });

    it('POSITIVE CONTROL: states a different hint that each failed record shares', () => {
      const hint = 'The rule changed after the page loaded.';
      expect(bulkResultLine(rules([hint, hint]))).toBe(`Acknowledged 0 of 2 alerts. 2 alerts failed. ${hint}`);
    });
  });

  it('NEGATIVE CONTROL: a press of an older server with no parts keeps the lines of items', () => {
    const old = press({
      alerts_failed: undefined,
      alerts_unconfirmed: undefined,
      alerts_no_write: undefined,
      alerts: 0,
      held_back: 32,
      count: 33,
    });
    expect(bulkResultLine(old)).toBe(
      'Acknowledged 0 alerts. 1 item failed. 32 items got no write. Security Onion did not answer.',
    );
  });

  // Fable review of round 2, lane 2: the server stated each planned alert that
  // no item counts as "got no write", also for writes that went out.
  it('keeps the line of items for a press that the release before stored', () => {
    // The server states null parts for it. Its 4 writes with no answer read
    // "4 alerts got no write" and lost "did not confirm".
    const stored = press({
      state: 'partial',
      failed: [],
      unconfirmed: 1,
      alerts: 2,
      alerts_failed: null,
      alerts_unconfirmed: null,
      alerts_no_write: null,
    });
    expect(bulkResultLine(stored)).toBe(
      'Acknowledged 2 alerts. Security Onion did not confirm the writes of 1 item. Security Onion did not answer.',
    );
  });

  it('states the alerts of a rule whose decision still writes as not confirmed', () => {
    const writing = press({
      state: 'partial',
      failed: [],
      cause: null,
      unconfirmed: 1,
      alerts: 0,
      alerts_failed: 0,
      alerts_unconfirmed: 40,
      alerts_no_write: 0,
      alerts_planned: 40,
    });
    const line = bulkResultLine(writing);
    expect(line).toBe('Acknowledged 0 of 40 alerts. Security Onion did not confirm the acknowledge of 40 alerts.');
    expect(line).not.toMatch(/no write/);
  });
});
