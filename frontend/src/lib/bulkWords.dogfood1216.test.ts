// The words of a press after the Needs you dogfood (2026-12-16).
//
// * A failed Acknowledge did not state its cause. The press ended with no
//   cause, and the toast read "Acknowledged 0 alerts. 1 item failed." with
//   no reason. The toast now states the hint of the first failed item when
//   the press has no cause of its own sentence.
// * A Dismiss that soc-ai refused read "soc-ai left 1 item." with no reason.
//   The toast states the hint when one reason covers each skip.
// * The Acknowledge of investigations took 200 of 463 and the label did not
//   state the cut. The label states "200 of 463" when the plan holds an
//   over_cap skip, and the line asks for a second press.
import { describe, expect, it } from 'vitest';
import type { BulkPlan, BulkPress } from './bulkApi';
import { bulkEffectLine, bulkLabel, bulkResultLine, heldFeedWords, onTruePositiveWords } from './bulkWords';

function press(extra: Partial<BulkPress> = {}): BulkPress {
  return {
    press_id: 1,
    state: 'failed',
    verb: 'acknowledge',
    by: 'admin',
    at: '2026-12-16T01:30:00Z',
    reason: '',
    note: '',
    done: 0,
    skipped: [],
    failed: [],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    remaining: 0,
    count: 1,
    total: 1,
    alerts: 0,
    alerts_planned: 0,
    can_undo: false,
    undo_of: null,
    undone_at: null,
    undone_by: null,
    ...extra,
  };
}

const CAMPAIGN_HINT =
  'soc-ai could not read the alerts of the campaign from the grid. No alert was acknowledged.';

describe('bulkResultLine: the reason of a failure', () => {
  it('states the cause of the press', () => {
    const banner = press({
      failed: [{ type: 'rule', id: 'ET A', reason: 'grid', hint: 'Security Onion did not answer.' }],
      held_back: 32,
      count: 33,
      cause: 'grid',
    });
    expect(bulkResultLine(banner)).toBe(
      'Acknowledged 0 alerts. 1 item failed. 32 items got no write. Security Onion did not answer.',
    );
  });

  it('states the hint of the first failed item when the press has no cause', () => {
    const one = press({ failed: [{ type: 'campaign', id: '4', reason: 'grid_read', hint: CAMPAIGN_HINT }] });
    expect(bulkResultLine(one)).toBe(`Acknowledged 0 alerts. 1 item failed. ${CAMPAIGN_HINT}`);
  });

  it('states the hint of the first failed item for a cause with no sentence of its own', () => {
    const odd = press({
      failed: [{ type: 'rule', id: 'ET A', reason: 'rule_busy', hint: 'Another decision works on the rule.' }],
      cause: 'rule_busy',
    });
    expect(bulkResultLine(odd)).toBe('Acknowledged 0 alerts. 1 item failed. Another decision works on the rule.');
  });

  it('NEGATIVE CONTROL: a full press states no hint', () => {
    expect(bulkResultLine(press({ state: 'done', done: 1, alerts: 3 }))).toBe('Acknowledged 3 alerts.');
  });
});

describe('bulkResultLine: the reason of a skip', () => {
  const TP = 'This rule holds a true positive verdict that stands.';

  it('states the hint when one reason covers each skip', () => {
    const left = press({
      state: 'done',
      verb: 'dismiss',
      skipped: [{ type: 'rule', id: 'ET T', reason: 'rule_has_true_positive', hint: TP }],
    });
    expect(bulkResultLine(left)).toBe(`Dismissed 0 items. soc-ai left 1 item. ${TP}`);
  });

  it('NEGATIVE CONTROL: two reasons of a skip state no hint', () => {
    const mixed = press({
      state: 'done',
      verb: 'dismiss',
      skipped: [
        { type: 'rule', id: 'ET T', reason: 'rule_has_true_positive', hint: TP },
        { type: 'rule', id: 'ET U', reason: 'nothing_open', hint: 'The rule has no open false positive in the window.' },
      ],
    });
    expect(bulkResultLine(mixed)).toBe('Dismissed 0 items. soc-ai left 2 items.');
  });
});

describe('bulkLabel: the cap of an Acknowledge press', () => {
  const ack: BulkPlan = {
    verb: 'acknowledge',
    applies: 200,
    alerts: 200,
    alerts_known: true,
    writes_so: true,
    can_undo: false,
    skips: [
      { reason: 'nothing_to_acknowledge', count: 110 },
      { reason: 'over_cap', count: 263 },
    ],
    options: {},
  };

  it('states the part of the cap and asks for a second press', () => {
    const byType = { investigation: 573 };
    expect(bulkLabel('acknowledge', ack, { byType, total: 573, count: 573 })).toBe(
      'Acknowledge 200 of 463 investigations · 200 alerts',
    );
    expect(bulkEffectLine('acknowledge', ack, byType)).toBe(
      'This writes the acknowledge to Security Onion. No undo exists. Press again for the rest.',
    );
  });

  it('NEGATIVE CONTROL: a plan under the cap states one count', () => {
    const under = { ...ack, skips: [{ reason: 'nothing_to_acknowledge', count: 110 }] };
    const byType = { investigation: 310 };
    expect(bulkLabel('acknowledge', under, { byType, total: 310, count: 310 })).toBe(
      'Acknowledge 200 investigations · 200 alerts',
    );
    expect(bulkEffectLine('acknowledge', under, byType)).toBe(
      'This writes the acknowledge to Security Onion. No undo exists.',
    );
  });
});

describe('bulkEffectLine: the false positives on the machines of a true positive', () => {
  const ack: BulkPlan = {
    verb: 'acknowledge',
    applies: 33,
    alerts: 384,
    alerts_known: true,
    writes_so: true,
    can_undo: false,
    skips: [],
    options: {},
  };

  it('states that the button leaves them out', () => {
    const line = bulkEffectLine('acknowledge', { ...ack, on_true_positive: 3 }, { rule: 33 });
    expect(line.endsWith(onTruePositiveWords(3))).toBe(true);
    expect(onTruePositiveWords(3)).toBe(
      '3 false positives with checked evidence are on the machines of a true positive. This button leaves them out.',
    );
    expect(onTruePositiveWords(1)).toBe(
      '1 false positive with checked evidence is on the machines of a true positive. This button leaves it out.',
    );
  });

  it('NEGATIVE CONTROL: no false positive on those machines states nothing', () => {
    expect(bulkEffectLine('acknowledge', { ...ack, on_true_positive: 0 }, { rule: 33 })).not.toMatch(/true positive/);
  });
});

describe('a feed hit in a press of rules', () => {
  const FEED = 'A blocklist or a MISP event lists an indicator of each open false positive that the press can take.';
  const ack: BulkPlan = {
    verb: 'acknowledge',
    applies: 1,
    alerts: 1,
    alerts_known: true,
    writes_so: true,
    can_undo: false,
    skips: [],
    options: {},
  };
  const NOTE = 'soc-ai leaves 2 alerts open, because a blocklist or a MISP event lists an indicator of each one.';

  it('states the alerts that the button leaves open', () => {
    const line = bulkEffectLine('acknowledge', { ...ack, held_feed: 2 }, { rule: 3 });
    expect(line.endsWith(heldFeedWords(2))).toBe(true);
    // The words of the chat card (held_feed_words of catalog_bulk.py).
    expect(heldFeedWords(1)).toBe(
      'A blocklist or a MISP event lists an indicator of 1 alert. This button leaves it open. Acknowledge it on the Alerts page.',
    );
    // NEGATIVE CONTROL: no feed hit, no sentence.
    expect(bulkEffectLine('acknowledge', { ...ack, held_feed: 0 }, { rule: 3 })).not.toMatch(/blocklist/);
  });

  it('does not state that Security Onion holds no open alert when a feed hit holds one', () => {
    const none: BulkPlan = { ...ack, alerts: 0 };
    const line = bulkEffectLine('acknowledge', { ...none, held_feed: 1 }, { rule: 1 });
    expect(line).toBe(
      `The press writes no alert. It takes each false positive that Security Onion holds as acknowledged out of Needs you. ${heldFeedWords(1)} No undo exists.`,
    );
    // NEGATIVE CONTROL: with no held alert, the line states that none is open.
    expect(bulkEffectLine('acknowledge', none, { rule: 1 })).toMatch(/^Security Onion holds no open alert/);
  });

  it('states the alerts that the press left open, one time', () => {
    const done = press({ verb: 'acknowledge', state: 'done', done: 1, count: 1, alerts: 1, held_feed: 2, held_feed_note: NOTE });
    expect(bulkResultLine(done)).toContain(NOTE);
    const skipped = press({
      ...done,
      done: 0,
      alerts: 0,
      skipped: [{ type: 'rule', id: 'ET T', reason: 'rule_feed_hold', hint: FEED }],
    });
    expect(bulkResultLine(skipped)).toContain(FEED);
    expect(bulkResultLine(skipped)).not.toContain(NOTE);
  });
});
