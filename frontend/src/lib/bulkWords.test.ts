// The words of a press after the integrated review (2026-12-15).
//
// * The result line had no sentence for a restart, the cap of the writes and
//   an error. A press that a restart cut short read as a full success.
// * The effect line was one sentence for each verb. The Notifications page
//   stated that a Dismiss declines a request of soc-ai, and the Hunts bar
//   stated that an Archive takes hunts out of Needs you.
import { describe, expect, it } from 'vitest';
import type { BulkPlan, BulkPress } from './bulkApi';
import { bulkEffectLine, bulkResultLine, bulkTone } from './bulkWords';

function press(extra: Partial<BulkPress> = {}): BulkPress {
  return {
    press_id: 7,
    state: 'done',
    verb: 'acknowledge',
    by: 'casey',
    at: '2026-12-15T10:00:00Z',
    reason: '',
    note: '',
    done: 106,
    skipped: [],
    failed: [],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    remaining: 0,
    count: 106,
    total: 106,
    alerts: 640,
    alerts_planned: 640,
    can_undo: false,
    undo_of: null,
    undone_at: null,
    undone_by: null,
    ...extra,
  };
}

function plan(verb: BulkPlan['verb'], applies: number): BulkPlan {
  return { verb, applies, alerts: null, alerts_known: true, writes_so: false, can_undo: true, skips: [], options: {} };
}

describe('bulkResultLine: the cause of a press that ended early', () => {
  it('states a restart and the items that got no write', () => {
    // The answer of GET /bulk/presses/{id} for a press that a restart cut.
    const cut = press({ state: 'stopped', cause: 'restart', done: 100, alerts: 600 });
    expect(bulkResultLine(cut)).toBe(
      'Acknowledged 600 alerts. 6 items got no write. soc-ai restarted before the end of the press.',
    );
    expect(bulkTone(cut)).toBe('warn');
  });

  it('states the cap of the writes and an error', () => {
    const cap = press({ state: 'partial', cause: 'inner_call_cap', done: 60, held_back: 46 });
    expect(bulkResultLine(cap)).toBe(
      'Acknowledged 640 alerts. 46 items got no write. The press reached its cap of writes. Press again for the rest.',
    );
    const error = press({ state: 'partial', cause: 'error', done: 60, held_back: 46 });
    expect(bulkResultLine(error)).toMatch(/ An error stopped the press\.$/);
  });

  it('names a refusal status and an unknown cause', () => {
    expect(bulkResultLine(press({ state: 'partial', cause: 'http_503', done: 60, held_back: 46 }))).toMatch(
      / The server refused a write with the status 503\.$/,
    );
    expect(bulkResultLine(press({ state: 'stopped', cause: 'new_cause', done: 106 }))).toMatch(
      / The press stopped before its end\.$/,
    );
  });

  it('states no cause and no missing item for a full press', () => {
    // POSITIVE CONTROL of the sentences above.
    const full = press();
    expect(bulkResultLine(full)).toBe('Acknowledged 640 alerts.');
    expect(bulkTone(full)).toBe('success');
    expect(bulkTone(press({ state: 'failed', done: 0 }))).toBe('danger');
  });
});

describe('bulkEffectLine: the effect of each type', () => {
  it('states that a notification Dismiss hides the notifications for the operator', () => {
    expect(bulkEffectLine('dismiss', plan('dismiss', 3), { notification: 3 })).toBe(
      'Hides 3 notifications for you. Writes nothing to Security Onion.',
    );
  });

  it('leaves Needs you out of the archive and the restore of hunts', () => {
    expect(bulkEffectLine('archive', plan('archive', 3), { hunt: 3 })).toBe(
      'Takes 3 items out of the lists. Writes nothing to Security Onion.',
    );
    expect(bulkEffectLine('restore', plan('restore', 3), { hunt: 3 })).toBe(
      'Puts 3 items back in the lists. Writes nothing to Security Onion.',
    );
  });

  it('keeps Needs you for the types of Needs you', () => {
    // NEGATIVE CONTROL: an item of Needs you keeps the sentence of Needs you.
    expect(bulkEffectLine('dismiss', plan('dismiss', 3), { lead: 3 })).toBe(
      'Sets 3 leads to dismissed with the reason. Writes nothing to Security Onion.',
    );
    expect(bulkEffectLine('archive', plan('archive', 3), { investigation: 3 })).toBe(
      'Takes 3 items out of the lists. Those that wait leave Needs you too. Writes nothing to Security Onion.',
    );
  });

  // A record that did not wait before its archive does not go to Needs you with
  // a Restore. `_verb_effect` of catalog_bulk.py states the same words.
  it.each([
    [3, { investigation: 3 }, 'Puts 3 items back in the lists. Those that wait come back to Needs you too.'],
    [1, { campaign: 1 }, 'Puts 1 item back in the lists. If it waits, it comes back to Needs you too.'],
  ])('says which restored records come back to Needs you: %i', (n, types, words) => {
    expect(bulkEffectLine('restore', plan('restore', n), types)).toBe(`${words} Writes nothing to Security Onion.`);
  });
});

// Dogfood 2026-12-15: the Dismiss line was one sentence for every type, "Declines
// what soc-ai asks for on 5 items." A Dismiss closes a campaign with the reason,
// and it takes a rule and its later false positives out of Needs you for 30 days.
describe('bulkEffectLine: the effect of a Dismiss for each type', () => {
  it('states each type of a mixed Dismiss from the counts of the plan', () => {
    const mixed: BulkPlan = {
      ...plan('dismiss', 6),
      by_type: { campaign: 2, rule: 3, investigation: 1 },
      options: { leave_open_days: 30 },
    };
    expect(bulkEffectLine('dismiss', mixed, { campaign: 2, rule: 3, investigation: 1, hunt: 4 })).toBe(
      'Takes 1 investigation out of Needs you and declines its waiting actions. ' +
        'Takes 3 rules and their later false positives out of Needs you for 30 days. ' +
        'Closes 2 campaigns with the reason. Writes nothing to Security Onion.',
    );
  });

  it('counts the open false positives of each age that leave with a rule (WALK-06)', () => {
    const rule: BulkPlan = {
      ...plan('dismiss', 1),
      by_type: { rule: 1 },
      options: { leave_open_days: 30, open_false_positives: 247 },
    };
    expect(bulkEffectLine('dismiss', rule, { rule: 1 })).toBe(
      'Takes 1 rule out of Needs you for 30 days with its 247 open false positives of any age. ' +
        'Its later false positives leave Needs you too. Writes nothing to Security Onion.',
    );
    // A rule can wait for its held alerts, with or without an open false positive.
    const held = { ...rule, options: { leave_open_days: 30, open_false_positives: 0, held_alerts: 1 } };
    expect(bulkEffectLine('dismiss', held, { rule: 1 })).toBe(
      'Takes 1 rule out of Needs you for 30 days with its 1 held alert of any age. ' +
        'Its later false positives and held alerts leave Needs you too. Writes nothing to Security Onion.',
    );
    const both = { ...rule, options: { leave_open_days: 30, open_false_positives: 3, held_alerts: 2 } };
    expect(bulkEffectLine('dismiss', both, { rule: 1 })).toContain(
      'with its 3 open false positives and 2 held alerts of any age.',
    );
    const two: BulkPlan = { ...rule, applies: 2, by_type: { rule: 2 }, options: { open_false_positives: 1 } };
    expect(bulkEffectLine('dismiss', two, { rule: 2 })).toBe(
      'Takes 2 rules out of Needs you for the term of the decision with their 1 open false positive of any age. ' +
        'Their later false positives leave Needs you too. Writes nothing to Security Onion.',
    );
  });

  it('counts the records of the plan, not the records of the selection', () => {
    // Two campaigns selected, one is closed already: the plan changes one.
    const one: BulkPlan = { ...plan('dismiss', 1), by_type: { campaign: 1 } };
    expect(bulkEffectLine('dismiss', one, { campaign: 2 })).toBe(
      'Closes 1 campaign with the reason. Writes nothing to Security Onion.',
    );
  });

  it('states the term of the decision when the plan names no term', () => {
    expect(bulkEffectLine('dismiss', plan('dismiss', 1), { rule: 1 })).toBe(
      'Takes 1 rule and its later false positives out of Needs you for the term of the decision. ' +
        'Writes nothing to Security Onion.',
    );
  });

  it('states no count by type for a mix with no counts of the plan', () => {
    // NEGATIVE CONTROL: an older server sends no counts by type.
    expect(bulkEffectLine('dismiss', plan('dismiss', 2), { campaign: 1, lead: 1 })).toBe(
      'Declines what soc-ai asks for on 2 items. Writes nothing to Security Onion.',
    );
  });
});

describe('bulkResultLine: the items that an undo left (dogfood round 2, U-9)', () => {
  const skip = (id: string, reason: string, hint: string | null = null) => ({ type: 'lead' as const, id, reason, hint });

  it('states that the items changed after the press, and the counts', () => {
    const undo = press({
      verb: 'dismiss',
      undo_of: 41,
      done: 2,
      count: 5,
      total: 5,
      alerts: 0,
      alerts_planned: null,
      skipped: [
        skip('1', 'changed'),
        skip('2', 'changed'),
        skip('5', 'not_closed', 'The campaign does not hold the close of this press now.'),
      ],
    });
    expect(bulkResultLine(undo)).toBe(
      'Restored 2 items. 2 items changed after the press. soc-ai left them. ' +
        'soc-ai left 1 item. The campaign does not hold the close of this press now.',
    );
  });

  it('control: a press states the items that changed after the page loaded', () => {
    const first = press({ verb: 'dismiss', done: 1, count: 2, alerts: 0, alerts_planned: null, skipped: [skip('1', 'changed')] });
    expect(bulkResultLine(first)).toBe('Dismissed 1 item. 1 item changed after the page loaded. soc-ai left it.');
  });
});

describe('the result line of a chat card of one type', () => {
  const base = {
    press_id: 1, state: 'done', verb: 'dismiss', by: 'a', at: '2026-12-21T00:00:00Z', reason: '', note: '',
    done: 2, skipped: [], failed: [], held_back: 0, unconfirmed: 0, cause: null, remaining: 0, count: 2,
    total: 2, alerts: 0, alerts_planned: null, can_undo: true, undo_of: null, undone_at: null, undone_by: null,
  } as unknown as BulkPress;

  it('names the type: "Dismissed 2 leads." and "Restored 2 leads."', () => {
    // Before, the card of leads read "Dismissed 2 items." (range test of 2026-12-21, CHAT2-10).
    expect(bulkResultLine(base, 'lead')).toBe('Dismissed 2 leads.');
    expect(bulkResultLine({ ...base, undo_of: 1 }, 'lead')).toBe('Restored 2 leads.');
    expect(bulkResultLine({ ...base, done: 1 }, 'lead')).toBe('Dismissed 1 lead.');
  });

  it('keeps items for a mix and for a type that it does not know', () => {
    expect(bulkResultLine(base)).toBe('Dismissed 2 items.');
    expect(bulkResultLine(base, null)).toBe('Dismissed 2 items.');
    expect(bulkResultLine(base, 'press')).toBe('Dismissed 2 items.');
  });
});

// Panel 1.6.2, M1: the line of a Dismiss names the true positives.
// tests/test_bulk_dismiss_line.py holds the same five lines for the chat card.
describe('bulkEffectLine: the true positives of a Dismiss', () => {
  it.each([
    [19, 13, 'Takes 19 investigations out of Needs you, 13 of them true positives, and declines their waiting actions.'],
    [19, 1, 'Takes 19 investigations out of Needs you, 1 of them a true positive, and declines their waiting actions.'],
    [3, 3, 'Takes 3 investigations, all true positives, out of Needs you and declines their waiting actions.'],
    [1, 1, 'Takes 1 investigation, a true positive, out of Needs you and declines its waiting actions.'],
    // NEGATIVE CONTROL: with no true positive the line names none.
    [2, 0, 'Takes 2 investigations out of Needs you and declines their waiting actions.'],
  ])('%i investigations, %i true positives', (n, tps, sentence) => {
    const dismiss = {
      ...plan('dismiss', n),
      by_type: { investigation: n },
      options: tps > 0 ? { true_positives: tps } : {},
    };
    expect(bulkEffectLine('dismiss', dismiss, { investigation: n })).toBe(
      `${sentence} Writes nothing to Security Onion.`,
    );
  });
});

// Panel 1.6.2, O12: a success closes by itself, so a press that left a record
// is a warning, which stays.
describe('bulkTone: a press that left records', () => {
  const skip = (reason: string) => ({ type: 'rule' as const, id: 'r1', reason });

  it('is a warning for a skipped record and for a held feed hit', () => {
    expect(bulkTone(press({ skipped: [skip('changed')] }))).toBe('warn');
    expect(bulkTone(press({ held_feed: 2, held_feed_note: 'A blocklist lists 2 alerts.' }))).toBe('warn');
  });

  it('NEGATIVE CONTROL: a record with no open alert was handled before the press', () => {
    expect(bulkTone(press({ skipped: [skip('no_open_alerts')] }))).toBe('success');
    expect(bulkTone(press())).toBe('success');
  });
});
