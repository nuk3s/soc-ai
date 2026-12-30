// The card and the press of the chat card tests of lane chat-cards.
import type { BulkPress } from '../lib/bulkApi';
import type { ChatActionCard } from '../lib/chatActions';

export function makeCard(over: Partial<ChatActionCard> = {}): ChatActionCard {
  return {
    id: 41,
    action: 'bulk.archive',
    state: 'open',
    mine: true,
    proposedFor: 'casey',
    label: 'Archive 21 investigations',
    note: 'Takes 21 items out of the lists. Those that wait leave Needs you too. Writes nothing to Security Onion.',
    lines: ['The filter names 1 type: investigation.'],
    count: 21,
    sample: [
      { type: 'investigation', id: 'INV-1', title: 'ET SCAN Nmap', href: '/investigation/INV-1', eventAt: '2026-11-01T08:00:00' },
    ],
    window: { since: null, until: '2026-11-15T10:00:00Z', label: 'The window ends at 2026-11-15 10:00 UTC.' },
    consoleHref: '/investigations?range=all',
    stakes: 'store',
    writesSo: false,
    warning: null,
    highAlerts: null,
    canUndo: false,
    expiresAt: new Date(Date.now() + 10 * 60_000).toISOString(),
    verb: 'archive',
    itemType: 'investigation',
    needsReason: false,
    reasons: [
      { value: 'old_no_action', label: 'Old, no action' },
      { value: 'other', label: 'Other' },
    ],
    result: null,
    resultLine: null,
    pressId: null,
    ...over,
  };
}

export function makePress(over: Partial<BulkPress> = {}): BulkPress {
  return {
    press_id: 9,
    state: 'done',
    verb: 'archive',
    by: 'casey',
    at: '2026-12-15T10:00:00Z',
    reason: 'old_no_action',
    note: '',
    done: 21,
    skipped: [],
    failed: [],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    remaining: 0,
    count: 21,
    total: 21,
    alerts: 0,
    alerts_planned: null,
    can_undo: true,
    undo_of: null,
    undone_at: null,
    undone_by: null,
    ...over,
  };
}

/** The card after its press. */
export function doneCard(over: Partial<ChatActionCard> = {}, press: Partial<BulkPress> = {}): ChatActionCard {
  return makeCard({ state: 'done', canUndo: true, pressId: 9, result: { press: makePress(press) }, ...over });
}

/** The card after its Undo. */
export function undoneCard(): ChatActionCard {
  return doneCard({
    canUndo: false,
    result: {
      press: makePress({ can_undo: false, undone_at: '2026-12-15T10:05:00Z', undone_by: 'dana' }),
      undo: makePress({ press_id: 10, undo_of: 9, by: 'dana', at: '2026-12-15T10:05:00Z', reason: '', can_undo: false }),
    },
  });
}
