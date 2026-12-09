// The receipts of Needs you that last for the browser session (review
// 2026-12-06, decide-f1).
import { afterEach, describe, expect, it } from 'vitest';
import { ApiError } from './api';
import {
  claimReceipts,
  clearReceipts,
  endedReceipts,
  foldRows,
  readReceipts,
  receiptsKey,
  undoRefused,
  withReceipt,
  writeReceipts,
  type StoredReceipt,
} from './sessionReceipts';

const DAY = new Date('2026-12-06T10:00:00Z');
const NEXT = new Date('2026-12-07T00:01:00Z');

const dismissal: StoredReceipt = {
  key: 'run-a:0',
  row: 'investigation:run-a',
  action: 'run-a:0',
  headline: 'The host sent a known exploit.',
  href: '/investigation/run-a',
  sentence: 'casey dismissed the escalation of ET X at 2026-12-06 09:00 UTC. The investigation left Needs you.',
  at: '2026-12-06T09:00:00Z',
  undo: { kind: 'restore', investigationId: 'run-a', index: 0 },
};

const close: StoredReceipt = {
  key: 'investigation:run-b',
  row: 'investigation:run-b',
  headline: 'ET POLICY SSH session',
  href: '/investigation/run-b',
  sentence: 'casey closed this item with no verdict at 2026-12-06 08:00 UTC.',
  at: '2026-12-06T08:00:00Z',
  undo: { kind: 'put-back', id: 'run-b' },
};

afterEach(() => sessionStorage.clear());

describe('the store of the session receipts', () => {
  it('keeps the receipts of one UTC day under one key', () => {
    expect(receiptsKey(DAY)).toBe('soc-ai.needsYou.decided.2026-12-06');
    writeReceipts([dismissal, close], DAY);
    expect(readReceipts(DAY)).toEqual([dismissal, close]);
    // NEGATIVE CONTROL: the next UTC day reads none, and its first write
    // removes the key of the day before.
    expect(readReceipts(NEXT)).toEqual([]);
    writeReceipts([close], NEXT);
    expect(sessionStorage.getItem(receiptsKey(DAY))).toBeNull();
    expect(readReceipts(NEXT)).toEqual([close]);
  });

  it('removes the key when no receipt is left, and reads no broken entry', () => {
    writeReceipts([close], DAY);
    writeReceipts([], DAY);
    expect(sessionStorage.getItem(receiptsKey(DAY))).toBeNull();
    sessionStorage.setItem(receiptsKey(DAY), JSON.stringify([close, { key: 'x' }, 7]));
    expect(readReceipts(DAY)).toEqual([close]);
    sessionStorage.setItem(receiptsKey(DAY), '{not json');
    expect(readReceipts(DAY)).toEqual([]);
  });

  it('replaces a receipt with the same key', () => {
    const list = withReceipt(withReceipt([], close), { ...close, undo: null });
    expect(list).toHaveLength(1);
    expect(list[0].undo).toBeNull();
  });
});

describe('the end of a stored receipt', () => {
  it('ends a Dismiss when the read lists its action again, and a close when the read lists its item', () => {
    const rows = new Set(['investigation:run-a', 'investigation:run-b']);
    expect(endedReceipts([dismissal, close], rows, new Set(['run-a:0']), new Set())).toEqual(
      new Set(['run-a:0', 'investigation:run-b']),
    );
  });

  it('NEGATIVE CONTROL: keeps a Dismiss whose item waits on another action, and each receipt that a row holds', () => {
    const rows = new Set(['investigation:run-a', 'investigation:run-b']);
    // The item waits on its action 1. The Dismiss of action 0 stands.
    expect(endedReceipts([dismissal], rows, new Set(['run-a:1']), new Set())).toEqual(new Set());
    // The page holds the close in its row: the read numbers decide it.
    expect(endedReceipts([close], rows, new Set(), new Set(['investigation:run-b']))).toEqual(new Set());
  });

  it('counts a refusal of the server, and no failed transport', () => {
    expect(undoRefused(new ApiError('This item is not closed.', 409))).toBe(true);
    expect(undoRefused(new ApiError('The server failed.', 500))).toBe(false);
    expect(undoRefused(new Error('Failed to fetch'))).toBe(false);
  });
});

describe('the rows of the fold', () => {
  it('holds each receipt whose item the page does not show, by row, oldest first', () => {
    const second = { ...dismissal, key: 'run-a:1', action: 'run-a:1', at: '2026-12-06T09:30:00Z' };
    const rows = foldRows([second, dismissal, close], new Set());
    expect(rows.map((r) => r.row)).toEqual(['investigation:run-b', 'investigation:run-a']);
    expect(rows[1].receipts.map((r) => r.key)).toEqual(['run-a:0', 'run-a:1']);
  });

  it('NEGATIVE CONTROL: holds no receipt of a row that the list shows', () => {
    expect(foldRows([dismissal, close], new Set(['investigation:run-a', 'investigation:run-b']))).toEqual([]);
  });
});

// Code review 2026-12-06, queue-r2: analyst B on the tab of analyst A saw the
// receipts of A with live undo buttons.
describe('the owner of the receipts', () => {
  it('removes the receipts when another analyst signs in', () => {
    claimReceipts('casey');
    writeReceipts([dismissal]);
    claimReceipts('robin');
    expect(readReceipts()).toEqual([]);
  });

  it('NEGATIVE CONTROL: the same analyst keeps the receipts after a sign in again', () => {
    claimReceipts('casey');
    writeReceipts([dismissal]);
    claimReceipts('casey');
    expect(readReceipts()).toEqual([dismissal]);
  });

  it('removes receipts whose analyst the store does not know', () => {
    writeReceipts([dismissal]);
    claimReceipts('casey');
    expect(readReceipts()).toEqual([]);
  });

  it('clears the receipts of every day and keeps other keys', () => {
    writeReceipts([dismissal], DAY);
    sessionStorage.setItem('soc-ai.other', 'x');
    clearReceipts();
    expect(readReceipts(DAY)).toEqual([]);
    expect(sessionStorage.getItem('soc-ai.other')).toBe('x');
  });
});
