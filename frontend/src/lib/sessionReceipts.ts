// The receipts of Needs you that last for the browser session.
//
// A receipt of a decision lived only in the state of the page. After a
// reload the row was gone, and the home page held no record and no undo of
// the decision (review 2026-12-06, decide-f1). The page now keeps each
// receipt in sessionStorage, under one key for each UTC day. A reload in the
// same browser session reads them again. The page shows a receipt whose item
// the list read no longer holds in the fold "Decided from this list".
//
// An entry holds only what the receipt needs: the headline, the link, the
// receipt sentence, and the type and the ids of the undo. The server decides
// each undo: a refused undo drops the entry.
import { ApiError, type NeedsYouItem } from './api';

/** The undo of a stored receipt: the write that the undo makes. */
export type StoredUndo =
  /** Undo a Dismiss of one waiting action. */
  | { kind: 'restore'; investigationId: string; index: number }
  /** Put back an investigation that the analyst closed with no verdict. */
  | { kind: 'put-back'; id: string }
  /** Put back an investigation that the analyst marked as handled. */
  | { kind: 'handled'; id: string }
  /** Reopen a lead that the analyst dismissed or closed (round 3, Q3). */
  | { kind: 'reopen-lead'; id: string };

/** One receipt of a decision, as the session keeps it. */
export interface StoredReceipt {
  /** The key of the receipt: the action key of a Dismiss or a write, the
   *  row key of a close or a mark. */
  key: string;
  /** The key of the row of the item: `type:id`. */
  row: string;
  /** The action key (`investigation:index`) of a Dismiss or a write. A read
   *  that lists the action again ends the receipt. */
  action?: string;
  /** The headline of the row at the decision. */
  headline: string;
  /** The name of the row for the undo in the fold. Absent on a receipt of an
   *  older console: the headline then names the row. */
  name?: string;
  /** The route of the item. */
  href: string;
  /** The receipt sentence: who, what, and when in UTC. */
  sentence: string;
  /** The time of the decision, ISO-8601 UTC. */
  at: string;
  /** The undo, or null for a write that has no undo. */
  undo: StoredUndo | null;
  /** The item as the list showed it at the decision, in short: the group,
   *  the age group and the timeline mark that a put back from the fold adds
   *  at the press (round 3, Q1). Absent on a receipt of an older console. */
  place?: ReceiptPlace;
}

/** The facts of an item that place it in a part, a group and an age group
 *  of the list (lib/needsYouItems.ts). */
export type ReceiptPlace = Pick<
  NeedsYouItem,
  | 'type'
  | 'id'
  | 'title'
  | 'detail'
  | 'since'
  | 'href'
  | 'stage'
  | 'verdict'
  // The heading of the item. Absent on a receipt of an older console.
  | 'severity'
  | 'part'
  | 'ageGroup'
  | 'eventAt'
  // The fold names the machines (NY2-07). Absent on a receipt of an older console.
  | 'machines'
  | 'machinesMore'
  | 'machinesDirected'
>;

const PREFIX = 'soc-ai.needsYou.decided.';

/** The storage key of the receipts of one UTC day. */
export function receiptsKey(now: Date = new Date()): string {
  return `${PREFIX}${now.toISOString().slice(0, 10)}`;
}

function isReceipt(x: unknown): x is StoredReceipt {
  if (!x || typeof x !== 'object') return false;
  const r = x as Record<string, unknown>;
  return (
    typeof r.key === 'string' &&
    typeof r.row === 'string' &&
    typeof r.headline === 'string' &&
    typeof r.href === 'string' &&
    typeof r.sentence === 'string' &&
    typeof r.at === 'string'
  );
}

/** The receipts of the UTC day of `now`. An unreadable store gives none. */
export function readReceipts(now: Date = new Date()): StoredReceipt[] {
  try {
    const raw = sessionStorage.getItem(receiptsKey(now));
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter(isReceipt) : [];
  } catch {
    return [];
  }
}

/** Store the receipts of the UTC day of `now`, and remove the receipts of
 *  each other day. An empty list removes the key. */
export function writeReceipts(list: readonly StoredReceipt[], now: Date = new Date()): void {
  try {
    const key = receiptsKey(now);
    for (let i = sessionStorage.length - 1; i >= 0; i--) {
      const k = sessionStorage.key(i);
      if (k && k.startsWith(PREFIX) && k !== key) sessionStorage.removeItem(k);
    }
    if (list.length === 0) sessionStorage.removeItem(key);
    else sessionStorage.setItem(key, JSON.stringify(list));
  } catch {
    /* no storage: the receipts last for the life of the page */
  }
}

/** Where the store keeps the user name of the analyst who signed in on this
 *  tab. The key does not start with the prefix of the receipts. */
const OWNER_KEY = 'soc-ai.needsYou.decidedBy';

/** Remove the receipts of every day. */
export function clearReceipts(): void {
  try {
    for (let i = sessionStorage.length - 1; i >= 0; i--) {
      const k = sessionStorage.key(i);
      if (k && k.startsWith(PREFIX)) sessionStorage.removeItem(k);
    }
  } catch {
    /* no storage: no receipts */
  }
}

/** A sign in on this tab. The receipts belong to the analyst who signed in
 *  before. A sign in of another analyst, or of an analyst that the store
 *  does not know, removes them. Analyst B saw the receipts of analyst A,
 *  "You dismissed lead 11.", with live undo buttons (code review
 *  2026-12-06, queue-r2). The same analyst keeps the receipts after an
 *  expired session. True when the claim removed the receipts. */
export function claimReceipts(user: string): boolean {
  try {
    const other = sessionStorage.getItem(OWNER_KEY) !== user;
    if (other) clearReceipts();
    sessionStorage.setItem(OWNER_KEY, user);
    return other;
  } catch {
    /* no storage: no receipts */
    return false;
  }
}

/** The localStorage key of the last sign in of this browser. A sign in on
 *  one tab writes it, and the storage event tells every other tab. The
 *  cookie of the session is shared by the tabs, so a sign in of analyst B
 *  in tab 2 made tab 1 a session of B. Tab 1 still showed the receipts of
 *  analyst A with live undo buttons (skeptic round 4, queue-r2). */
export const SIGNED_IN_KEY = 'soc-ai.signedInAs';

/** A sign in on this tab: claim the receipts, and tell the other tabs. */
export function announceSignIn(user: string): void {
  claimReceipts(user);
  try {
    localStorage.setItem(SIGNED_IN_KEY, JSON.stringify({ user, at: Date.now() }));
  } catch {
    /* no storage: the other tabs claim at their next /me read */
  }
}

/** The user of a sign in on another tab, or null for any other change of
 *  the store. */
export function signedInElsewhere(e: StorageEvent): string | null {
  if (e.key !== SIGNED_IN_KEY || !e.newValue) return null;
  try {
    const value = JSON.parse(e.newValue) as { user?: unknown };
    return typeof value.user === 'string' && value.user ? value.user : null;
  } catch {
    return null;
  }
}

/** Add or replace one receipt by its key. */
export function withReceipt(list: readonly StoredReceipt[], r: StoredReceipt): StoredReceipt[] {
  return [...list.filter((x) => x.key !== r.key), r];
}

/** True when the server refused the undo: an answer of 4xx. A failed
 *  transport is no refusal, and the receipt keeps its undo. */
export function undoRefused(e: unknown): boolean {
  return e instanceof ApiError && e.status >= 400 && e.status < 500;
}

/** The receipts that a list read ends. A Dismiss or a write ends when the
 *  read lists its action again. A close or a mark ends when the read lists
 *  its item again: the item waits again. `live` holds the keys of the
 *  receipts that the page holds in a row: the read numbers of the page
 *  decide those. */
export function endedReceipts(
  list: readonly StoredReceipt[],
  listedRows: ReadonlySet<string>,
  listedActions: ReadonlySet<string>,
  live: ReadonlySet<string>,
): Set<string> {
  const out = new Set<string>();
  for (const r of list) {
    if (live.has(r.key)) continue;
    if (r.action ? listedActions.has(r.action) : listedRows.has(r.row)) out.add(r.key);
  }
  return out;
}

/** One row of the fold: an item with its receipts. */
export interface ReceiptRow extends Pick<StoredReceipt, 'row' | 'headline' | 'href' | 'place'> {
  receipts: StoredReceipt[];
}

/** The receipts of the fold, by row, in the order of the decisions: each
 *  receipt whose item the page does not show. */
export function foldRows(list: readonly StoredReceipt[], shownRows: ReadonlySet<string>): ReceiptRow[] {
  const out = new Map<string, ReceiptRow>();
  for (const r of [...list].sort((a, b) => a.at.localeCompare(b.at))) {
    if (shownRows.has(r.row)) continue;
    const g = out.get(r.row) ?? { row: r.row, headline: r.headline, href: r.href, place: r.place, receipts: [] };
    g.receipts.push(r);
    out.set(r.row, g);
  }
  return [...out.values()];
}
