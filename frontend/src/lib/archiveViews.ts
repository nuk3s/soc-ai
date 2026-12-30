// The archive state on the pages of lane C: the investigations, the
// campaigns and their record pages.
//
// Archive takes a record out of Needs you and out of the default lists. It
// changes no verdict and no decision, and it writes nothing to Security
// Onion. A read of one record, and each row of the Archived view of a list,
// carry `archived`: when, by whom and why, or null. The record page states
// it and offers Restore. Restore goes through the bulk path: a preview of
// the one record and a press of the verb `restore`.
//
// lib/types.ts holds the field (`ArchivedState`). `archiveStateOf` reads it
// with a check of its shape, so an older server reads as a live record.

import { emitNeedsYouChanged } from './api';
import { previewBulk, executeBulk, type BulkPress, type BulkScope, type ItemType } from './bulkApi';
import { ARCHIVE_REASONS } from '../components/BulkBar';

/** The archive state of one record, as the server answers it. */
export interface ArchiveState {
  at: string;
  by: string | null;
  reason: string | null;
}

/** The archive state of a record of the server, or null for a live record or
 *  an older server. */
export function archiveStateOf(record: unknown): ArchiveState | null {
  if (!record || typeof record !== 'object') return null;
  const raw = (record as { archived?: unknown }).archived;
  if (!raw || typeof raw !== 'object') return null;
  const state = raw as Partial<ArchiveState>;
  if (typeof state.at !== 'string' || !state.at) return null;
  return { at: state.at, by: state.by ?? null, reason: state.reason ?? null };
}

/** The words of an archive reason: "Old, no action". An unknown reason reads as it is. */
export function archiveReasonWords(reason: string | null): string | null {
  if (!reason) return null;
  return ARCHIVE_REASONS.find((r) => r.value === reason)?.label ?? reason;
}

/** "2026-12-15 10:00 UTC" from an ISO time. A time with no zone is UTC, as
 *  the server stores it. The browser reads such a time as its local time. */
export function archiveTimeWords(iso: string): string {
  const at = new Date(/T.*(Z|[+-]\d{2}:?\d{2})$/.test(iso) ? iso : `${iso}Z`);
  if (Number.isNaN(at.getTime())) return iso;
  return `${at.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

/** The sentence of the archive state: "casey archived this investigation on
 *  2026-12-15 10:00 UTC. Reason: Old, no action." */
export function archivedSentence(state: ArchiveState, noun: string): string {
  const who = state.by ? `${state.by} archived this ${noun}` : `An operator archived this ${noun}`;
  const reason = archiveReasonWords(state.reason);
  return `${who} on ${archiveTimeWords(state.at)}.${reason ? ` Reason: ${reason}.` : ''}`;
}

/** The line under the sentence: what the archive does and what Restore does. */
export const ARCHIVED_EFFECT =
  'The archive takes the record out of the lists. If it waits, it leaves Needs you too. Restore puts it back.';

/** The label of the chip of the Archived view of a list. */
export const ARCHIVED_CHIP = 'Archived';
/** The hover of the chip. */
export const ARCHIVED_CHIP_TITLE =
  'Show the archived records only. Restore puts a record back in the lists. If it waits, it comes back to Needs you too.';

/** The button of the record page. */
export const RESTORE_LABEL = 'Restore';

/** A refusal of a Restore, in words. */
export const RESTORE_NOTHING = 'soc-ai did not restore the record. It is not in the archive now.';

/**
 * Restore one archived record through the bulk path: the preview of the one
 * record, then a press of `restore` with the count of the plan. Returns the
 * press. A record that is not archived gives a plan of 0, and the function
 * throws with RESTORE_NOTHING. A restored record waits in Needs you again,
 * so the function announces the change: the badge reads it again now.
 */
export async function restoreRecord(scope: BulkScope, type: ItemType, id: string): Promise<BulkPress> {
  const preview = await previewBulk({ scope, ids: [{ type, id }] });
  const plan = preview.plans.find((p) => p.verb === 'restore');
  if (!plan || plan.applies === 0) throw new Error(RESTORE_NOTHING);
  const press = await executeBulk({ token: preview.token, verb: 'restore', expected: plan.applies });
  emitNeedsYouChanged();
  return press;
}
