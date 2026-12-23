import type { ReactNode } from 'react';
import { BulkBar, type BulkBarSelection } from './BulkBar';
import type { BulkFilter, BulkPress, Verb } from '../lib/bulkApi';
import { bulkWindow } from '../lib/timeRange';
import type { CustomRange } from './TimeRangeFilter';

// ---------------------------------------------------------------------------
// The bulk bar of the Investigations list (bulk plan, lane C).
//
// The list took a selection for one verb, Dismiss on the pending-action
// list, and the console dismissed each waiting action with one request for
// each action (dogfood 2026-10-20). That client loop is gone. The bar now
// sends the selection to the one server path of the bulk verbs
// (`POST /bulk/preview`, `POST /bulk/execute`), and each button states the
// count of the server plan:
//
//   Acknowledge   executes each waiting acknowledge action. No undo exists.
//   Dismiss       takes each investigation that waits out of Needs you: the
//                 clear of a verdict that needs more info, and the dismissal
//                 of each waiting action of a true positive. Undo restores it.
//   Archive       takes each investigation out of Needs you and the lists.
//
// The Archived view of the list offers Restore only. "Select all that match
// the filter" sends the filter of the list in place of the ids, with the
// window of the page as a span that the server freezes at the preview. The
// server can state only part of the filter of the list, so the strip offers
// it only for a filter it can state (`investigationMatchFilter`).
// ---------------------------------------------------------------------------

/** The verbs of the bar: the three verbs, or Restore in the Archived view. */
export function investigationVerbs(archivedView: boolean): Verb[] {
  return archivedView ? ['restore'] : ['acknowledge', 'dismiss', 'archive'];
}

/** The filter of the list as the page holds it. */
export interface InvestigationListFilter {
  range: string;
  custom: CustomRange | null;
  verdicts: readonly string[];
  q: string;
  archived: boolean;
  needsYou: boolean;
  pendingOnly: boolean;
  /** A filter that the bulk filter cannot state: a status, the error state,
   *  the backtest replays, the clock of the investigation, a host, an
   *  authorization, a campaign or the waiting true positives. */
  other: boolean;
}

/**
 * The bulk filter of "Select all that match the filter", or null when the
 * server cannot state the filter of the list. The window goes as a span
 * (`newer_than_minutes`, `older_than_days`) or as the two bounds of a custom
 * window. The views Needs you and Pending action go in `reasons`.
 */
export function investigationMatchFilter(f: InvestigationListFilter): BulkFilter | null {
  if (f.other) return null;
  const reasons = f.needsYou ? ['needs_you'] : f.pendingOnly ? ['pending_action'] : [];
  const q = f.q.trim();
  return {
    types: ['investigation'],
    ...bulkWindow(f.range, f.custom),
    verdicts: [...f.verdicts],
    reasons,
    q: q || null,
    archived: f.archived,
  };
}

export interface InvestigationBulkBarProps {
  /** The selection of the list: the count, Clear and "Select all that
   *  match the filter". The bar at the bottom of the window states it. */
  selection: BulkBarSelection;
  /** The ids of the selected rows. */
  selectedIds: readonly string[];
  /** The filter after "Select all that match the filter", or null. */
  matching: BulkFilter | null;
  /** The count of the list for its filter. */
  total: number;
  archivedView: boolean;
  /** Re-investigate and the admin Delete. */
  extra?: ReactNode;
  onDone?: (press: BulkPress) => void;
  /** The armed Delete of the page: Escape and a new selection cancel it. */
  armed?: { onCancel: () => void } | null;
}

/** The bar at the bottom of the window. Keep it mounted with an empty
 *  selection: a press that works in the background shows its progress and
 *  Stop there. */
export function InvestigationBulkBar({
  selection,
  selectedIds,
  matching,
  total,
  archivedView,
  extra,
  onDone,
  armed,
}: InvestigationBulkBarProps) {
  return (
    <BulkBar
      testId="inv-bulk-bar"
      selection={selection}
      scope="investigations"
      targets={matching ? [] : selectedIds.map((id) => ({ type: 'investigation' as const, id }))}
      allMatching={matching}
      matchingTotal={total}
      verbs={investigationVerbs(archivedView)}
      extra={extra}
      onDone={onDone}
      armed={armed}
    />
  );
}
