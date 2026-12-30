import { useState } from 'react';
import { ApiError, emitNeedsYouChanged, getInvestigation, markHandled, undoHandled, type HandledResult } from '../lib/api';
import { actionsClosed, useDemo } from '../lib/demo';
import type { RecommendedAction } from '../lib/types';
import { PUT_BACK_ACTION, PUT_BACK_FAILED, PUT_BACK_TITLE } from './CloseNoVerdict';
import { Button } from './ui/Button';
import { Receipt } from './ui/Receipt';
import { PressError } from './PressError';

// "Mark as handled" and its put back (owner decision 2026-11-23). A true
// positive with no action that soc-ai can execute waited in Needs you, and
// its row named "Override verdict" as the step. An override of a correct
// verdict stored a false record. The analyst who did the work by hand now
// marks the investigation. soc-ai stores the person and the time, writes
// nothing to Security Onion and changes no verdict. The page and the queue
// row offer the mark by the field `canMarkHandled` of the server, and the
// put back by `canUndoHandled`. The route reads the same rule, so no control
// here reads the verdict or the actions.
//
// One press writes, with no confirm: the write changes the queue only, and
// the put back undoes it.

export const MARK_HANDLED_ACTION = 'Mark as handled';
export const MARK_HANDLED_TITLE =
  'Use this after you do the work by hand. The investigation leaves Needs you. You can put it back.';
export const MARK_HANDLED_FAILED = 'soc-ai did not store the change. Try again.';
/** The line of a mark whose answer held no line. */
export const MARKED_HANDLED_LINE = 'You marked this investigation as handled.';
/** The card of the investigation page and of the drawer. */
export const WORK_BY_HAND = 'Work by hand';
export const WORK_BY_HAND_TEXT =
  'soc-ai cannot execute the recommended actions. Do them by hand. Then mark the investigation as handled.';
export const WORK_BY_HAND_NONE =
  'soc-ai recommends no action that the console can execute. Do the necessary work by hand. Then mark the investigation as handled.';
export const WORK_BY_HAND_KEEP = 'The verdict stays true positive. soc-ai writes nothing to Security Onion.';
/** The body for a write that a rule blocks for good, such as the escalate of
 *  a promoted lead (range walk 2026-11-23, F1). */
export const WORK_BY_HAND_BLOCKED =
  'soc-ai cannot execute the recommended action for this investigation. Do the work by hand. Then mark the investigation as handled.';
export const WORK_BY_HAND_BLOCKED_MANY =
  'soc-ai cannot execute the recommended actions for this investigation. Do them by hand. Then mark the investigation as handled.';

/** The code of the rule of a text action: the card states it, and it is no write. */
const TEXT_ACTION_CODE = 'not_executable';

/** The body of the card "Work by hand" for the recommended actions of the page.
 *  The card shows only by the server field `canMarkHandled`, so each action
 *  here is one that soc-ai cannot execute. A write carries the code of the
 *  rule that blocks it. */
export function workByHandBody(
  actions: readonly Pick<RecommendedAction, 'blockedCode' | 'blockedReason' | 'applied' | 'dismissed'>[],
): string {
  if (actions.length === 0) return WORK_BY_HAND_NONE;
  const open = actions.filter((a) => a.applied !== true && a.dismissed !== true);
  const blockedWrite = open.some((a) => !!a.blockedCode && a.blockedCode !== TEXT_ACTION_CODE);
  if (!blockedWrite) return WORK_BY_HAND_TEXT;
  const blocked = open.filter((a) => !!a.blockedReason || !!a.blockedCode).length;
  return blocked > 1 ? WORK_BY_HAND_BLOCKED_MANY : WORK_BY_HAND_BLOCKED;
}

function message(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

/** A press of a page with more than one investigation: the caller gives a
 *  function that takes the press and returns whether its answer still shows
 *  (Investigation.tsx `takePress`). A caller with one investigation gives
 *  none. */
type Guard = () => () => boolean;

const always = () => () => true;

/** The control "Mark as handled": one press writes. `onDone` gets the answer
 *  of the server. The caller shows it only when the server sends
 *  `canMarkHandled`.
 *
 *  A colleague can mark the item first. `onDone` then gets the line of that
 *  mark, and `colleague` is true, as on a close (NY-05). */
export function MarkHandled({
  invId,
  onDone,
  guard = always,
  testId = 'mark-handled',
  rowName,
  describedBy,
}: {
  invId: string;
  onDone: (answer: HandledResult, colleague?: boolean) => void;
  guard?: Guard;
  testId?: string;
  /** The name of the row in a list, for the name of the button. */
  rowName?: string;
  /** The id of the text that states the write. */
  describedBy?: string;
}) {
  const demo = useDemo();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const press = () => {
    const blocked = actionsClosed(demo);
    if (blocked) {
      setError(blocked);
      return;
    }
    const shown = guard();
    setBusy(true);
    setError(null);
    markHandled(invId)
      .then((answer) => {
        if (shown()) onDone(answer);
      })
      .catch(async (err: unknown) => {
        const markedFirst = err instanceof ApiError && err.reason === 'already_handled';
        const inv = markedFirst ? await getInvestigation(invId).catch(() => null) : null;
        if (inv?.needsYouHandled) emitNeedsYouChanged();
        if (!shown()) return;
        if (!inv?.needsYouHandled) return setError(message(err, MARK_HANDLED_FAILED));
        onDone({ needsYouHandled: inv.needsYouHandled, canUndoHandled: inv.canUndoHandled === true }, true);
      })
      .finally(() => setBusy(false));
  };
  return (
    <span className="inline-flex flex-col items-start gap-1">
      {/* The write that leads the row: the one primary (finding system-2). */}
      {/* The pending write keeps the label and the width and shows the
          spinner. "Marking" was 48 px narrower, and the sentence beside it
          moved (walk 4 2026-12-07, decide-y4). */}
      <Button variant="primary" data-testid={testId} loading={busy} onClick={press} title={MARK_HANDLED_TITLE} aria-describedby={describedBy} aria-label={rowName && `${MARK_HANDLED_ACTION}: ${rowName}`}>
        {MARK_HANDLED_ACTION}
      </Button>
      {error && (
        <PressError as="span" alert text={error} className="break-words text-body text-danger" />
      )}
    </span>
  );
}

/** "Put back in Needs you" for a mark of "Mark as handled": it ends the mark.
 *  The press writes with no confirm. The caller shows it only when the
 *  server sends `canUndoHandled`: the investigation then waits again. */
export function UndoHandled({
  invId,
  onDone,
  guard = always,
}: {
  invId: string;
  onDone: (answer: HandledResult) => void;
  guard?: Guard;
}) {
  const demo = useDemo();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const press = () => {
    const blocked = actionsClosed(demo);
    if (blocked) {
      setError(blocked);
      return;
    }
    const shown = guard();
    setBusy(true);
    setError(null);
    undoHandled(invId)
      .then((answer) => {
        if (shown()) onDone(answer);
      })
      .catch((err: unknown) => {
        if (shown()) setError(message(err, PUT_BACK_FAILED));
      })
      .finally(() => setBusy(false));
  };
  return (
    <span className="inline-flex flex-col items-start gap-1">
      {/* The undo of a receipt is quiet, as Receipt draws it. */}
      <Button variant="quiet" data-testid="undo-handled" loading={busy} onClick={press} title={PUT_BACK_TITLE}>
        {PUT_BACK_ACTION}
      </Button>
      {error && (
        <PressError as="span" alert text={error} className="break-words text-body text-danger" />
      )}
    </span>
  );
}

/** The line of a mark of "Mark as handled" that stands, as the one receipt
 *  of a decision (components/ui/Receipt): who marked the investigation, and
 *  when in UTC, in the line of the server, then the quiet put back. The
 *  investigation page drew its own note with the put back beside the line
 *  (seam X7). The put back shows only when the server sends
 *  `canUndoHandled`. A refused put back states its reason under the line. */
export function HandledReceipt({
  invId,
  line,
  canUndo,
  onDone,
  guard = always,
}: {
  invId: string;
  line: string;
  canUndo: boolean;
  onDone: (answer: HandledResult) => void;
  guard?: Guard;
}) {
  const demo = useDemo();
  const putBack = () => {
    const blocked = actionsClosed(demo);
    if (blocked) return Promise.reject(new Error(blocked));
    const shown = guard();
    return undoHandled(invId).then(
      (answer) => {
        if (shown()) onDone(answer);
      },
      (err: unknown) => {
        // A press of an older read states nothing on the new read.
        if (shown()) throw new Error(message(err, PUT_BACK_FAILED));
      },
    );
  };
  return (
    <Receipt
      testId="needs-you-handled"
      undo={canUndo ? { label: PUT_BACK_ACTION, title: PUT_BACK_TITLE, testId: 'undo-handled', onUndo: putBack } : undefined}
    >
      {line}
    </Receipt>
  );
}
