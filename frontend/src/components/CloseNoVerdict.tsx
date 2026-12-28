import { useRef, useState } from 'react';
import { ApiError, closeWithNoVerdict, emitNeedsYouChanged, getInvestigation, putBackInNeedsYou } from '../lib/api';
import { actionsClosed, useDemo } from '../lib/demo';
import { focusContainer, hasFocus } from '../lib/useInlineConfirmFocus';
import { Button, type ButtonVariant } from './ui/Button';
import { PressError } from './PressError';

// "Close with no verdict" and "Put back in Needs you" (lab round 2026-11-22,
// EX4). An investigation with no settled verdict left Needs you only by an
// override, a newer investigation of the alert or a command. The close
// writes the clear mark of the command for this one investigation, with the
// person, the time and the reason. It writes nothing to Security Onion and
// changes no verdict. The page and the queue row offer it by the field
// `canCloseNoVerdict` of the server: the investigation waits in Needs you
// with a verdict that is not settled. The route reads the same rule of the
// queue, so no control here reads the verdict or the status.

export const CLOSE_NO_VERDICT_ACTION = 'Close with no verdict';
export const PUT_BACK_ACTION = 'Put back in Needs you';
export const CLOSE_NO_VERDICT_QUEUE =
  'This takes the investigation out of Needs you. The verdict stays as it is. soc-ai writes nothing to Security Onion. soc-ai records your name, the time and the reason.';
export const CLOSE_NO_VERDICT_REASON_REQUIRED = 'State the reason.';
export const CLOSE_NO_VERDICT_FAILED = 'soc-ai did not store the close. Try again.';
export const PUT_BACK_TITLE = 'The investigation waits on you again. soc-ai writes an audit record.';
export const PUT_BACK_FAILED = 'soc-ai did not put the item back. Try again.';


function message(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

/** The control "Close with no verdict": the button, then the confirm with
 *  the sentence of the write, the reason, the press and Cancel. `onDone`
 *  gets the line of the page after the write. The caller shows it only when
 *  the server sends `canCloseNoVerdict`.
 *
 *  A colleague can close the item first. The control then reads the item and
 *  gives the line of the colleague to `onDone`, with the put back that the
 *  server allows as the second value. The refusal named no person and asked
 *  for a put back, which undoes the decision of the colleague (NY-05).
 *
 *  The form takes the place of its button, so it takes the focus: with the
 *  focus on the body, each letter of the reason was a shortcut of the page
 *  (panel 1.6.2, M6). Cancel and Escape give the focus back to the button. */
export function CloseNoVerdict({
  invId,
  onDone,
  testId = 'close-no-verdict',
  rowName,
  variant,
  className,
}: {
  invId: string;
  onDone: (line: string | null, colleague?: { canPutBack: boolean }) => void;
  testId?: string;
  /** The name of the row in a list, for the names of the button and of its form. */
  rowName?: string;
  /** The look of the button that opens the form. A row draws it quiet, beside
   *  its framed step (NY-27). */
  variant?: ButtonVariant;
  className?: string;
}) {
  const demo = useDemo();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Cancel closed the form, so the button takes the focus when it mounts.
  const [cancelled, setCancelled] = useState(false);
  const formRef = useRef<HTMLDivElement>(null);
  const reasonRef = useRef<HTMLInputElement>(null);
  const id = `${testId}-${invId}-reason`;

  const refuse = (text: string) => {
    setError(text);
    // The press was off during the write, and a browser drops its focus.
    if (hasFocus(formRef.current)) reasonRef.current?.focus();
  };
  const cancel = () => {
    setOpen(false);
    setError(null);
    setCancelled(true);
  };

  // The form goes away. The row or the card around it stays.
  const leave = () => {
    if (hasFocus(formRef.current)) focusContainer(formRef.current);
    setOpen(false);
    setReason('');
  };

  const send = () => {
    if (!reason.trim()) {
      refuse(CLOSE_NO_VERDICT_REASON_REQUIRED);
      return;
    }
    const blocked = actionsClosed(demo);
    if (blocked) {
      refuse(blocked);
      return;
    }
    setBusy(true);
    setError(null);
    closeWithNoVerdict(invId, reason.trim())
      .then((answer) => {
        leave();
        onDone(answer.needsYouCleared);
      })
      .catch(async (err: unknown) => {
        const closedFirst = err instanceof ApiError && err.reason === 'already_cleared';
        const inv = closedFirst ? await getInvestigation(invId).catch(() => null) : null;
        if (!inv?.needsYouCleared) return refuse(message(err, CLOSE_NO_VERDICT_FAILED));
        // The list and the counts of this page are older than that close.
        emitNeedsYouChanged();
        leave();
        onDone(inv.needsYouCleared, { canPutBack: inv.canPutBack === true });
      })
      .finally(() => setBusy(false));
  };

  if (!open) {
    return (
      <Button
        variant={variant}
        className={className}
        data-testid={testId}
        autoFocus={cancelled}
        aria-label={rowName && `${CLOSE_NO_VERDICT_ACTION}: ${rowName}`}
        onClick={() => {
          setCancelled(false);
          setOpen(true);
        }}
      >
        {CLOSE_NO_VERDICT_ACTION}
      </Button>
    );
  }
  return (
    <div
      ref={formRef}
      data-testid={`${testId}-confirm`}
      onKeyDown={(e) => {
        if (e.key !== 'Escape') return;
        // The drawer around the form closes on Escape too. One press closes
        // one layer, and the reason stays for the next open.
        e.preventDefault();
        e.stopPropagation();
        if (!busy) cancel();
      }}
      // A form in the row with no box of its own (finding queue-11).
      className="basis-full"
    >
      <p id={`${id}-effect`} className="break-words text-body leading-snug text-text-2">
        {CLOSE_NO_VERDICT_QUEUE}
      </p>
      <label htmlFor={id} className="mt-2 block text-meta font-semibold text-dim">
        Reason
      </label>
      <input
        ref={reasonRef}
        id={id}
        autoFocus
        aria-describedby={`${id}-effect`}
        value={reason}
        maxLength={2000}
        onChange={(e) => setReason(e.target.value)}
        className="mt-1 w-full rounded-control border border-border-input bg-bg px-2.5 py-1.5 text-body text-text outline-none focus:border-accent"
      />
      <div className="mt-2 flex flex-wrap gap-2">
        <Button
          variant="primary"
          disabled={busy || !reason.trim()}
          onClick={send}
          aria-label={rowName && `${CLOSE_NO_VERDICT_ACTION}: ${rowName}`}
        >
          {CLOSE_NO_VERDICT_ACTION}
        </Button>
        <Button
          variant="quiet"
          disabled={busy}
          onClick={cancel}
          aria-label={rowName && `Cancel: ${rowName}`}
        >
          Cancel
        </Button>
      </div>
      {error && (
        <PressError alert text={error} className="mt-1.5 break-words text-body text-danger" />
      )}
    </div>
  );
}

/** The control "Put back in Needs you": it removes the mark of the close.
 *  The press writes with no confirm: the write changes the queue only, and
 *  the analyst can close the item again. The caller shows it only when the
 *  server sends `canPutBack`: the investigation then waits again. */
export function PutBackInNeedsYou({ invId, onDone }: { invId: string; onDone: () => void }) {
  const demo = useDemo();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const press = () => {
    const blocked = actionsClosed(demo);
    if (blocked) {
      setError(blocked);
      return;
    }
    setBusy(true);
    setError(null);
    putBackInNeedsYou(invId)
      .then(() => onDone())
      .catch((err: unknown) => setError(message(err, PUT_BACK_FAILED)))
      .finally(() => setBusy(false));
  };
  return (
    <span className="inline-flex flex-col items-start gap-1">
      {/* The undo of a receipt is quiet, as Receipt draws it. */}
      <Button variant="quiet" data-testid="put-back-in-needs-you" disabled={busy} onClick={press} title={PUT_BACK_TITLE}>
        {PUT_BACK_ACTION}
      </Button>
      {error && (
        <PressError as="span" alert text={error} className="break-words text-body text-danger" />
      )}
    </span>
  );
}
