import { useState } from 'react';
import { closeWithNoVerdict, putBackInNeedsYou } from '../lib/api';
import { actionsClosed, useDemo } from '../lib/demo';
import { Button } from './ui/Button';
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
 *  the server sends `canCloseNoVerdict`. */
export function CloseNoVerdict({
  invId,
  onDone,
  testId = 'close-no-verdict',
}: {
  invId: string;
  onDone: (line: string | null) => void;
  testId?: string;
}) {
  const demo = useDemo();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const id = `${testId}-${invId}-reason`;

  const send = () => {
    if (!reason.trim()) {
      setError(CLOSE_NO_VERDICT_REASON_REQUIRED);
      return;
    }
    const blocked = actionsClosed(demo);
    if (blocked) {
      setError(blocked);
      return;
    }
    setBusy(true);
    setError(null);
    closeWithNoVerdict(invId, reason.trim())
      .then((answer) => {
        setOpen(false);
        setReason('');
        onDone(answer.needsYouCleared);
      })
      .catch((err: unknown) => setError(message(err, CLOSE_NO_VERDICT_FAILED)))
      .finally(() => setBusy(false));
  };

  if (!open) {
    return (
      <Button data-testid={testId} onClick={() => setOpen(true)}>
        {CLOSE_NO_VERDICT_ACTION}
      </Button>
    );
  }
  return (
    <div
      data-testid={`${testId}-confirm`}
      // A form in the row with no box of its own (finding queue-11).
      className="basis-full"
    >
      <p className="break-words text-body leading-snug text-text-2">
        {CLOSE_NO_VERDICT_QUEUE}
      </p>
      <label htmlFor={id} className="mt-2 block text-meta font-semibold text-dim">
        Reason
      </label>
      <input
        id={id}
        value={reason}
        maxLength={2000}
        onChange={(e) => setReason(e.target.value)}
        className="mt-1 w-full rounded-control border border-border-input bg-bg px-2.5 py-1.5 text-body text-text outline-none focus:border-accent"
      />
      <div className="mt-2 flex flex-wrap gap-2">
        <Button variant="primary" disabled={busy || !reason.trim()} onClick={send}>
          {CLOSE_NO_VERDICT_ACTION}
        </Button>
        <Button
          variant="quiet"
          disabled={busy}
          onClick={() => {
            setOpen(false);
            setError(null);
          }}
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
