import { RotateCcw } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { cn } from '../../lib/cn';
import { Button } from './Button';
import { UtcTime } from '../UtcTime';
import { PressError } from '../PressError';

/**
 * The one closure of a decision: who did what and when, in UTC, and one
 * quiet button that undoes the write. The button names the write that it
 * makes: "Put back in Needs you", "Undo the dismissal", "Reopen the lead".
 *
 * Use it in a `Row` with `decided`, and in a page block after a write on
 * that block. The row stays in place with its receipt, so nothing moves
 * under the pointer. A row that holds a receipt pushes no toast.
 *
 * `onUndo` may return a promise. The button then shows the spinner until it
 * settles, and a rejected promise shows its message in red under the line:
 * a failed write is the one red of a receipt.
 */
export interface ReceiptProps {
  /** The line of the decision, such as "You marked this investigation as
   *  handled." The line of the server wins when it sends one. */
  children: ReactNode;
  /** Who decided, when the line does not name it: "j.chen". */
  who?: ReactNode;
  /** The time of the decision, an ISO string. It shows in UTC. */
  at?: string | null;
  /** The word before the time, such as "Decided", where the row shows a
   *  second time. */
  atLabel?: string;
  /** The undo, or none when the write has no undo. */
  undo?: {
    /** The write that the undo makes. */
    label: string;
    /** The name of the row (lib/rowName.ts), for the name of the button on a
     *  list. A page with one record gives none. */
    rowName?: string;
    onUndo: () => void | Promise<unknown>;
    title?: string;
    testId?: string;
  };
  /** The message of a failed undo, when the caller holds it. */
  error?: string | null;
  testId?: string;
  className?: string;
}

const FAILED = 'soc-ai did not store the change. Try again.';

export function Receipt({ children, who, at, atLabel, undo, error, testId, className }: ReceiptProps) {
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);
  const press = () => {
    if (!undo) return;
    setFailed(null);
    const out = undo.onUndo();
    if (out && typeof (out as Promise<unknown>).then === 'function') {
      setBusy(true);
      (out as Promise<unknown>)
        .catch((e: unknown) => setFailed(e instanceof Error && e.message ? e.message : FAILED))
        .finally(() => setBusy(false));
    }
  };
  const shown = error ?? failed;
  return (
    <div
      role="note"
      data-testid={testId}
      className={cn('flex flex-wrap items-center gap-x-4 gap-y-1', className)}
    >
      {/* The sentence, then the undo. The undo stands on the line of the
          sentence when the line has room, so the row does not grow after a
          decision: it grew from 103 to 121 px (walk 3 2026-12-06,
          decide-w10). A long sentence pushes the undo to a line of its own.
          There the quiet button pulls left by its padding, so its label
          starts in the column of the sentence (review 2026-12-06,
          decide-f3). */}
      <span className="min-w-0 max-w-[100ch] break-words text-meta text-text-2">
        {who != null && <span className="font-medium text-text">{who} </span>}
        {children}
        {at && atLabel && ' '}
        {at && (
          <span className="ml-2 whitespace-nowrap text-faint">
            {atLabel && `${atLabel} `}
            <span className="font-mono"><UtcTime iso={at} seconds={false} /></span>
          </span>
        )}
      </span>
      {undo && (
        <Button
          variant="quiet"
          size="sm"
          icon={<RotateCcw size={12} />}
          loading={busy}
          onClick={press}
          title={undo.title}
          aria-label={undo.rowName && `${undo.label}: ${undo.rowName}`}
          data-testid={undo.testId}
          data-key-action="undo"
          className="-ml-2.5"
        >
          {undo.label}
        </Button>
      )}
      {shown && (
        <PressError as="span" alert text={shown} className="basis-full break-words text-meta text-danger" />
      )}
    </div>
  );
}
