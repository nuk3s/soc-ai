import { useState } from 'react';
import { type CampaignDetail } from '../../lib/api';
import { OVERRIDE_FAILED, REASON_REQUIRED } from '../../lib/campaignWords';
import { actionsClosed, useDemo } from '../../lib/demo';
import { Button, buttonClasses } from '../ui/Button';
import { PressError } from '../PressError';

/** The class of a row write (Exclude, Include, Undo): a secondary Button of
 *  the small size, for the rows that keep a class on a Button. */
export const ROW_BUTTON = buttonClasses({ variant: 'secondary', size: 'sm', className: 'flex-none whitespace-nowrap' });

/** The confirm of a write on one row of a fold: the sentence of what the
 *  press writes, a reason when the write needs one, the press and Cancel.
 *  The press sends `write` and hands the campaign of the answer up. `note`
 *  states one more effect of the press, and `hold` keeps the press disabled
 *  while the console reads that effect. */
export function RowConfirm({
  testId,
  sentence,
  action,
  needsReason,
  write,
  onDone,
  onCancel,
  note = null,
  hold = false,
}: {
  testId: string;
  sentence: string;
  action: string;
  needsReason: boolean;
  write: (reason: string) => Promise<CampaignDetail>;
  onDone: (next: CampaignDetail) => void;
  onCancel: () => void;
  note?: string | null;
  hold?: boolean;
}) {
  const demo = useDemo();
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const id = `${testId}-reason`;
  const ready = !busy && !hold && (!needsReason || reason.trim().length > 0);

  const send = () => {
    if (needsReason && !reason.trim()) {
      setError(REASON_REQUIRED);
      return;
    }
    const blocked = actionsClosed(demo);
    if (blocked) {
      setError(blocked);
      return;
    }
    setBusy(true);
    setError(null);
    write(reason.trim())
      .then(onDone)
      .catch((err: unknown) => setError(err instanceof Error && err.message ? err.message : OVERRIDE_FAILED))
      .finally(() => setBusy(false));
  };

  return (
    <div data-testid={testId} className="rounded-panel bg-surface-2 px-3 py-2">
      <p className="break-words text-body leading-snug text-text-2">{sentence}</p>
      {note && (
        <p data-testid={`${testId}-note`} className="mt-1 break-words text-body font-semibold leading-snug text-warn">
          {note}
        </p>
      )}
      {needsReason && (
        <>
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
        </>
      )}
      <div className="mt-2 flex flex-wrap gap-2">
        <Button variant="primary" disabled={!ready} loading={busy} onClick={send}>
          {action}
        </Button>
        <Button disabled={busy} onClick={onCancel}>
          Cancel
        </Button>
      </div>
      {error && (
        <PressError alert text={error} className="mt-1.5 break-words text-body text-danger" />
      )}
    </div>
  );
}
