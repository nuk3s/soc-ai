// The fold of the presses of Needs you (bulk plan, section 5: the fold lists
// the presses of 7 days). It lists the press of one rule row too, so its title
// does not say "bulk" (visual dogfood, NY2-14, decision E-11).
//
// The toast was the only undo of a bulk press. After a reload or a close of
// the toast, Needs you showed no trace of the press and no undo (dogfood
// 2026-12-16). The fold reads GET /bulk/presses for the last 7 days and
// states one line for each press: the time, the operator and the result of
// the server. A press that the server can undo offers Undo. The fold states
// its own window, so the time filter of the page does not apply to it.

import { useEffect, useMemo, useState } from 'react';
import { ApiError, emitNeedsYouChanged, onNeedsYouChanged } from '../../lib/api';
import { getBulkPress, listBulkPresses, type BulkPress } from '../../lib/bulkApi';
import { bulkResultLine, bulkTone, countNoun } from '../../lib/bulkWords';
import { actionsClosed, useDemo } from '../../lib/demo';
import { undoDismissPress } from '../../lib/notifications';
import { utcStamp } from '../../lib/timeRange';
import { useToast } from '../../lib/toast';
import { useAsync } from '../../lib/useAsync';
import { POLL_MS } from '../BulkBar';
import { Button } from '../ui/Button';
import { TimeText } from '../TimeText';
import { PressError } from '../PressError';

/** The days of presses that the fold lists. */
export const PRESS_FOLD_DAYS = 7;
/** The most presses that the fold reads. */
export const PRESS_FOLD_LIMIT = 50;
/** The heading of the fold. */
export const PRESS_FOLD_LABEL = 'Presses of the last 7 days';
export const pressFoldWords = (n: number) => `${PRESS_FOLD_LABEL} · ${n}`;

/** The instruction in the hint of a rule with weak evidence only (`_HINTS` of
 *  soc_ai/webui/bulk_handlers/rule.py). The bulk bar has that option. The fold
 *  records a past press, so it leaves the instruction out (NY2-14). */
export const WEAK_OPTION_HINT = 'Turn on the option for weak evidence to acknowledge them.';

/** One line of a press: "2026-12-16 01:20 UTC · admin · Archived 1 item."
 *  `undone` is the verb of the press that an undo takes back. */
export function pressLineWords(press: BulkPress, undone?: string | null): string {
  const result = bulkResultLine(press, null, undone).replace(` ${WEAK_OPTION_HINT}`, '');
  return `${utcStamp(press.at)} · ${press.by} · ${result}`;
}

/** The heading of the closed list of the alerts of each rule. */
export const RULE_ALERTS_LABEL = 'Alerts of each rule';

/** The alerts that an Acknowledge of rules wrote, one line for each rule. The
 *  press stated one sum, and no page said which rule it came from (panel
 *  1.6.2, L17). */
function RuleAlerts({ rows }: { rows: NonNullable<BulkPress['rule_alerts']> }) {
  return (
    <details data-testid="press-rule-alerts" className="basis-full">
      <summary className="cursor-pointer select-none text-dim transition-colors duration-120 ease-out hover:text-text">
        {RULE_ALERTS_LABEL}
      </summary>
      <ul className="mt-1 space-y-0.5">
        {rows.map((r) => (
          <li key={r.id} className="min-w-0 break-words">
            {`${r.id} · ${countNoun(r.alerts, 'alert', 'alerts')}`}
          </li>
        ))}
      </ul>
    </details>
  );
}

function errorText(e: unknown): string {
  if (e instanceof ApiError && e.message) return e.message;
  if (e instanceof Error && e.message) return e.message;
  return 'The undo failed. Try again.';
}

export function BulkPressFold({
  onDone,
  onUndoable,
}: {
  onDone?: (press: BulkPress) => void;
  /** Says if a line offers Undo, at each change. */
  onUndoable?: (undoable: boolean) => void;
}) {
  const { toast } = useToast();
  const demo = useDemo();
  const [reload, setReload] = useState(0);
  const [busy, setBusy] = useState<number | null>(null);
  const [error, setError] = useState<{ id: number; text: string } | null>(null);
  // The window starts at each read, so the fold always reads 7 days back.
  const since = useMemo(
    () => new Date(Date.now() - PRESS_FOLD_DAYS * 86_400_000).toISOString(),
    [reload], // eslint-disable-line react-hooks/exhaustive-deps
  );
  // A failed read shows no fold: the list of the page stays. The read starts
  // in a promise, so an error of the call is a failed read too. The call is
  // made in the effect: a call in a later microtask went out after the fold
  // left the page, and a test run printed "ECONNREFUSED 127.0.0.1:3000"
  // (round 2 integration, point 4).
  const read = useAsync(
    () => new Promise<Awaited<ReturnType<typeof listBulkPresses>>>((resolve) =>
      resolve(listBulkPresses({ since, limit: PRESS_FOLD_LIMIT })),
    ),
    [since],
  );
  // A press on this page or another changes the list: the bar announces it.
  useEffect(() => onNeedsYouChanged(() => setReload((n) => n + 1)), []);
  const rows = read.data?.rows ?? [];
  const undoable = rows.some((r) => r.can_undo);
  useEffect(() => onUndoable?.(undoable), [onUndoable, undoable]);
  if (rows.length === 0) return null;
  // An undo names its press by id. A press older than 7 days is not in the
  // list, and the line of its undo keeps "Restored".
  const verbs = new Map(rows.map((r) => [r.press_id, r.verb]));
  const lineOf = (press: BulkPress) =>
    pressLineWords(press, press.undo_of == null ? null : verbs.get(press.undo_of));

  async function undo(press: BulkPress) {
    const blocked = actionsClosed(demo);
    if (blocked) {
      setError({ id: press.press_id, text: blocked });
      return;
    }
    setBusy(press.press_id);
    setError(null);
    try {
      // The undo of a notification press also shows its rows on this page again.
      // For another press it is the plain undo (panel 1.6.2, O12).
      let result = await undoDismissPress(press.press_id);
      // An undo of more than 500 records works in the background.
      while (result.state === 'running') {
        await new Promise((resolve) => window.setTimeout(resolve, POLL_MS));
        result = await getBulkPress(result.press_id);
      }
      toast({ message: bulkResultLine(result, null, press.verb), tone: bulkTone(result) });
      onDone?.(result);
      emitNeedsYouChanged();
    } catch (e) {
      setError({ id: press.press_id, text: errorText(e) });
    } finally {
      setBusy(null);
      setReload((n) => n + 1);
    }
  }

  return (
    <details data-testid="needs-you-presses" className="border-t border-border-strong">
      <summary className="cursor-pointer select-none px-4 py-2.5 text-meta font-medium text-dim transition-colors duration-120 ease-out hover:text-text">
        {pressFoldWords(rows.length)}
      </summary>
      <ol>
        {rows.map((press) => (
          <li
            key={press.press_id}
            data-testid="needs-you-press"
            className="flex flex-wrap items-baseline gap-x-3 gap-y-1 border-t border-border-2 px-4 py-2.5 text-meta text-text-2"
          >
            <span className="min-w-0 break-words"><TimeText text={lineOf(press)} /></span>
            {press.can_undo && (
              <Button
                variant="quiet"
                size="sm"
                loading={busy === press.press_id}
                disabled={busy !== null}
                aria-label={`Undo: ${lineOf(press)}`}
                onClick={() => void undo(press)}
              >
                Undo
              </Button>
            )}
            {error?.id === press.press_id && (
              <PressError as="span" alert text={error.text} className="text-danger" />
            )}
            {(press.rule_alerts?.length ?? 0) > 0 && <RuleAlerts rows={press.rule_alerts ?? []} />}
          </li>
        ))}
      </ol>
    </details>
  );
}
