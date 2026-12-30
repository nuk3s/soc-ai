import { useEffect, useRef, useState } from 'react';
import { getByItself, type ByItself, type NeedsYouAlertCounts } from '../../lib/api';
import { byItselfLimit, byItselfRows, byItselfSummary, byItselfWords } from '../../lib/byItself';
import type { Verdict } from '../../lib/types';
import { BY_ITSELF_TITLE, ByItselfList } from './ByItselfList';
import { CountsLine, type CountsLineData } from './CountsLine';

// The counts line at the top of Needs you, with the list of what soc-ai did by
// itself (plan 1.7.0-rc2, P-01 to P-04). The list read of the page gives the
// counts, so the line obeys the time filter of the page. The second read takes
// the range of those counts, so both parts of the line state one range.

export const ALERT_COUNTS_FAILED = 'soc-ai could not read the alert counts of this range.';
export const ALERT_COUNTS_CAPPED = 'The counts hold only the last 30 days of this range.';
export const BY_ITSELF_FAILED = 'soc-ai could not read what it did by itself. The page tries again in 1 minute.';

const LIST_ID = 'needs-you-by-itself';
const WEEK_MS = 7 * 86_400_000;

/** The counts of the server in the props of the line. */
function lineData(a: NeedsYouAlertCounts): CountsLineData {
  const atLeast = a.floor || a.incomplete !== null;
  return {
    groups: { n: a.groups, atLeast },
    events: { n: a.events, atLeast },
    alertsTo: a.href,
    verdicts: Object.entries(a.verdicts).map(([verdict, n]) => ({
      verdict: verdict as Verdict,
      n,
      atLeast,
      to: `${a.href}&verdict=${verdict}`,
    })),
  };
}

/** Why the counts are not whole, or null. */
function limitOf(a: NeedsYouAlertCounts): string | null {
  const words = [a.capped && ALERT_COUNTS_CAPPED, a.incomplete && `This read is incomplete: ${a.incomplete}.`];
  return words.filter(Boolean).join(' ') || null;
}

/** One read of the work: its answer, or null after a failure. */
type Work = { work: ByItself | null };

/** The read of the work that goes with one list read. `now` is the answer when
 *  it came in time, and `later` always ends. */
export interface WorkRead {
  now: Work | null;
  later: Promise<Work>;
}

/** The longest wait of the rows for the read of the work, in milliseconds. */
export const WORK_WAIT_MS = 1500;

/** Read what soc-ai did in the range of the counts. The rows wait for it a short
 *  time, because its words can take one more line, and the rows then moved. */
export async function readWork(
  alerts: NeedsYouAlertCounts | null | undefined,
  own: { since?: string; until?: string },
): Promise<WorkRead | null> {
  // An older server has no counts and no such read.
  if (alerts === undefined) return null;
  const bounds = alerts
    ? { since: alerts.since, until: alerts.range === 'custom' ? alerts.until : undefined }
    : own.since || own.until
      ? own
      : { since: new Date(Date.now() - WEEK_MS).toISOString() };
  const later = getByItself(bounds).then(
    (work): Work => ({ work }),
    (): Work => ({ work: null }),
  );
  let timer = 0;
  const limit = new Promise<null>((resolve) => {
    timer = window.setTimeout(() => resolve(null), WORK_WAIT_MS);
  });
  const now = await Promise.race([later, limit]);
  window.clearTimeout(timer);
  return { now, later };
}

/** The answer of the newest read. An answer of the same range stays while a new
 *  read is on its way, and after a new read that failed. */
function useWork(read: WorkRead | null, viewKey: string): Work | null {
  const [late, setLate] = useState<{ of: WorkRead; answer: Work } | null>(null);
  const kept = useRef<{ key: string; answer: Work } | null>(null);
  useEffect(() => {
    if (!read || read.now) return;
    let live = true;
    void read.later.then((answer) => live && setLate({ of: read, answer }));
    return () => {
      live = false;
    };
  }, [read]);
  const answer = read?.now ?? (late && late.of === read ? late.answer : null);
  const old = kept.current?.key === viewKey ? kept.current.answer : null;
  const shown = answer?.work ? answer : (old ?? answer);
  useEffect(() => {
    if (answer?.work) kept.current = { key: viewKey, answer };
  }, [answer, viewKey]);
  return shown;
}

export function NeedsYouCounts({
  alerts,
  rangeLabel,
  read,
  viewKey,
}: {
  /** The field `alerts` of the list read. Undefined before the read. */
  alerts: NeedsYouAlertCounts | null | undefined;
  /** The range of the page in words, until the server states it. */
  rangeLabel: string;
  /** The read of the work that came with the list. Null before the list. */
  read: WorkRead | null;
  /** The range of the page: an answer of another range does not show. */
  viewKey: string;
}) {
  const [open, setOpen] = useState(false);
  const answer = useWork(read, viewKey);
  const done = answer?.work ?? null;
  const failed = answer !== null && done === null;
  const label = alerts?.label ?? rangeLabel;
  return (
    <div className="flex flex-col gap-2">
      <CountsLine
        rangeLabel={label}
        data={alerts ? lineData(alerts) : null}
        error={alerts ? limitOf(alerts) : alerts === null ? ALERT_COUNTS_FAILED : null}
        byItself={{
          words: done ? byItselfWords(done) : failed ? BY_ITSELF_TITLE : null,
          open,
          onToggle: () => setOpen((v) => !v),
          controls: LIST_ID,
        }}
      />
      {open && (
        <ByItselfList
          id={LIST_ID}
          summary={done ? byItselfSummary(label, done) : null}
          rows={done ? byItselfRows(done) : null}
          limit={done ? byItselfLimit(done.unknown) : null}
          error={failed ? BY_ITSELF_FAILED : null}
        />
      )}
    </div>
  );
}
