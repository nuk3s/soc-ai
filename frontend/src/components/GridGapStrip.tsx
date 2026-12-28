import { AlertTriangle } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';

import { getGridGaps } from '../lib/api';
import { cn } from '../lib/cn';
import { noticeLanded } from '../lib/noticeWait';
import { plural } from '../lib/plural';
import { rangeToSinceUntil, utcStamp } from '../lib/timeRange';
import type { GridGap, GridGaps } from '../lib/types';
import { useAsync, type UseAsyncResult } from '../lib/useAsync';
import { GridGapReviewDrawer } from './GridGapReview';
import { Button } from './ui/Button';
import type { CustomRange } from './TimeRangeFilter';
import { TimeText } from './TimeText';

// ---------------------------------------------------------------------------
// The grid gap strip.
//
// The range grid was down from Oct 15 13:36 UTC to Oct 19 10:15 UTC. After it
// came back, every windowed page counted the hole as a quiet grid: zero alerts,
// zero hunts and flat host charts, with nothing on the page to say the grid
// had sent no data. The backend keeps a ledger of grid gaps. This strip names
// each gap that overlaps the page window, one line per gap.
//
// The strip states only a gap the server recorded. It shows nothing before the
// first answer, when the read fails, and when the window holds no gap. While a
// new window loads, the lines of the last answer stay: the strip left the page
// and came back at each press on the time filter, and the page moved. The grid
// health banner reports a failed read, and the strip does not repeat it.
//
// A closed gap that wrote hits offers "Review N hits in this gap". The link
// opens the review drawer (GridGapReview.tsx), where one confirm marks them
// benign. The first sweep after the range outage wrote eight false hits, and
// the operator marked them one by one (dogfood 2026-10-19, R3-I2, R4-I3).
// ---------------------------------------------------------------------------

/** The strip re-reads the ledger on this cadence while no gap is open. */
export const REFETCH_MS = 300_000;

/** The cadence while a gap is open. The line "The grid is unreadable" stood
 *  over a fresh list for up to 5 minutes after the grid came back (panel of
 *  1.6.2, M12). */
const OPEN_GAP_MS = 60_000;

/** A gap edge in the console's one absolute format, UTC with its zone:
 *  "2026-10-15 13:36 UTC". The strip said "Oct 18 14:00 UTC" above a
 *  Dashboard panel that said "2026-10-19 09:15 EDT" (dogfood 2026-10-19,
 *  V1-S5). The one format is UTC since round 3, T3. */
export function gapTime(iso: string): string {
  return utcStamp(iso);
}

/** The plane of a sweep gap as the console writes it. The server holds the
 *  same words (soc_ai.store.grid_gaps.plane_words). */
const PLANE_WORDS: Record<string, string> = { connection_rate: 'network flow' };

function planeWords(plane: string | null): string {
  if (!plane) return 'grid';
  return PLANE_WORDS[plane] ?? plane.replace(/_/g, ' ');
}

/** The note of an operator gap, with one stop at the end. */
function noteSentence(detail: string | null | undefined): string {
  const text = (detail ?? '').trim();
  if (!text) return '';
  return ` Note: ${/[.!?]$/.test(text) ? text : `${text}.`}`;
}

/** The length of a gap: whole hours from one hour up ("93 h"), else whole
 *  minutes ("45 min"). A gap the ledger recorded is never "0 min". */
export function gapDuration(seconds: number): string {
  if (seconds >= 3_600) return `${Math.round(seconds / 3_600)} h`;
  return `${Math.max(1, Math.round(seconds / 60))} min`;
}

/** The seconds of a gap. The server value is the source. The edges are the
 *  fallback for a row that does not carry it. */
function gapSeconds(gap: GridGap, now: number): number {
  if (Number.isFinite(gap.duration_s)) return gap.duration_s;
  const start = new Date(gap.started_at).getTime();
  const end = gap.ended_at ? new Date(gap.ended_at).getTime() : now;
  return Math.max(0, (end - start) / 1_000);
}

/** The last sentence of a line on a page with the window of the strip. */
const WINDOW_TAIL = 'Counts in this window are incomplete.';

/** The line for one gap. It names the type of the gap, the way the bell and
 *  the hints do. The strip said "No grid data" over a sweep gap that the
 *  bell named "no network flow documents" (dogfood 2026-10-19, V1-S6).
 *
 *  probe: "The grid was unreadable from A to B (93 h)."
 *  sweep: "Most hosts sent no network flow documents from A to B (20 h)."
 *  operator: "An operator recorded a grid gap from A to B (93 h). Note: ..."
 *  Each line ends "Counts in this window are incomplete." An open gap reads
 *  "since A (93 h so far)". A source this build does not know reads "No
 *  grid data from A to B". */
export function gapSentence(gap: GridGap, now: number = Date.now(), tail: string = WINDOW_TAIL): string {
  const length = gapDuration(gapSeconds(gap, now));
  const open = gap.open || gap.ended_at == null;
  const span = open
    ? `since ${gapTime(gap.started_at)} (${length} so far)`
    : `from ${gapTime(gap.started_at)} to ${gapTime(gap.ended_at as string)} (${length})`;
  switch (gap.source) {
    case 'probe':
      return `The grid ${open ? 'is' : 'was'} unreadable ${span}. ${tail}`;
    case 'sweep':
      return `Most hosts ${open ? 'send' : 'sent'} no ${planeWords(gap.plane)} documents ${span}. ${tail}`;
    case 'operator':
      return `An operator recorded a grid gap ${span}.${noteSentence(gap.detail)} ${tail}`;
    default:
      return `No grid data ${span}. ${tail}`;
  }
}

/** The most gaps that the strip states one line each. More gaps fold into one
 *  line with "Show the gaps". The range grid held 29 gaps in 7 days, and 29
 *  lines of about 590 px put the list below a window of 900 px (range
 *  2026-12-21, R2C-03). */
export const MAX_GAP_LINES = 2;

/** The one line of more than :data:`MAX_GAP_LINES` gaps: the count, the span
 *  from the first start to the last end, and the hits that wait for review. */
export function gapsFoldSentence(gaps: readonly GridGap[], tail: string = WINDOW_TAIL): string {
  const starts = gaps.map((g) => g.started_at).sort();
  const open = gaps.some((g) => g.open || g.ended_at == null);
  const ends = gaps.flatMap((g) => (g.ended_at ? [g.ended_at] : [])).sort();
  const span = open
    ? `from ${gapTime(starts[0])} to now`
    : `from ${gapTime(starts[0])} to ${gapTime(ends[ends.length - 1])}`;
  const hits = gaps.reduce((n, g) => n + (g.open ? 0 : (g.hits_to_review ?? 0)), 0);
  const review = hits > 0 ? ` ${plural(hits, 'hit')} in these gaps ${hits === 1 ? 'waits' : 'wait'} for review.` : '';
  return `The grid has ${gaps.length} gaps ${span}. ${tail}${review}`;
}

/** The read of the gaps for a page with a list. The page owns it, so its list
 *  can wait for `landed()` before the rows show (lib/noticeWait). Call it
 *  before the read of the list: the effects of a page run in their order. */
export function useGridGaps(range: string, custom?: CustomRange | null) {
  const landed = useRef<Promise<void>>(Promise.resolve());
  // The window converts INSIDE the loader. A preset then keeps the same deps
  // on every render, and each poll re-anchors "now".
  const read = useAsync(
    () => {
      const answer = getGridGaps(rangeToSinceUntil(range, custom));
      landed.current = noticeLanded(answer);
      return answer;
    },
    [range, custom?.from, custom?.to],
    { refetchInterval: REFETCH_MS },
  );
  return { read, landed: () => landed.current };
}

interface Props {
  /** The page window: a preset such as "24h", or "custom". */
  range: string;
  custom?: CustomRange | null;
  className?: string;
  /** The read of the page, when the page reads the same window. The strip
   *  then sends no read of its own. The host page sent the same read twice. */
  read?: UseAsyncResult<GridGaps>;
  /** The last sentence of each line: what the gap makes incomplete. Needs you
   *  reads 24 hours under its own time filter, and there "this window" read as
   *  the window of the page (dogfood 2026-12-16). */
  tail?: string;
  /** True when a line above the strip says that the grid is down. The strip then
   *  leaves out the open gap of the same fault (panel 1.6.2, decision 6). */
  gridFaultShown?: boolean;
}

export function GridGapStrip({ range, custom, className, read, tail, gridFaultShown = false }: Props) {
  // The window converts INSIDE the loader. A preset then keeps the same deps
  // on every render, and each poll re-anchors "now".
  const own = useAsync(
    () => (read ? Promise.resolve(null) : getGridGaps(rangeToSinceUntil(range, custom))),
    [range, custom?.from, custom?.to, read === undefined],
    { refetchInterval: read ? undefined : REFETCH_MS },
  );
  const ledger = read ?? own;
  // The gap whose review drawer is open. The drawer sits outside the strip, so
  // a read of the ledger after a mark does not close it.
  const [reviewing, setReviewing] = useState<number | null>(null);
  // More than MAX_GAP_LINES gaps fold into one line until the operator opens them.
  const [showAll, setShowAll] = useState(false);
  // A test double or an older server can answer with another shape.
  const served = ledger.data?.gaps;
  const all = Array.isArray(served) ? served : [];
  const isOpen = (g: GridGap) => g.open || g.ended_at == null;
  const open = all.some(isOpen);
  const gaps = gridFaultShown ? all.filter((g) => !(g.source === 'probe' && isOpen(g))) : all;
  const { poll } = ledger;
  useEffect(() => {
    if (!open || !poll) return;
    const timer = setInterval(() => {
      if (!document.hidden) poll();
    }, OPEN_GAP_MS);
    return () => clearInterval(timer);
  }, [open, poll]);
  const hidden = ledger.error || gaps.length === 0;

  return (
    <>
      {!hidden && (
        <div
          role="status"
          data-testid="grid-gap-strip"
          data-tour="grid-gap"
          className={cn(
            // A note of a state of the grid, in the neutral frame. Amber
            // marks a wait on the analyst (review 2026-12-05, hunt-f12).
            'flex items-start gap-2 rounded-panel border border-border-2 bg-surface-1 px-3.5 py-2.5 text-body leading-[1.5] text-text-2',
            className,
          )}
        >
          <AlertTriangle size={14} className="mt-1 flex-none text-dim" />
          <div className="min-w-0 flex-1">
            {gaps.length > MAX_GAP_LINES && (
              <div data-testid="grid-gap-fold">
                <TimeText text={gapsFoldSentence(gaps, tail)} />{' '}
                <Button
                  variant="quiet"
                  data-testid="grid-gap-toggle"
                  aria-expanded={showAll}
                  onClick={() => setShowAll((v) => !v)}
                >
                  {showAll ? 'Hide the gaps' : `Show the ${gaps.length} gaps`}
                </Button>
              </div>
            )}
            {(gaps.length <= MAX_GAP_LINES || showAll) && gaps.map((gap) => {
              const toReview = gap.open ? 0 : (gap.hits_to_review ?? 0);
              return (
                <div key={gap.id} data-testid="grid-gap" title={gap.detail}>
                  <TimeText text={gapSentence(gap, Date.now(), tail)} />
                  {toReview > 0 && (
                    <>
                      {' '}
                      <button
                        type="button"
                        data-testid="grid-gap-review"
                        onClick={() => setReviewing(gap.id)}
                        className="font-semibold text-accent hover:underline"
                      >
                        {`Review ${plural(toReview, 'hit')} in this gap`}
                      </button>
                    </>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
      {/* Mounted only while open: the drawer needs the shell, and a page
          with no gap to review needs nothing. */}
      {reviewing !== null && (
        <GridGapReviewDrawer
          gapId={reviewing}
          onClose={() => setReviewing(null)}
          onChanged={ledger.refetch}
        />
      )}
    </>
  );
}
