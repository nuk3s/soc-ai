import { Fragment, useMemo } from 'react';
import { SectionHead } from '../ui/SectionHead';
import { Link } from 'react-router-dom';
import { verdictLabel } from '../../lib/labels';
import { plural } from '../../lib/plural';
import { utcStamp, withLocalTime } from '../../lib/timeRange';
import type { EntityTimelineItem } from '../../lib/types';
import { useConsoleTimeZone } from '../../lib/clock';
import { TimeText } from '../TimeText';

// ---------------------------------------------------------------------------
// The records of an entity on a time axis: each investigation and each hunt
// finding that names the value, at its time, in the lane of its verdict.
//
// The owner rule puts a timeline or a graph first on a page. The entity page
// was a header and a list of cards (usability study 2026-11-22). The list
// stays under this chart: the chart shows when the records fell, and the
// list holds their words.
//
// The axis fits the records: it starts at the oldest record and ends at the
// newest one. A mark is a link to its record. The records of one place share
// a mark with a count (groupRecords). The legend holds each mark
// that the chart draws and no other mark.
// ---------------------------------------------------------------------------

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

export type RecordMark = 'true_positive' | 'needs_more_info' | 'false_positive' | 'other' | 'hunt_finding';

const MARK: Record<RecordMark, { label: string; className: string; shape: string }> = {
  true_positive: { label: 'True positive', className: 'bg-verdict-tp', shape: 'rounded-full' },
  needs_more_info: { label: 'Needs more info', className: 'bg-verdict-nmi', shape: 'rounded-full' },
  false_positive: { label: 'False positive', className: 'bg-verdict-fp', shape: 'rounded-full' },
  other: { label: 'Investigation with another verdict', className: 'bg-verdict-untriaged', shape: 'rounded-full' },
  hunt_finding: { label: 'Hunt finding', className: 'border-2 border-accent bg-transparent', shape: 'rotate-45 rounded-none' },
};

/** The legend order, and the lane order from the top. */
const MARK_ORDER: readonly RecordMark[] = ['true_positive', 'needs_more_info', 'false_positive', 'other', 'hunt_finding'];

export function recordMarkOf(item: Pick<EntityTimelineItem, 'kind' | 'verdict'>): RecordMark {
  if (item.kind === 'hunt_finding') return 'hunt_finding';
  if (item.verdict === 'true_positive' || item.verdict === 'needs_more_info' || item.verdict === 'false_positive') {
    return item.verdict;
  }
  return 'other';
}

export interface PlacedRecord {
  item: EntityTimelineItem;
  mark: RecordMark;
  /** The place on the axis, 0 to 1. */
  x: number;
}

export interface RecordAxis {
  from: number;
  to: number;
  /** The time of the oldest and of the newest record. */
  first: number;
  last: number;
  placed: PlacedRecord[];
}

/** The axis and the place of each record. A record with no time has no
 *  place. The axis has a margin of one hour at each end, or of 4% of the
 *  period for a long period, so no mark sits on the border. */
export function placeRecords(items: readonly EntityTimelineItem[]): RecordAxis | null {
  const timed = items
    .map((item) => ({ item, t: Date.parse(item.ts) }))
    .filter((r) => !Number.isNaN(r.t));
  if (timed.length === 0) return null;
  const min = Math.min(...timed.map((r) => r.t));
  const max = Math.max(...timed.map((r) => r.t));
  const margin = Math.max(HOUR_MS, (max - min) * 0.04);
  const from = min - margin;
  const to = max + margin;
  return {
    from,
    to,
    first: min,
    last: max,
    placed: timed.map(({ item, t }) => ({ item, mark: recordMarkOf(item), x: (t - from) / (to - from) })),
  };
}

/** The ticks of the axis: the start of each UTC day, of each sixth hour for a
 *  period under two days, or of each hour for a period under 12 hours. At
 *  most eight ticks. */
export function recordTicks(from: number, to: number): { x: number; label: string }[] {
  const span = to - from;
  let step = span < 12 * HOUR_MS ? HOUR_MS : span < 2 * DAY_MS ? 6 * HOUR_MS : DAY_MS;
  while (span / step > 8) step *= 2;
  const ticks: { x: number; label: string }[] = [];
  for (let t = Math.ceil(from / step) * step; t <= to; t += step) {
    const iso = new Date(t).toISOString();
    ticks.push({ x: (t - from) / span, label: step < DAY_MS ? `${iso.slice(5, 10)} ${iso.slice(11, 16)}` : iso.slice(5, 10) });
  }
  return ticks;
}

function markTitle(item: EntityTimelineItem): string {
  const kind =
    item.kind === 'hunt_finding' ? 'Hunt finding' : `Investigation, ${verdictLabel(item.verdict ?? 'untriaged').toLowerCase()}`;
  return `${kind}: ${item.title || 'no title'}. ${utcStamp(item.ts)}.`;
}

/** The widest distance on the axis between two records of one lane that
 *  share a mark. A mark is 11 pixels wide, and 1.5% of a chart 730 pixels
 *  wide is 11 pixels: marks that are closer lie on one another. */
const SAME_PLACE = 0.015;

/** One mark of the chart: the records of one lane at one place. */
export interface RecordGroup {
  mark: RecordMark;
  /** The place of the mark on the axis, 0 to 1: the middle of its records. */
  x: number;
  /** The records of the mark, the oldest first. */
  records: PlacedRecord[];
  /** The record the mark opens: the newest one, or the first of the list
   *  under the chart when two records have one time. */
  open: PlacedRecord;
}

/**
 * The marks of the chart. Two investigations of 198.51.100.77 at one second
 * drew one mark on the other: the second record could not be opened from the
 * chart, and nothing stated that the mark held two (walk O10). The records of
 * one lane closer than SAME_PLACE share one mark, with a count and a title
 * that lists each record, as the volume chart of the host page does for its
 * departures.
 */
export function groupRecords(placed: readonly PlacedRecord[]): RecordGroup[] {
  const groups: RecordGroup[] = [];
  for (const mark of MARK_ORDER) {
    // The index keeps the order of the list under the chart on a tie.
    const lane = placed
      .map((p, i) => ({ p, i }))
      .filter(({ p }) => p.mark === mark)
      .sort((a, b) => a.p.x - b.p.x || a.i - b.i);
    let run: typeof lane = [];
    const close = () => {
      if (run.length === 0) return;
      const open = run.reduce((best, r) => (r.p.x > best.p.x || (r.p.x === best.p.x && r.i < best.i) ? r : best));
      groups.push({
        mark,
        x: (run[0].p.x + run[run.length - 1].p.x) / 2,
        records: run.map((r) => r.p),
        open: open.p,
      });
      run = [];
    };
    for (const r of lane) {
      if (run.length > 0 && r.p.x - run[0].p.x > SAME_PLACE) close();
      run.push(r);
    }
    close();
  }
  return groups;
}

/** The time that places each type of record on the axis. The line under the
 *  header of the page reads the time soc-ai wrote a record, and an
 *  investigation of an old event sat 46 days before it (walk O10). */
function basisWords(placed: readonly PlacedRecord[]): string {
  const words = ['The axis is in UTC.'];
  if (placed.some((p) => p.item.kind !== 'hunt_finding')) {
    words.push('The chart puts each investigation at the time of its event.');
  }
  if (placed.some((p) => p.item.kind === 'hunt_finding')) {
    words.push('The chart puts each hunt finding at the time soc-ai made its hunt.');
  }
  return words.join(' ');
}

/** The bound of the read in words, or null when the read holds every
 *  investigation. GET /entity sends the newest investigations of a value up
 *  to a limit, and its summary counts all of them. The chart stated "50
 *  records" over the period of the newest 50, and no text stated the bound
 *  (review R21). */
export function recordBoundWords(
  items: readonly EntityTimelineItem[],
  total: number | null | undefined,
  value: string,
): string | null {
  const shown = items.filter((i) => i.kind !== 'hunt_finding').length;
  if (typeof total !== 'number' || total <= shown) return null;
  return `The chart holds the newest ${shown.toLocaleString()} of the ${total.toLocaleString()} investigations that name ${value}.`;
}

export function RecordTimeline({
  items,
  value,
  investigationTotal,
}: {
  items: readonly EntityTimelineItem[];
  value: string;
  /** The count of every investigation that names the value: the summary of
   *  the read. The chart states the bound when the read holds fewer. */
  investigationTotal?: number | null;
}) {
  const timeZone = useConsoleTimeZone();
  const axis = useMemo(() => placeRecords(items), [items]);
  const ticks = useMemo(() => (axis ? recordTicks(axis.from, axis.to) : []), [axis]);
  const groups = useMemo(() => (axis ? groupRecords(axis.placed) : []), [axis]);
  if (!axis) return null;
  const bound = recordBoundWords(items, investigationTotal, value);
  const lanes = MARK_ORDER.filter((m) => axis.placed.some((p) => p.mark === m));
  const grouped = groups.some((g) => g.records.length > 1);
  return (
    <section
      aria-label={`Timeline of the records that name ${value}`}
      data-testid="record-timeline"
      className="rounded-panel border border-border bg-surface-1 px-4 pb-2.5 pt-3"
    >
      {/* One section recipe on the entity page (review 2026-12-06, round 4,
          fC). The legend holds the marks in use. */}
      <SectionHead
        flush
        title="Records by time"
        noteTestId="record-timeline-count"
        note={
          <TimeText
            text={
              axis.first === axis.last
                ? `${plural(axis.placed.length, 'record')}, ${utcStamp(new Date(axis.first).toISOString())}`
                : `${plural(axis.placed.length, 'record')}, ${utcStamp(new Date(axis.first).toISOString())} to ${utcStamp(new Date(axis.last).toISOString())}`
            }
          />
        }
        actions={
          <ul data-testid="record-timeline-legend" className="flex flex-wrap gap-x-3.5 gap-y-1 text-meta text-dim">
            {lanes.map((m) => (
              <li key={m} data-mark={m} className="inline-flex items-center gap-1.5">
                <span aria-hidden className={`block h-[9px] w-[9px] flex-none ${MARK[m].className} ${MARK[m].shape}`} />
                {MARK[m].label}
              </li>
            ))}
          </ul>
        }
      />
      {bound && (
        <p data-testid="record-timeline-bound" className="mt-1 break-words text-meta text-text-2">
          {bound}
        </p>
      )}
      <div className="relative mt-2.5">
        {ticks.map((t) => (
          <span
            key={t.label}
            aria-hidden
            className="absolute bottom-0 top-0 border-l border-border-faint"
            style={{ left: `${t.x * 100}%` }}
          />
        ))}
        {lanes.map((m) => (
          <div key={m} data-lane={m} className="relative h-[22px] border-b border-border-faint">
            {groups
              .filter((g) => g.mark === m)
              .map((g, i) => {
                const n = g.records.length;
                const titles = g.records.map((r) => markTitle(r.item));
                return (
                  <Fragment key={`${g.open.item.link}-${i}`}>
                    <Link
                      to={g.open.item.link.replace(/^\/app/, '')}
                      data-testid="record-timeline-mark"
                      data-mark={m}
                      data-count={n}
                      aria-label={
                        n === 1
                          ? `${titles[0]} Open the record.`
                          : `${n} records. ${titles.join(' ')} Open the newest record.`
                      }
                      title={withLocalTime(titles.join('\n'), { timeZone })}
                      style={{ position: 'absolute', top: 5, left: `calc(${g.x * 100}% - 5px)` }}
                      className={`block h-[11px] w-[11px] ${MARK[m].className} ${MARK[m].shape} outline-offset-2 hover:brightness-150 focus-visible:outline focus-visible:outline-2 focus-visible:outline-focus`}
                    />
                    {n > 1 && (
                      <span
                        aria-hidden
                        data-testid="record-timeline-mark-count"
                        style={{ position: 'absolute', top: 5, left: `calc(${g.x * 100}% + 9px)` }}
                        className="font-mono text-micro font-semibold leading-[11px] text-text-2"
                      >
                        {n}
                      </span>
                    )}
                  </Fragment>
                );
              })}
          </div>
        ))}
      </div>
      <div className="relative mt-1 h-[14px] font-mono text-micro text-faint">
        {ticks.map((t) => (
          <span key={t.label} className="absolute -translate-x-1/2 whitespace-nowrap" style={{ left: `${t.x * 100}%` }}>
            {t.label}
          </span>
        ))}
      </div>
      {/* The way to read the chart is in a closed fold, as on the campaign
          page: the first screen held a generic explainer under the chart
          (review 2026-12-06, objects-f13). */}
      <details data-testid="record-timeline-help" className="mt-2 text-meta text-dim">
        <summary className="cursor-pointer select-none text-meta text-dim transition-colors duration-120 ease-out hover:text-text">
          How to read the chart
        </summary>
        <p className="mt-1.5 max-w-[80ch]">
          <span data-testid="record-timeline-basis">{basisWords(axis.placed)}</span> Select a mark to open its record.
          {grouped && (
            <>
              {' '}
              <span data-testid="record-timeline-group-note">
                A mark with a number holds more than one record. The mark opens the newest one. The list under the chart
                holds each record.
              </span>
            </>
          )}
        </p>
      </details>
    </section>
  );
}
