import { useMemo } from 'react';
import type { NeedsYouItem } from '../../lib/api';
import {
  needsYouAgeOf,
  needsYouPartOf,
  needsYouTypeLabel,
  type NeedsYouAge,
  type NeedsYouPart,
} from '../../lib/needsYouItems';
import { utcStamp, withLocalTime } from '../../lib/timeRange';
import { useConsoleTimeZone } from '../../lib/clock';

// ---------------------------------------------------------------------------
// The timeline of the queue: each item that waits, at the time of its newest
// event, in the lane of its type.
//
// The owner rule puts a timeline or a graph first on a page. The queue was a
// list with no picture, and two current true positives sat at rows 1 and 14
// under items of 139 days (usability study 2026-11-22, B15). The axis holds
// the last 7 days in UTC: the age group "This week". An older item has no
// place on that axis. The column "Older" at the left holds those items, in
// the order of their time, and the column states its count.
//
// A mark is a link to the row of its item on this page. The color of a mark
// is the verdict of the item. The legend holds each mark that the chart
// draws and no other mark (usability study 2026-11-22, C5).
//
// A lane of the column "Older" holds one line. A lane with more marks than
// the line holds shows the first marks and the count of the rest, a link to
// the older items of the list. On the axis, the marks of one lane that share
// a place are one mark with their count. The 6th older mark of a type
// wrapped out of its lane, into the lane below and over the filter chips,
// and marks a few minutes apart covered each other (review 2026-11-23, R25).
// ---------------------------------------------------------------------------

const DAY_MS = 24 * 60 * 60 * 1000;
export const TIMELINE_DAYS = 7;

/** The mark of an item: the key of its color and of its legend entry. */
export type QueueMark = 'true_positive' | 'needs_more_info' | 'campaign' | 'lead' | 'rule';

const MARK: Record<QueueMark, { label: string; className: string; shape: string }> = {
  campaign: { label: 'Campaign', className: 'bg-danger', shape: 'rotate-45 rounded-none' },
  true_positive: { label: 'True positive', className: 'bg-verdict-tp', shape: 'rounded-full' },
  needs_more_info: { label: 'Needs more info', className: 'bg-verdict-nmi', shape: 'rounded-full' },
  lead: { label: 'Lead', className: 'border-2 border-accent bg-transparent', shape: 'rounded-full' },
  rule: { label: 'Rule with open false positives', className: 'bg-verdict-fp', shape: 'rounded-none' },
};

/** The legend order, and the lane order from the top. */
const MARK_ORDER: readonly QueueMark[] = ['campaign', 'true_positive', 'needs_more_info', 'lead', 'rule'];

/** The mark of an item. The one item of the alert groups reads no event and
 *  has no mark. */
export function queueMarkOf(item: Pick<NeedsYouItem, 'type' | 'verdict'>): QueueMark | null {
  if (item.type === 'campaign') return 'campaign';
  if (item.type === 'lead') return 'lead';
  if (item.type === 'rule') return 'rule';
  if (item.type === 'investigation') return item.verdict === 'true_positive' ? 'true_positive' : 'needs_more_info';
  return null;
}

/** The marks that one line of the column "Older" holds. */
const OLDER_FIT = 5;
/** The marks that a longer lane shows before the count of the rest. */
const OLDER_SHOWN = 3;
/** The part of the axis that one place covers: 4 hours of the 7 days. */
const PLACE_SPAN = 1 / 42;

/** The id of the section of one age group of one part of the list. */
export function queueAgeId(part: NeedsYouPart, age: NeedsYouAge): string {
  return `queue-part-${part}-${age}`;
}

/** The id of the row of an item, the target of its mark. */
export function queueRowId(item: Pick<NeedsYouItem, 'type' | 'id'>): string {
  return `queue-${item.type}-${item.id}`.replace(/[^A-Za-z0-9_-]/g, '_');
}

export interface PlacedMark {
  item: NeedsYouItem;
  mark: QueueMark;
  /** The place on the axis, 0 to 1. Null for an item in the column "Older". */
  x: number | null;
}

/** Each item with a mark and its place. `now` is the right end of the axis. */
export function placeQueueMarks(items: readonly NeedsYouItem[], now: number): PlacedMark[] {
  const from = now - TIMELINE_DAYS * DAY_MS;
  const out: PlacedMark[] = [];
  for (const item of items) {
    const mark = queueMarkOf(item);
    if (!mark) continue;
    const t = item.eventAt ? Date.parse(item.eventAt) : Number.NaN;
    const week = needsYouAgeOf(item, now) === 'week' && !Number.isNaN(t) && t >= from;
    out.push({ item, mark, x: week ? Math.min(1, Math.max(0, (t - from) / (now - from))) : null });
  }
  return out;
}

/** The marks of one lane of the axis in their places. A place starts at its
 *  earliest mark and covers PLACE_SPAN. Its target is the item that the list
 *  shows first. */
export function shareQueuePlaces(marks: readonly PlacedMark[]): { at: PlacedMark; marks: PlacedMark[] }[] {
  const order = new Map(marks.map((p, i) => [p, i]));
  const byTime = [...marks].sort((a, b) => (a.x ?? 0) - (b.x ?? 0));
  const places: PlacedMark[][] = [];
  for (const p of byTime) {
    const last = places[places.length - 1];
    if (last && (p.x ?? 0) - (last[0].x ?? 0) < PLACE_SPAN) last.push(p);
    else places.push([p]);
  }
  return places.map((group) => ({
    at: group.reduce((a, b) => ((order.get(b) ?? 0) < (order.get(a) ?? 0) ? b : a)),
    marks: group,
  }));
}

/** A day start closer to now than this has no label: the label "now" holds
 *  that place. At 1024 px the label "11-23" broke into two lines beside
 *  "now" (browser walk 2026-11-23, Q15). */
const NOW_LABEL_SPAN_MS = 12 * 60 * 60 * 1000;

/** The start of each UTC day on the axis, with its place. `label` is null
 *  for a day start next to "now". */
function dayTicks(now: number): { x: number; label: string | null; key: string }[] {
  const from = now - TIMELINE_DAYS * DAY_MS;
  const ticks: { x: number; label: string | null; key: string }[] = [];
  const first = Math.ceil(from / DAY_MS) * DAY_MS;
  for (let t = first; t <= now; t += DAY_MS) {
    const day = new Date(t).toISOString().slice(5, 10);
    ticks.push({ x: (t - from) / (now - from), label: now - t < NOW_LABEL_SPAN_MS ? null : day, key: day });
  }
  return ticks;
}

/** Go to the row or the section of an id on the page. The page shows every
 *  type first when its type filter hides the target. A row takes the focus. */
export type QueueGo = (id: string, block?: 'center' | 'start') => void;

/** The default for a page with no filter: scroll the target into view. */
const scrollToRow: QueueGo = (id, block = 'center') => {
  const target = document.getElementById(id);
  if (!target) return;
  target.scrollIntoView({ block, behavior: 'smooth' });
  if (block === 'center') target.focus({ preventScroll: true });
};

function MarkLink({
  placed,
  shared,
  style,
  onGo,
}: {
  placed: PlacedMark;
  /** Each mark of the place, the mark itself included. */
  shared?: readonly PlacedMark[];
  style?: React.CSSProperties;
  onGo: QueueGo;
}) {
  const { item, mark } = placed;
  const timeZone = useConsoleTimeZone();
  const meta = MARK[mark];
  const when = item.eventAt ? utcStamp(item.eventAt) : 'time unknown';
  const count = shared?.length ?? 1;
  const times = (shared ?? [])
    .map((p) => p.item.eventAt)
    .filter((t): t is string => !!t)
    .sort((a, b) => Date.parse(a) - Date.parse(b));
  const span =
    times.length > 1 ? `Events from ${utcStamp(times[0])} to ${utcStamp(times[times.length - 1])}` : `Event ${when}`;
  return (
    <a
      href={`#${queueRowId(item)}`}
      data-testid="queue-timeline-mark"
      data-mark={mark}
      data-count={count}
      aria-label={
        count > 1
          ? `${meta.label}: ${count} items. ${span}. Go to the row of the first item.`
          : `${needsYouTypeLabel(item.type)}: ${item.title}. Event ${when}. Go to the row.`
      }
      title={withLocalTime(count > 1 ? `${meta.label}: ${count} items. ${span}.` : `${meta.label}: ${item.title}. Event ${when}.`, { timeZone })}
      onClick={(e) => {
        // The page scrolls inside the shell. A hash link alone moves the
        // router, so the mark scrolls the row into view and moves the focus.
        // A row that the type filter hides wrote a hash and moved nothing
        // (review 2026-11-23, R26).
        e.preventDefault();
        onGo(queueRowId(item));
      }}
      style={style}
      className={`block h-[11px] w-[11px] flex-none ${meta.className} ${meta.shape} outline-offset-2 hover:brightness-150 focus-visible:outline focus-visible:outline-2 focus-visible:outline-focus`}
    >
      {count > 1 && (
        <span
          aria-hidden
          className="absolute left-[13px] top-[-3px] font-mono text-micro font-semibold leading-none text-text-2"
        >
          {count}
        </span>
      )}
    </a>
  );
}

/** The words of the "+N" of a lane in the column of the older items. */
export function restLaneWords(label: string, n: number, untimed: boolean): string {
  if (!untimed) return `${label}: ${n} more older items.`;
  return `${label}: ${n} more ${n === 1 ? 'item' : 'items'} with no event time.`;
}

export function QueueTimeline({
  items,
  now,
  onGo = scrollToRow,
}: {
  items: readonly NeedsYouItem[];
  now: number;
  onGo?: QueueGo;
}) {
  const placed = useMemo(() => placeQueueMarks(items, now), [items, now]);
  const ticks = useMemo(() => dayTicks(now), [now]);
  if (placed.length === 0) return null;
  const lanes = MARK_ORDER.filter((m) => placed.some((p) => p.mark === m));
  const older = placed.filter((p) => p.x === null);
  // An item with no event time shows in the column, and the column counts
  // it apart: "Older · 13" counted 7 leads with no event time as old
  // (walk 3 2026-12-06, decide-x3).
  const untimed = older.filter((p) => !p.item.eventAt).length;
  return (
    <section
      aria-label="Timeline of the items that wait"
      data-testid="queue-timeline"
      data-tour="queue-timeline"
      className="mt-3 rounded-panel border border-border bg-surface-1 px-4 pb-2.5 pt-3"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h2 className="text-body font-semibold text-text">Items that wait, by event time</h2>
        {/* The legend holds the marks in use. */}
        <ul data-testid="queue-timeline-legend" className="flex flex-wrap gap-x-3.5 gap-y-1 text-meta text-dim">
          {lanes.map((m) => (
            <li key={m} data-mark={m} className="inline-flex items-center gap-1.5">
              <span aria-hidden className={`block h-[9px] w-[9px] flex-none ${MARK[m].className} ${MARK[m].shape}`} />
              {MARK[m].label}
            </li>
          ))}
        </ul>
      </div>
      <div className="mt-2.5 grid grid-cols-[92px_minmax(0,1fr)] gap-x-3">
        {/* The column of the older items. */}
        <div data-testid="queue-timeline-older" className="border-r border-dashed border-border-strong pr-2">
          <div className="text-meta text-dim">
            Older · {older.length - untimed}
          </div>
          {lanes.map((m) => {
            const lane = older.filter((p) => p.mark === m);
            const shown = lane.length > OLDER_FIT ? lane.slice(0, OLDER_SHOWN) : lane;
            const rest = lane.slice(shown.length);
            const target = rest.length > 0 ? queueAgeId(needsYouPartOf(rest[0].item), 'older') : '';
            // The rest of the lane names what it holds: "Lead: 4 more older
            // items." stood for leads with no event time (walk 4 2026-12-07,
            // decide-y6).
            const restWords = restLaneWords(MARK[m].label, rest.length, rest.every((p) => !p.item.eventAt));
            return (
              <div key={m} data-lane={m} className="flex h-[22px] flex-nowrap items-center gap-1">
                {shown.map((p) => (
                  <MarkLink key={`${p.item.type}:${p.item.id}`} placed={p} onGo={onGo} />
                ))}
                {rest.length > 0 && (
                  <a
                    href={`#${target}`}
                    data-testid="queue-timeline-older-more"
                    aria-label={`${restWords} Go to the older items of the list.`}
                    title={restWords}
                    onClick={(e) => {
                      e.preventDefault();
                      onGo(target, 'start');
                    }}
                    className="font-mono text-micro font-semibold leading-none text-text-2 hover:text-text"
                  >
                    +{rest.length}
                  </a>
                )}
              </div>
            );
          })}
          {/* The line of the day labels under the axis holds the count of
              the items with no event time, so the lanes keep their places. */}
          {untimed > 0 && (
            <div
              data-testid="queue-timeline-untimed"
              title={`${untimed} ${untimed === 1 ? 'item has' : 'items have'} no event time.`}
              className="mt-1 h-[14px] whitespace-nowrap text-micro leading-[14px] text-dim"
            >
              No time · {untimed}
            </div>
          )}
        </div>
        {/* The axis of the last 7 days. */}
        <div className="min-w-0">
          <div className="text-meta text-dim">
            This week · last {TIMELINE_DAYS} days · UTC
          </div>
          <div className="relative">
            {ticks.map((t) => (
              <span
                key={t.key}
                aria-hidden
                className="absolute bottom-0 top-0 border-l border-border-faint"
                style={{ left: `${t.x * 100}%` }}
              />
            ))}
            {lanes.map((m) => (
              <div key={m} data-lane={m} className="relative h-[22px] border-b border-border-faint">
                {shareQueuePlaces(placed.filter((p) => p.mark === m && p.x !== null)).map(({ at, marks }) => (
                  <MarkLink
                    key={`${at.item.type}:${at.item.id}`}
                    placed={at}
                    shared={marks}
                    onGo={onGo}
                    style={{ position: 'absolute', top: 5, left: `calc(${(marks[0].x ?? 0) * 100}% - 5px)` }}
                  />
                ))}
              </div>
            ))}
          </div>
          <div className="relative mt-1 h-[14px] font-mono text-micro text-faint">
            {ticks.map(
              (t) =>
                t.label && (
                  // One line for each label.
                  <span
                    key={t.key}
                    data-testid="queue-timeline-tick"
                    className="absolute -translate-x-1/2 whitespace-nowrap"
                    style={{ left: `${t.x * 100}%` }}
                  >
                    {t.label}
                  </span>
                ),
            )}
            <span className="absolute right-0 font-sans text-micro font-semibold text-dim">now</span>
          </div>
        </div>
      </div>
    </section>
  );
}
