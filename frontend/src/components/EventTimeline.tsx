// The Event timeline section (change D).
//
// The step timelines list what the pipeline did, in tool-call order. This
// section lists what happened on the network, in event time: the events
// the run cites, oldest first, grouped into waves. A new wave starts after a
// gap longer than the gap the server names. Every time is UTC, and the section
// says so, because the documents and the queries the server writes are UTC.
//
// The server builds the list from the documents the run already stores, so
// the page makes no grid query. No time is sliced from an ISO string here:
// every time goes through the one formatter in lib/timeRange.ts.
import { formatDuration, utcWindow } from '../lib/timeRange';
import { EVENT_CITED, eventFindingTitle } from '../lib/tooltips';
import type { EventTimeline, EventTimelineEntry, EventTimelineWave } from '../lib/types';
import { AboutFold } from './AboutFold';
import { DocumentChip } from './DocumentDrawer';
import { Panel } from './Panel';
import { UtcTime } from './UtcTime';
import { TimeText } from './TimeText';

// A fact about the row in a quiet tag: no border, no accent (B3).
const CHIP_CLASS = 'rounded-chip bg-surface-3 px-1.5 text-meta text-dim';

function count(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

function seconds(fromIso: string, toIso: string): number | null {
  const a = new Date(fromIso).getTime();
  const b = new Date(toIso).getTime();
  return Number.isNaN(a) || Number.isNaN(b) ? null : (b - a) / 1000;
}

/** The meta of the section header: "5 events · 2 waves · UTC". One wave groups
 *  nothing, so the header then states no wave: "5 events · UTC" (CI-17). */
export function eventTimelineMeta(timeline: EventTimeline): string {
  const waves = timeline.waves.length;
  return [count(timeline.entries.length, 'event', 'events'), waves === 1 ? '' : count(waves, 'wave', 'waves'), 'UTC']
    .filter(Boolean)
    .join(' · ');
}

function intro(timeline: EventTimeline): string {
  const what =
    timeline.basis === 'hunt'
      ? 'This list shows the events that the findings cite, in the order of their event time.'
      : timeline.basis === 'finding'
        ? 'This list shows the events that the finding cites and the events that the verdict cites, in the order of their event time.'
        : timeline.basis === 'hunt_subject'
          ? 'This list shows the events that soc-ai loaded for this investigation and the events that the verdict cites, in the order of their event time.'
          : 'This list shows the alert and the events that the verdict cites, in the order of their event time.';
  return (
    `${what} The times are UTC. A new wave starts after a gap of more than ` +
    `${timeline.gapMinutes} minutes between two events on this list. ` +
    'A wave groups events by time only.'
  );
}

function ends(source?: string | null, destination?: string | null, host?: string | null): string | null {
  if (source && destination) return `${source} → ${destination}`;
  if (source) return `from ${source}`;
  if (destination) return `to ${destination}`;
  if (host) return `on ${host}`;
  return null;
}

// The header of the section states the count of the list, so the line of the
// one wave does not state the same count again (HHC-14).
function waveLine(wave: EventTimelineWave, only: boolean): string {
  const parts = [utcWindow(wave.start, wave.end, { seconds: true })];
  if (!only) parts.push(count(wave.documents, 'event', 'events'));
  const flow = ends(wave.sources.join(', '), wave.destinations.join(', '));
  if (flow) parts.push(flow);
  return parts.join(' · ');
}

function EntryRow({ entry, markCited }: { entry: EventTimelineEntry; markCited: boolean }) {
  const lasted = entry.end ? seconds(entry.at, entry.end) : null;
  const flow = ends(entry.source, entry.destination, entry.host);
  return (
    <li data-testid="event-row" className="px-4 py-2 text-body">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <UtcTime className="font-mono text-meta text-text-2" iso={entry.at} />
        {entry.dataset && <span className="font-mono text-meta text-dim">{entry.dataset}</span>}
        {flow && <span className="font-mono text-meta text-dim">{flow}</span>}
        {lasted != null && lasted > 0 && <span className="text-meta text-dim">{`lasted ${formatDuration(lasted)}`}</span>}
        {markCited && entry.cited && (
          <span className={CHIP_CLASS} title={EVENT_CITED}>
            cited
          </span>
        )}
        {entry.findings.map((ordinal) => (
          <span key={ordinal} className={CHIP_CLASS} title={eventFindingTitle(ordinal + 1)}>
            {`F${ordinal + 1}`}
          </span>
        ))}
        {/* The id in the look of a DataToken, the look of the ids that the
            verdict cites in the brief (B3). */}
        <DocumentChip id={entry.id} />
      </div>
      {/* The server falls back to the dataset for an event with no words of
          its own. The first line prints the dataset (HHC-14). */}
      {entry.label && entry.label !== entry.dataset && (
        // The label is attacker-written text, shown whole. React escapes it.
        <div className="mt-0.5 whitespace-pre-wrap break-words text-text">{entry.label}</div>
      )}
    </li>
  );
}

/** The Event timeline of an investigation or a hunt. */
export function EventTimelinePanel({ timeline }: { timeline: EventTimeline }) {
  // The cited chip marks a row only when some rows are not cited: on a list
  // where every row is cited, the chip says nothing.
  const markCited = timeline.entries.some((e) => !e.cited);
  const byWave = new Map<number, EventTimelineEntry[]>();
  for (const e of timeline.entries) byWave.set(e.wave, [...(byWave.get(e.wave) ?? []), e]);
  return (
    <Panel>
      {timeline.waves.map((wave, i) => {
        const previous = i > 0 ? timeline.waves[i - 1] : null;
        const gap = previous ? seconds(previous.end, wave.start) : null;
        return (
          // The gap line belongs to the wave it opens. It sat above the rule
          // of the wave header, so it read as the last line of the wave
          // before (review 2026-11-12). It now sits under the header.
          <section key={wave.n} data-testid="event-wave" className="border-t border-border-2 pt-1 first:border-t-0">
            <div className="flex flex-wrap items-baseline gap-x-2 px-4 pt-2">
              <span className="text-body font-semibold text-text">{`Wave ${wave.n}`}</span>
              <span className="font-mono text-meta text-dim"><TimeText text={waveLine(wave, timeline.waves.length === 1)} /></span>
            </div>
            {previous && gap != null && (
              <p data-testid="event-wave-gap" className="px-4 pt-0.5 text-meta italic text-faint">
                {`This wave starts ${formatDuration(gap)} after wave ${previous.n} ends.`}
              </p>
            )}
            <ul>
              {(byWave.get(wave.n) ?? []).map((e) => (
                <EntryRow key={e.id} entry={e} markCited={markCited} />
              ))}
            </ul>
          </section>
        );
      })}
      {(timeline.untimed > 0 || timeline.omitted > 0) && (
        <div className="border-t border-border-2 px-4 py-2.5 text-meta text-dim">
          {timeline.untimed > 0 && (
            <p>
              {timeline.untimed === 1
                ? 'soc-ai holds no event time for 1 cited event. It is not on this list.'
                : `soc-ai holds no event time for ${timeline.untimed} cited events. They are not on this list.`}
            </p>
          )}
          {timeline.omitted > 0 && (
            <p>
              {timeline.omitted === 1
                ? `This list stops at ${timeline.entries.length} events. 1 later event is not on it.`
                : `This list stops at ${timeline.entries.length} events. ${timeline.omitted} later events are not on it.`}
            </p>
          )}
        </div>
      )}
      {/* The fixed explainer of the list, closed, at the end (triage-8). It
          stood before the first event on every investigation. */}
      <AboutFold testId="event-timeline-about" className="border-t border-border-2 px-4 py-2">
        {intro(timeline)}
      </AboutFold>
    </Panel>
  );
}
