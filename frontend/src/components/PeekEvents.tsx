import { useState } from 'react';
import { AlertTriangle, Check, ChevronRight } from 'lucide-react';
import { bucketEvents } from '../lib/alertEventBuckets';
import type { AlertEvent } from '../lib/types';
import { DocumentChip } from './DocumentDrawer';
import { EventHold, LostEscalate } from './EventNotes';
import { FlowBadge } from './FlowBadge';
import { LoadingInline } from './States';
import { Button } from './ui/Button';
import { UtcTime } from './UtcTime';

// The events of an alert group in the drawer (panel 1.6.2, M21). The drawer of
// a group with no verdict named the group and none of its events, so the
// analyst closed it to read a time or a port. A row of the list holds seven
// columns, and the drawer is 620 px wide, so each event is one line here.

/** The lines that show before "Show N more lines". */
const FIRST_LINES = 5;

/** The events of the group, as the page read them. */
export interface PeekFeed {
  /** Undefined until the first read lands. */
  events: AlertEvent[] | undefined;
  loading: boolean;
  error?: string;
  /** The grid can hold more events than the page read. */
  more: boolean;
  loadingMore: boolean;
  /** The acknowledges of this session, by event id. */
  acks: Record<string, 'pending' | 'done'>;
  onRetry: () => void;
  onMore: () => void;
}

/** A value of the wire, or null for the dash that the server sends for none. */
const real = (v?: string | null): string | null => {
  const t = v?.trim();
  return t && t !== '\u2014' ? t : null;
};

function EventLine({ events, first, last, state, held }: {
  events: AlertEvent[];
  first?: string;
  last?: string;
  state: string;
  /** An event of the line is open, so the note of the hold applies. */
  held: boolean;
}) {
  const ev = events[0];
  const n = events.length;
  const host = real(ev.host);
  const hostIp = real(ev.hostIp);
  const time = <UtcTime testId="peek-event-time" iso={n > 1 ? first : ev.ts} to={n > 1 && first !== last ? last : undefined} />;
  return (
    <li data-testid="peek-event" className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 py-1.5 text-meta text-dim">
      {ev.id ? (
        <DocumentChip
          id={ev.id}
          at={ev.ts}
          label={time}
          title={n > 1 ? 'Open the newest event of this line.' : 'Open the whole event.'}
        />
      ) : (
        <span className="font-mono">{time}</span>
      )}
      {(real(ev.src) || real(ev.dst)) && <FlowBadge src={ev.src} dst={ev.dst} port={ev.port} />}
      {(host || hostIp) && (
        <span className="min-w-0 [overflow-wrap:anywhere]">
          on <span className="font-mono">{[host, hostIp].filter(Boolean).join(' · ')}</span>
        </span>
      )}
      {n > 1 && (
        <span className="flex-none font-mono text-faint" title={`This line holds ${n} identical events.`}>
          ×{n}
        </span>
      )}
      {state && (
        <span className="inline-flex flex-none items-center gap-1">
          <Check size={11} aria-hidden /> {state}
        </span>
      )}
      {ev.holdNote && held && <EventHold note={ev.holdNote} className="basis-full" />}
      {ev.escalationNote && <LostEscalate note={ev.escalationNote} className="basis-full" />}
    </li>
  );
}

/** Mount it with the key of the group, so the next group starts with its
 *  first lines. */
export function PeekEvents({ feed }: { feed: PeekFeed }) {
  const { events, loading, error, more, loadingMore, acks, onRetry, onMore } = feed;
  const [all, setAll] = useState(false);
  // What Security Onion holds on the event, or what this session wrote.
  const acked = (ev: AlertEvent): boolean => ev.acknowledged || (!!ev.id && acks[ev.id] === 'done');
  const stateOf = (ev: AlertEvent): string => (ev.escalated ? 'On a case' : acked(ev) ? 'Acknowledged' : '');

  if (error && !loading) {
    return (
      <div role="alert" className="flex items-center gap-2.5 text-meta text-text-2">
        <AlertTriangle size={12} className="flex-none text-dim" aria-hidden />
        <span className="min-w-0 break-words">Could not load the events for this group. {error}</span>
        <Button onClick={onRetry}>Retry</Button>
      </div>
    );
  }
  if (!events) {
    return (
      <div className="text-meta text-faint">
        <LoadingInline size={11}>Loading events</LoadingInline>
      </div>
    );
  }
  if (events.length === 0) return <div className="text-meta text-faint">No events in window.</div>;

  const lines = bucketEvents(events, stateOf);
  const hidden = all ? 0 : Math.max(0, lines.length - FIRST_LINES);
  return (
    <div>
      <ul className="divide-y divide-border-faint">
        {(hidden ? lines.slice(0, FIRST_LINES) : lines).map((b, i) => (
          <EventLine
            key={b.head.id ?? i}
            events={b.events}
            first={b.first}
            last={b.last}
            state={stateOf(b.head)}
            held={b.events.some((ev) => !acked(ev))}
          />
        ))}
      </ul>
      {hidden > 0 ? (
        <Button variant="quiet" onClick={() => setAll(true)}>
          Show {hidden} more {hidden === 1 ? 'line' : 'lines'}
        </Button>
      ) : more ? (
        <Button
          variant="quiet"
          onClick={onMore}
          loading={loadingMore}
          icon={<ChevronRight size={12} className="rotate-90" />}
        >
          Load more
        </Button>
      ) : null}
    </div>
  );
}
