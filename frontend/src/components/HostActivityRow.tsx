// What a host is DOING: who it talks to, how much, and who is on it.
//
// The live half of the host page. Everything here is read off Security Onion on
// the request that rendered it, so unlike the dossier above it has a real
// unavailable state — and the whole design of this file is about not answering
// when it was not told anything. An empty peer graph says "this host was quiet";
// a missing one says "we could not ask". Those must never look alike, because
// the first is a finding and the second is an outage.

import { AlertTriangle, RotateCw } from 'lucide-react';
import { Button } from './ui/Button';
import { SectionHead } from './ui/SectionHead';
import { cn } from '../lib/cn';
import type { ActivityState } from '../lib/hostActivity';
import { UtcTime } from './UtcTime';
import type { Departure } from '../lib/hostSituation';
import { utcStamp, withLocalTime } from '../lib/timeRange';
import type { HostActivity, VolumePoint } from '../lib/types';
import { intervalMs, type HostWindow, type VolumeInterval } from '../lib/hostWindow';
import { PeerGraph } from './PeerGraph';
import { Panel, PanelHeader } from './Panel';
import { sparklinePoints } from './QualityCard';
import { LoadingInline } from './States';
import { useConsoleTimeZone } from '../lib/clock';

// ---- the volume sparkline ---------------------------------------------------

/**
 * Connection volume over the window.
 *
 * Reuses `sparklinePoints` from QualityCard, which plots a FIXED 0..1 domain —
 * right for a rate, wrong for a count, which has no natural ceiling. So the
 * series is normalised against its own peak here and the peak is printed beside
 * the line: an auto-scaled chart with no scale on it makes a quiet hour look
 * exactly like a busy one.
 *
 * The server pads the series to the whole window. An older server sends a
 * series that starts at the first active bucket. Nothing here assumes a
 * bucket count. The right label is the END of the newest bucket: a one-bucket
 * series read the same instant at both ends (dogfood 2026-10-19, R4-D8).
 */
export function VolumeChart({
  volume,
  win,
  interval: served,
  datasets,
  departures = [],
  noun = 'host',
}: {
  volume: VolumePoint[];
  /** The window of the page (lib/hostWindow.ts). */
  win: HostWindow;
  /** The bucket of the series, as the server names it. An older server
   *  names none, and the chart takes the bucket of the window. */
  interval?: VolumeInterval | null;
  datasets?: string[];
  /** What the chart counts for: a host, or an address that no machine holds. */
  noun?: 'host' | 'address';
  /** The departures from the baseline in the window. Each one with a time
   *  inside the chart is a mark on it. The key counts the others. */
  departures?: readonly Departure[];
}) {
  const timeZone = useConsoleTimeZone();
  const W = 260;
  const H = 54;
  const interval = served ?? win.interval;
  const peak = volume.reduce((max, point) => Math.max(max, point.events), 0);
  const points = peak > 0 ? sparklinePoints(volume.map((p) => p.events / peak), W, H) : '';

  if (points === '') {
    return (
      <div className="px-4 py-3.5 text-body leading-[1.6] text-dim">
        No connection records for this {noun} in the {win.short}.{' '}
        <span className="text-faint">
          {noun === 'host'
            ? 'The host was quiet, or its traffic is not in the events index.'
            : 'No machine talked with the address, or the traffic is not in the events index.'}
        </span>
      </div>
    );
  }

  // No Array.prototype.at(): the app's tsconfig lib predates es2022.
  const coords = points.split(' ');
  const last = coords[coords.length - 1].split(',');
  const first = volume[0];
  const newest = volume[volume.length - 1];
  const bucketMs = intervalMs(interval);
  // The newest bucket may still be open. Its end is then now.
  const end = new Date(Math.min(new Date(newest.ts).getTime() + bucketMs, Date.now())).toISOString();
  // A departure is a mark at its time: a dashed line in the warning color.
  // The chart shows no baseline band. The activity route sends the count of
  // the connection records, and the profile holds the median of the started
  // connections: the two numbers have different units.
  const t0 = new Date(first.ts).getTime();
  const t1 = new Date(end).getTime();
  // A mark sits on the point of the bucket that holds its time, on the scale
  // of the polyline: sparklinePoints spaces the points by index, pad 2. The
  // marks used a time scale from the first bucket to the end of the newest
  // one, so a departure of the newest day sat beside the point of the day
  // before (review R39). One bucket is a flat line across the chart, and its
  // marks keep the time scale of that bucket.
  const starts = volume.map((p) => new Date(p.ts).getTime());
  const PAD = 2;
  const markX = (t: number): number => {
    if (starts.length <= 1) return PAD + ((t - t0) / Math.max(t1 - t0, 1)) * (W - 2 * PAD);
    let i = 0;
    for (let k = 0; k < starts.length; k += 1) if (starts[k] <= t) i = k;
    return PAD + (i * (W - 2 * PAD)) / (starts.length - 1);
  };
  const placed = departures.map((d) => {
    const t = d.at ? new Date(d.at).getTime() : Number.NaN;
    // A departure that started before the chart and ended inside it sits at
    // the left edge. Its title states the true start.
    return { ...d, t: t < t0 && d.end && new Date(d.end).getTime() > t0 ? t0 : t };
  });
  const marks = placed.filter((d) => d.t >= t0 && d.t <= t1).map((d) => ({ ...d, x: markX(d.t) }));
  // The departures of one bucket share one x. Their lines lay on top of each
  // other: the key counted two, the chart showed one, and only the top line
  // had a title to hover (review V3). One line stands for each x, and its
  // title lists each departure of the bucket, the oldest first.
  const groups: { x: number; items: typeof marks }[] = [];
  for (const m of marks) {
    const same = groups.find((g) => g.x === m.x);
    if (same) same.items.push(m);
    else groups.push({ x: m.x, items: [m] });
  }
  for (const g of groups) g.items.sort((a, b) => a.t - b.t);
  // The server puts a departure in the window by the time of its sweep, and
  // the events can end before the chart starts. No point of the chart has
  // that time, so the key states it. The key counted the marks only, and the
  // header of the page then had another count (HHC-43).
  const key = departureKey({
    marked: marks.length,
    before: placed.filter((d) => d.t < t0).length,
    after: placed.filter((d) => d.t > t1).length,
    untimed: placed.filter((d) => Number.isNaN(d.t)).length,
    grouped: groups.length < marks.length ? interval : null,
  });

  return (
    <div className="px-4 py-3.5">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="h-[72px] w-full text-mono-green"
        preserveAspectRatio="none"
        role="img"
        aria-label={`connection volume over the ${win.short}`}
      >
        {/* `preserveAspectRatio="none"` stretches x to the panel width, which
            turned a round endpoint marker into a visible ellipse and made the
            line weight vary with the column width. A vertical tick survives the
            stretch, and non-scaling-stroke pins both to real pixels. */}
        {groups.map((g) => (
          <line
            key={g.items[0].id}
            data-testid="volume-departure"
            data-count={g.items.length}
            x1={g.x}
            x2={g.x}
            y1={0}
            y2={H}
            stroke="rgb(var(--warn))"
            strokeWidth={1.5}
            strokeDasharray="3 2"
            vectorEffect="non-scaling-stroke"
          >
            <title>{withLocalTime(g.items.map((d) => `${utcStamp(d.at as string)}: ${d.summary}`).join('\n'), { timeZone })}</title>
          </line>
        ))}
        <polyline
          points={points}
          fill="none"
          stroke="currentColor"
          strokeWidth={1.5}
          vectorEffect="non-scaling-stroke"
        />
        <line
          x1={Number(last[0])}
          y1={Number(last[1]) - 3.5}
          x2={Number(last[0])}
          y2={Number(last[1]) + 3.5}
          stroke="currentColor"
          strokeWidth={2.5}
          vectorEffect="non-scaling-stroke"
        />
      </svg>
      <div className="mt-2 flex items-baseline justify-between gap-2 font-mono text-micro text-faint">
        <UtcTime testId="volume-start" iso={first.ts} />
        <span title="The bottom of the chart is zero. The top is the busiest interval.">
          peak {peak.toLocaleString()}
        </span>
        <UtcTime testId="volume-end" iso={end} />
      </div>
      {/* The key of the departures. The sample of the mark stands only beside
          a chart that draws one. */}
      {key !== '' && (
        <div data-testid="volume-departure-key" className="mt-1.5 flex items-center gap-1.5 text-micro text-dim">
          {marks.length > 0 && (
            <span
              aria-hidden
              data-testid="volume-departure-swatch"
              className="h-3 w-0 flex-none border-l border-dashed border-warn"
            />
          )}
          {key}
        </div>
      )}
      {/* The flow datasets behind the counts. The page never named them
          (dogfood 2026-10-19, R4-D21). */}
      {datasets && datasets.length > 0 && (
        <div data-testid="volume-datasets" className="mt-1 text-micro text-faint">
          The counts come from {joinWords(datasets)}.
        </div>
      )}
    </div>
  );
}

/** The key of the departures: the marked ones first, then each group that the
 *  chart cannot mark. The counts add up to the count of the page header. */
function departureKey({
  marked,
  before,
  after,
  untimed,
  grouped,
}: {
  marked: number;
  before: number;
  after: number;
  untimed: number;
  /** The interval of the chart, when one mark holds two or more departures. */
  grouped: VolumeInterval | null;
}): string {
  const sentences: string[] = [];
  const add = (n: number, rest: string) => {
    if (n === 0) return;
    const noun = n === 1 ? 'departure' : 'departures';
    sentences.push(`${n} ${sentences.length === 0 ? `${noun} from the baseline` : 'more'}${rest}`);
  };
  add(marked, '');
  if (grouped) sentences.push(`Each mark holds the departures of one ${grouped}`);
  add(before, ' ended before the start of this chart');
  add(after, ' started after the end of this chart');
  add(untimed, untimed === 1 ? ' has no time' : ' have no time');
  // One count alone is a label. A sentence ends in a period.
  return sentences.length === 1 && marked > 0 ? sentences[0] : sentences.map((s) => `${s}.`).join(' ');
}

/** "a", "a and b", "a, b and c". */
function joinWords(items: readonly string[]): string {
  if (items.length <= 1) return items.join('');
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
}

// ---- the users card ---------------------------------------------------------

/**
 * Accounts seen authenticating on this host.
 *
 * `users === null` is the case this card exists for. It means the grid returned
 * no host-log authentication documents for the address — and the query is
 * WINDOW-scoped, so a host that ships auth logs and simply had a quiet day
 * answers null too. The copy therefore stops where the evidence does: it names
 * both possibilities rather than asserting the stronger, more interesting one.
 */
function UsersCard({
  users,
  truncated,
  win,
  datasets,
  noAgent = false,
}: {
  users: HostActivity['users'];
  /** The machine has no agent: the empty card states it in one line. */
  noAgent?: boolean;
  /** The server cut the ranked list — the wire's own flag, never re-inferred. */
  truncated: boolean;
  win: HostWindow;
  /** The host-log datasets the list reads. Absent on an older server. */
  datasets?: string[];
}) {
  // The card names the datasets it reads. It read Linux logons only and said
  // "no host logs" on a Windows domain controller (dogfood 2026-10-19, R4-D5).
  const named = datasets && datasets.length > 0 ? joinWords(datasets) : null;
  if (users === null) {
    // A machine with no agent ships no host logs, and the header chip "No
    // agent" states it. The card then states the empty window in one line,
    // with no explainer (review 2026-12-05, objects-14).
    if (noAgent) {
      return (
        <div data-testid="host-users-no-agent" className="px-4 py-3 text-body text-dim">
          No logon in this window.
        </div>
      );
    }
    return (
      <div className="px-4 py-3.5">
        <div className="text-body text-dim">No logon in this window.</div>
        <div className="mt-1 text-meta leading-[1.5] text-faint">
          {named
            ? `This card reads ${named}. ${datasets!.length === 1 ? 'This dataset holds' : 'These datasets hold'} no logon for this address in the ${win.short}.`
            : `The host logs hold no logon for this address in the ${win.short}.`}{' '}
          A host with no logon and a host that ships no host logs both show this line.
        </div>
      </div>
    );
  }
  if (users.length === 0) {
    return (
      <div className="px-4 py-3.5 text-body leading-[1.6] text-dim">
        Host logs reached the grid for this address. Nobody authenticated in the {win.short}.
      </div>
    );
  }
  return (
    <div className="flex flex-col divide-y divide-border">
      {users.map((user) => (
        <div key={user.name} className="flex flex-wrap items-baseline gap-x-2 px-4 py-2">
          {/* The name takes the width of its text, so the count goes to the
              next line before the name breaks. */}
          <span className="min-w-0 flex-auto font-mono [overflow-wrap:anywhere] text-body text-text-2">
            {user.name}
          </span>
          {/* The count has its word. "24 2026-12-06 14:17:01 UTC" ran a
              count and a time together with no label (walk 2026-12-06,
              shell-w10). */}
          <span data-testid="host-user-logons" className="max-w-full flex-none text-meta text-faint">
            <span className="font-mono tabular-nums">{user.events.toLocaleString()}</span>{' '}
            {user.events === 1 ? 'logon' : 'logons'} · last{' '}
            <UtcTime className="font-mono" iso={user.last_seen} seconds={false} />
          </span>
        </div>
      ))}
      {/* The server ranks by event count and cuts the list, and SAYS SO on the
          wire — so this footnote states a cut that happened rather than
          guessing one from the length. Reading a cut list as "the accounts on
          this host" would be a stronger claim than the query made. */}
      {truncated && (
        <div className="px-4 py-2 text-micro text-faint">
          The {users.length} busiest accounts in this window.
        </div>
      )}
      {named && (
        <div data-testid="users-datasets" className="px-4 py-2 text-micro text-faint">
          From {named}.
        </div>
      )}
    </div>
  );
}

// ---- the row ----------------------------------------------------------------

export interface HostActivityRowProps {
  ip: string;
  activity: HostActivity | null;
  /** The one discriminant, shared with the KPI strip. */
  state: ActivityState;
  /** The grid's own words, for the two states that report a failure. */
  error: Error | null;
  /** Whether a request is in flight — a different question from `state`, and the
   *  reason a re-read dims a panel instead of emptying it. */
  loading: boolean;
  /** The window of the page (lib/hostWindow.ts). */
  win: HostWindow;
  onRetry: () => void;
  /** The departures from the baseline in the window: marks on the volume chart. */
  departures?: readonly Departure[];
  /** The machine has no agent. The users card then states it in one line. */
  noAgent?: boolean;
  /** The name of the machine, for the center of the peer graph. */
  name?: string | null;
}

export function HostActivityRow({
  ip,
  activity,
  state,
  error,
  loading,
  win,
  onRetry,
  departures,
  noAgent = false,
  name,
}: HostActivityRowProps) {
  // A read that failed with nothing to fall back on. The grid's own words, and
  // NOT the page-level ErrorState: the dossier answered, and the twelve cards
  // below are still the point of the page — only this half is missing, and it
  // says so where it would have been.
  if (state === 'down') {
    return (
      <div
        data-testid="activity-degraded"
        role="status"
        className="mb-3 flex flex-wrap items-center gap-x-3 gap-y-2 rounded-panel border border-border-2 bg-surface-1 px-4 py-3"
      >
        {/* A failed read waits on nobody, so it is neutral. Amber is for
            what waits on the analyst (walk 3, objects-x12). */}
        <AlertTriangle size={15} className="flex-none text-dim" />
        <div className="min-w-0 flex-1">
          <div className="text-body font-semibold text-text">
            soc-ai could not read this host's live activity
          </div>
          {/* Two sentences, two elements: the grid's message is not guaranteed
              to end in punctuation, and concatenating produced "grid down
              Everything below…". */}
          <div className="mt-0.5 text-meta leading-[1.5] text-dim">{error?.message}</div>
          <div className="mt-0.5 text-meta leading-[1.5] text-faint">
            Everything below comes from the network sweep. This failure does not affect it.
          </div>
        </div>
        <Button onClick={onRetry} loading={loading} icon={<RotateCw size={11} aria-hidden />}>
          Retry
        </Button>
      </div>
    );
  }

  // Reserves roughly the row's minimum height. One line replaced by ~600px made
  // every field card below jump on arrival; the KPI strip above already reserves
  // its own height, and this is the surface that did not.
  if (state === 'loading' || !activity) {
    return (
      <div className="mb-3 flex min-h-[300px] items-center justify-center rounded-panel border border-border bg-surface-1 px-4 text-body text-faint">
        <LoadingInline>Reading this host's activity from the grid</LoadingInline>
      </div>
    );
  }

  const peersEmpty = activity.peers.length === 0;
  return (
    <>
      {/* A refresh that failed on top of a good read. The panels below are still
          worth looking at — they are simply older than they claim to be — so the
          honest move is to keep them and date them, not to blank a surface the
          analyst was part-way through reading. */}
      {state === 'stale' && (
        <div
          data-testid="activity-stale"
          role="status"
          className="mb-3 flex items-center gap-2 rounded-control border-l-2 border-warn bg-warn/[0.08] px-3 py-1.5 text-meta text-warn"
        >
          <AlertTriangle size={13} className="flex-none" />
          <span className="min-w-0 flex-1">
            Could not re-read the grid. The activity below is from the last read.
            {error?.message && <span className="text-dim"> · {error.message}</span>}
          </span>
          <Button onClick={onRetry} loading={loading} icon={<RotateCw size={11} aria-hidden />}>
            Retry
          </Button>
        </div>
      )}

      {/* A window with no peer is one line over the row: the title and the
          sentence, as the empty Investigations strip. The Volume and the
          Users panels then share the row. The Peers panel spanned two thirds
          with one line, and left a hole beside the two stacked panels
          (review 2026-12-06, round 3, O8). */}
      <div
        data-tour="host-activity"
        data-peers={peersEmpty ? 'none' : 'some'}
        className={cn('mb-3 grid grid-cols-1 gap-3', peersEmpty ? 'lg:grid-cols-2' : 'lg:grid-cols-3')}
      >
        {peersEmpty ? (
          <Panel className={cn('lg:col-span-2', loading && 'opacity-60')}>
            <SectionHead framed divider={false} title="Peers" titleTestId="host-peers-title" note={win.note} />
            <p data-testid="host-peers-empty" className="-mt-1 break-words px-4 pb-3 text-body text-dim">
              No peer traffic for this host in the {win.short}. The grid answered.
            </p>
          </Panel>
        ) : (
          <Panel className={cn('lg:col-span-2', loading && 'opacity-60')}>
            {/* No verdict chip here. A "latest False positive" chip on the
                peer graph read as the verdict on the host, beside an Alerts
                card that said nothing fired (dogfood 2026-10-06, S3). The
                first lines of the page carry the leads and the verdicts. */}
            <PanelHeader title="Peers" note={win.note} />
            <div data-testid="host-peer-graph">
              {/* Who this host talks to, how much, and which peers an alert
                  names. lib/peerGraph.ts shapes the diagram. */}
              <PeerGraph ip={ip} name={name} peers={activity.peers} />
              {/* The server ranks by traffic and cuts the list, and the wire
                  says when it did — so this footnote appears exactly when
                  peers fell off the end, not whenever the list happens to be
                  full. */}
              {activity.peers_truncated && (
                <div className="border-t border-border px-3.5 py-2 text-micro text-faint">
                  The {activity.peers.length} busiest peers in this window.
                </div>
              )}
            </div>
          </Panel>
        )}

        <div className={peersEmpty ? 'contents' : 'flex flex-col gap-3'}>
          <Panel className={cn(loading && 'opacity-60')}>
            <PanelHeader title="Volume" note={win.note} />
            <div data-testid="host-volume">
              <VolumeChart
                volume={activity.volume}
                win={win}
                interval={activity.interval}
                datasets={activity.conn_datasets}
                departures={departures}
              />
            </div>
          </Panel>
          <Panel className={cn(loading && 'opacity-60')}>
            <PanelHeader title="Users" note={win.note} />
            <div data-testid="host-users">
              <UsersCard
                users={activity.users}
                truncated={activity.users_truncated}
                win={win}
                datasets={activity.auth_datasets}
                noAgent={noAgent}
              />
            </div>
          </Panel>
        </div>
      </div>
    </>
  );
}
