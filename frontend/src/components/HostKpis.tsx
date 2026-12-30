// The four numbers that size a host, straight under the hero.
//
// They come from BOTH halves of the page and the strip does not hide that: the
// service count is the sweep's (cached, still answers with the grid down), the
// other three are read live off Security Onion. When the live read fails, those
// three show a dash. Never a zero — "0 users" and "we could not ask" are
// different statements, and only one of them is true when the grid is down.

import { Activity, Network, ShieldAlert, Users } from 'lucide-react';
import { Link } from 'react-router-dom';
import type { ActivityState } from '../lib/hostActivity';
import { INVESTIGATED_ALERT } from '../lib/hostSituation';
import { plural } from '../lib/plural';
import type { GridGap, HostActivity, VolumePoint } from '../lib/types';
import { hostWindowOf, intervalMs, type HostWindow, type VolumeInterval } from '../lib/hostWindow';
// The card chrome and the dash live in Kpi.tsx, shared with the host list's
// strip: the two are one component at two altitudes, not two that look alike.
import { Kpi, UNKNOWN, UNKNOWN_TONE } from './Kpi';
import { sparklinePoints } from './QualityCard';

/**
 * Where the Alerts tile's number goes: the alerts console, narrowed to THIS
 * host.
 *
 * The narrowing rides `?q=`, an OQL clause `GET /alerts` passes through the
 * OQL trust boundary into the ES bool query (routes_alerts.list_alerts →
 * alerts_query.build_filter), and which the Alerts screen seeds from the URL
 * and shows as a dismissable chip. The clause spells OR-grouping the way every
 * OQL surface in this product does (`(source.ip:x OR destination.ip:x)` — the
 * chat agent's own pivot template).
 *
 * All three params are load-bearing, not decoration:
 *
 * - `range=7d` matches `host_activity.ALERT_WINDOW`, the fixed window the
 *   card's count is taken over, against a screen that defaults to 24h.
 * - `hide_acked=false` because the count is a raw grid count with no ack join
 *   at all, while Alerts hides acknowledged groups by default — drop it and a
 *   host whose only detections have been acked reads "3" and lands on an
 *   empty list.
 * - `q` matches the count's host scope — `_detection_scope` counts documents
 *   with this address on either side of the flow. One residue it cannot
 *   carry: the count ALSO matches host-shaped detections by the endpoint
 *   agent's nested address (Sigma process rules observe no flow), a path OQL
 *   deep links do not spell. On a host whose only detections are host-shaped,
 *   the count can honestly exceed the click-through's rows — the count is
 *   right and the list is the narrower read, not the other way round.
 */
export function alertsHref(ip: string, range: string | HostWindow = '7d'): string {
  const clause = `(source.ip:${ip} OR destination.ip:${ip})`;
  // The window of the page: a preset, or the two bounds of a custom window
  // (lane D2).
  const window = typeof range === 'string' ? `range=${range}` : new URLSearchParams(range.params).toString();
  return `/alerts?${window}&hide_acked=false&q=${encodeURIComponent(clause)}`;
}

/** The window of a panel or a card on the host page: "Last 24h", "Last 7d".
 *  The page header states the window as "24h" and "7d". Each panel and card
 *  states it in this one form. The cards read "· 24h" and the investigations
 *  read "· 24h · 0" beside the "Last 24h" of the panels (review 2026-12-06,
 *  shell-w10). */
export function windowNote(range: string): string {
  return `Last ${range}`;
}

/** The words of a window for a sentence: "24 hours", "7 days". */
export function windowWords(range: string): string {
  return range === '7d' ? '7 days' : range === '30d' ? '30 days' : '24 hours';
}

/** How many ports fit under the count before the rest becomes a number. Three
 *  is what a two-line sub holds at this width without wrapping a fourth onto a
 *  line of its own. */
const PORTS_SHOWN = 3;

/** The fixed 7 days of the alert count of an older server. */
const SEVEN_DAYS = hostWindowOf('7d');

/**
 * The Events card's in-card sparkline: the volume panel's shape, at card scale.
 *
 * Same normalisation as the panel's chart (`sparklinePoints` plots a fixed 0..1
 * domain, wrong for a count) — the series is scaled to its own peak, and since
 * a 40px chart has no room to print that scale, the tooltip carries it along
 * with the window. No axes, no ticks: this is the day's shape beside the total,
 * and the full-size chart three rows down owns the detail.
 *
 * Returns nothing over an empty or all-zero series: a flat line would claim a
 * measured quiet day where the sub-line already says "silent on the wire".
 */
function EventsSparkline({ volume, win }: { volume: VolumePoint[]; win: HostWindow }) {
  const W = 120;
  const H = 40;
  const peak = volume.reduce((max, point) => Math.max(max, point.events), 0);
  if (peak <= 0) return null;
  const points = sparklinePoints(volume.map((p) => p.events / peak), W, H, 3);
  return (
    <div
      data-testid="kpi-events-spark"
      title={`Connection volume over the ${win.short}. The top of the chart is the busiest interval, with ${plural(peak, 'connection event')}.`}
      className="mt-2"
    >
      <svg
        viewBox={`0 0 ${W} ${H}`}
        preserveAspectRatio="none"
        className="h-[40px] w-full text-mono-green opacity-70"
        role="img"
        aria-label={`connection volume over the ${win.short}`}
      >
        <polyline
          points={points}
          fill="none"
          stroke="currentColor"
          strokeWidth={1.5}
          vectorEffect="non-scaling-stroke"
        />
      </svg>
    </div>
  );
}

/** "gw, db-01 and 6 more" is a list; "8 peers" is the shape of a host's day.
 *  The list lives on the peer graph three rows down — this only has to say how
 *  wide the day was, and be honest when the wire number is a floor. */
function peerSub(peers: number, truncated: boolean): { text: string; title: string } {
  // The wire says when the server's ranked list was cut. "12 peers" over a
  // host that talked to four hundred is the same overclaim the peer-graph
  // footnote exists to avoid — and a full-but-uncut list of exactly the cap
  // is NOT a floor, which only the flag can know.
  if (truncated) {
    return {
      text: `${peers}+ peers`,
      title: `The grid returned its ${peers} busiest peers and cut the rest. The host has ${peers} peers or more.`,
    };
  }
  return {
    text: `${peers} peer${peers === 1 ? '' : 's'}`,
    title: 'Distinct addresses this host exchanged traffic with in the window.',
  };
}

const HOUR_MS = 3_600_000;

/** The connection rate per hour, over the window hours that hold data. */
export interface ConnectionRate {
  perHour: number;
  /** The hours of the window that hold records, outside every grid gap. */
  hours: number;
  /** The hours of the window: 24 or 168. */
  windowHours: number;
  /** The hours of the window that a recorded grid gap covers. */
  gapHours: number;
}

/** Merge the gap spans that overlap [start, end] into sorted disjoint spans. */
function gapSpans(gaps: readonly GridGap[], start: number, end: number): [number, number][] {
  const spans = gaps
    .map((gap): [number, number] => [
      Math.max(start, Date.parse(gap.started_at)),
      Math.min(end, gap.ended_at ? Date.parse(gap.ended_at) : end),
    ])
    .filter(([a, b]) => Number.isFinite(a) && Number.isFinite(b) && b > a)
    .sort((x, y) => x[0] - y[0]);
  const merged: [number, number][] = [];
  for (const [a, b] of spans) {
    const last = merged[merged.length - 1];
    if (last && a <= last[1]) last[1] = Math.max(last[1], b);
    else merged.push([a, b]);
  }
  return merged;
}

function covered(spans: readonly [number, number][], a: number, b: number): number {
  let total = 0;
  for (const [x, y] of spans) total += Math.max(0, Math.min(b, y) - Math.max(a, x));
  return total;
}

/** The connection rate per hour, over the window hours that hold data.
 *
 *  A grid outage left 23 empty hours in a 24-hour window, and the card divided
 *  229 connections by 24 (dogfood 2026-10-19, R4-D8). Then the 7d card divided
 *  by 8 day buckets of 24 hours, 192 hours, on a 168-hour window, and hours
 *  inside a grid gap with a few stray records counted as hours with data
 *  (round 2, V2-1).
 *
 *  Each bucket that holds records adds the part of its span inside the window,
 *  so the two edge buckets add a part of an hour or a day. The hours of a
 *  recorded grid gap leave the count. A bucket that a gap covers whole leaves
 *  the count with its records. `end` is the end of the window the server read.
 */
export function connectionRate(
  volume: readonly VolumePoint[],
  range: string | HostWindow,
  {
    end = Date.now(),
    gaps = [],
    interval,
  }: { end?: number; gaps?: readonly GridGap[]; interval?: VolumeInterval | null } = {},
): ConnectionRate {
  // The window of the page: a preset such as "7d", or the window of the page
  // (lane D2). The bucket is the one the server names, else the bucket of
  // the window.
  const win = typeof range === 'string' ? hostWindowOf(range) : range;
  const windowHours = Math.round((win.spanMs() / HOUR_MS) * 100) / 100;
  const step = intervalMs(interval ?? win.interval);
  const start = end - windowHours * HOUR_MS;
  const spans = gapSpans(gaps, start, end);
  let records = 0;
  let held = 0;
  for (const point of volume) {
    const at = Date.parse(point.ts);
    if (point.events <= 0 || !Number.isFinite(at)) continue;
    const a = Math.max(at, start);
    const b = Math.min(at + step, end);
    if (b <= a) continue;
    const span = b - a - covered(spans, a, b);
    if (span <= 0) continue;
    records += point.events;
    held += span;
  }
  const hours = held / HOUR_MS;
  const gapHours = covered(spans, start, end) / HOUR_MS;
  return {
    perHour: hours > 0 ? Math.round(records / hours) : 0,
    hours: Math.round(hours * 100) / 100,
    windowHours,
    gapHours: Math.round(gapHours * 100) / 100,
  };
}

/** "4 hours", or "25 minutes" under one hour. */
function spanWords(hours: number): string {
  if (hours >= 1) return plural(Math.round(hours), 'hour');
  return plural(Math.max(1, Math.round(hours * 60)), 'minute');
}

/** "100 per hour in and out", and the hours it divides by when some held no data. */
function rateText(rate: ConnectionRate): string {
  const head = `${rate.perHour.toLocaleString()} per hour in and out`;
  if (rate.hours <= 0 || rate.hours >= rate.windowHours - 0.01) return head;
  return `${head} over the ${spanWords(rate.hours)} with data`;
}

/** The tooltip of the rate: what it divides by, and the gap hours it leaves out. */
function rateTitle(rate: ConnectionRate): string {
  const head =
    'Connections in and out, per hour, averaged over the window hours that hold connection records. ' +
    'The profile baseline counts only the connections this host starts.';
  if (rate.gapHours <= 0) return head;
  return `${head} The rate leaves out ${spanWords(rate.gapHours)} of grid gaps.`;
}

export interface HostKpisProps {
  /** The host the strip describes — the Alerts card deep-links on it. */
  ip: string;
  /** Ports this host offers, busiest first. Null when nothing could answer —
   *  "we do not know" is not "none", and they send an operator to different
   *  places. The sweep's own fact spells them the house way ("tcp/8006"); the
   *  profile knows no protocol and gives bare port numbers. */
  services: string[] | null;
  /** Which read the list came from. The profile is built from up to 30 days
   *  and the sweep fact from one run, so they can disagree by a port, and a
   *  card that named the wrong one sent readers hunting for a defect that was
   *  really two honest answers. */
  servicesSource?: 'dossier' | 'profile';
  /** The days the profile reads, for the Services card label. */
  servicesWindowDays?: number;
  /** Set when `services` is a guess the resolver withheld: the age of the
   *  sweep that found it ("17d ago"), or "low confidence". The card then marks
   *  the ports. */
  servicesStale?: string | null;
  activity: HostActivity | null;
  /** The one discriminant, shared with the activity row so the strip and the row
   *  can never describe the live half differently. */
  state: ActivityState;
  /** The window of the page (lib/hostWindow.ts). */
  win: HostWindow;
  /** The true positive alerts and the alerts that need more information that
   *  the observations of the page window hold for this host. The grid count and the verdicts are two systems: the tile read "0,
   *  nothing fired" over six verdicts (dogfood 2026-10-06, S3). */
  alertVerdicts?: number;
  /** The recorded grid gaps in the window. The rate leaves out their hours. */
  gaps?: readonly GridGap[];
  /** `services`: only the Services card, with no grid around it. The page
   *  shows it beside the one line of an empty window (system-19): the three
   *  window cards then hold only zeros. */
  only?: 'services';
  /** True when the page shows the Peers, Volume and Users panels above the
   *  strip. The strip then leaves out the Users card, and the Connections
   *  card of a window with no connection record: the panels state both
   *  facts (review 2026-12-06, shell-f8). */
  besidePanels?: boolean;
}

export function HostKpis({
  ip,
  services,
  servicesSource = 'dossier',
  servicesWindowDays,
  servicesStale = null,
  activity,
  state,
  win,
  alertVerdicts = 0,
  gaps,
  only,
  besidePanels = false,
}: HostKpisProps) {
  // The three counts follow the time filter. The Services card is a
  // fact of the machine and names its source (dogfood 2026-11-17, AB1).
  const profileDays = servicesWindowDays && servicesWindowDays > 0 ? servicesWindowDays : 30;
  // One sentence for the state the live numbers are in, reused by all three so
  // they cannot drift apart. `stale` keeps its numbers: an error WITH data behind
  // it is a failed refresh, not an absence, and blanking them would throw away a
  // read the analyst already had.
  const liveSub =
    state === 'down'
      ? 'the grid could not be read'
      : state === 'stale'
        ? 'could not refresh · last read'
        : state === 'loading'
          ? 'reading the grid'
          : null;

  const users = activity?.users ?? null;
  // Summed off the same histogram the sparkline plots, so the number and the
  // chart cannot disagree. The server pads the series to the whole window, so
  // an empty bucket is a zero point. An older server sends fewer points.
  const events = activity ? activity.volume.reduce((total, point) => total + point.events, 0) : null;
  const peerCount = activity ? activity.peers.length : null;
  const peers =
    peerCount == null || activity == null ? null : peerSub(peerCount, activity.peers_truncated);
  const rest = services ? services.length - PORTS_SHOWN : 0;
  const windowEnd = activity?.window_end ? Date.parse(activity.window_end) : Number.NaN;
  // The Alerts card counts the page window. An older server sends the
  // 7-day count alone.
  const fixedWeek = activity?.alerts == null;
  const alertWin = fixedWeek ? SEVEN_DAYS : win;
  const alertCount = activity == null ? null : (activity.alerts ?? activity.alerts_7d);
  const rate = connectionRate(activity?.volume ?? [], win, {
    end: Number.isFinite(windowEnd) ? windowEnd : Date.now(),
    gaps: gaps ?? [],
    interval: activity?.interval,
  });

  const servicesCard = (
    <Kpi
      testId="kpi-services"
      // A fact of the machine, with no page window: the label names its
      // source, and the dashed card sits after the window counts. The card
      // read "Services · 30d" beside a 24h toggle (dogfood 2026-11-17, AB1).
      label={servicesSource === 'profile' ? 'Services · profile' : 'Services · last sweep'}
      fact
      title={
        servicesSource === 'profile'
          ? `The ports this host serves, from the profile of up to ${profileDays} days. This is a fact of the machine now. The time filter does not change it.`
          : 'The ports this host serves, from the last sweep. This is a fact of the machine now. The time filter does not change it.'
      }
      value={services == null ? UNKNOWN : services.length.toLocaleString()}
      sub={
        services == null ? (
          'the sweep holds no service data for this host'
        ) : services.length === 0 ? (
          'this host serves no ports'
        ) : servicesStale ? (
          <span
            data-testid="kpi-services-stale"
            title="The sweep found these ports. The evidence is old or weak, so the page does not assert them. A new sweep confirms them."
          >
            {services.slice(0, PORTS_SHOWN).join(', ')}
            {rest > 0 ? ` +${rest} more` : ''}
            {/* Old evidence is a fact of the value, not a wait: dim words
                after the ports (review 2026-12-06, objects-r3). */}
            <span className="text-faint">
              {' · '}
              {servicesStale === 'low confidence' ? servicesStale : `stale ${servicesStale}`}
            </span>
          </span>
        ) : (
          // WHICH ports, not "ports": tcp/8006 answers "is this the Proxmox
          // box?" from the strip, which is the question the count alone
          // sends a reader down the page to answer.
          <span title="The ports this host answers on, ranked by connection count.">
            {services.slice(0, PORTS_SHOWN).join(', ')}
            {rest > 0 ? ` +${rest} more` : ''}
            {servicesSource === 'profile' ? ' · from the profile' : ''}
          </span>
        )
      }
      icon={<Network size={16} />}
      // A plain count: the text tone. Accent is for a control only, and the
      // card read a blue numeral (review 2026-12-06, objects-r4).
      tone={services == null ? UNKNOWN_TONE : 'text-text'}
    />
  );
  if (only === 'services') return servicesCard;

  // The panels state the users and an empty volume, so the strip does not
  // state them a second time. A card with a reading the grid could not give
  // stays, because the panels then state no number.
  const showUsers = !besidePanels;
  const showEvents = !besidePanels || liveSub != null || events == null || events > 0 || (peerCount ?? 0) > 0;
  const cards = 2 + (showUsers ? 1 : 0) + (showEvents ? 1 : 0);

  return (
    <div className={`mb-3 grid grid-cols-2 gap-3 ${cards === 4 ? 'lg:grid-cols-4' : cards === 3 ? 'lg:grid-cols-3' : ''}`}>
      {showUsers && <Kpi
        testId="kpi-users"
        label={`Users · ${win.note}`}
        value={users == null ? UNKNOWN : users.length.toLocaleString()}
        sub={
          liveSub ??
          // WINDOW-scoped: a host that ships auth logs but was quiet answers null
          // here too, so this may not claim the machine ships no host logs.
          (users == null
            ? 'no logon in this window'
            : users.length === 0
              ? 'nobody authenticated'
              : users.length === 1
                ? 'account seen authenticating'
                : 'accounts seen authenticating')
        }
        icon={<Users size={16} />}
        tone={users == null ? UNKNOWN_TONE : 'text-text'}
      />}
      {showEvents && <Kpi
        testId="kpi-events"
        label={`Connections · ${win.note}`}
        value={events == null ? UNKNOWN : events.toLocaleString()}
        sub={
          liveSub ??
          // Both halves come off the same aggregation, so "no records" and "no
          // peers" arrive together — but the strip says one sentence, not "0
          // connection records · 0 peers".
          (peers == null || (events === 0 && peerCount === 0) ? (
            'no connection records'
          ) : (
            <>
              {events === 1 ? 'connection record' : 'connection records'} ·{' '}
              <span data-testid="kpi-events-rate" title={rateTitle(rate)}>
                {rateText(rate)}
              </span>{' '}
              · <span title={peers.title}>{peers.text}</span>
            </>
          ))
        }
        icon={<Activity size={16} />}
        tone={events == null ? UNKNOWN_TONE : 'text-text'}
        // Only under a number the grid answered: a sparkline beside a dash
        // would draw a reading that does not exist.
        chart={
          activity != null ? <EventsSparkline volume={activity.volume} win={win} /> : undefined
        }
      />}
      <Kpi
        testId="kpi-alerts"
        label={`Alerts raised · ${alertWin.note}`}
        // The card follows the time filter like the cards beside it
        // (dogfood 2026-11-17, AB1). An older server sends the 7-day count
        // alone, and the card then names 7 days.
        title={`Alerts the grid raised on this host in the ${alertWin.label}.`}
        value={alertCount == null ? UNKNOWN : alertCount.toLocaleString()}
        sub={
          <>
            <div>
              {liveSub ??
                (alertCount != null && alertCount > 0
                  ? alertCount === 1
                    ? 'alert that names this host'
                    : 'alerts that name this host'
                  : 'nothing fired')}
            </div>
            {alertVerdicts > 0 && (
              <div
                data-testid="kpi-alert-verdicts"
                className="font-semibold text-text-2"
                title={`Investigated alerts that name this host with the verdict True positive or Needs more info, from the observations of the ${win.label}. The count leaves out false positives. The panel below lists the alerts.`}
              >
                {/* One investigation answers for each alert here, and the tile
                    above counts each alert of the grid. "1 alert" stood beside
                    a group of 4 on Alerts (cloud testers, 2026-12-28). */}
                {`${plural(alertVerdicts, INVESTIGATED_ALERT)} with the verdict True positive or Needs more info`}
              </div>
            )}
            {fixedWeek && win.key !== '7d' && (
              <div data-testid="kpi-alerts-fixed" className="text-faint">
                This card counts the last 7 days.
              </div>
            )}
            {/* Only under a number the grid actually answered: a link beneath a
                dash invites a click on a figure that does not exist. */}
            {activity != null && (
              <Link
                to={alertsHref(ip, alertWin)}
                title={`This link opens the alerts console for this host over the same window, the ${alertWin.label}. It includes acknowledged alerts. Alerts from the agent on this machine carry no address the filter can match.`}
                className="mt-0.5 inline-block underline decoration-dim/50 underline-offset-2 hover:text-text hover:decoration-dim"
              >
                alerts for this host · {alertWin.range === 'custom' ? 'this window' : alertWin.range}
              </Link>
            )}
          </>
        }
        icon={<ShieldAlert size={16} />}
        // A count of raised alerts is no confirmed threat and no health
        // state, so it reads in the text tone (design system, 2026-12-05:
        // red is a threat only, green is healthy or done only).
        tone={alertCount == null ? UNKNOWN_TONE : 'text-text'}
      />
      {servicesCard}
    </div>
  );
}
