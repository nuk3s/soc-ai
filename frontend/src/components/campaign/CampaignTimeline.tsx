import { useMemo, useRef, useState } from 'react';
import type {
  CampaignAuthorizationRecord,
  CampaignChange,
  CampaignHuntAnswer,
  CampaignEvents,
  CampaignLadderStep,
  CampaignMember,
  CampaignParty,
  CampaignStage,
} from '../../lib/api';
import {
  alertsWords,
  authorizationExpired,
  changeMarkLabel,
  changeMarkWords,
  expiryMarkLabel,
  huntAnswerMarkLabel,
  huntAnswerSentence,
  partyName,
  periodBandWords,
  FLAG_INFERRED_TITLE,
  FLAG_KEY,
  provedWords,
  stageFlagWords,
  stageLabel,
  stageOwnProofWords,
  TIMELINE_ALERT_KEY,
  TIMELINE_COLOR_RULE,
  timelineNote,
  offAxisWords,
} from '../../lib/campaignWords';
import {
  LISTED_COLOR,
  TIMELINE_GUTTER,
  TIMELINE_RIGHT,
  bucketMs,
  clusterPoints,
  countPlace,
  joinForCounts,
  highestStage,
  investigationsIn,
  markSpan,
  markStage,
  padDomain,
  stageColor,
  stageRank,
  tickLabel,
  tickLabelX,
  timeTicks,
  timelineLanes,
  type TimeCluster,
  type TimelineLane,
} from '../../lib/campaignViz';
import { plural } from '../../lib/plural';
import { utcStamp, utcWindow, withLocalTime } from '../../lib/timeRange';
import { useElementWidth } from '../../lib/useElementWidth';
import { Panel, PanelHeader } from '../Panel';
import { StageLegend } from './AttackGraph';
import { ChartScroll } from './ChartScroll';
import { HoverTip } from './HoverTip';
import { huntAnswerTone } from './HuntAnswerLine';
import { sameSelection, type CampaignSelection } from './selection';
import { useConsoleTimeZone } from '../../lib/clock';
import { TipTime } from '../TimeText';

const GUTTER = TIMELINE_GUTTER;
const RIGHT = TIMELINE_RIGHT;
const LANE = 36;
const FLAG_ROW = 17;
/** The space between the band of the stages and the lane of the decisions. */
const BAND_GAP = 5;
const AXIS = 26;
const MARK = 14;
/** The changes that draw a mark on the time axis. */
const MARKED: ReadonlySet<string> = new Set(['decided', 'reopened', 'case', 'case_comment']);
/** The marks that Order of events counts as decisions. */
const DECISION_MARKS: ReadonlySet<string> = new Set(['decided', 'reopened', 'case']);
/** A comment of soc-ai on the case: a small circle. Each other mark of the
 *  lane is a square. */
const COMMENT_MARK = 'case_comment';
/** A case decision this close to a case change is the same case. */
const CASE_TWIN_MS = 60_000;

/** The space between two marks that stand side by side at an edge. */
const EDGE_STEP = 11;

/** Two buckets closer than this many pixels are one mark. */
const CLUSTER_GAP = 18;
const MINUTE = 60_000;
/** The most titles of findings that the tooltip of a mark lists. */
const MAX_FINDINGS = 3;

/** The three stage marks of the timeline. `proof` is the first proof of a
 *  stage: a solid diamond. `inferred` is the time by which a later stage
 *  proves the stage: a hollow diamond with a dashed outline. `own` is the
 *  first proof of an inferred stage itself: a small solid diamond. */
type StageMarkType = 'proof' | 'inferred' | 'own';

function StageDiamond({ x, y, color, type }: { x: number; y: number; color: string; type: StageMarkType }) {
  const size = type === 'own' ? 6 : 9;
  const hollow = type === 'inferred';
  return (
    <rect
      data-mark={type}
      x={x - size / 2}
      y={y - size / 2}
      width={size}
      height={size}
      transform={`rotate(45 ${x} ${y})`}
      fill={hollow ? 'rgb(var(--surface-1))' : color}
      stroke={hollow ? color : 'rgb(var(--surface-1))'}
      strokeWidth={hollow ? 1.5 : type === 'own' ? 1 : 2}
      strokeDasharray={hollow ? '2.5 1.5' : undefined}
    />
  );
}

/** The key of the alert mark. Each alert mark of a machine wore the stage of
 *  the machine, and no text said so (O9). The sample wears the color of the
 *  first alert mark: a gray sample stood beside orange marks (dogfood 1.6.3,
 *  CI-13). It is a circle when each mark on the chart is a circle, else a
 *  pill. The rule of the color is in the
 *  closed fold under the chart (review 2026-12-05, objects-7). */
function AlertMarkKey({ color, wide }: { color: string; wide: boolean }) {
  const w = wide ? 18 : 10;
  return (
    <span data-testid="timeline-alert-key" className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <svg aria-hidden width={w + 2} height={14} className="flex-none">
        <rect x={1} y={2} width={w} height={10} rx={5} fill={color} />
      </svg>
      {TIMELINE_ALERT_KEY}
    </span>
  );
}

/** The words that explain the chart, in a closed fold under it. The chart
 *  leads with its key alone: no explainer paragraph stands above it (review
 *  2026-12-05, objects-7, and the owner rule "no generic explainer"). */
function TimelineHelp({ note }: { note: string }) {
  return (
    <details data-testid="timeline-help" className="mt-2 text-meta text-dim">
      <summary className="cursor-pointer select-none text-meta text-dim transition-colors duration-120 ease-out hover:text-text">
        How to read the timeline
      </summary>
      <div className="mt-1.5 flex max-w-[80ch] flex-col gap-1">
        {note && <p data-testid="timeline-note">{note}</p>}
        <p data-testid="timeline-color-rule">{TIMELINE_COLOR_RULE}</p>
      </div>
    </details>
  );
}

/** The key of the stage marks. It holds a mark type only when the chart
 *  draws that type, so each mark of the key is on the chart. Each value is the
 *  stage of the first mark of the type, and the sample wears its color. */
function StageMarkKey({ first }: { first: Record<StageMarkType, CampaignStage | undefined> }) {
  const entries: { type: StageMarkType; label: string; title?: string }[] = [];
  if (first.proof) entries.push({ type: 'proof', label: FLAG_KEY.proof });
  if (first.inferred) entries.push({ type: 'inferred', label: FLAG_KEY.inferred, title: FLAG_INFERRED_TITLE });
  if (first.own) entries.push({ type: 'own', label: FLAG_KEY.own });
  if (entries.length === 0) return null;
  return (
    <div data-testid="timeline-mark-key" className="contents">
      {entries.map((e) => (
        <span
          key={e.type}
          data-testid={`timeline-key-${e.type}`}
          title={e.title}
          className="inline-flex items-center gap-1.5 whitespace-nowrap"
        >
          <svg aria-hidden width={14} height={14} className="flex-none">
            <StageDiamond x={7} y={7} color={stageColor(first[e.type] ?? null)} type={e.type} />
          </svg>
          {e.label}
        </span>
      ))}
    </div>
  );
}

/** The square of the lane of the decisions: a decision, a case, a hunt or the
 *  expiry of an authorization. */
function DecisionSquare({ x, y, color }: { x: number; y: number; color: string }) {
  return (
    <rect x={x - 4} y={y - 4} width={8} height={8} rx={1.5} fill={color} stroke="rgb(var(--surface-1))" strokeWidth={2} />
  );
}

/** The small circle of that lane: a comment that soc-ai added to the case. */
function CommentDot({ x, y, color }: { x: number; y: number; color: string }) {
  return <circle cx={x} cy={y} r={3.5} fill={color} stroke="rgb(var(--surface-1))" strokeWidth={2} />;
}

/** The name of each type of square in the key, in the order of the words. */
const SQUARE_WORDS: readonly (readonly [string, string])[] = [
  ['decided', 'decision'],
  ['reopened', 'opened again'],
  ['case', 'case'],
  ['hunt_answer', 'hunt'],
  ['expiry', 'expiry'],
];

/** The words of the squares of one color, for the types that the chart draws. */
function squareWords(types: ReadonlySet<string>): string {
  const parts = SQUARE_WORDS.filter(([type]) => types.has(type)).map(([, word]) => word);
  const words = parts.length > 1 ? `${parts.slice(0, -1).join(', ')} or ${parts[parts.length - 1]}` : (parts[0] ?? '');
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** The key of the marks of the lane of the decisions. It holds a mark only
 *  when the chart draws it, with one square for each color. One square in the
 *  color of the first mark stood for a grey close and an amber reopen
 *  (dogfood 2, CI2-06). The legend named no square and no circle before
 *  (dogfood 1.6.3, CI-13). */
function DecisionMarkKey({ marks }: { marks: readonly { type: string; color: string }[] }) {
  const squares = marks.filter((m) => m.type !== COMMENT_MARK);
  const comment = marks.find((m) => m.type === COMMENT_MARK);
  return (
    <>
      {[...new Set(squares.map((m) => m.color))].map((color) => (
        <span key={color} data-testid="timeline-key-square" className="inline-flex items-center gap-1.5 whitespace-nowrap">
          <svg aria-hidden width={14} height={14} className="flex-none">
            <DecisionSquare x={7} y={7} color={color} />
          </svg>
          {squareWords(new Set(squares.filter((m) => m.color === color).map((m) => m.type)))}
        </span>
      ))}
      {comment && (
        <span data-testid="timeline-key-comment" className="inline-flex items-center gap-1.5 whitespace-nowrap">
          <svg aria-hidden width={14} height={14} className="flex-none">
            <CommentDot x={7} y={7} color={comment.color} />
          </svg>
          Comment by soc-ai
        </span>
      )}
    </>
  );
}

/** A span of time on the chart: a tint behind the lanes and a bar at one edge.
 *  The period of an authorization has its bar at the top edge, and the time
 *  since the earlier decision at the bottom edge. Two bars at one edge covered
 *  each other (dogfood 2, CI2-06). */
interface Band {
  bar: 'top' | 'bottom';
  x: number;
  width: number;
  color: string;
  opacity: number;
}

function BandShape({ band, y, height, barTestId }: { band: Band; y: number; height: number; barTestId?: string }) {
  const { x, width, color, opacity, bar } = band;
  return (
    <>
      <rect x={x} y={y} width={width} height={height} fill={color} opacity={opacity} />
      <rect data-testid={barTestId} x={x} y={bar === 'top' ? y : y + height - 3} width={width} height={3} fill={color} opacity={0.55} />
    </>
  );
}

/** The key of one band. The band takes no pointer, so its words and its time
 *  are the hover of the key (dogfood 1.6.3, CI-13). */
function BandKey({ band, label, title, testId }: { band: Band; label: string; title: string; testId: string }) {
  return (
    <span data-testid={testId} title={title} className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <svg aria-hidden width={20} height={14} className="flex-none">
        <BandShape band={{ ...band, x: 0, width: 20 }} y={0} height={14} />
      </svg>
      {label}
    </span>
  );
}

/** The name of one mark at an edge of the axis: its words, its side and its
 *  time. "Closed, later at 2026-11-14 22:00 UTC." */
export function edgeMarkWords(text: string, side: 'before' | 'after', stamp: string): string {
  return `${text}, ${side === 'after' ? 'later' : 'earlier'} at ${stamp}`;
}

/** The line above a chart that is wider than its box. */
export const TIMELINE_SCROLL_CUE = 'The chart is wider than the window. Scroll it sideways to read the rest.';

/** The hover of a mark whose span holds no investigation. */
export const NO_INVESTIGATION_IN_SPAN = 'No investigation in this span.';

function iso(t: number): string {
  return new Date(t).toISOString();
}

/** A span in UTC: one time for an instant, else the window. */
function spanWords(span: { from: number; to: number }): string {
  return span.from === span.to ? utcStamp(iso(span.from)) : utcWindow(iso(span.from), iso(span.to));
}

function laneName(lane: TimelineLane): string {
  return lane.party ? partyName(lane.party) : lane.key;
}

/** The ink of a count inside a mark: light on the darkest step of the ramp
 *  and on the gray of no stage, dark on the four other steps. */
function inkOn(stage: CampaignStage | null): string {
  return stageRank(stage) >= 1 ? '#0b0e13' : '#e6e9ef';
}

interface Hover {
  lane: TimelineLane;
  cluster: TimeCluster;
  x: number;
  y: number;
}

/** When each actor acted. One lane for each machine with alert events, on one
 *  time axis in UTC. A mark is one bucket of alert events, or the buckets that
 *  sit too close to draw apart, and it states their sum. Its color states the
 *  highest stage that soc-ai proved for the machine: the stage of its alerts,
 *  and the stage of each finding inside the span of the mark. The row above
 *  the lanes marks the first time the campaign reached each stage, and each
 *  decision and each reopen of the campaign. The axis covers the decisions
 *  too, so a close weeks after the last event stays on it. A drag across the
 *  chart zooms in.
 *
 *  An authorization draws its period as a band behind the lanes, from the
 *  first event of the campaign to the expiry, or to the revoke. The create is
 *  its decision mark, the revoke its reopen mark, and the expiry has a mark of
 *  its own. An event outside the band is outside the period. A future expiry
 *  does not stretch the axis: the band runs to now, and the mark of the
 *  expiry sits at the right edge with its day.
 *
 *  With no events, or a source of `none`, the chart does not render. */
export function CampaignTimeline({
  events,
  members,
  parties,
  ladder,
  changes,
  selection,
  onSelect,
  authorization = null,
  answer = null,
  since = null,
}: {
  events: CampaignEvents | null | undefined;
  members: CampaignMember[];
  parties: CampaignParty[];
  ladder: CampaignLadderStep[];
  /** The changes of the campaign. The decisions and the reopens are marks. */
  changes?: readonly CampaignChange[];
  selection: CampaignSelection | null;
  onSelect: (next: CampaignSelection | null) => void;
  /** The authorization on the campaign. Its period is a band. */
  authorization?: Pick<CampaignAuthorizationRecord, 'label' | 'at' | 'startsAt' | 'expiresAt' | 'state'> | null;
  /** The newest answer of a hunt that read the campaign. It is a mark at
   *  the time that the hunt started. */
  answer?: CampaignHuntAnswer | null;
  /** A campaign that opened again: the span after the boundary of the
   *  earlier decision is a band in the warning tone, with its words (SD3). */
  since?: { boundary: string; words: string } | null;
}) {
  // The width of the room, read from the box that scrolls. The chart keeps
  // a plot of 340 px at least, so on a phone it scrolls sideways as the
  // attack graph does. The labels at the right edge were cut at 390 px
  // (final review F11). `ref` is the chart itself: the pointer and the hover
  // read its box, which moves with the scroll.
  // The tooltip of a mark states the local time after its UTC time. The name
  // of the mark for a screen reader keeps the UTC time alone.
  const timeZone = useConsoleTimeZone();
  const local = (words: string) => withLocalTime(words, { timeZone });
  const [wrapRef, width] = useElementWidth<HTMLDivElement>(1080);
  const ref = useRef<HTMLDivElement>(null);
  const [zoom, setZoom] = useState<[number, number] | null>(null);
  const [drag, setDrag] = useState<{ from: number; to: number } | null>(null);
  const [hover, setHover] = useState<Hover | null>(null);
  const dragging = useRef(false);

  const note = timelineNote(events?.source);
  const timeline = note ? events?.timeline : null;
  const bucket = bucketMs(timeline);
  const lanes = useMemo(() => timelineLanes(timeline, members, parties), [timeline, members, parties]);
  // The decisions, the reopens, the case and the comments of soc-ai, oldest
  // first. A server can state the case as a decision and as a case change:
  // the case change then takes the one mark.
  const decisions = useMemo(() => {
    // An undone pair leaves no mark: the campaign reads as before the press.
    const all = (changes ?? []).filter((c) => c.undone !== true);
    const caseTimes = all.filter((c) => c.type === 'case').map((c) => Date.parse(c.at));
    const twin = (c: CampaignChange) =>
      c.type === 'decided' &&
      c.detail?.decision === 'case' &&
      caseTimes.some((t) => Math.abs(t - Date.parse(c.at)) <= CASE_TWIN_MS);
    const marks = all
      .filter((c) => MARKED.has(c.type) && !twin(c))
      .map((c) => ({
        key: `change-${c.id}`,
        type: c.type as string,
        t: Date.parse(c.at),
        text: changeMarkLabel(c),
        words: changeMarkWords(c),
        color:
          c.type === 'reopened'
            ? 'rgb(var(--warn))'
            : c.type === 'case'
              ? 'rgb(var(--accent))'
              : 'rgb(var(--text-2))',
        id: c.id,
      }))
      .filter((d) => !Number.isNaN(d.t));
    // The newest hunt that read the campaign, in the tone of its answer.
    const answerAt = answer?.huntAt ? Date.parse(answer.huntAt) : Number.NaN;
    if (answer && !Number.isNaN(answerAt)) {
      marks.push({
        key: `answer-${answer.huntId}`,
        type: 'hunt_answer',
        t: answerAt,
        text: huntAnswerMarkLabel(answer.outcome),
        words: huntAnswerSentence('campaign', answer),
        color: huntAnswerTone(answer),
        id: Number.MAX_SAFE_INTEGER,
      });
    }
    return marks.sort((a, b) => a.t - b.t || a.id - b.id);
  }, [changes, answer]);
  // The period of the authorization: from its start to the expiry, or to the
  // revoke, the newest revoke after the create.
  const period = useMemo(() => {
    if (!authorization) return null;
    const from = Date.parse(authorization.startsAt);
    const expiry = Date.parse(authorization.expiresAt);
    if (Number.isNaN(from) || Number.isNaN(expiry)) return null;
    let to = expiry;
    if (authorization.state === 'revoked') {
      const made = Date.parse(authorization.at);
      const revokes = (changes ?? [])
        .filter((c) => c.type === 'reopened' && c.detail?.cause === 'revoked')
        .map((c) => Date.parse(c.at))
        .filter((t) => !Number.isNaN(t) && (Number.isNaN(made) || t >= made));
      if (revokes.length > 0) to = Math.min(expiry, Math.max(...revokes));
    }
    const expired = authorizationExpired(authorization);
    return {
      from,
      to: Math.max(from, to),
      expiry,
      // A revoke before the expiry ends the period: the expiry then draws no mark.
      showExpiry: to === expiry,
      expired,
      words: periodBandWords(authorization.label, new Date(from).toISOString(), new Date(Math.max(from, to)).toISOString()),
      expiryWords: `${utcStamp(authorization.expiresAt)}: The authorization ${authorization.label.trim()} ${expired ? 'expired' : 'expires'}.`,
    };
  }, [authorization, changes]);
  const marks = useMemo(
    () =>
      period?.showExpiry
        ? [
            ...decisions,
            {
              key: 'expiry',
              type: 'expiry',
              t: period.expiry,
              text: expiryMarkLabel(period.expired),
              words: period.expiryWords,
              color: 'rgb(var(--text-2))',
              id: Number.MAX_SAFE_INTEGER,
              // A future expiry sits at the right edge of the chart.
              future: !period.expired,
            },
          ].sort((a, b) => a.t - b.t || a.id - b.id)
        : decisions,
    [decisions, period],
  );
  const full = useMemo<[number, number] | null>(() => {
    const times = lanes.flatMap((l) => l.points.map((p) => p.t));
    if (times.length === 0) return null;
    // The axis fits the activity: the alert events of the machines. A
    // decision, a hunt and the period of an authorization do not stretch it.
    // The axis covered them, and a campaign of 6 minutes was one dot on an
    // axis of 6 hours (usability study 2026-11-22, C7). A mark outside the
    // axis sits at the near edge of the lane "Decisions" and names its time.
    const lo = Math.min(...times) - bucket / 2;
    const hi = Math.max(...times) + bucket / 2;
    return padDomain(lo, hi);
  }, [lanes, bucket]);
  if (!note || !full || lanes.length === 0) return null;

  const [d0, d1] = zoom ?? full;
  // The name of a mark at an edge has up to 330 px. A plot of 240 px put its
  // first words under the column of the names.
  const plot = Math.max(340, width - GUTTER - RIGHT);
  const chartWidth = Math.max(width, GUTTER + plot + RIGHT);
  const scrolls = chartWidth > width;
  const scale = (t: number): number => GUTTER + ((t - d0) / (d1 - d0)) * plot;
  const invert = (x: number): number => d0 + ((x - GUTTER) / plot) * (d1 - d0);

  // The two bands behind the lanes. The chart and the key read the same value,
  // so the key names a band only when the chart draws it.
  const bandOf = (from: number, to: number, color: string, opacity: number, bar: Band['bar']): Band | null => {
    if (Number.isNaN(from) || to < d0 || from > d1) return null;
    const x = Math.max(GUTTER, scale(from));
    return { x, width: Math.max(1, Math.min(GUTTER + plot, scale(to)) - x), color, opacity, bar };
  };
  const periodBand = period && bandOf(period.from, period.to, LISTED_COLOR, 0.06, 'top');
  const sinceBand = since && bandOf(Date.parse(since.boundary), d1, 'rgb(var(--warn))', 0.07, 'bottom');

  // The time of each stage, in rows when two labels meet. A stage with no
  // earlier hold sits at its own first proof. A stage that a later stage
  // holds sits at the inferred "by" time of the ladder, in the inferred
  // style, and its own first proof is a second mark. The mark sat at the own
  // proof, so "Access" showed after "Action on the target" (usability study
  // 2026-11-22, C6).
  const stageTimes = ladder.map((s) => {
    const own = s.reached && s.firstAt ? Date.parse(s.firstAt) : NaN;
    const by = s.heldBy ? Date.parse(s.heldBy.at) : NaN;
    const inferred = !Number.isNaN(by) && (Number.isNaN(own) || by < own);
    return { step: s, own, by, inferred };
  });
  const inDomain = (t: number) => !Number.isNaN(t) && t >= d0 && t <= d1;
  const flags = stageTimes
    .map(({ step: s, own, by, inferred }) => ({
      stage: s.stage,
      t: inferred ? by : own,
      inferred,
      words: stageFlagWords(s.stage, s.reached ? s.firstAt : null, inferred ? (s.heldBy ?? null) : null),
    }))
    .filter((f) => inDomain(f.t))
    .sort((a, b) => a.t - b.t || stageRank(a.stage) - stageRank(b.stage));
  // The own first proof of each inferred stage: the second mark.
  const ownProofs = stageTimes
    .filter(({ own, inferred }) => inferred && inDomain(own))
    .map(({ step: s, own }) => ({
      stage: s.stage,
      t: own,
      words: stageOwnProofWords(s.stage, s.firstAt as string),
    }));
  // A name takes the first of three rows that has room. With no room it does
  // not draw: the mark, the ladder above and the hover still state the stage.
  const rowEnd = [-Infinity, -Infinity, -Infinity];
  const placed = flags.map((f) => {
    const x = scale(f.t);
    const labelWidth = stageLabel(f.stage).length * 6.3 + 18;
    const left = x + labelWidth > GUTTER + plot;
    const start = left ? x - labelWidth : x - 8;
    const row = rowEnd.findIndex((end) => start > end + 4);
    if (row >= 0) rowEnd[row] = start + labelWidth;
    return { ...f, x, start, row: Math.max(0, row), left, named: row >= 0 };
  });
  // The decisions have a lane of their own, under the stages: the closes,
  // the reopens, the case, the hunt answer and the expiry. A name takes the
  // first of four rows of the lane that has room. With no room it does not
  // draw: the mark, its hover and the Changes fold still state it.
  //
  // A mark before or after the axis sits at that edge. One such mark names
  // its time. Two or more on one edge share one name: the count and the
  // newest of them. The edge listed the four oldest in four rows and hid the
  // newest, so the decision in force never showed on the chart (review
  // 2026-12-06, objects-r2). Order of events and Changes hold the full list.
  const edgeOf = (t: number): 'before' | 'after' | null => (t < d0 ? 'before' : t > d1 ? 'after' : null);
  const edgeMarks = { before: marks.filter((d) => edgeOf(d.t) === 'before'), after: marks.filter((d) => edgeOf(d.t) === 'after') };
  const edgeName = (side: 'before' | 'after', d: (typeof marks)[number]): string | null => {
    const group = edgeMarks[side];
    const newest = group[group.length - 1];
    // One mark names its time and its side. The label at the right edge read
    // "Hunt: new activity 2026-12-21 14:59 UTC" at the tick of 09:00, so the
    // mark read as a time on the axis (brand screenshot product.png).
    if (group.length === 1) return edgeMarkWords(d.text, side, utcStamp(iso(d.t)));
    if (d !== newest) return null;
    const count = (type: string) => group.filter((m) => m.type === type).length;
    const words = offAxisWords(group.filter((m) => DECISION_MARKS.has(m.type)).length, side, {
      comments: count(COMMENT_MARK),
      hunts: count('hunt_answer'),
      expiries: count('expiry'),
    });
    // A name wider than a narrow plot goes under the column of the machines,
    // so the name is then one count. One character has at most 5.2 px here.
    const room = plot - places[side].length * EDGE_STEP - 18;
    return words.length * 5.2 <= room ? words : `${plural(group.length, 'mark')} ${side} the activity.`;
  };
  // The marks of one edge stand side by side, one place for each color. They
  // stood at one point, so the newest covered each other color, and the key
  // named marks that nobody saw (dogfood 2, CI2-06). The newest color has the
  // last place, which is the edge itself on the right.
  const lookOf = (m: (typeof marks)[number]) => `${m.type === COMMENT_MARK}|${m.color}`;
  const placesOf = (side: 'before' | 'after') =>
    [...new Set(edgeMarks[side].map(lookOf).reverse())].reverse();
  const places = { before: placesOf('before'), after: placesOf('after') };
  const decisionEnd = [-Infinity, -Infinity, -Infinity, -Infinity];
  const placedDecisions = marks.map((d) => {
    const side = edgeOf(d.t);
    const clamped = side !== null;
    const slot = side ? places[side].indexOf(lookOf(d)) : 0;
    const behind = side === 'after' ? (places.after.length - 1) * EDGE_STEP : 0;
    const x = side === null ? scale(d.t) : side === 'before' ? GUTTER + slot * EDGE_STEP : GUTTER + plot - behind + slot * EDGE_STEP;
    const named0 = side ? edgeName(side, d) : d.text;
    const text = named0 ?? d.text;
    if (named0 === null) return { ...d, x, labelX: x, text, clamped, row: 0, left: side === 'after', named: false };
    const labelWidth = text.length * 6.3 + 18;
    const left = x + labelWidth > GUTTER + plot;
    // The name of the marks at the right edge starts left of all of them.
    const labelX = left ? x - behind - 10 : x + 10;
    const start = left ? x - behind - labelWidth : x - 8;
    const row = decisionEnd.findIndex((end) => start > end + 4);
    if (row >= 0) decisionEnd[row] = start + labelWidth + (left ? behind : 0);
    return { ...d, x, labelX, text, clamped, row: Math.max(0, row), left, named: row >= 0 };
  });
  // The unnamed marks of an edge sit on the row of the name of their group.
  for (const side of ['before', 'after'] as const) {
    const group = edgeMarks[side];
    if (group.length < 2) continue;
    const newest = placedDecisions.find((p) => p.key === group[group.length - 1].key);
    for (const p of placedDecisions) if (edgeOf(p.t) === side && !p.named && newest) p.row = newest.row;
  }
  const rowsOf = (rows: number[]) => (rows.length === 0 ? 0 : Math.max(...rows) + 1);
  // The two bands above the machine lanes: the stages, then the decisions.
  const stageRows = rowsOf(placed.map((f) => f.row));
  const decisionRows = rowsOf(placedDecisions.map((d) => d.row));
  const decisionTop = stageRows * FLAG_ROW + (stageRows > 0 && decisionRows > 0 ? BAND_GAP : 0);
  const top = decisionTop + decisionRows * FLAG_ROW + 8;
  const height = top + lanes.length * LANE + AXIS;
  const { step, ticks } = timeTicks(d0, d1, Math.max(3, Math.floor(plot / 84)));
  // The axis names its zone in the column of the names, which stays on screen
  // while the chart scrolls. Ticks with no date are all on one UTC day, so the
  // column names that day too. The zone stood in the closed fold only (walk
  // 2026-12-22, held-flows-11).
  const dated = ticks.length === 0 || ticks.some((t) => tickLabel(t, step).includes('-'));
  const axisZone = dated ? 'UTC' : `${iso(ticks[0]).slice(0, 10)} UTC`;

  // The alert marks of each lane, in the order of the lanes.
  const clustersOf = lanes.map((lane) =>
    joinForCounts(
      clusterPoints(
        lane.points.filter((p) => inDomain(p.at ?? p.t)),
        scale,
        CLUSTER_GAP,
      ),
      MARK,
    ),
  );
  const alertMarks = lanes.flatMap((lane, i) =>
    clustersOf[i].map((c) => ({ x: c.x0 - MARK / 2, wide: c.x1 > c.x0, stage: markStage(lane, markSpan(c, bucket)) })),
  );

  // The first view of a chart that scrolls. It showed the empty start of the
  // axis on a phone (dogfood 1.6.3, WK-11), so the chart opens with its first
  // mark or flag beside the names. A name on the left of the first flag gets
  // room too. The first alert mark is always in view.
  const FIRST_ROOM = 24;
  const firstAlert = Math.min(...alertMarks.map((m) => m.x));
  const firstDrawn = Math.min(firstAlert, ...placed.map((f) => (f.named && f.left ? f.start : f.x)));
  const startAt = Math.max(0, firstDrawn - GUTTER - FIRST_ROOM, firstAlert + MARK + 8 - width);

  // The span of the picked mark. A mark is chosen when it overlaps the span
  // in the same lane, so the pick still shows after a zoom.
  const picked = selection?.kind === 'runs' ? (selection.span ?? null) : null;
  const laneX = (e: React.PointerEvent): number => {
    const box = ref.current?.getBoundingClientRect();
    return Math.min(GUTTER + plot, Math.max(GUTTER, e.clientX - (box?.left ?? 0)));
  };
  // A click selects the investigations of the machine inside the span of the mark.
  const pick = (lane: TimelineLane, c: TimeCluster) => {
    const span = markSpan(c, bucket);
    const runIds = investigationsIn(lane, span).map((r) => r.runId);
    // A mark counts alert events, and its press selects the investigations
    // of its span. A span with no investigation selected 0 rows and scrolled
    // the page to an empty fold (walk 3, objects-x5). The press then selects
    // nothing, and the hover says so.
    if (runIds.length === 0) return;
    const next: CampaignSelection = {
      kind: 'runs',
      runIds,
      label: `${laneName(lane)}, ${spanWords(span)}`,
      span: { lane: lane.key, ...span },
    };
    onSelect(sameSelection(selection, next) ? null : next);
  };

  return (
    <Panel>
      <PanelHeader
        title="Timeline"
        right={
          <div className="flex flex-wrap items-center justify-end gap-x-4 gap-y-1 text-micro text-faint">
            <StageLegend
              // The stage of each flag and of each mark that the chart draws.
              stages={[
                ...placed.map((f) => f.stage),
                ...ownProofs.map((f) => f.stage),
                ...alertMarks.map((m) => m.stage),
              ]}
            />
            {zoom && (
              <button
                type="button"
                data-testid="timeline-reset"
                onClick={() => setZoom(null)}
                className="rounded-control border border-border-strong bg-surface-2 px-2 py-0.5 text-micro text-text-2 hover:border-accent"
              >
                Show the whole period
              </button>
            )}
          </div>
        }
      />
      <div className="px-4 pb-2 pt-3">
        {/* The key of the marks, in one row. */}
        <div className="mb-1 flex flex-wrap items-center gap-x-4 gap-y-1 text-micro text-dim">
          <StageMarkKey
            first={{
              proof: placed.find((f) => !f.inferred)?.stage,
              inferred: placed.find((f) => f.inferred)?.stage,
              own: ownProofs[0]?.stage,
            }}
          />
          {alertMarks.length > 0 && (
            <AlertMarkKey color={stageColor(alertMarks[0].stage)} wide={alertMarks.some((m) => m.wide)} />
          )}
          <DecisionMarkKey marks={marks} />
          {period && periodBand && (
            <BandKey
              band={periodBand}
              label="Period of the authorization"
              title={local(period.words)}
              testId="timeline-key-period"
            />
          )}
          {since && sinceBand && (
            <BandKey
              band={sinceBand}
              label="Time since the earlier decision"
              title={local(since.words)}
              testId="timeline-key-since"
            />
          )}
        </div>
        <ChartScroll
          boxRef={wrapRef}
          scrolls={scrolls}
          name="Timeline"
          cue={TIMELINE_SCROLL_CUE}
          testId="timeline"
          boxTestId="campaign-timeline-scroll"
          startAt={startAt}
          leftEdge={GUTTER - 6}
        >
          <div
            ref={ref}
            data-testid="campaign-timeline"
            className="relative select-none"
            style={{ height, width: chartWidth }}
            onPointerLeave={() => setHover(null)}
          >
            <svg
              width={chartWidth}
              height={height}
              className="absolute left-0 top-0"
              role="img"
              aria-label="The alerts of each machine over time"
            >
              {/* The grid: one hairline for each tick, and one under each lane. */}
              {ticks.map((t) => (
                <line
                  key={t}
                  x1={scale(t)}
                  x2={scale(t)}
                  y1={top}
                  y2={top + lanes.length * LANE}
                  stroke="rgb(var(--border))"
                  strokeWidth={1}
                />
              ))}
              {lanes.map((lane, i) => (
                <line
                  key={lane.key}
                  x1={GUTTER}
                  x2={GUTTER + plot}
                  y1={top + (i + 1) * LANE}
                  y2={top + (i + 1) * LANE}
                  stroke="rgb(var(--border))"
                  strokeWidth={1}
                />
              ))}
              {ticks.map((t) => (
                <text
                  key={`label-${t}`}
                  x={tickLabelX(scale(t), tickLabel(t, step), chartWidth)}
                  y={top + lanes.length * LANE + 16}
                  textAnchor="middle"
                  className="fill-faint font-mono text-micro"
                >
                  {tickLabel(t, step)}
                </text>
              ))}

              {/* The drag surface sits under the marks, so a mark still takes its own click. */}
              <rect
                data-testid="timeline-surface"
                x={GUTTER}
                y={top}
                width={plot}
                height={lanes.length * LANE}
                fill="transparent"
                className="cursor-crosshair"
                onPointerDown={(e) => {
                  // A finger scrolls the chart sideways. The zoom takes a
                  // mouse or a pen.
                  if (e.pointerType === 'touch') return;
                  dragging.current = true;
                  (e.currentTarget as Element).setPointerCapture?.(e.pointerId);
                  const x = laneX(e);
                  setDrag({ from: x, to: x });
                  setHover(null);
                }}
                onPointerMove={(e) => {
                  if (dragging.current) setDrag((d) => (d ? { ...d, to: laneX(e) } : d));
                }}
                onPointerUp={() => {
                  dragging.current = false;
                  if (drag && Math.abs(drag.to - drag.from) > 6) {
                    const a = invert(Math.min(drag.from, drag.to));
                    const b = invert(Math.max(drag.from, drag.to));
                    if (b - a >= MINUTE) setZoom([a, b]);
                  }
                  setDrag(null);
                }}
                // The browser took the pointer, for example for a scroll. The
                // band stayed on the chart.
                onPointerCancel={() => {
                  dragging.current = false;
                  setDrag(null);
                }}
                onDoubleClick={() => setZoom(null)}
              />
              {drag && (
                <rect
                  x={Math.min(drag.from, drag.to)}
                  y={top}
                  width={Math.abs(drag.to - drag.from)}
                  height={lanes.length * LANE}
                  fill="rgb(var(--accent) / 0.14)"
                  stroke="rgb(var(--accent) / 0.5)"
                  pointerEvents="none"
                />
              )}

              {/* The period of the authorization, in the neutral tone. */}
              {period && periodBand && (
                <g data-testid="timeline-period" pointerEvents="none" role="img" aria-label={period.words}>
                  <title>{local(period.words)}</title>
                  <BandShape band={periodBand} y={top} height={lanes.length * LANE} barTestId="timeline-period-bar" />
                </g>
              )}

              {/* The span after the earlier decision, in the warning tone, to
                  the right end. */}
              {since && sinceBand && (
                <g data-testid="timeline-since" pointerEvents="none" role="img" aria-label={since.words}>
                  <title>{local(since.words)}</title>
                  <BandShape band={sinceBand} y={top} height={lanes.length * LANE} barTestId="timeline-since-bar" />
                </g>
              )}

              {/* The time of each stage: a hairline down the lanes, a mark and
                  its name. An inferred time wears a hollow mark with a dashed
                  outline and a dashed hairline. */}
              {placed.map((f) => {
                const y = f.row * FLAG_ROW + 9;
                return (
                  <g
                    key={f.stage}
                    data-testid="timeline-flag"
                    data-stage={f.stage}
                    data-inferred={f.inferred}
                    role="img"
                    aria-label={f.words}
                  >
                    {/* The hover states the time of the mark and, for a stage
                        that a later stage holds, the earlier "by" time of the
                        ladder (dogfood 2026-11-17, N11). */}
                    <title>{local(f.words)}</title>
                    <line
                      pointerEvents="none"
                      x1={f.x}
                      x2={f.x}
                      y1={y + 5}
                      y2={top + lanes.length * LANE}
                      stroke={stageColor(f.stage)}
                      strokeWidth={1}
                      strokeDasharray={f.inferred ? '2 3' : undefined}
                      opacity={0.55}
                    />
                    <StageDiamond x={f.x} y={y} color={stageColor(f.stage)} type={f.inferred ? 'inferred' : 'proof'} />
                    {f.named && (
                      <text
                        x={f.left ? f.x - 10 : f.x + 10}
                        y={y + 3.5}
                        textAnchor={f.left ? 'end' : 'start'}
                        className="fill-text-2 text-micro"
                        pointerEvents="none"
                      >
                        {stageLabel(f.stage)}
                      </text>
                    )}
                  </g>
                );
              })}

              {/* The own first proof of an inferred stage: a small mark on
                  the row of its stage, with no name. */}
              {ownProofs.map((f) => {
                const row = placed.find((p) => p.stage === f.stage)?.row ?? 0;
                return (
                  <g
                    key={`own-${f.stage}`}
                    data-testid="timeline-flag-proof"
                    data-stage={f.stage}
                    role="img"
                    aria-label={f.words}
                  >
                    <title>{local(f.words)}</title>
                    <StageDiamond x={scale(f.t)} y={row * FLAG_ROW + 9} color={stageColor(f.stage)} type="own" />
                  </g>
                );
              })}

              {/* Each decision and each reopen: a dashed hairline down the
                  lanes, a square and its word. A close reads calm, a reopen
                  wears the warning tone. */}
              {/* The lane of the decisions: a faint band, so the marks of a
                  decision do not read as stages. */}
              {decisionRows > 0 && (
                <rect
                  data-testid="timeline-decision-lane"
                  x={GUTTER}
                  y={decisionTop}
                  width={plot}
                  height={decisionRows * FLAG_ROW + 1}
                  rx={3}
                  fill="rgb(var(--surface-2))"
                  pointerEvents="none"
                />
              )}
              {placedDecisions.map((d) => {
                const y = decisionTop + d.row * FLAG_ROW + 9;
                const color = d.color;
                const words = d.words;
                return (
                  <g
                    key={d.key}
                    data-testid="timeline-decision"
                    data-type={d.type}
                    data-x={d.x}
                    data-clamped={d.clamped}
                    role="img"
                    aria-label={words}
                  >
                    <title>{local(words)}</title>
                    {/* The line starts under the rows of names when a name sits
                        below this mark, so it never crosses that name. */}
                    {!d.clamped && (
                      <line
                        x1={d.x}
                        x2={d.x}
                        y1={d.row === decisionRows - 1 ? y + 5 : top}
                        y2={top + lanes.length * LANE}
                        stroke={color}
                        strokeWidth={1}
                        strokeDasharray="3 3"
                        opacity={0.7}
                        pointerEvents="none"
                      />
                    )}
                    {d.type === COMMENT_MARK ? (
                      <CommentDot x={d.x} y={y} color={color} />
                    ) : (
                      <DecisionSquare x={d.x} y={y} color={color} />
                    )}
                    {d.named && (
                      <text
                        data-testid="timeline-decision-label"
                        x={d.labelX}
                        y={y + 3.5}
                        textAnchor={d.left ? 'end' : 'start'}
                        className="fill-text-2 text-micro"
                      >
                        {d.text}
                      </text>
                    )}
                  </g>
                );
              })}

              {lanes.map((lane, i) => {
                const cy = top + i * LANE + LANE / 2;
                const name = laneName(lane);
                const clusters = clustersOf[i];
                return (
                  <g key={lane.key} data-testid="timeline-lane" data-lane={lane.key}>
                    {clusters.map((c, index) => {
                      const x = c.x0 - MARK / 2;
                      const w = c.x1 - c.x0 + MARK;
                      const n = c.count;
                      const text = n.toLocaleString();
                      // A count beside its mark needs room before the next mark.
                      // joinForCounts joins a mark with no room to a neighbor,
                      // so only a mark of one alert can draw no count.
                      const place = countPlace(clusters, index, MARK);
                      const fits = place === 'inside';
                      const beside = place === 'beside';
                      const span = markSpan(c, bucket);
                      const stage = markStage(lane, span);
                      const chosen =
                        picked !== null && picked.lane === lane.key && span.from < picked.to && picked.from < span.to;
                      const fill = stageColor(stage);
                      const empty = investigationsIn(lane, span).length === 0;
                      const words = `${name}: ${alertsWords(n)}, ${spanWords(span)}. ${
                        stage ? stageLabel(stage) : 'No proven stage'
                      }.${empty ? ` ${NO_INVESTIGATION_IN_SPAN}` : ''}`;
                      return (
                        <g
                          key={c.key}
                          data-testid="timeline-mark"
                          data-alerts={n}
                          data-stage={stage ?? 'none'}
                          opacity={picked && !chosen ? 0.35 : 1}
                        >
                          {/* A mark with no room for its count states it in its
                              title. The counts on screen summed to 601 of 903 (O9). */}
                          {!fits && !beside && <title>{local(words)}</title>}
                          <rect
                            x={x}
                            y={cy - MARK / 2}
                            width={w}
                            height={MARK}
                            rx={MARK / 2}
                            fill={fill}
                            stroke={chosen ? 'rgb(var(--accent))' : 'rgb(var(--surface-1))'}
                            strokeWidth={2}
                          />
                          {fits ? (
                            <text
                              x={x + w / 2}
                              y={cy + 3.5}
                              textAnchor="middle"
                              pointerEvents="none"
                              fill={inkOn(stage)}
                              className="font-mono text-micro font-semibold"
                            >
                              {text}
                            </text>
                          ) : (
                            beside && (
                              // The halo keeps the line of a stage off the count.
                              <text
                                x={x + w + 4}
                                y={cy + 3.5}
                                pointerEvents="none"
                                stroke="rgb(var(--surface-1))"
                                strokeWidth={4}
                                strokeLinejoin="round"
                                paintOrder="stroke"
                                className="fill-dim font-mono text-micro"
                              >
                                {text}
                              </text>
                            )
                          )}
                          {/* The hit area is at least 24 px wide and as tall as the lane. */}
                          <rect
                            x={Math.min(x, x + w / 2 - 12)}
                            y={cy - LANE / 2 + 2}
                            width={Math.max(w, 24)}
                            height={LANE - 4}
                            fill="transparent"
                            className="cursor-pointer outline-none focus-visible:outline focus-visible:outline-1 focus-visible:outline-accent"
                            tabIndex={0}
                            role="button"
                            aria-label={words}
                            onPointerMove={() => setHover({ lane, cluster: c, x: x + w / 2, y: cy + LANE / 2 })}
                            onFocus={() => setHover({ lane, cluster: c, x: x + w / 2, y: cy + LANE / 2 })}
                            onBlur={() => setHover(null)}
                            onClick={() => pick(lane, c)}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter') pick(lane, c);
                            }}
                          />
                        </g>
                      );
                    })}
                  </g>
                );
              })}
            </svg>

            {/* The column of the names. It keeps its place while the chart
                scrolls: after a scroll the marks had no lane name. Its
                ground covers the marks that pass under it. */}
            <div
              data-testid="timeline-names"
              className={`pointer-events-none sticky left-0 h-full ${scrolls ? 'z-10' : ''}`}
              style={{ width: GUTTER }}
            >
            {scrolls && <span aria-hidden className="absolute inset-y-0 left-0 bg-surface-1" style={{ width: GUTTER - 6 }} />}
            {/* The names of the two bands above the machine lanes. */}
            {stageRows > 0 && (
              <div
                data-testid="timeline-band-stages"
                className="absolute left-0 flex items-center text-meta text-dim"
                style={{ top: 0, height: FLAG_ROW, width: GUTTER }}
              >
                Stages
              </div>
            )}
            {decisionRows > 0 && (
              <div
                data-testid="timeline-band-decisions"
                className="absolute left-0 flex items-center whitespace-nowrap text-meta text-dim"
                style={{ top: decisionTop, height: FLAG_ROW, width: GUTTER }}
              >
                {marks.some((d) => d.type === 'hunt_answer') ? 'Decisions and hunts' : 'Decisions'}
              </div>
            )}
            {/* The lane names are HTML, so a long name wraps and stays whole. */}
            {lanes.map((lane, i) => (
              <div
                key={lane.key}
                className="absolute left-0 flex items-center pr-3 text-meta font-semibold leading-tight text-text-2"
                style={{ top: top + i * LANE, height: LANE, width: GUTTER }}
              >
                <span className="break-words">{laneName(lane)}</span>
              </div>
            ))}
            <div
              data-testid="timeline-axis-zone"
              className="absolute left-0 flex items-center whitespace-nowrap font-mono text-micro text-faint"
              style={{ top: top + lanes.length * LANE, height: AXIS - 2, width: GUTTER }}
            >
              {axisZone}
            </div>
            </div>

            {hover && (
              <HoverTip
                testId="timeline-tooltip"
                container={ref.current}
                x={hover.x - 145}
                y={hover.y}
                width={290}
                gap={6}
                rise={LANE}
              >
                <ClusterTip lane={hover.lane} cluster={hover.cluster} bucket={bucket} />
              </HoverTip>
            )}
          </div>
        </ChartScroll>
        <TimelineHelp note={note} />
      </div>
    </Panel>
  );
}

function ClusterTip({ lane, cluster, bucket }: { lane: TimelineLane; cluster: TimeCluster; bucket: number }) {
  const span = markSpan(cluster, bucket);
  // The findings inside the span, the highest stage first.
  const findings = investigationsIn(lane, span)
    .filter((r) => r.finding)
    .sort((a, b) => stageRank(b.stage) - stageRank(a.stage) || a.t - b.t);
  const proved = highestStage(findings.map((f) => f.stage));
  const titles = [...new Set(findings.map((f) => f.label))];
  return (
    <>
      <TipTime text={spanWords(span)} />
      <div className="mt-1 text-text-2">
        <span className="font-semibold text-text">{alertsWords(cluster.count)}</span> of {laneName(lane)}
      </div>
      {proved && (
        <div data-testid="timeline-proved" className="mt-1 inline-flex items-center gap-1.5 text-text-2">
          <span aria-hidden className="h-[3px] w-3 rounded-full" style={{ background: stageColor(proved) }} />
          {provedWords(proved)}
        </div>
      )}
      {titles.slice(0, MAX_FINDINGS).map((title) => (
        <div key={title} className="mt-1 break-words text-dim">
          {title}
        </div>
      ))}
      {investigationsIn(lane, span).length === 0 && (
        <div data-testid="timeline-no-investigation" className="mt-1 text-dim">
          {NO_INVESTIGATION_IN_SPAN}
        </div>
      )}
    </>
  );
}
