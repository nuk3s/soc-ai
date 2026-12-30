import { Radar } from 'lucide-react';
import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  CAMPAIGN_HUNTS_CAP,
  type CampaignChange,
  type CampaignHunt,
  type CampaignHuntAnswer,
  type CampaignLead,
} from '../../lib/api';
import {
  CHANGES_LANE,
  HUNTS_HEADING,
  HUNTS_LANE,
  HUNT_ANSWER_TITLE,
  huntAnswerWord,
  CHANGE_STARTS_NO_HUNT,
  HUNT_MARKS_LABEL,
  LEADS_HEADING,
  LEAD_COVERED,
  LEAD_DECIDED,
  LEAD_NOT_HUNTED,
  LEAD_OF_CAMPAIGN,
  LEAD_OF_CAMPAIGN_TITLE,
  OPEN_LEAD,
  changeSentence,
  huntStarterLabel,
  huntsCapSentence,
} from '../../lib/campaignWords';
import { huntFindingsWords, huntMarkWords } from '../../lib/campaignHuntWords';
import {
  TIMELINE_GUTTER,
  TIMELINE_RIGHT,
  clusterPoints,
  highestStage,
  huntChanges,
  padDomain,
  stageColor,
  tickLabel,
  timeTicks,
  type TimeCluster,
  type TimePoint,
} from '../../lib/campaignViz';
import { huntStopLabel, statusLabel } from '../../lib/labels';
import { utcStamp } from '../../lib/timeRange';
import { useElementWidth } from '../../lib/useElementWidth';
import { LEAD_STATE_LABEL, LEAD_STATUS_LABEL, leadStatusLabel } from '../LeadsStrip';
import { HoverTip } from './HoverTip';
import { huntAnswerTone } from './HuntAnswerLine';
import { UtcTime } from '../UtcTime';
import { TipTime } from '../TimeText';

/** The status words of a hunt of the campaign. A hunt that stopped reads the
 *  words of the hunt page and the lead page: "Stopped with an error after 14
 *  steps", or "Could not run" with no step (F5). */
function huntStatusWords(h: CampaignHunt): string {
  return huntStopLabel(h) ?? statusLabel(h.status);
}

const ROW = 'px-4 py-2.5 text-body';
const HEADING = 'px-4 pt-3 text-meta font-semibold text-dim';
const LANE = 34;
const AXIS = 26;
const MARK = 14;
/** Two marks closer than this many pixels are one mark. */
const CLUSTER_GAP = 18;
/** The tone of a hunt and of a change with no stage. */
const NEUTRAL = 'rgb(var(--text-2))';
/** The most hunts or changes that the hover of one mark lists. */
const MAX_IN_TIP = 5;

/** The word of the state of a lead, in the words of the lead pages: a closed
 *  lead reads Closed, a lead whose own hunt ended reads Hunted. The fold
 *  "Related, not proven" prints the same word (CampaignRelated.tsx). */
export function leadStateWord(l: CampaignLead): string {
  if (l.state === 'dismissed' || l.state === 'promoted') return LEAD_STATUS_LABEL[l.state];
  if (l.hunted) return LEAD_STATE_LABEL.hunted;
  return leadStatusLabel(l.state);
}

/** What soc-ai did about the activity of a campaign: the hunts on the time
 *  axis of the campaign beside the changes that can start a hunt, then the
 *  leads of the campaign, then the hunts. One hunt answers one change, so the
 *  two lanes show a hunt for each change. A lead of the campaign reads as
 *  handled by the campaign, with one link to the lead. A related lead is in
 *  the fold "Related, not proven". */
export function CampaignLeadsHunts({
  leads,
  hunts,
  changes,
  firstEvent,
  lastEvent,
  answers = [],
  decided = false,
}: {
  leads: readonly CampaignLead[];
  hunts: readonly CampaignHunt[];
  changes: readonly CampaignChange[];
  firstEvent: string;
  lastEvent: string;
  /** The answers of the hunts with the facts of their finding: the tone of a
   *  hunt reads them (CB3). A hunt with no answer here reads its outcome. */
  answers?: readonly CampaignHuntAnswer[];
  /** True when the campaign holds a decision in force. */
  decided?: boolean;
}) {
  const own = leads.filter((l) => !l.related);
  const answerOf = new Map(answers.map((a) => [a.huntId, a]));
  return (
    <div data-testid="campaign-leads-hunts">
      {hunts.length > 0 && (
        <HuntMarks hunts={hunts} changes={changes} firstEvent={firstEvent} lastEvent={lastEvent} />
      )}
      {own.length > 0 && (
        <section>
          <h3 className={HEADING}>{LEADS_HEADING}</h3>
          <ul data-testid="campaign-leads" className="divide-y divide-border-faint">
            {own.map((l) => (
              <li key={l.id} data-testid={`campaign-lead-${l.id}`} className={ROW}>
                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                  <span
                    title={LEAD_OF_CAMPAIGN_TITLE}
                    className="flex-none rounded-chip border border-border-strong bg-surface-2 px-1.5 py-px text-micro font-semibold text-text-2"
                  >
                    {LEAD_OF_CAMPAIGN}
                  </span>
                  <span className="min-w-0 break-words text-text">{l.title}</span>
                  <span className="text-dim">{leadStateWord(l)}</span>
                  {decided && l.state === 'open' ? (
                    <span className="text-dim">{LEAD_DECIDED}</span>
                  ) : (
                    // A hunt in progress is a hunt of the lead.
                    !l.hunted && l.state !== 'hunting' && (
                      <span className="text-dim">{hunts.length > 0 ? LEAD_COVERED : LEAD_NOT_HUNTED}</span>
                    )
                  )}
                  <Link to={`/leads/${l.id}`} className="ml-auto font-semibold text-accent hover:underline">
                    {OPEN_LEAD}
                  </Link>
                </div>
              </li>
            ))}
          </ul>
        </section>
      )}
      {hunts.length > 0 && (
        <section className={own.length > 0 ? 'border-t border-border-faint' : undefined}>
          <h3 className={HEADING}>{HUNTS_HEADING}</h3>
          <ul data-testid="campaign-hunts" className="divide-y divide-border-faint">
            {hunts.map((h) => (
              <li key={h.id} data-testid={`campaign-hunt-${h.id}`} className={ROW}>
                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                  <Link to={`/hunts/${h.id}`} className="font-semibold text-accent hover:underline">
                    {huntStarterLabel(h.starter)}
                  </Link>
                  <UtcTime className="font-mono text-meta text-faint" iso={h.startedAt} seconds={false} />
                  <span className="text-text-2">{huntStatusWords(h)}</span>
                  <span className="text-dim">{huntFindingsWords(h.findings, h.threatFindings, h.outcome)}</span>
                  {/* A hunt that read the campaign states what it found. */}
                  {h.answer && (
                    <span
                      data-testid={`campaign-hunt-answer-${h.id}`}
                      title={HUNT_ANSWER_TITLE}
                      className="inline-flex items-center gap-1 font-semibold"
                      style={{ color: huntAnswerTone(answerOf.get(h.id) ?? h.answer) }}
                    >
                      <Radar size={12} aria-hidden />
                      {huntAnswerWord('campaign', h.answer)}
                    </span>
                  )}
                </div>
              </li>
            ))}
          </ul>
          {hunts.length >= CAMPAIGN_HUNTS_CAP && (
            <div data-testid="campaign-hunts-cap" className={`${ROW} text-faint`}>
              {huntsCapSentence(CAMPAIGN_HUNTS_CAP)}
            </div>
          )}
        </section>
      )}
    </div>
  );
}

/** A hover opens under the lane of the hunts, for a mark of either lane, so
 *  it covers neither lane: a change and its hunt stay in view together. */
interface Hover {
  lane: 'hunts' | 'changes';
  cluster: TimeCluster;
  x: number;
  y: number;
}

/** The two lanes: the changes that can start a hunt, and the hunts. The axis
 *  reads the padding rule and the ticks of the timeline, and the gutter has
 *  its width, so a time sits at one x on both charts when the periods agree. */
function HuntMarks({
  hunts,
  changes,
  firstEvent,
  lastEvent,
}: {
  hunts: readonly CampaignHunt[];
  changes: readonly CampaignChange[];
  firstEvent: string;
  lastEvent: string;
}) {
  const [ref, width] = useElementWidth<HTMLDivElement>(1080);
  const [hover, setHover] = useState<Hover | null>(null);
  const navigate = useNavigate();
  const byId = new Map(hunts.map((h) => [h.id, h]));
  const huntPoints: TimePoint[] = hunts.flatMap((h) => {
    const t = Date.parse(h.startedAt ?? '');
    return Number.isNaN(t) ? [] : [{ id: h.id, t, stage: null, label: h.id }];
  });
  const changeOf = new Map<string, CampaignChange>();
  // The lane draws every change of the fold Changes, so it is never empty
  // beside a list of changes (dogfood 2026-11-17, N11). A change that can
  // start a hunt is a filled mark; any other change is a hollow mark.
  const starts = new Set(huntChanges(changes).map((c) => c.id));
  const changePoints: TimePoint[] = changes
    .filter((c) => !Number.isNaN(Date.parse(c.at)))
    .slice()
    .sort((a, b) => Date.parse(a.at) - Date.parse(b.at) || a.id - b.id)
    .map((c) => {
      changeOf.set(`change-${c.id}`, c);
      return { id: `change-${c.id}`, t: Date.parse(c.at), stage: c.type === 'stage' ? (c.detail?.to ?? null) : null, label: c.type };
    });
  if (huntPoints.length === 0) return null;

  const times = [
    ...huntPoints.map((p) => p.t),
    ...changePoints.map((p) => p.t),
    Date.parse(firstEvent),
    Date.parse(lastEvent),
  ].filter((t) => !Number.isNaN(t));
  const [d0, d1] = padDomain(Math.min(...times), Math.max(...times));
  const plot = Math.max(240, width - TIMELINE_GUTTER - TIMELINE_RIGHT);
  const scale = (t: number): number => TIMELINE_GUTTER + ((t - d0) / (d1 - d0)) * plot;
  const { step, ticks } = timeTicks(d0, d1, Math.max(3, Math.floor(plot / 84)));
  const huntMarks = clusterPoints(huntPoints, scale, CLUSTER_GAP);
  const changeMarks = clusterPoints(changePoints, scale, CLUSTER_GAP);
  const height = 2 * LANE + AXIS;
  const changeY = LANE / 2;
  const huntY = LANE + LANE / 2;
  const huntsOf = (c: TimeCluster) => c.points.map((p) => byId.get(p.id)).filter((h): h is CampaignHunt => !!h);
  const huntWords = (h: CampaignHunt) => huntMarkWords(h, huntStatusWords(h));

  return (
    <div className="px-4 pb-2 pt-3">
      <div
        ref={ref}
        data-testid="campaign-hunt-marks"
        className="relative select-none"
        style={{ height }}
        onPointerLeave={() => setHover(null)}
      >
        <svg width={width} height={height} className="absolute left-0 top-0" role="img" aria-label={HUNT_MARKS_LABEL}>
          {ticks.map((t) => (
            <line
              key={t}
              x1={scale(t)}
              x2={scale(t)}
              y1={0}
              y2={2 * LANE}
              stroke="rgb(var(--border))"
              strokeWidth={1}
            />
          ))}
          {[1, 2].map((i) => (
            <line
              key={i}
              x1={TIMELINE_GUTTER}
              x2={TIMELINE_GUTTER + plot}
              y1={i * LANE}
              y2={i * LANE}
              stroke="rgb(var(--border))"
              strokeWidth={1}
            />
          ))}
          {ticks.map((t) => (
            <text
              key={`label-${t}`}
              data-testid="hunt-axis-tick"
              x={scale(t)}
              y={2 * LANE + 16}
              textAnchor="middle"
              className="fill-faint font-mono text-micro"
            >
              {tickLabel(t, step)}
            </text>
          ))}

          {/* Each change: a diamond. A change that can start a hunt is filled,
              in the color of the stage that a stage change reached, else in
              the neutral tone. A change that starts no hunt is hollow. */}
          {changeMarks.map((c) => {
            const x = (c.x0 + c.x1) / 2;
            const list = c.points.map((p) => changeOf.get(p.id)).filter((v): v is CampaignChange => !!v);
            const stage = highestStage(list.map((v) => (v.type === 'stage' ? (v.detail?.to ?? null) : null)));
            const startsHunt = list.some((v) => starts.has(v.id));
            const words = list
              .map((v) => `${utcStamp(v.at)}: ${changeSentence(v)}${starts.has(v.id) ? '' : ` ${CHANGE_STARTS_NO_HUNT}`}`)
              .join(' ');
            return (
              <g
                key={c.key}
                data-testid="hunt-change-mark"
                data-types={list.map((v) => v.type).join(' ')}
                data-starts={startsHunt ? 'yes' : 'no'}
                data-x={x}
              >
                <rect
                  x={x - 4.5}
                  y={changeY - 4.5}
                  width={9}
                  height={9}
                  transform={`rotate(45 ${x} ${changeY})`}
                  fill={startsHunt ? (stage ? stageColor(stage) : NEUTRAL) : 'rgb(var(--surface-1))'}
                  stroke={startsHunt ? 'rgb(var(--surface-1))' : NEUTRAL}
                  strokeWidth={startsHunt ? 2 : 1.5}
                />
                <rect
                  x={x - 12}
                  y={2}
                  width={24}
                  height={LANE - 4}
                  fill="transparent"
                  tabIndex={0}
                  role="img"
                  aria-label={words}
                  className="outline-none focus-visible:outline focus-visible:outline-1 focus-visible:outline-accent"
                  onPointerMove={() => setHover({ lane: 'changes', cluster: c, x, y: 2 * LANE })}
                  onFocus={() => setHover({ lane: 'changes', cluster: c, x, y: 2 * LANE })}
                  onBlur={() => setHover(null)}
                />
              </g>
            );
          })}

          {/* Each hunt: a mark in the neutral tone. Hunts that sit too close
              to draw apart are one mark with their count. */}
          {huntMarks.map((c) => {
            const x = c.x0 - MARK / 2;
            const w = c.x1 - c.x0 + MARK;
            const list = huntsOf(c);
            const single = list.length === 1 ? list[0] : null;
            const open = () => {
              if (single) navigate(`/hunts/${single.id}`);
            };
            return (
              <g
                key={c.key}
                data-testid="hunt-mark"
                data-hunts={list.map((h) => h.id).join(' ')}
                data-x={(c.x0 + c.x1) / 2}
              >
                <rect
                  x={x}
                  y={huntY - MARK / 2}
                  width={w}
                  height={MARK}
                  rx={MARK / 2}
                  fill={NEUTRAL}
                  stroke="rgb(var(--surface-1))"
                  strokeWidth={2}
                />
                {list.length > 1 && (
                  <text
                    x={x + w / 2}
                    y={huntY + 3.5}
                    textAnchor="middle"
                    pointerEvents="none"
                    fill="#0b0e13"
                    className="font-mono text-micro font-semibold"
                  >
                    {list.length.toLocaleString()}
                  </text>
                )}
                <rect
                  x={Math.min(x, x + w / 2 - 12)}
                  y={LANE + 2}
                  width={Math.max(w, 24)}
                  height={LANE - 4}
                  fill="transparent"
                  tabIndex={0}
                  role={single ? 'button' : 'img'}
                  aria-label={list.map(huntWords).join(' ')}
                  className={`outline-none focus-visible:outline focus-visible:outline-1 focus-visible:outline-accent ${
                    single ? 'cursor-pointer' : ''
                  }`}
                  onPointerMove={() => setHover({ lane: 'hunts', cluster: c, x: x + w / 2, y: 2 * LANE })}
                  onFocus={() => setHover({ lane: 'hunts', cluster: c, x: x + w / 2, y: 2 * LANE })}
                  onBlur={() => setHover(null)}
                  onClick={open}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') open();
                  }}
                />
              </g>
            );
          })}
        </svg>

        {/* The lane names are HTML, so a name wraps and stays whole. */}
        {[CHANGES_LANE, HUNTS_LANE].map((name, i) => (
          <div
            key={name}
            className="absolute left-0 flex items-center pr-3 text-meta font-semibold leading-tight text-text-2"
            style={{ top: i * LANE, height: LANE, width: TIMELINE_GUTTER }}
          >
            <span className="break-words">{name}</span>
          </div>
        ))}

        {hover && (
          <HoverTip
            testId="hunt-mark-tooltip"
            container={ref.current}
            x={hover.x - 145}
            y={hover.y}
            width={290}
            gap={6}
            rise={LANE}
          >
            {hover.lane === 'hunts' ? (
              <HuntsTip hunts={huntsOf(hover.cluster)} />
            ) : (
              <ChangesTip
                changes={hover.cluster.points
                  .map((p) => changeOf.get(p.id))
                  .filter((v): v is CampaignChange => !!v)}
                starts={starts}
              />
            )}
          </HoverTip>
        )}
      </div>
    </div>
  );
}

function HuntsTip({ hunts }: { hunts: CampaignHunt[] }) {
  return (
    <>
      {hunts.slice(0, MAX_IN_TIP).map((h, i) => (
        <div key={h.id} className={i > 0 ? 'mt-1.5' : undefined}>
          <TipTime text={utcStamp(h.startedAt)} />
          <div className="text-text-2">
            <span className="font-semibold text-text">{huntStarterLabel(h.starter)}</span>
            {`. ${huntStatusWords(h)}.`}
          </div>
          <div className="text-dim">{huntFindingsWords(h.findings, h.threatFindings, h.outcome)}</div>
          {h.answer && <div className="text-text-2">{`${huntAnswerWord('campaign', h.answer)}.`}</div>}
        </div>
      ))}
      {hunts.length > MAX_IN_TIP && (
        <div className="mt-1.5 text-faint">{`${(hunts.length - MAX_IN_TIP).toLocaleString()} more in the list below.`}</div>
      )}
    </>
  );
}

function ChangesTip({ changes, starts }: { changes: CampaignChange[]; starts: ReadonlySet<number> }) {
  return (
    <>
      {changes.slice(0, MAX_IN_TIP).map((c, i) => (
        <div key={c.id} className={i > 0 ? 'mt-1.5' : undefined}>
          <TipTime text={utcStamp(c.at)} />
          <div className="break-words text-text-2">{changeSentence(c)}</div>
          {!starts.has(c.id) && <div className="text-faint">{CHANGE_STARTS_NO_HUNT}</div>}
        </div>
      ))}
      {changes.length > MAX_IN_TIP && (
        <div className="mt-1.5 text-faint">{`${(changes.length - MAX_IN_TIP).toLocaleString()} more in the fold Changes.`}</div>
      )}
    </>
  );
}
