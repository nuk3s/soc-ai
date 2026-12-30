import { createContext, useContext, useState } from 'react';
import { Link } from 'react-router-dom';

import { DocumentChip } from './DocumentDrawer';
import {
  HUNT_CLOSED_ACTOR,
  HUNT_CLOSED_OUTCOME,
  INVESTIGATION_GONE_LABEL,
  benignLine,
  closedByHunt,
  dismissReasonLabel,
} from './LeadsStrip';
import { Panel, PanelHeader } from './Panel';
import { RelTime, minuteOf } from './RelTime';
import type { LeadDetail, LeadObservationDetail, LeadPromotedFinding } from '../lib/api';
import { kindLabel, sourceLabel, sourceTitle } from '../lib/kinds';
import {
  eventWindow,
  eventWindowText,
  findingsCovered,
  observationSortTime,
  promotedFindingSentence,
  utcStamp,
  withStop,
} from '../lib/leadWords';
import {
  FINDING_VERDICT_REASON,
  HOLD_SENTENCE,
  UNDONE_MARK,
  UNDO_REOPEN_SENTENCE,
  actorOf,
  decisionWord,
  decisionsOf,
  liveDecisions,
  type LeadDecision,
  type LeadDecisionFields,
} from '../lib/leadDecisions';
import { plural } from '../lib/plural';
import {
  dimensionMeasure,
  isZScore,
  rateMultipleSentence,
  rerunHref,
  statisticSentence,
  summaryStatesStatistic,
} from '../lib/statistics';
import { ago } from '../lib/timeRange';
import {
  CHIP_DISMISSED_EVENT,
  CLOSE_RULE,
  CHIP_SWEEPS,
  CHIP_TYPE,
  COUNT_OBSERVATIONS,
  INVESTIGATION_GONE,
  OBSERVATION_NO_ANALYTIC,
  OBSERVATION_RERUN,
  OBSERVATION_STATISTIC,
  SIGHTING_HALF_WEIGHT,
  WEIGHT_NOW,
} from '../lib/tooltips';
import { TimeText } from './TimeText';
import { UtcTime } from './UtcTime';

// ---------------------------------------------------------------------------
// The timeline of one lead: every observation that formed it, every decision
// on it, and every finding of its hunts that an analyst promoted.
//
// The lead page holds it, and the hunt page started from that lead holds it
// too. The hunt page named the lead and showed nothing of it, so an analyst
// reading the hunt had to leave it to learn what the hunt was about.
//
// One order, newest first. The decisions read oldest first above the
// observations, which read newest first, so lead 1 read 18d, 8d, now, now,
// now, 8d, 8d, 19d. Every row now sorts on one clock.
//
// An evidence id is a document id, and it is the proof the analytic matched
// the right thing. It opens the document in a drawer.
// ---------------------------------------------------------------------------

/** The document ids an observation cites, deduplicated and capped. */
export function evidenceIds(ev: Record<string, unknown> | null): string[] {
  if (!ev) return [];
  const out: string[] = [];
  for (const key of ['anchor_id', 'alert_id']) if (typeof ev[key] === 'string') out.push(ev[key] as string);
  for (const key of ['sample_ids', 'citations']) {
    const v = ev[key];
    if (Array.isArray(v)) out.push(...v.filter((x): x is string => typeof x === 'string'));
  }
  return Array.from(new Set(out)).slice(0, 10);
}

/** The documents a row cites: the column first, then the evidence. A row
 *  written before the column existed holds its ids in the evidence alone. */
export function observationIds(o: {
  document_ids?: string[];
  evidence: Record<string, unknown> | null;
}): string[] {
  return Array.from(new Set([...(o.document_ids ?? []), ...evidenceIds(o.evidence)])).slice(0, 10);
}

/** True when an analyst put a dismissed lead back in the queue. The dismissal
 *  stays on the record, and the reopen is the next decision on it.
 *
 *  The rule lives here, with the line it writes. The lead page derived it and
 *  passed it in, and the hunt page rendered the same timeline without it, so
 *  one entry read two ways on two screens. */
export function leadReopened(lead: {
  status: string;
  dismissed_at?: string | null;
}): boolean {
  return Boolean(lead.dismissed_at) && (lead.status === 'open' || lead.status === 'hunting');
}

/** The reopen of a lead, in a sentence that names who and why. A row written
 *  before the history named the hand reads as an unknown hand: the record
 *  does not say, and the timeline does not guess. */
const REOPEN_UNKNOWN = 'Reopened. The record does not name who reopened it.';

/** One decision on the lead, in one sentence. */
export function decisionSentence(d: LeadDecision): string {
  const by = actorOf(d.by, HUNT_CLOSED_ACTOR);
  switch (d.action) {
    case 'dismissed': {
      const reason = d.reason ? dismissReasonLabel(d.reason) : 'Other';
      // One stop at the end. A note that ends in a stop read "shipping..".
      return withStop(`Dismissed${by ? ` by ${by}` : ''}: ${reason}${d.note ? `. ${d.note}` : ''}`);
    }
    case 'reopened':
      // The reopen of an Undo of a bulk press is the one reopen in an undone pair.
      if (d.undone === true) return UNDO_REOPEN_SENTENCE(by || 'an analyst');
      // C3: the row names the hand and the cause. "Reopened." named neither.
      if (d.reason === 'new_type')
        return `Reopened by ${HUNT_CLOSED_ACTOR}. A new observation arrived, of a type the lead did not hold.`;
      if (by === HUNT_CLOSED_ACTOR) return `Reopened by ${HUNT_CLOSED_ACTOR}. A new observation arrived.`;
      return by ? `Reopened by ${by}. The analyst put the lead back to decide again.` : REOPEN_UNKNOWN;
    case 'promoted':
      // The store keeps the word `promoted`. The row names the act by its
      // control, so it reads "opened an investigation" (owner, 2026-10-07).
      // S2: the analyst closed the lead on the verdict of a finding's
      // investigation.
      if (d.reason === FINDING_VERDICT_REASON && by === HUNT_CLOSED_ACTOR)
        return `${HUNT_CLOSED_ACTOR} closed the lead. ${CLOSE_RULE}`;
      if (d.reason === FINDING_VERDICT_REASON)
        return `${by || 'An analyst'} closed the lead on the investigation of a hunt finding.`;
      return `${by || 'An analyst'} opened an investigation on this lead.`;
    case 'kept_open':
      return `Kept open${by ? ` by ${by}` : ''}. The investigation of a hunt finding reached a verdict.`;
    case 'closed_by_hunt':
      return `Closed by ${HUNT_CLOSED_ACTOR}. ${HUNT_CLOSED_OUTCOME}`;
    case 'held':
      return `Left open by ${HUNT_CLOSED_ACTOR}. ${
        HOLD_SENTENCE[d.reason ?? ''] ?? 'The hunt did not settle the lead.'
      }`;
    case 'formed_from_backtest':
      // The server stores the sentence with the mark. The raw code was the
      // only text on the row.
      return d.note ?? 'This lead formed from a backtest replay.';
    default:
      return d.action;
  }
}

// A fact tag of a row (alert, hunt finding, reopened, dismissed): plain dim
// text with no box (design system, 2026-12-05, finding system-3).
const CHIP_CLASS = 'text-meta text-dim';

/** The time of a decision row in UTC, then its age as a dim suffix:
 *  "2026-11-23 13:21 UTC · 13d ago". The header says "Times in UTC", and the
 *  decision rows showed the age alone (review 2026-12-05, hunt-f7). The
 *  hover keeps the UTC and the local time. An observation row states its
 *  event time in UTC on its own line. */
function When({ at, what, note, testId }: { at: string | null; what?: string; note?: string; testId?: string }) {
  const age = useAge();
  if (!at) return null;
  return (
    <RelTime
      className="font-mono text-micro text-dim"
      iso={at}
      what={what}
      note={note}
      testId={testId}
      text={
        <>
          <span className="text-text-2"><UtcTime iso={at} seconds={false} /></span> · {age(at)}
        </>
      }
    />
  );
}

/** The one clock of one render of the timeline. Two rows of one minute read
 *  "59m ago" and "1h ago": each row read its own clock and its own second
 *  (round 3, H7). Each age now counts from the minute that the row shows, to
 *  the one time of the render. */
const NowContext = createContext<number | null>(null);

function useAge(): (at: string | null | undefined) => string {
  const now = useContext(NowContext) ?? Date.now();
  return (at) => (at ? ago(minuteOf(at), now) : ago(at, now));
}

/** One decision on the lead. */
function DecisionRow({ d, goneId = null }: { d: LeadDecision; goneId?: string | null }) {
  // The API reports that the investigation of the lead no longer exists. Its
  // row names no link to a dead end: the trail and the aside said so, and
  // the row linked to it (review 2026-12-06, hunt-w10).
  const gone = goneId !== null && d.investigation_id === goneId;
  return (
    <li data-testid="lead-decision" className="px-4 py-2.5 text-body">
      <div className="flex flex-wrap items-center gap-2">
        <When at={d.at} />
        <span className={CHIP_CLASS} title={CHIP_DISMISSED_EVENT}>
          {decisionWord(d)}
        </span>
        {d.undone === true && (
          <span data-testid="lead-decision-undone" className={CHIP_CLASS}>
            {UNDONE_MARK}
          </span>
        )}
      </div>
      <div className="mt-0.5 max-w-[80ch]">
        <TimeText text={decisionSentence(d)} />
        {(d.action === 'promoted' || d.action === 'kept_open') && d.investigation_id && gone && (
          <>
            {' '}
            <span data-testid="lead-decision-investigation-gone" className="text-meta text-dim" title={INVESTIGATION_GONE}>
              {`${INVESTIGATION_GONE_LABEL}.`}
            </span>
          </>
        )}
        {(d.action === 'promoted' || d.action === 'kept_open') && d.investigation_id && !gone && (
          <>
            {' '}
            {/* The link names the act, and the id moves to the hover. A raw
                id read as machine text (review 2026-12-05, hunt-20). */}
            <Link
              to={`/investigation/${encodeURIComponent(d.investigation_id)}`}
              className="text-meta text-accent hover:underline"
              title={`Open investigation ${d.investigation_id}.`}
            >
              View investigation
            </Link>
          </>
        )}
        {/* K5: the link names the act. The hunt id said nothing an analyst
            can use, so it moves to the hover. */}
        {(d.action === 'closed_by_hunt' || d.action === 'held') && d.hunt_id && (
          <>
            {' '}
            <Link
              to={`/hunts/${encodeURIComponent(d.hunt_id)}`}
              className="text-meta text-accent hover:underline"
              title={`Open hunt ${d.hunt_id}.`}
            >
              Read the hunt
            </Link>
          </>
        )}
      </div>
    </li>
  );
}

/** The one dismissal a server with no history sends. The line names the
 *  reopen, because the record holds no reopen of its own. */
function LegacyDismissalRow({ lead }: { lead: LeadDetail }) {
  const at = lead.dismissed_at ?? null;
  const age = useAge();
  return (
    <li data-testid="lead-dismissal" className="px-4 py-2.5 text-body">
      <div className="flex flex-wrap items-center gap-2">
        <When at={at} />
        <span className={CHIP_CLASS} title={CHIP_DISMISSED_EVENT}>
          {closedByHunt(lead) ? 'closed' : 'dismissed'}
        </span>
      </div>
      <div className="mt-0.5 max-w-[80ch]">
        {closedByHunt(lead)
          ? `Closed ${age(at)} by ${HUNT_CLOSED_ACTOR}. ${HUNT_CLOSED_OUTCOME}`
          : withStop(
              `Dismissed ${age(at)} by ${lead.dismissed_by}: ${
                (lead.dismissed_reason ? dismissReasonLabel(lead.dismissed_reason) : lead.dismissed_reason)
              }${lead.dismissed_note ? `. ${lead.dismissed_note}` : ''}`,
            )}
        {leadReopened(lead) ? ` ${REOPEN_UNKNOWN}` : ''}
      </div>
    </li>
  );
}

/** S2: a finding promoted from a hunt on this lead, and the verdict its
 *  investigation reached. The lead page said nothing of it. */
function FindingRow({ p }: { p: LeadPromotedFinding }) {
  return (
    <li data-testid="lead-promoted-finding" className="px-4 py-2.5 text-body">
      <div className="flex flex-wrap items-center gap-2">
        <When at={p.promoted_at} />
        <span className={CHIP_CLASS}>investigation opened</span>
      </div>
      <div className="mt-0.5 max-w-[80ch]">
        {promotedFindingSentence(p)}{' '}
        <Link
          to={`/investigation/${encodeURIComponent(p.investigation_id)}`}
          className="text-meta text-accent hover:underline"
          title={`Investigation ${p.investigation_id}${p.finding_title ? `: ${p.finding_title}` : ''}`}
        >
          View investigation
        </Link>
      </div>
    </li>
  );
}

/** The dimension and the member of a departure, from the baseline block the
 *  profile sweep writes into the evidence. The hunt objective names them. */
function departureOf(evidence: Record<string, unknown> | null): {
  dimension: string | null;
  member: string | null;
} {
  const block = evidence?.baseline;
  if (!block || typeof block !== 'object') return { dimension: null, member: null };
  const b = block as Record<string, unknown>;
  return {
    dimension: typeof b.dimension === 'string' ? b.dimension : null,
    member: typeof b.member === 'string' ? b.member : null,
  };
}

/** Copy one query to the clipboard, and say whether the copy landed. */
function CopyQuery({ query }: { query: string }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(query);
      setState('copied');
    } catch {
      setState('failed');
    }
  };
  return (
    <button
      type="button"
      onClick={() => void copy()}
      className="text-accent hover:underline"
      title="Copy the query. Paste it into Security Onion Hunt to read the events."
    >
      {state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed. Select the query.' : 'Copy query'}
    </button>
  );
}

/** The count in the hour that departed, from the baseline block the profile
 *  sweep writes into the evidence. */
function observedCount(evidence: Record<string, unknown> | null): number | null {
  const block = evidence?.baseline;
  if (!block || typeof block !== 'object') return null;
  const n = (block as Record<string, unknown>).observed_count;
  return typeof n === 'number' ? n : null;
}

/** One observation on the lead. `scoring` shows the weights and the z score:
 *  C2 moved them behind the lead page's Scoring toggle. */
function ObservationRow({
  o,
  lead,
  scoring,
}: {
  o: LeadObservationDetail;
  lead: LeadDetail;
  scoring: boolean;
}) {
  const raw = statisticSentence(o.statistic, o.statistic_value, o.baseline_value);
  const observed = observedCount(o.evidence);
  const multiple = rateMultipleSentence(o.statistic, observed, o.baseline_value);
  // A z score reads as a multiple of the expected rate. The z itself is a
  // number of the scoring, and it shows with the weights.
  // The line hides when the summary above states the same numbers (HHC-15).
  const plain = summaryStatesStatistic(o.summary, o.statistic, o.statistic_value, o.baseline_value, observed)
    ? ''
    : multiple || (isZScore(o.statistic) ? '' : raw);
  const age = useAge();
  // The type of a row shows once. An alert row read "alert alert", then
  // "alert · evidence" (review 2026-12-05, hunt-f14). The source label and
  // an id with no analytic hide when they repeat the type. An id that names
  // an analytic keeps its link.
  const typeWord = kindLabel(o.kind, o.kind_label).toLowerCase();
  const sourceWord = sourceLabel(o.source, o.shadow).toLowerCase();
  const sourceRepeatsType = !o.shadow && typeWord.startsWith(sourceWord);
  const specRepeatsType =
    o.analytic_exists === false &&
    [o.kind.toLowerCase(), typeWord, sourceWord, (o.source ?? '').toLowerCase()].includes((o.spec_id ?? '').toLowerCase());
  const summary = o.summary ?? kindLabel(o.kind, o.kind_label);
  // The title of the analytic opens it, and the hover keeps the id: the id is
  // a name of the catalog (HHC-15). An older server sends no title, and the
  // row then names the id.
  const analyticLink = o.spec_id && o.analytic_exists !== false && (
    <Link
      to={`/hunts?tab=analytics&open=${encodeURIComponent(o.spec_id)}`}
      className={`text-accent hover:underline ${o.analytic_title ? '' : 'font-mono'}`}
      title={`Open the analytic that wrote this observation: ${o.spec_id}`}
    >
      {o.analytic_title || o.spec_id}
    </Link>
  );
  // A catalog hit starts its summary with the title: "<title>: <scope> (4
  // events)". The link is then in the summary, or the row states the title
  // two times.
  const titled = !!analyticLink && !!o.analytic_title && summary.startsWith(`${o.analytic_title}: `);
  return (
    <li className="px-4 py-2.5 text-body" data-testid={`observation-${o.id}`}>
      <div className="flex flex-wrap items-center gap-2">
        {/* The time that the rows sort on: the end of the event window, else
            the event time, else the record time. The row printed the record
            time under "Newest first" (dogfood 2026-12-27, HHC2-08, P-18). */}
        {/* The row leads with its UTC time, as a decision row does (round
            3, H2). The age follows it. */}
        <When
          testId={`observation-time-${o.id}`}
          at={observationSortTime(o)}
          what={eventWindow(o) ? 'Newest event' : o.observed_at ? 'Event time' : 'Recorded'}
          note={eventWindow(o) || o.observed_at ? `Recorded ${utcStamp(o.born_at)}.` : 'No document time is on record.'}
        />
        <span className={CHIP_CLASS} title={CHIP_TYPE}>
          {kindLabel(o.kind, o.kind_label)}
        </span>
        {/* One chip, one word. A shadow row read "shadow" beside "candidate",
            and "candidate" is a status that writes nothing. C8: a row whose
            analytic an analyst retired kept its shadow chip. It now says the
            analytic is retired, and on which day. */}
        {o.analytic_retired_at ? (
          <span
            className="text-meta text-faint"
            data-testid={`observation-retired-${o.id}`}
            title="An analyst retired the analytic that wrote this observation. It no longer runs."
          >
            analytic retired on {o.analytic_retired_at.slice(0, 10)} UTC
          </span>
        ) : (
          !sourceRepeatsType && (
            <span
              data-shadow={o.shadow || undefined}
              className={o.shadow ? 'text-meta text-text-2' : 'text-meta text-dim'}
              title={sourceTitle(o.source, o.shadow)}
            >
              {sourceLabel(o.source, o.shadow)}
            </span>
          )
        )}
        {scoring && (
          <span
            className="font-mono text-micro text-dim"
            title={WEIGHT_NOW}
            data-testid={`observation-weight-${o.id}`}
          >
            weight {o.birth_weight.toFixed(2)} at first sighting, {o.weight_now.toFixed(2)} now
          </span>
        )}
        {o.occurrences > 1 && (
          <span className="text-micro text-dim" title={CHIP_SWEEPS}>
            seen on {plural(o.occurrences, 'sweep')}
            {o.first_seen_at ? `, first seen ${age(o.first_seen_at)}` : ''}
          </span>
        )}
      </div>
      <div className="mt-0.5 max-w-[80ch]">
        {titled ? (
          <>
            {analyticLink}
            {summary.slice(o.analytic_title!.length)}
          </>
        ) : (
          summary
        )}
      </div>
      {/* C3: the row is dated by the events it describes, in UTC. A row
          with one event time states it at the head, so the line shows only
          a window or a row with no document time (round 3, H2). */}
      {(eventWindow(o) !== null || !o.observed_at) && (
        <div className="mt-0.5 text-meta text-dim" data-testid={`observation-window-${o.id}`}>
          <TimeText text={eventWindowText(o)} />
        </div>
      )}
      {/* A benign observation counts toward no lead, and its weight reads 0.
          The row says why, or the 0 reads as a fault. */}
      {o.dismissed_at && (
        <div className="mt-0.5 text-meta text-dim" data-testid={`observation-benign-${o.id}`}>
          {benignLine(o)}
        </div>
      )}
      {/* The analytic of the row. The id was plain text once, so a lead named
          its analytic and gave no way to read it.

          An alert verdict writes an observation, and an alert has no analytic.
          The row linked every id, so `?open=alert` opened a drawer titled
          "alert / alert" that read "Could not read the analytic". A link goes
          to a page, so an id with nothing to open is text. */}
      {o.spec_id && !specRepeatsType && !titled && (
        <div className="mt-0.5 text-meta text-dim">
          {o.analytic_exists === false ? (
            <span className="font-mono" title={OBSERVATION_NO_ANALYTIC}>
              {o.spec_id}
            </span>
          ) : (
            analyticLink
          )}
        </div>
      )}
      {/* The evidence has its own line. After a title that filled the line at
          width 390, its separator started the next one. */}
      {observationIds(o).length > 0 && (
        <div className="mt-0.5 flex flex-wrap items-center gap-1 text-meta text-dim">
          <span>evidence</span>
          {/* The id opens the document. A dashed chip that did nothing was
              the first state here, and a link into the investigations
              search was the second. */}
          {observationIds(o).map((eid) => (
            <DocumentChip key={eid} id={eid} at={o.observed_at ?? o.born_at} observationId={o.id} />
          ))}
        </div>
      )}
      {/* The statistic and the query the observation carries. The numbers
          lived in the summary sentence, and the hunt searched the grid for the
          departure again. */}
      {plain && (
        <div
          className="mt-0.5 text-meta text-text-2"
          data-testid={`observation-statistic-${o.id}`}
          title={OBSERVATION_STATISTIC}
        >
          {plain}
        </div>
      )}
      {/* W7: the count the departure measures. The analyst could not tell
          which count spiked on a host that serves DNS. */}
      {dimensionMeasure(departureOf(o.evidence).dimension) && (
        <div className="mt-0.5 text-meta text-dim" data-testid={`observation-measures-${o.id}`}>
          {dimensionMeasure(departureOf(o.evidence).dimension)}
        </div>
      )}
      {scoring && isZScore(o.statistic) && raw && (
        <div className="mt-0.5 font-mono text-micro text-dim" data-testid={`observation-score-${o.id}`}>
          {raw}
        </div>
      )}
      {o.rerun_query && (
        <div
          className="mt-0.5 flex flex-wrap items-center gap-2 text-meta text-dim"
          data-testid={`observation-query-${o.id}`}
        >
          <code className="break-all font-mono text-micro text-text-2">{o.rerun_query}</code>
          {/* W6: "Run this query" started a hunt and ran no query. The two
              acts now carry their own names. */}
          <CopyQuery query={o.rerun_query} />
          <Link
            to={rerunHref(o.rerun_query, lead.entities[0]?.[1] ?? 'the entity', departureOf(o.evidence))}
            className="text-accent hover:underline"
            title={OBSERVATION_RERUN}
          >
            Hunt with this query
          </Link>
        </div>
      )}
    </li>
  );
}

/** One row of the timeline and the time it sorts on. */
type Entry =
  | { type: 'decision'; at: string | null; key: string; d: LeadDecision }
  | { type: 'dismissal'; at: string | null; key: string }
  | { type: 'finding'; at: string | null; key: string; p: LeadPromotedFinding }
  | { type: 'observation'; at: string | null; key: string; o: LeadObservationDetail };

/** Newest first. A row with no time goes last, in the order it came. */
function newestFirst(a: Entry, b: Entry): number {
  const ta = a.at ? Date.parse(a.at) : Number.NaN;
  const tb = b.at ? Date.parse(b.at) : Number.NaN;
  if (Number.isNaN(ta) && Number.isNaN(tb)) return 0;
  if (Number.isNaN(ta)) return 1;
  if (Number.isNaN(tb)) return -1;
  return tb - ta;
}

/** Every row of the timeline, newest first. */
export function timelineEntries(lead: LeadDetail & LeadDecisionFields): Entry[] {
  const decisions = decisionsOf(lead);
  const entries: Entry[] = [];
  (decisions ?? []).forEach((d, i) =>
    entries.push({ type: 'decision', at: d.at, key: `decision-${i}`, d }),
  );
  // The dismissal is a decision on the record, so it stays on the timeline
  // whatever the lead's status is now. A server with no history sends it in
  // the dismissal columns alone.
  if (!decisions && lead.dismissed_at) {
    entries.push({ type: 'dismissal', at: lead.dismissed_at, key: 'dismissal' });
  }
  for (const p of lead.promoted_findings ?? []) {
    entries.push({ type: 'finding', at: p.promoted_at, key: `finding-${p.investigation_id}`, p });
  }
  for (const o of lead.observations) {
    entries.push({ type: 'observation', at: observationSortTime(o), key: `observation-${o.id}`, o });
  }
  return entries.sort(newestFirst);
}

/** The count in the header: every kind of row the timeline holds. The header
 *  said "4 observations" over seven rows. */
function headerCount(lead: LeadDetail & LeadDecisionFields): string {
  // The undone pairs of a bulk press are rows of the history, not decisions in
  // force. Five presses and five Undos read "10 decisions" on a lead that
  // waited with no decision (dogfood round 2, U-8).
  const history = decisionsOf(lead);
  const live = history ? liveDecisions(history).length : null;
  const decisions = live ?? (lead.dismissed_at ? 1 : 0);
  const undone = history ? history.length - (live ?? 0) : 0;
  // A finding that shares the investigation of another finding is an
  // investigated finding too. The stepper counts it (R3-D4). A finding with a
  // second investigation is one finding still, and the timeline keeps both rows.
  const findings = findingsCovered(lead.promoted_findings ?? []);
  const parts = [plural(lead.observations.length, 'observation')];
  if (decisions > 0) parts.push(plural(decisions, 'decision'));
  if (undone > 0) parts.push(plural(undone, 'undone entry', 'undone entries'));
  if (findings > 0) parts.push(plural(findings, 'investigated finding'));
  return parts.join(' · ');
}

/** One lead's timeline: observations, decisions and promoted findings in one
 *  order, newest first, with every time in UTC. */
export function LeadTimeline({
  lead,
  title,
  className,
  scoring = false,
}: {
  lead: LeadDetail & LeadDecisionFields;
  title?: string;
  className?: string;
  /** Show the weights and the z scores. The lead page holds the toggle. */
  scoring?: boolean;
}) {
  const entries = timelineEntries(lead);
  // One clock for the whole render (round 3, H7).
  const now = Date.now();
  return (
    <NowContext.Provider value={now}>
      <Panel className={className ?? 'mt-4'}>
        <PanelHeader
          title={title ?? 'Timeline'}
          // The counts of the timeline, beside the title in the note role.
          note={title == null ? <span title={COUNT_OBSERVATIONS}>{headerCount(lead)}</span> : undefined}
          right={
            <span className="text-micro text-dim">
              <span data-testid="lead-timeline-note">Newest first. Times in UTC.</span>
              {scoring && (
                <span title={WEIGHT_NOW}> {SIGHTING_HALF_WEIGHT}</span>
              )}
            </span>
          }
        />
        <ul className="divide-y divide-border-faint">
          {entries.map((e) =>
            e.type === 'decision' ? (
              <DecisionRow
                key={e.key}
                d={e.d}
                goneId={lead.investigation_exists === false ? (lead.investigation_id ?? null) : null}
              />
            ) : e.type === 'dismissal' ? (
              <LegacyDismissalRow key={e.key} lead={lead} />
            ) : e.type === 'finding' ? (
              <FindingRow key={e.key} p={e.p} />
            ) : (
              <ObservationRow key={e.key} o={e.o} lead={lead} scoring={scoring} />
            ),
          )}
          {/* F10: a lead whose observations aged out or were removed read
              "0 observations" under a header that counted one. The kinds that
              formed it are on the record, so the empty list says them. */}
          {lead.observations.length === 0 && (
            <li data-testid="lead-no-observations" className="px-4 py-2.5 text-body text-dim">
              {/* With an article: "It formed from alert." read as a fragment
                  (review 2026-12-06, hunt-x15). */}
              {`No observation remains on this lead. ${
                lead.kinds.length > 0
                  ? `It formed from observations of the ${lead.kinds.length === 1 ? 'type' : 'types'} ${lead.kinds
                      .map((k, i) => kindLabel(k, lead.kind_labels?.[i]))
                      .join(' and ')}.`
                  : 'It formed from observations that are gone.'
              }`}
            </li>
          )}
        </ul>
      </Panel>
    </NowContext.Provider>
  );
}
