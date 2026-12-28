// ---------------------------------------------------------------------------
// The words of the lead page and the lead timeline.
//
// One file holds the sentences the lead surfaces build from the record, so the
// strip, the lead page and the hunt page that renders the timeline say one
// thing in one way.
// ---------------------------------------------------------------------------

import { ACTION_CAMPAIGN_NOTE, campaignDecidedNoWait } from './campaignWords';
import { OUTCOME_LABELS, huntOutcome, huntStopLabel, outcomeLabel, stoppedHuntWords } from './labels';
import { CLOSE_RULE_CLAUSE, isSystemActor, liveDecisions, type LeadDecision } from './leadDecisions';
import { actorWords } from './personWords';
import { ago, utcStamp, utcWindow } from './timeRange';
import { VERDICT } from './tokens';
import type { HuntAssessment, Verdict } from './types';
import { firstSentence } from './text';

/** A verdict and its confidence in the words of a sentence: "true positive
 *  0.75". The label comes from the one verdict table, in lower case. */
export function verdictWords(verdict: string | null, confidence: number | null): string {
  if (!verdict) return 'no verdict yet';
  const label = (VERDICT[verdict as Verdict]?.label ?? verdict.replace(/_/g, ' ')).toLowerCase();
  return confidence === null || confidence === undefined
    ? label
    : `${label} ${confidence.toFixed(2)}`;
}

/** The facts of a promoted hunt finding that the lead page states. */
export interface PromotedFindingFacts {
  investigation_id: string;
  finding_ordinal: number;
  promoted_by: string;
  status: string;
  verdict: string | null;
  confidence: number | null;
  /** The other findings of the hunt that read the same investigation. */
  shared_with?: number[];
}

/** "F2", "F2 and F4", "F2, F3 and F5": finding numbers from 0-based ordinals. */
function findingNumbers(ordinals: readonly number[]): string {
  const names = ordinals.map((o) => `F${o + 1}`);
  if (names.length <= 1) return names.join('');
  return `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
}

/** How many findings the promoted rows cover: the finding of each row and
 *  those that share its investigation. Two investigations of one finding are
 *  two rows and one finding. */
export function findingsCovered(
  rows: readonly { hunt_id: string; finding_ordinal: number; shared_with?: number[] }[],
): number {
  const covered = new Set<string>();
  for (const p of rows) {
    for (const o of [p.finding_ordinal, ...(p.shared_with ?? [])]) covered.add(`${p.hunt_id}:${o}`);
  }
  return covered.size;
}

/** The state of the investigation of a promoted finding, after the colon. */
function investigationState(p: PromotedFindingFacts): string {
  if (p.verdict) return verdictWords(p.verdict, p.confidence);
  if (p.status === 'running' || p.status === 'queued') return 'running';
  return 'no verdict';
}

/** The state of the investigation as one sentence. The id is in the hover of
 *  the link beside it: a raw id in the sentence read as machine text (review
 *  2026-12-05, hunt-20). */
function investigationStateSentence(p: PromotedFindingFacts): string {
  const state = investigationState(p);
  if (p.verdict) return `Its verdict is ${state}.`;
  return state === 'running' ? 'The investigation is in progress.' : 'The investigation has no verdict.';
}

/** One timeline row for an investigation of a hunt finding: "alice opened
 *  an investigation on finding F2. Investigation 01M48EPSK80EBWHBMZ5XH0SVZM:
 *  true positive 0.75." The store keeps the word `promoted`. The row names
 *  the act by its control, "Open an investigation". The sentence carries the
 *  whole id. An eight-character cut hid the rest of it (owner, 2026-10-07). */
export function promotedFindingSentence(p: PromotedFindingFacts): string {
  // The hunt's own investigation is signed system:hunt. The page says soc-ai.
  const who = isSystemActor(p.promoted_by) ? 'soc-ai' : p.promoted_by || 'An analyst';
  // R3-D4: the hunt reuses one investigation for two findings on one subject.
  // The row named only the first, and the header counted one finding.
  const others = (p.shared_with ?? []).filter((o) => o !== p.finding_ordinal);
  const shared =
    others.length > 0
      ? `${findingNumbers(others)} ${others.length === 1 ? 'shares' : 'share'} this investigation. `
      : '';
  return (
    `${who} opened an investigation on finding F${p.finding_ordinal + 1}. ${shared}` +
    investigationStateSentence(p)
  );
}

/** The promoted finding whose verdict the lead page asks about, or null.
 *
 *  The investigation of a finding from the lead's hunt reached a verdict, and
 *  the lead stayed in Needs you with Promote live. A second analyst could
 *  start a second investigation of the same evidence. The page asks once per
 *  investigation: a kept-open answer names the investigation it answered. */
export function verdictToDecide<P extends PromotedFindingFacts>(lead: {
  status: string;
  promoted_findings?: P[];
  decisions?: { action: string; investigation_id: string | null }[];
  /** The answer of the list route, which sends no findings (hunt-f2). */
  verdict_to_decide?: P | null;
}): P | null {
  if (lead.status === 'dismissed' || lead.status === 'promoted') return null;
  if (lead.promoted_findings === undefined) return lead.verdict_to_decide ?? null;
  const answered = new Set(
    (lead.decisions ?? [])
      .filter((d) => d.action === 'kept_open' && d.investigation_id)
      .map((d) => d.investigation_id as string),
  );
  return (
    (lead.promoted_findings ?? []).find(
      (p) => Boolean(p.verdict) && !answered.has(p.investigation_id),
    ) ?? null
  );
}

/** The question of a verdict that a lead waits on. The lead page, the hunt
 *  page and the list row ask it in these words (review 2026-12-05, hunt-f2). */
export function verdictAskSentence(ask: Pick<PromotedFindingFacts, 'verdict' | 'confidence'>): string {
  return `An investigation holds this lead's evidence. Verdict: ${verdictWords(
    ask.verdict,
    ask.confidence,
  )}. Close the lead on this investigation?`;
}

/** The text with one stop at its end. A note that ends in a stop read
 *  "log shipping.." when the sentence added its own. */
export function withStop(text: string): string {
  const t = text.trimEnd();
  if (!t) return t;
  return /[.!?]$/.test(t) ? t : `${t}.`;
}

// ---------------------------------------------------------------------------
// Times on the lead timeline. One zone, with its label.
//
// The timeline mixed three clocks: the text used local time ("Tuesday
// 00:00"), the query used UTC ("04:00Z"), and another row said "22:00 UTC".
// The event times and the queries the server writes are in UTC, so the
// timeline states every time in UTC and says so. The hour of a baseline in a
// summary is a local hour, and the server writes its zone with it: "Tuesday
// 07:00 EST" (owner decision 2026-11-24).
// ---------------------------------------------------------------------------

// The two UTC helpers live in the one time formatter (timeRange.ts). They are
// re-exported here, so the lead surfaces keep their imports.
export { utcStamp, utcWindow } from './timeRange';

/** The facts of an observation that date it. */
export interface DatedObservation {
  born_at: string | null;
  observed_at?: string | null;
  /** Absent on the list of an older server. */
  evidence?: Record<string, unknown> | null;
  rerun_query?: string | null;
}

const QUERY_WINDOW = /@timestamp:\["([^"]+)" TO "([^"]+)"\]/;

/** The window of the events an observation describes, or null.
 *
 *  An analytic hit states the first and the last matching document. A
 *  departure states its hours in the query that shows it again. An
 *  observation on lead 8 read "20d ago" over a query on the day before, and
 *  the two dates said different things. */
export function eventWindow(o: DatedObservation): { start: string; end: string } | null {
  const ev = o.evidence ?? {};
  if (typeof ev.first_seen === 'string' && typeof ev.last_seen === 'string') {
    return { start: ev.first_seen, end: ev.last_seen };
  }
  const m = (o.rerun_query ?? '').match(QUERY_WINDOW);
  return m ? { start: m[1], end: m[2] } : null;
}

/** The line that dates one observation by its events, in UTC. */
export function eventWindowText(o: DatedObservation): string {
  const w = eventWindow(o);
  if (w) return `Events ${utcWindow(w.start, w.end)}.`;
  if (o.observed_at) return `Event ${utcStamp(o.observed_at)}.`;
  return `Recorded ${utcStamp(o.born_at)}. No document time is on record.`;
}

/** The time a timeline row sorts on: the end of its event window, else the
 *  event time, else the record time. */
export function observationSortTime(o: DatedObservation): string | null {
  return eventWindow(o)?.end ?? o.observed_at ?? o.born_at;
}

// ---------------------------------------------------------------------------
// Why this is a lead, in one sentence.
//
// The header read "weight now 0.80 · at formation 1.30 rate spiked 0.80 of
// 1.70 off hours 0.00 of 1.70 · 1 type · 1 entity named". Those are the
// numbers of the scoring. The analyst asks what happened, on what, and over
// how long.
// ---------------------------------------------------------------------------

/** One observation type as a countable noun: [one, many]. */
const KIND_NOUN: Record<string, [string, string]> = {
  above_baseline: ['rate spike', 'rate spikes'],
  below_baseline: ['collapsed rate', 'collapsed rates'],
  off_hours: ['off-hours sighting', 'off-hours sightings'],
  novel_destination: ['new destination', 'new destinations'],
  novel_served_port: ['new served port', 'new served ports'],
  novel_consumed_port: ['new outbound port', 'new outbound ports'],
  novel_process: ['new process', 'new processes'],
  novel_process_pair: ['new process pair', 'new process pairs'],
  novel_binding: ['first logon', 'first logons'],
  rare_for_peers: ['value rare for its peers', 'values rare for their peers'],
  scope_count: ['condition on many hosts', 'conditions on many hosts'],
  estate_outlier: ['outlier against its peer group', 'outliers against their peer group'],
  alert: ['triaged alert', 'triaged alerts'],
  prior_no_baseline: ['finding with no benign baseline', 'findings with no benign baseline'],
  catalog_match: ['analytic match', 'analytic matches'],
  hunt_finding: ['promoted hunt finding', 'promoted hunt findings'],
  telemetry_silence: ['silent log source', 'silent log sources'],
  logon_chain: ['logon chain', 'logon chains'],
};

/** "2 rate spikes", "1 analytic match". An unknown type counts observations. */
export function kindCount(kind: string, n: number): string {
  const noun = KIND_NOUN[kind];
  if (noun) return `${n} ${n === 1 ? noun[0] : noun[1]}`;
  const word = kind.replace(/_/g, ' ');
  return `${n} ${word} ${n === 1 ? 'observation' : 'observations'}`;
}

/** "a, b and c". */
function andList(parts: string[]): string {
  if (parts.length <= 1) return parts.join('');
  return `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`;
}

/** The noun for the entity kind of a lead: a host, or an account. */
function entityNoun(kind: string | undefined, n: number): string {
  const one = kind === 'user' ? 'account' : 'host';
  return n === 1 ? `one ${one}` : `${n} ${one}s`;
}

/** The entities a lead names, counted by what they are: "1 host", "2 hosts
 *  and 1 account". The header said "1 entity named", which is the data model
 *  talking. */
export function entityCountWords(entities: readonly (readonly string[])[]): string {
  const accounts = entities.filter((e) => e[0] === 'user').length;
  const hosts = entities.length - accounts;
  const parts: string[] = [];
  if (hosts > 0 || accounts === 0) parts.push(`${hosts} ${hosts === 1 ? 'host' : 'hosts'}`);
  if (accounts > 0) parts.push(`${accounts} ${accounts === 1 ? 'account' : 'accounts'}`);
  return parts.join(' and ');
}

/** The entities after the first, for "and 1 more host". The strip read "and
 *  1 host more" (R3 STE 7). A mix reads "3 more: 2 hosts and 1 account". */
export function moreEntityWords(entities: readonly (readonly string[])[]): string {
  const accounts = entities.filter((e) => e[0] === 'user').length;
  const hosts = entities.length - accounts;
  if (accounts === 0) return `${hosts} more ${hosts === 1 ? 'host' : 'hosts'}`;
  if (hosts === 0) return `${accounts} more ${accounts === 1 ? 'account' : 'accounts'}`;
  return `${entities.length} more: ${entityCountWords(entities)}`;
}

/** The span of the events of the observations, as "in 18 days" or "in 5
 *  hours". `born_at` is the time soc-ai wrote the row. It counts only for an
 *  observation with no event time: with it, one lead read "in 1 hour" in the
 *  list and "in 2 days" on its page (panel 1.6.2, L4). */
function spanWords(observations: readonly DatedObservation[]): string {
  const times: number[] = [];
  for (const o of observations) {
    const w = eventWindow(o);
    for (const at of w ? [w.start, w.end] : [o.observed_at ?? o.born_at]) {
      const t = at ? Date.parse(at) : Number.NaN;
      if (Number.isFinite(t)) times.push(t);
    }
  }
  if (times.length === 0) return '';
  const hours = (Math.max(...times) - Math.min(...times)) / 3_600_000;
  if (hours < 24) {
    const h = Math.max(1, Math.ceil(hours));
    return ` in ${h} ${h === 1 ? 'hour' : 'hours'}`;
  }
  const days = Math.ceil(hours / 24);
  return ` in ${days} ${days === 1 ? 'day' : 'days'}`;
}

/** What soc-ai saw, and on which entity, in one sentence. Example: "soc-ai
 *  saw 2 rate spikes and 2 off-hours sightings on adguard2 at 192.0.2.33 in 18
 *  days." The counts are observations, by type, in the order the types first
 *  appear. `machineName` is the name of the machine behind the first entity,
 *  when the Hosts list holds one. A lead that names more entities states them
 *  in a second sentence. */
export function leadSeenSentence(
  lead: {
    entities: readonly (readonly string[])[];
    kinds: readonly string[];
    observations: readonly (DatedObservation & { kind: string })[];
  },
  machineName?: string | null,
): string {
  const [kind, key] = lead.entities[0] ?? [];
  const subject = !key
    ? entityNoun(kind, 1)
    : kind === 'user'
      ? `the account ${key}`
      : machineName && machineName !== key
        ? `${machineName} at ${key}`
        : key;
  const others = lead.entities.slice(1);
  const also = others.length > 0 ? ` The lead also names ${entityCountWords(others)}.` : '';
  const counts = new Map<string, number>();
  for (const o of lead.observations) counts.set(o.kind, (counts.get(o.kind) ?? 0) + 1);
  if (counts.size === 0) {
    const kinds = lead.kinds.map((k) => (KIND_NOUN[k] ? KIND_NOUN[k][1] : k.replace(/_/g, ' ')));
    return `This lead formed from ${andList(kinds) || 'observations that are gone'} on ${subject}.${also}`;
  }
  const parts = Array.from(counts, ([k, n]) => kindCount(k, n));
  return `soc-ai saw ${andList(parts)} on ${subject}${spanWords(lead.observations)}.${also}`;
}

/** What a hunt on a lead concluded, in the words that follow "The newest hunt"
 *  and "Hunt result:". The lead page and the lead card on the host page read
 *  this one map, so a card never reads "found a threat" beside a pill that
 *  reads "No threat confirmed" (dogfood 2026-11-17, b05). The server sends
 *  one outcome code for a lead: the verdicts decide once the hunt
 *  investigated its findings. */
export const LEAD_OUTCOME_WORDS: Readonly<Record<string, string>> = {
  threat_found: 'found a threat',
  threats_confirmed: 'confirmed a threat',
  no_threat: 'found no threat',
  // Each threat finding of the hunt is a false positive.
  no_threat_confirmed: 'confirmed no threat',
  // No true positive, and a threat finding needs more info. The list read
  // "confirmed no threat" over such a hunt (study 2026-11-22, D1). The words
  // are the server label of the code (soc_ai/hunting/outcome.py).
  not_confirmed: 'did not confirm a threat',
  no_answer: 'gave no answer',
  // The hunt states a suspicion and holds no threat finding (design
  // 2026-11-24). The words of soc_ai/api/webui/needs_you_facts.py match.
  suspicious: 'found the activity suspicious',
};

/** The server label of a hunt outcome as the tail of a sentence: "Did not
 *  confirm a threat · 1 finding needs more info" reads "did not confirm a
 *  threat · 1 finding needs more info". The bell writes the same tail. */
export function labelTail(label: string): string {
  const text = label.trim().replace(/\.$/, '');
  return text ? `${text[0].toLowerCase()}${text.slice(1)}` : text;
}

/** The words of a hunt that stopped after it ran steps. One function in
 *  lib/labels.ts gives them to every surface. */
export { stoppedHuntWords };

/** The sentence of a newest hunt that did not finish: it stopped after its
 *  steps, or it could not run. */
function stoppedHuntSentence(h: { status: string; steps?: number }): string {
  const n = h.steps ?? 0;
  const steps = `${n} ${n === 1 ? 'step' : 'steps'}`;
  if (n > 0 && h.status === 'error') return `The newest lead hunt stopped with an error after ${steps}.`;
  if (n > 0 && h.status === 'cancelled') return `A cancel stopped the newest lead hunt after ${steps}.`;
  if (n > 0 && h.status === 'interrupted') return `A restart stopped the newest lead hunt after ${steps}.`;
  return 'The newest lead hunt could not run.';
}

/** The facts of a hunt that stopped. The list route and the lead page send
 *  them (soc_ai/api/webui/routes_hunts.py LeadHuntOut). */
interface StoppedHunt {
  status?: string | null;
  steps?: number;
  cause?: string;
}

/** Why a hunt stopped, in one sentence, or nothing. The cause of a cancelled
 *  or an interrupted hunt says what the words of the stop say, so it reads
 *  only under "Could not run", which names no stop. */
function stopCause(h: StoppedHunt): string {
  const cause = (h.cause ?? '').trim();
  const named = (h.steps ?? 0) > 0 && (h.status === 'cancelled' || h.status === 'interrupted');
  if (named || cause === 'The hunt ended in an error.') return '';
  return withStop(cause);
}

/** How and why a hunt stopped, for a lead row: "Stopped with an error after 5
 *  steps. The hunt could not read the grid." The row read "Hunt result: hunt
 *  failed.", which repeated the chip and gave no cause (dogfood 2026-12-25,
 *  HHC-18, decision D-22). */
function huntStopWords(h: StoppedHunt): string {
  const how = withStop(huntStopLabel(h) ?? outcomeLabel('could_not_run'));
  return [how, stopCause(h)].filter(Boolean).join(' ');
}

/** What the newest lead hunt on a lead concluded, in one sentence. A hunt that
 *  runs, and a hunt that could not run, claim no result. `hunts` is newest
 *  first. A server that sends no list leaves the hunt the lead record names. */
export function leadHuntSentence(
  lead: {
    hunts?: readonly { status: string; outcome: string; started_at: string | null; steps?: number; cause?: string }[];
    hunt_id?: string | null;
    hunt_status?: string | null;
    hunt_outcome?: string | null;
    hunt_threat_count?: number;
  },
  now = Date.now(),
): string {
  const listed = lead.hunts?.[0];
  const newest = listed
    ? listed
    : lead.hunt_id || lead.hunt_status
      ? { status: lead.hunt_status ?? '', outcome: lead.hunt_outcome ?? '', started_at: null }
      : null;
  if (!newest) return 'No hunt ran on this lead.';
  const key = huntOutcome(newest);
  if (key === 'running') return 'A hunt runs on this lead now.';
  if (key === 'investigating') return 'The newest lead hunt investigates its findings now.';
  const threat = key === 'threat_found' || key === 'threats_confirmed';
  const earlier = !threat && (lead.hunt_threat_count ?? 0) > 0 ? ' An earlier hunt found a threat.' : '';
  if (key === 'could_not_run') {
    return `${[stoppedHuntSentence(newest), stopCause(newest)].filter(Boolean).join(' ')}${earlier}`;
  }
  const ran = newest.started_at ? `The newest lead hunt ran ${agoWords(newest.started_at, now)}` : null;
  if (key === 'no_threat_gap') {
    return ran
      ? `${ran}. It found no threat and reported a visibility gap.${earlier}`
      : `The newest lead hunt found no threat and reported a visibility gap.${earlier}`;
  }
  if (key === null) {
    return ran
      ? `${ran}. Its result is not on record.${earlier}`
      : `The result of the newest lead hunt is not on record.${earlier}`;
  }
  return `${ran ? `${ran} and` : 'The newest lead hunt'} ${LEAD_OUTCOME_WORDS[key]}.${earlier}`;
}

/** The campaign of a lead: its title and its decision. */
export interface LeadCampaign {
  title: string;
  decision?: string | null;
  decidedAt?: string | null;
}

/** The line of a lead that a campaign holds: "Part of the campaign {title}.
 *  Decide on the campaign." The action card of an investigation of the
 *  campaign states the same sentence. With a decision in force the line states
 *  the decision: a case closes no lead, and the line then asked for a decision
 *  that the analyst had made (panel, L10). */
export function campaignLeadSentence(campaign: LeadCampaign): string {
  const title = campaign.title.trim();
  const decided = campaignDecidedNoWait(campaign);
  if (decided) return `${ACTION_CAMPAIGN_NOTE.before}${title}. ${decided}`;
  return `${ACTION_CAMPAIGN_NOTE.before}${title}${ACTION_CAMPAIGN_NOTE.after}`;
}

/** The close of a lead by its campaign, after "soc-ai closed the lead: ". */
const CAMPAIGN_CLOSE_WORDS: Record<string, string> = {
  campaign_closed: 'an analyst closed the campaign',
  campaign_authorized: 'an admin authorized the campaign',
};

/** The one primary act of a lead: the filled button of its row, its page
 *  and the lead decision of its hunt page. The lead page made Read hunt the
 *  primary of a lead whose hunt gave no answer, and the hunt page made Hunt
 *  again the primary (round 3, H5). The Leads row, the lead page and the
 *  hunt page call this one function, and the Needs you row can too.
 *  - `close`: an investigation verdict waits. Close the lead on it.
 *  - `hunt`: a new lead that no hunt holds. Hunt it.
 *  - `hunt-again`: the newest hunt could not answer. Hunt again.
 *  - `read-hunt`: the newest hunt answered. Read it, then decide.
 *  - `campaign`: the campaign of a hunted lead waits on a decision, and the
 *    row says "Decide on the campaign." Open it. The primary was Read hunt
 *    (decision D-21, dogfood 2026-12-25, HHC-37).
 *  - null: nothing waits on the analyst, or a campaign holds a new lead. */
export type LeadPrimary = 'close' | 'hunt' | 'hunt-again' | 'read-hunt' | 'campaign' | null;

/** The words of the `campaign` primary: "Open campaign 3". */
export const openCampaignWords = (campaign: { id: number }): string => `Open campaign ${campaign.id}`;

/** The outcomes of a hunt that answered nothing: the lead asks for a second
 *  hunt. */
const HUNT_AGAIN_OUTCOMES: ReadonlySet<string> = new Set(['no_answer', 'no_threat_gap', 'could_not_run']);

export function leadPrimary(facts: {
  /** The state the pill wears (components/LeadsStrip.tsx, leadState). */
  state: string;
  /** Auto-hunt holds the next move of a new lead. */
  queued?: boolean;
  /** A campaign holds the lead. */
  held?: boolean;
  /** The campaign that holds the lead waits on a decision
   *  (lib/campaignDecision.ts stateWaits). */
  campaignWaits?: boolean;
  /** An investigation of a hunt finding has a verdict the analyst answers. */
  verdictToDecide?: boolean;
  /** The outcome key of the newest hunt (lib/labels.ts huntOutcome). */
  huntOutcome?: string | null;
}): LeadPrimary {
  if (facts.state === 'new') return facts.queued || facts.held ? null : 'hunt';
  if (facts.state !== 'hunted') return null;
  if (facts.held && facts.campaignWaits) return 'campaign';
  if (facts.verdictToDecide && !facts.held) return 'close';
  return HUNT_AGAIN_OUTCOMES.has(facts.huntOutcome ?? '') && !facts.held ? 'hunt-again' : 'read-hunt';
}

/** What a lead waits on, from its state. `state` is the state the pill wears
 *  (components/LeadsStrip.tsx, leadState). */
export function leadWaitSentence(facts: {
  state: string;
  /** The campaign that holds an open lead. The lead then waits on the
   *  decision on the campaign. */
  campaign?: LeadCampaign | null;
  /** The reason a closed lead holds. A campaign writes its own reasons. */
  dismissedReason?: string | null;
  /** Auto-hunt holds the next move of a new lead. */
  queued?: boolean;
  /** The console shows the public demo, which starts no hunt. */
  demo?: boolean;
  /** An investigation of a hunt finding has a verdict the analyst must answer. */
  verdictToDecide?: boolean;
  /** soc-ai closed the lead: after a clean hunt, or on the verdicts of a hunt. */
  closedBySocAi?: boolean;
  /** The campaign that closed the lead opened again after the close (W4). */
  campaignReopened?: boolean;
  /** The primary of the lead (leadPrimary). A hunted lead names its acts in
   *  the order of the buttons. */
  primary?: LeadPrimary;
}): string {
  const open = facts.state === 'new' || facts.state === 'in_progress' || facts.state === 'hunted';
  if (open && facts.campaign) return campaignLeadSentence(facts.campaign);
  const byCampaign = CAMPAIGN_CLOSE_WORDS[facts.dismissedReason ?? ''];
  if (facts.state === 'dismissed' && byCampaign) {
    // W4: the words follow the state of the campaign at read time.
    if (facts.campaignReopened) {
      return `soc-ai closed the lead: ${byCampaign}. The campaign opened again and waits on a decision. The lead stays closed.`;
    }
    return `soc-ai closed the lead: ${byCampaign}. It waits on nothing.`;
  }
  switch (facts.state) {
    case 'new':
      return facts.queued
        ? facts.demo
          ? 'The lead waits on auto-hunt. The demo starts no hunt.'
          : 'The lead waits on auto-hunt. Its hunt starts within a minute.'
        : 'The lead waits on your decision: hunt it or dismiss it.';
    case 'in_progress':
      return 'The lead waits on the hunt.';
    case 'hunted':
      return facts.verdictToDecide
        ? 'The lead waits on your decision: close it on the investigation or keep it open.'
        : facts.primary === 'hunt-again'
          ? 'The lead waits on your decision: hunt again or dismiss it.'
          : facts.primary === 'read-hunt'
            ? 'The lead waits on your decision. Read the hunt, then dismiss the lead or hunt again.'
            : 'The lead waits on your decision: dismiss it or hunt again.';
    case 'fleet_condition':
      return 'The lead is a fleet condition. It waits on no decision.';
    case 'dismissed':
      return facts.closedBySocAi
        ? 'soc-ai closed the lead. It waits on nothing.'
        : 'An analyst dismissed the lead. It waits on nothing.';
    case 'promoted':
      return facts.closedBySocAi
        ? 'soc-ai closed the lead. It waits on nothing.'
        : 'An investigation closed the lead. It waits on nothing.';
    default:
      return 'The lead waits on your decision.';
  }
}

/** The state of a lead in one line, for the top of the lead page: what
 *  soc-ai saw and on which entity, what the hunt concluded, and what the lead
 *  waits on. The page gave these in a pill, a helper line, two banners and a
 *  weight behind a toggle (review 2026-11-12, F5). */
export function leadStateSentence(
  lead: Parameters<typeof leadSeenSentence>[0] & Parameters<typeof leadHuntSentence>[0],
  facts: Parameters<typeof leadWaitSentence>[0] & { machineName?: string | null },
  now = Date.now(),
): string {
  return [
    leadSeenSentence(lead, facts.machineName),
    leadHuntSentence(lead, now),
    leadWaitSentence(facts),
  ].join(' ');
}

/** A run time as an analyst reads it: "under 1 min", "6 min", "1 h 5 min". */
export function runTime(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 60) return 'under 1 min';
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  return rest ? `${hours} h ${rest} min` : `${hours} h`;
}

/** A past time in words a sentence can carry: "5 minutes ago", "6 hours ago",
 *  "17 days ago". `ago()` writes "17d ago", which is a chip and not prose.
 *
 *  The count is the one `ago()` states: whole units, and days from 24 hours.
 *  These words rounded, and one hunt read "27 days ago" in the Hunt again
 *  confirm and "26d ago" in its row (dogfood 2026-10-19, V1-H5). */
export function agoWords(iso: string, now = Date.now()): string {
  const ms = now - new Date(iso).getTime();
  if (!Number.isFinite(ms) || ms < 60_000) return 'less than a minute ago';
  const unit = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'} ago`;
  const minutes = Math.floor(ms / 60_000);
  if (minutes < 60) return unit(minutes, 'minute');
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return unit(hours, 'hour');
  return unit(Math.floor(hours / 24), 'day');
}

/** What the Hunt again confirm states about the next hunt (R3-I5). The
 *  confirm said nothing of the close, and the range lead closed on its own
 *  after a second hunt. */
export const HUNT_AGAIN_CLOSE = `soc-ai closes the lead when the new hunt finds no threat, or when ${CLOSE_RULE_CLAUSE}.`;

/** The same sentence for a lead that an analyst reopened. The settle rule
 *  closes no such lead after a hunt (soc_ai/store/leads.py,
 *  settle_after_hunt), and the confirm said that soc-ai closes it (walk of
 *  the range 2026-11-23, F3). */
export const HUNT_AGAIN_WAITS =
  'After the new hunt, the lead waits on your decision. soc-ai does not close a lead that an analyst reopened.';

/** What the Hunt again confirm states about the close that follows the new
 *  hunt. `analyst_decides` is absent on an older server. */
export function huntAgainClose(lead: { analyst_decides?: boolean }): string {
  return lead.analyst_decides ? HUNT_AGAIN_WAITS : HUNT_AGAIN_CLOSE;
}

/** The two sentences of the Hunt again confirm about the hunt on record:
 *  when it ran and how long it took. The confirm said "A hunt on this lead
 *  already exists" and named no time. `run` is null when the record holds no
 *  run time. */
export function huntAgainWords(
  hunt: { started_at: string | null; elapsed_sec: number } | null | undefined,
  now = Date.now(),
): { head: string; run: string | null } {
  return {
    head: hunt?.started_at
      ? `This lead has a hunt from ${agoWords(hunt.started_at, now)}.`
      : 'This lead has a hunt.',
    run: hunt && hunt.elapsed_sec > 0 ? `That hunt ran ${runTime(hunt.elapsed_sec)}.` : null,
  };
}

/** The warning for a hunt older than the evidence, or null.
 *
 *  The only hunt on lead 7 ran 17 days ago, and two observations were six and
 *  twenty hours old. The banner said "The hunt could not read all evidence"
 *  and did not say that the hunt ran before the evidence arrived. An
 *  observation is newer than the hunt when soc-ai recorded it after the hunt
 *  started. */
export function staleHuntSentence(
  hunt: { status: string; started_at: string | null } | undefined,
  observations: readonly { born_at: string | null }[],
  now = Date.now(),
): string | null {
  if (!hunt?.started_at || hunt.status === 'running' || hunt.status === 'queued') return null;
  const started = new Date(hunt.started_at).getTime();
  if (!Number.isFinite(started)) return null;
  const newer = observations.filter(
    (o) => o.born_at !== null && new Date(o.born_at).getTime() > started,
  ).length;
  if (newer === 0) return null;
  const are = newer === 1 ? '1 observation is' : `${newer} observations are`;
  const them = newer === 1 ? 'it' : 'them';
  return `The hunt ran ${agoWords(hunt.started_at, now)}. ${are} newer than the hunt. Hunt again to read ${them}.`;
}

/** The sources that the store writes with no event time. The list route sends
 *  the time of the investigation in its place
 *  (soc_ai/store/observation_event_times.py), and no objective reads it. */
const NO_STORED_EVENT_TIME = new Set(['alert', 'hunt']);

/** The summaries of the observations that the attached hunt of a lead could
 *  read, in the order of its objective: the event time, else the record time,
 *  newest first (soc_ai/store/leads.py, timeline).
 *
 *  An observation can join a lead after its hunt. The row then named that one
 *  over an answer about other activity (review of HHC-19). The rule is the
 *  one of staleHuntSentence: recorded after the start is newer than the hunt.
 *  `whole` is false when the count of the hunt is not certain. The start of
 *  the hunt is then not on record, a repeat moved a record time past the
 *  start, or an observation has no summary. */
export function huntedSummaries(lead: {
  hunt_id?: string | null;
  newest_hunt?: { id: string; started_at: string | null } | null;
  observations: readonly {
    summary: string | null;
    born_at: string | null;
    first_seen_at: string | null;
    observed_at?: string | null;
    source: string;
  }[];
}): { summaries: string[]; whole: boolean } {
  const time = (at: string | null | undefined) => (at ? Date.parse(at) : NaN);
  const hunt = lead.newest_hunt;
  const start = hunt && hunt.id === lead.hunt_id ? time(hunt.started_at) : NaN;
  const known = Number.isFinite(start);
  const read = known ? lead.observations.filter((o) => !(time(o.born_at) > start)) : [...lead.observations];
  const repeated = known && lead.observations.some((o) => time(o.born_at) > start && time(o.first_seen_at) <= start);
  const eventTime = (o: (typeof read)[number]) =>
    time(NO_STORED_EVENT_TIME.has(o.source) ? o.born_at : (o.observed_at ?? o.born_at)) || 0;
  const summaries = read
    .sort((a, b) => eventTime(b) - eventTime(a))
    .flatMap((o) => (o.summary?.trim() ? [o.summary] : []));
  return { summaries, whole: known && !repeated && summaries.length === read.length };
}

/** The record of every hunt on a lead, in two sentences, or null for fewer
 *  than two hunts. One screen stated three things about one lead: a green
 *  "No threat observed" pill, "Closed. The hunt found no threat." on the
 *  timeline, and a banner about an earlier threat. The record states the
 *  count and the newest answer together. `hunts` is newest first. */
export function huntRecordSentence(
  hunts: readonly { status: string; outcome: string; steps?: number }[],
  /** `newest: false` leaves out the sentence of the newest hunt, for a page
   *  that states it in the line above. Lead 2 read "no answer" three times
   *  in one screen (round 3, H4). */
  opts: { newest?: boolean } = {},
): string | null {
  if (hunts.length < 2) return null;
  // The outcome keys of lib/labels.ts. The lead store sends its own four codes
  // and the hunt routes send the five public ones; huntOutcome reads both.
  const keys = hunts.map((h) => huntOutcome(h));
  // A hunt that investigated its findings and confirmed one found a threat
  // too. One that refuted every finding did not.
  const threats = keys.filter((k) => k === 'threat_found' || k === 'threats_confirmed').length;
  const head = `${threats} of ${hunts.length} hunts found a threat.`;
  if (opts.newest === false) return head;
  const newest = keys[0];
  let tail: string;
  if (newest === 'running') {
    tail = 'The newest lead hunt is running.';
  } else if (newest === 'investigating') {
    tail = 'The newest lead hunt investigates its findings.';
  } else if (hunts[0].status !== 'complete' || newest === 'could_not_run') {
    tail = stoppedHuntSentence(hunts[0]);
  } else if (newest === 'no_threat_gap') {
    tail = 'The newest lead hunt found no threat and reported a visibility gap.';
  } else if (newest && newest !== 'no_threat' && LEAD_OUTCOME_WORDS[newest]) {
    // The words of the one outcome map, so the record and the sentence above
    // it never disagree. A hunt with no answer read "found none", which reads
    // as a clean result (review 2026-12-05, hunt-f9).
    tail = `The newest lead hunt ${LEAD_OUTCOME_WORDS[newest]}.`;
  } else {
    tail = 'The newest lead hunt found none.';
  }
  return `${head} ${tail}`;
}

// ---------------------------------------------------------------------------
// The hunt result on a lead row.
//
// The pill of a hunted lead states the outcome. A new lead, a closed lead and
// a fleet condition lead stated nothing about a hunt, and no row stated what
// the hunt said. Seven of eight open leads on production waited after a clean
// hunt and read the same as the one real item (review 2026-11-12, hunts F6).
// ---------------------------------------------------------------------------

/** The result of the hunts on one lead. `threat` also covers a newer hunt
 *  with no threat over an earlier hunt that found one. */
export type LeadHuntResultKey =
  | 'not_hunted'
  | 'running'
  | 'threat'
  | 'not_confirmed'
  | 'no_threat'
  | 'no_threat_gap'
  | 'no_answer'
  | 'suspicious'
  | 'failed'
  | 'unknown';

/** The words an earlier threat adds to a result that is not a threat. */
const EARLIER_THREAT_WORDS = 'An earlier hunt found a threat';

/** One hunt of a lead that the lead no longer names, in one sentence: "The
 *  earlier lead hunt ran 49 days ago and found no threat". `which` names the
 *  hunt: "earlier" after a reopen, else "newest". No stop at the end. */
export function huntOnRecordWords(
  h: { status: string; outcome: string; started_at: string | null; steps?: number },
  which: 'earlier' | 'newest',
  now = Date.now(),
): string {
  const name = `The ${which} lead hunt`;
  const key = huntOutcome(h);
  const ago = h.started_at ? agoWords(h.started_at, now) : null;
  if (key === 'running') return `${name} runs now`;
  if (key === 'investigating') return `${name} investigates its findings now`;
  if (key === 'could_not_run') {
    // "Could not run" is for a hunt with no step.
    const stop = (h.steps ?? 0) > 0 ? 'stopped before it finished' : 'could not run';
    return ago ? `${name} of ${ago} ${stop}` : `${name} ${stop}`;
  }
  const words =
    key === 'no_threat_gap'
      ? 'found no threat, with a visibility gap'
      : key
        ? LEAD_OUTCOME_WORDS[key]
        : undefined;
  if (!words) return ago ? `${name} ran ${ago}` : `${name} has no result on record`;
  return ago ? `${name} ran ${ago} and ${words}` : `${name} ${words}`;
}

/** The words of a stopped hunt with no steps and no cause on record. They
 *  repeat the chip "Hunt stopped", so Needs you leaves them out (NY-25). */
export const HUNT_STOPPED_ONLY = 'The hunt stopped before it finished';

/** The hunt result of one lead, in the words the row prints after "Hunt
 *  result:", such as "found a threat", "found no threat" and "not hunted". A
 *  hunt that still runs has no result, and a visibility gap is no clean
 *  answer, so each has its own words. A hunt that stopped states how and why
 *  it stopped, and the row prints those words alone.
 *
 *  A lead that names no hunt states the newest hunt on record when it has
 *  one. A reopen by soc-ai clears the hunt of the lead, and the row read "not
 *  hunted" over a lead that a hunt closed 49 days before (study 2026-11-22,
 *  D7). */
export function leadHuntResult(
  lead: {
    hunt_id?: string | null;
    hunt_status?: string | null;
    hunt_outcome?: string | null;
    hunt_outcome_label?: string | null;
    hunt_threat_count?: number;
    newest_hunt?: {
      id?: string;
      status: string;
      outcome: string;
      started_at: string | null;
      steps?: number;
      cause?: string;
    } | null;
    reopened?: boolean;
  },
  now = Date.now(),
): { key: LeadHuntResultKey; words: string } {
  const earlier = (lead.hunt_threat_count ?? 0) > 0;
  // An earlier threat stays on the record under any newer result.
  const worst = (key: LeadHuntResultKey, words: string) =>
    earlier
      ? { key: 'threat' as const, words: `${words}. ${EARLIER_THREAT_WORDS}` }
      : { key, words };
  if (!lead.hunt_id && !lead.hunt_status) {
    const onRecord = lead.newest_hunt;
    if (onRecord && lead.reopened) {
      return worst('not_hunted', `not hunted since the reopen. ${huntOnRecordWords(onRecord, 'earlier', now)}`);
    }
    if (onRecord) {
      const words = huntOnRecordWords(onRecord, 'newest', now);
      return worst('not_hunted', `${words[0].toLowerCase()}${words.slice(1)}`);
    }
    return worst('not_hunted', 'not hunted');
  }
  const outcome = huntOutcome({ status: lead.hunt_status, outcome: lead.hunt_outcome });
  switch (outcome) {
    case 'running':
      return { key: 'running', words: 'the hunt runs now' };
    case 'investigating':
      // The hunt is over and its findings wait on investigations. The pill
      // of the lead reads "Earlier threat" then, so the words name it too
      // (skeptic round 4).
      return worst('running', 'the hunt investigates its findings');
    case 'threat_found':
    case 'threats_confirmed':
      return { key: 'threat', words: LEAD_OUTCOME_WORDS[outcome] };
    case 'could_not_run': {
      // An older server sends no newest hunt, and the steps are then unknown.
      const stopped = lead.newest_hunt?.id === lead.hunt_id ? lead.newest_hunt : null;
      return worst(
        'failed',
        stopped ? huntStopWords(stopped).replace(/\.$/, '') : HUNT_STOPPED_ONLY,
      );
    }
    case 'not_confirmed': {
      // The server label carries the count: "did not confirm a threat · 1
      // finding needs more info". An older server sends the code alone.
      const label = lead.hunt_outcome_label ?? '';
      const words = label.startsWith(OUTCOME_LABELS.not_confirmed.label)
        ? labelTail(label)
        : LEAD_OUTCOME_WORDS.not_confirmed;
      return worst('not_confirmed', words);
    }
    case 'no_threat':
    case 'no_threat_confirmed':
      return worst('no_threat', LEAD_OUTCOME_WORDS[outcome]);
    case 'no_threat_gap':
      return worst('no_threat_gap', 'found no threat, with a visibility gap');
    case 'no_answer':
      return worst('no_answer', 'the hunt gave no answer');
    case 'suspicious':
      return worst('suspicious', LEAD_OUTCOME_WORDS.suspicious);
    default:
      return worst('unknown', 'hunted, with no result on record');
  }
}

/** The outcomes that the verdicts of the investigations of the hunt findings
 *  decide. The server sends one of them in place of the outcome of the hunt
 *  report (soc_ai/hunting/outcome.py). */
const VERDICT_OUTCOMES: ReadonlySet<string> = new Set(['threats_confirmed', 'no_threat_confirmed', 'not_confirmed']);

/** The hunt result of a lead row with the name of the answer that follows it.
 *  When the verdicts decide the result and the row prints the answer of the
 *  hunt, the two come from two sources, and the row names each one. Lead 22
 *  read "Hunt result: confirmed a threat. Answer: No malicious indication":
 *  the result came from the true positive of the investigation of the hunt
 *  finding, and the answer from the narrative of the hunt (walk 2026-11-23,
 *  K5). The outcome code and the key do not change. */
export function leadHuntResultSources(
  lead: { hunt_id?: string | null; hunt_status?: string | null; hunt_outcome?: string | null; hunt_answer?: string },
  result: { words: string },
): { words: string; answer: string } {
  // A lead that names no hunt states a hunt on record, and prints no answer.
  const outcome =
    lead.hunt_id || lead.hunt_status ? huntOutcome({ status: lead.hunt_status, outcome: lead.hunt_outcome }) : null;
  if (!lead.hunt_answer || !outcome || !VERDICT_OUTCOMES.has(outcome)) {
    return { words: result.words, answer: 'Answer' };
  }
  return { words: `the investigations of the hunt findings ${result.words}`, answer: 'Hunt answer' };
}

/** The line of a closed lead that observations joined after the close: "4
 *  repeats after the close. Newest: 2h ago." Null for an open lead and for a
 *  closed lead with no repeat. A true-positive alert of a rule the lead held
 *  joins the closed lead and starts no hunt, so without the line the repeats
 *  were out of sight (soc_ai.store.leads.repeats_after_close). */
export function repeatsAfterCloseLine(
  lead: { status: string; repeats_after_close?: number; last_repeat_at?: string | null },
  now = Date.now(),
): string | null {
  const n = lead.repeats_after_close ?? 0;
  if (n <= 0 || (lead.status !== 'dismissed' && lead.status !== 'promoted')) return null;
  const count = `${n.toLocaleString()} ${n === 1 ? 'repeat' : 'repeats'} after the close.`;
  return lead.last_repeat_at ? `${count} Newest: ${ago(lead.last_repeat_at, now)}.` : count;
}

/** The facts of one hunt on a lead that its label states. */
export interface LeadHuntFacts {
  status: string;
  steps: number;
  elapsed_sec: number;
  threat_findings: number;
}

/** The label of one hunt on a lead. The page labelled a hunt by its id, which
 *  says nothing an analyst can use. Example: "Lead hunt · 17 steps · 6 min ·
 *  0 threat findings". A running hunt states that it runs. */
export function leadHuntLabel(h: LeadHuntFacts): string {
  const steps = `${h.steps} ${h.steps === 1 ? 'step' : 'steps'}`;
  if (h.status === 'running' || h.status === 'queued') return `Lead hunt · ${steps} · running`;
  // A hunt that stopped after its steps states them in its outcome words.
  const parts = stoppedHuntWords(h) ? ['Lead hunt', runTime(h.elapsed_sec)] : ['Lead hunt', steps, runTime(h.elapsed_sec)];
  if (h.status === 'complete') {
    parts.push(`${h.threat_findings} threat ${h.threat_findings === 1 ? 'finding' : 'findings'}`);
  }
  return parts.join(' · ');
}

// ── The answer of a hunt against its verdicts (review 2026-12-05, hunt-1) ──
//
// The server lets the verdicts of the investigations of the threat findings
// decide the outcome of a hunt (soc_ai/hunting/outcome.py public_outcome). A
// hunt that answers "No malicious indication" then has the outcome
// threats_confirmed when one of its findings is a true positive. The hunt
// brief and the lead row state the answer of the hunt and the verdicts as two
// facts. The chip wears the words and the tone of the verdicts (decision
// D-39).

/** The words of each assessment, in sentence case. */
export const ASSESSMENT_LABEL: Record<HuntAssessment, string> = {
  no_malicious_indication: 'No malicious indication',
  suspicious: 'Suspicious',
  malicious: 'Malicious',
  cannot_determine: 'Cannot determine',
};

// The opening words of a text that states an assessment. A report from before
// the field `assessment` states it only in its narrative.
const OPENING_ASSESSMENT: readonly (readonly [RegExp, HuntAssessment])[] = [
  [/^no malicious indication\b/i, 'no_malicious_indication'],
  [/^(?:cannot|can't|can not) determine\b/i, 'cannot_determine'],
  [/^suspicious\b/i, 'suspicious'],
  [/^malicious\b/i, 'malicious'],
];

/** The assessment that the opening words of a text state, or null. */
export function assessmentOfText(text: string | null | undefined): HuntAssessment | null {
  const opening = (text ?? '').trim();
  for (const [re, value] of OPENING_ASSESSMENT) if (re.test(opening)) return value;
  return null;
}

/** The assessment that the chip of each verdict outcome claims. The same map
 *  as _CHIP_CLAIM of soc_ai/hunting/outcome.py. */
const VERDICT_CLAIM: Readonly<Record<string, HuntAssessment>> = {
  threats_confirmed: 'malicious',
  no_threat_confirmed: 'no_malicious_indication',
  not_confirmed: 'suspicious',
};

/** The two assessments that state opposite things. A suspicion or no answer
 *  that an investigation confirms or clears is no contradiction: the verdict
 *  settles it, and the chip of the verdicts stays (owner, 2026-11-24). */
const OPPOSITE: Readonly<Partial<Record<HuntAssessment, HuntAssessment>>> = {
  malicious: 'no_malicious_indication',
  no_malicious_indication: 'malicious',
};

/** True when the verdicts decide the outcome and the hunt states the opposite
 *  assessment: "threat confirmed" over "No malicious indication". */
export function opposesVerdicts(outcome: string | null | undefined, stated: HuntAssessment | null): boolean {
  const claim = outcome ? VERDICT_CLAIM[outcome] : undefined;
  return Boolean(claim && stated && OPPOSITE[claim] === stated);
}

/** True when the answer of the hunt, in place of its verdicts, sets the tone
 *  of a chip, a pill or a rail. Verdicts that confirmed a threat keep the
 *  threat tone (review 2026-12-06, round 3, H8). Verdicts that found no
 *  threat keep their tone too. The rule before decision D-39 left the chip to
 *  the answer, so a hunt whose one finding was a false positive read
 *  "Malicious" (dogfood 2026-12-25, HHC-01). The answer of the hunt follows
 *  as a named source. The server lets the verdicts decide the outcome
 *  (soc_ai/hunting/outcome.py public_outcome). */
export function answerSetsTone(outcome: string | null | undefined, stated: HuntAssessment | null): boolean {
  if (outcome === 'threats_confirmed' || outcome === 'no_threat_confirmed') return false;
  return opposesVerdicts(outcome, stated);
}

/** True when the hunt answer of a lead sets the tone of its pill and rail:
 *  answerSetsTone on the newest hunt of the lead. */
export function leadAnswerSetsTone(lead: { hunt_outcome?: string | null; hunt_answer?: string | null }): boolean {
  return answerSetsTone(lead.hunt_outcome, assessmentOfText(lead.hunt_answer));
}

/** True when the outcome of a hunt and its stated answer state opposite
 *  things. It holds opposesVerdicts, and also a hunt report that found a
 *  threat under an answer of no malicious indication. It sets weight and
 *  words only: the answer then reads as a named, dim source below the
 *  outcome, and the tone of answerSetsTone does not change. Lead 17 read
 *  "found a threat" and then, in the size of the answer, "No malicious
 *  indication." (review 2026-12-06, hunt-w3). */
export function answerOpposesOutcome(outcome: string | null | undefined, stated: HuntAssessment | null): boolean {
  if (opposesVerdicts(outcome, stated)) return true;
  return huntOutcome({ outcome }) === 'threat_found' && stated === 'no_malicious_indication';
}

/** answerOpposesOutcome on the newest hunt of a lead. */
export function leadAnswerOpposes(lead: { hunt_outcome?: string | null; hunt_answer?: string | null }): boolean {
  return answerOpposesOutcome(lead.hunt_outcome, assessmentOfText(lead.hunt_answer));
}

/** The verdicts of a lead hunt whose answer they oppose, in one sentence. A
 *  person can set a verdict, and the lead record does not name the person, so
 *  the sentence credits no investigation (dogfood 2026-12-25, HHC-01). */
const SPLIT_VERDICTS: Readonly<Record<string, string>> = {
  threats_confirmed: 'A hunt finding has a true positive verdict.',
  no_threat_confirmed: 'Each threat finding of the hunt is a false positive.',
};

/** The sentence of the verdicts on the lead page, when they oppose the
 *  answer of the hunt. The answer follows it, named as the hunt answer. */
export function leadSplitVerdicts(outcome: string | null | undefined): string {
  return SPLIT_VERDICTS[outcome ?? ''] ?? 'The verdicts of the investigations of the hunt findings decide the result.';
}

/** True when the row of a lead states a hunt answer that the verdicts of its
 *  hunt oppose. The row then states the verdicts first. */
export function leadAnswerSplit(lead: { hunt_outcome?: string | null; hunt_answer?: string | null }): boolean {
  return opposesVerdicts(lead.hunt_outcome, assessmentOfText(lead.hunt_answer));
}

/** The length up to which a lead row states the first sentence of the answer
 *  as it stands: three lines of 80 characters. A longer sentence reads its
 *  head before the first colon or semicolon when the head fits, else the
 *  whole sentence wraps (review 2026-12-06, hunt-x5). */
export const ROW_SENTENCE_MAX = 240;

/** The word of the chip of a result. A row that cut the answer before a
 *  semicolon dropped the clause that held it: "... does not show malicious
 *  activity by itself" stood beside the amber chip Suspicious, and the
 *  clause "the entity stays suspicious because ..." went (review 2026-12-07,
 *  hunt-y4). The row keeps the whole sentence when the part after the cut
 *  holds this word. */
const CHIP_WORD: Partial<Record<LeadHuntResultKey, RegExp>> = {
  suspicious: /\bsuspici/i,
  threat: /\b(threat|malicious|compromise)/i,
  not_confirmed: /\b(confirm|suspici)/i,
};

/** An answer that opens with a negation reads as a clean answer. Under a
 *  threat result the row then states the result first (review hunt-r1). */
const READS_CLEAN = /^(no|nothing|none)\b/i;

/** The one sentence of a lead row. A hunted lead states the answer of its
 *  hunt: the sentence that the lead page holds. The state chip of the row
 *  states the result, so the row does not repeat it as a sentence (LEAD
 *  RULING hunt-x5, decide-x5). The chip of a lead that soc-ai closed says
 *  "Closed", so there the result comes first when the hunt stated a threat
 *  that no verdict confirmed: the row started with "Malicious:" and ended with
 *  "not confirmed" (dogfood 2026-12-25, HHC-04). A lead with no hunt states
 *  what soc-ai saw.
 *  The row never cuts a sentence. The lead page holds the whole text. */
export function leadRowSentence(
  lead: {
    hunt_status?: string | null;
    hunt_outcome?: string | null;
    hunt_answer?: string | null;
    entities: readonly (readonly string[])[];
    /** The host name of each machine entity, keyed by the stored value. */
    machine_names?: Readonly<Record<string, string>>;
    kinds: readonly string[];
    observations: readonly (DatedObservation & { kind: string })[];
  },
  result: { key: string; words: string },
  { closedBySocAi = false }: { closedBySocAi?: boolean } = {},
): string {
  // The chip says "Hunt stopped". The sentence states how and why (D-22).
  if (huntOutcome({ status: lead.hunt_status, outcome: lead.hunt_outcome }) === 'could_not_run') {
    return withStop(result.words);
  }
  const answer = (lead.hunt_answer ?? '').trim();
  // An earlier hunt found a threat and the newest did not. The red pill states
  // the worst outcome on record, and the sentence names it, so the pill and a
  // clean answer do not read as one claim.
  const earlier = result.key === 'threat' && result.words.includes(EARLIER_THREAT_WORDS) ? ` ${EARLIER_THREAT_WORDS}.` : '';
  const fits = (text: string) => (text + earlier).length <= ROW_SENTENCE_MAX;
  // The first sentence of the answer, or its head before a colon or a
  // semicolon when the sentence is long and the head fits. With no short
  // head the whole sentence wraps: no sentence is cut.
  const stated = (): string => {
    const first = withStop(firstSentence(answer));
    if (fits(first)) return first;
    const bare = first.split(/[:;]/)[0].trim();
    const head = withStop(bare);
    const dropped = first.slice(bare.length);
    const chipWord = CHIP_WORD[result.key as LeadHuntResultKey];
    if (chipWord && chipWord.test(dropped) && !chipWord.test(bare)) return first;
    if (head.length > 1 && head.length < first.length && fits(head)) return head;
    return first;
  };
  if (answer && leadAnswerSplit(lead)) {
    // The verdicts decide the result, so they come first, and the model
    // sentence follows, named. The hunt page states them in this order
    // (review 2026-12-06, hunt-x1).
    const assessed = assessmentOfText(answer) as HuntAssessment;
    const verdicts = SPLIT_VERDICTS[lead.hunt_outcome ?? ''] ?? '';
    return `${verdicts} Hunt answer: ${ASSESSMENT_LABEL[assessed].toLowerCase()}.`.trim();
  }
  const claim = assessmentOfText(answer);
  if (closedBySocAi && (claim === 'malicious' || claim === 'suspicious')) {
    const outcome = huntOutcome({ status: lead.hunt_status, outcome: lead.hunt_outcome });
    const head =
      outcome === 'not_confirmed'
        ? withStop(`The hunt ${result.words.split(' · ').join('. ')}`)
        : outcome === 'no_threat_confirmed'
          ? `${SPLIT_VERDICTS.no_threat_confirmed}${earlier}`
          : null;
    if (head) return `${head} Hunt answer: ${ASSESSMENT_LABEL[claim].toLowerCase()}.`;
  }
  // The newest hunt found or confirmed a threat. An answer that opposes the
  // threat, or that opens as a clean answer ("No evidence of compromise was
  // found"), reads as an all-clear under the red chip, so the result comes
  // first (review hunt-r1, hunt-w3). Any other answer stands alone: the chip
  // states the result (review 2026-12-06, hunt-x5).
  const threatFirst =
    result.key === 'threat' &&
    !earlier &&
    answer !== '' &&
    (leadAnswerOpposes(lead) || (assessmentOfText(answer) === null && READS_CLEAN.test(answer)));
  if (threatFirst) {
    const head = `Hunt result: ${withStop(result.words)}`;
    const tail = leadAnswerOpposes(lead)
      ? `Hunt answer: ${ASSESSMENT_LABEL.no_malicious_indication.toLowerCase()}.`
      : stated();
    return `${head} ${tail}`;
  }
  if (answer) return stated() + earlier;
  // A lead with no hunt states what soc-ai saw. A reopened lead names the
  // hunt on record.
  if (result.key !== 'not_hunted' || result.words !== 'not hunted') {
    const words = `Hunt result: ${withStop(result.words)}`;
    if (words.length <= ROW_SENTENCE_MAX) return words;
    return `Hunt result: ${withStop(result.words.split('.')[0])}`;
  }
  // The host name leads, with the address after it, as on the lead page.
  return leadSeenSentence(lead, lead.machine_names?.[lead.entities[0]?.[1] ?? '']);
}

// ---------------------------------------------------------------------------
// The reasons of a dismissal and the receipt lines of a lead decision.
//
// The Leads tab, the lead page and Needs you state a dismissed, a closed and
// a reopened lead with one sentence form: who, what, and when in UTC (review
// 2026-12-06, seams Y2). LeadsStrip re-exports these names.
// ---------------------------------------------------------------------------

/** The words of each reason the dismiss route accepts. */
export const REASON_LABEL: Record<string, string> = {
  expected_for_role: 'Expected for this role',
  known_change: 'A known change',
  benign_repeat: 'A benign repeat',
  bad_baseline: 'The baseline is wrong',
  authorized_test: 'Authorized test or scan',
  duplicate: 'Duplicate of another lead or investigation',
  bad_analytic_logic: 'The analytic logic is wrong',
  lab_host: 'Lab or test host',
  other: 'Other',
};

/** The reasons soc-ai writes when a campaign closes its leads. No form offers
 *  them: the analyst closes the campaign, and its leads close with it. */
export const CAMPAIGN_REASON_LABEL: Record<string, string> = {
  campaign_closed: 'An analyst closed the campaign',
  campaign_authorized: 'An admin authorized the campaign',
};

/** The reason the server writes when the settle rule closes a lead after a
 *  clean hunt. It has no label: the form never offers it, and each surface
 *  states the close in a sentence. */
export const HUNT_CLEAN_REASON = 'hunt_clean';

/** The words of one dismissal reason. An unknown reason reads as itself. */
export function dismissReasonLabel(reason: string): string {
  return REASON_LABEL[reason] ?? CAMPAIGN_REASON_LABEL[reason] ?? reason;
}

/** The user of a receipt line. With no user name the line says "You". The
 *  lead page passes its own word for a record with no user. */
const leadWho = (who: string | null | undefined) => who || 'You';

/** " at 2026-12-06 13:14 UTC", or nothing for a record with no time. */
const atUtc = (at: string | null | undefined) => (at ? ` at ${utcStamp(at)}` : '');

/** The receipt line of a dismissal: "casey dismissed lead 23 at 2026-12-06
 *  13:14 UTC. Reason: A benign repeat." A record with no reason states none.
 *  A close by the hunt of the lead is no dismissal of a person, and its reason
 *  is a stored code, so the line states the result of the hunt. */
export function leadDismissedWords(
  id: number,
  reason: string | null | undefined,
  who: string | null | undefined,
  at: string | null | undefined,
): string {
  if (reason === HUNT_CLEAN_REASON)
    return `${leadWho(who)} closed lead ${id}${atUtc(at)}. Its hunt ${LEAD_OUTCOME_WORDS.no_threat}.`;
  const why = reason ? ` Reason: ${dismissReasonLabel(reason)}.` : '';
  return `${leadWho(who)} dismissed lead ${id}${atUtc(at)}.${why}`;
}

/** The receipt line of Close the lead. */
export function leadClosedWords(id: number, who: string | null | undefined, at: string | null | undefined): string {
  return `${leadWho(who)} closed lead ${id} on the verdict of its investigation${atUtc(at)}.`;
}

/** The decision that a receipt states. */
export interface LeadDecisionFacts {
  /** The person. Undefined with no user name: the line then says "You". */
  who: string | undefined;
  at: string | null;
  /** The reason of a dismissal, as the store keeps it. */
  reason: string;
  /** Another hand decided first, and this press wrote nothing. */
  colleague: boolean;
}

/** The decision that stands after a press on a lead, from the record that the
 *  server answers with. A press on a lead that a colleague decided first
 *  answers as a success with the stored record, and the receipt named this
 *  analyst for that decision (dogfood 2026-12-25, NY-06). An answer that
 *  states no decision of this type leaves the press as the decision. */
export function leadDecisionFacts(
  write: 'dismiss' | 'close' | 'reopen',
  answer: {
    status?: string;
    dismissed_by?: string | null;
    dismissed_at?: string | null;
    dismissed_reason?: string | null;
    decisions?: readonly LeadDecision[];
  },
  user: string | null | undefined,
  reason = '',
): LeadDecisionFacts {
  const me = user || undefined;
  const newest = (action: string) => [...liveDecisions(answer.decisions)].reverse().find((d) => d.action === action);
  let stored: { by?: string | null; at?: string | null; reason?: string | null } | undefined;
  if (write === 'dismiss' && answer.status === 'dismissed') {
    stored = { by: answer.dismissed_by, at: answer.dismissed_at, reason: answer.dismissed_reason };
  } else if (write === 'close' && answer.status === 'promoted') {
    stored = newest('promoted');
  } else if (write === 'reopen' && answer.status !== 'dismissed' && answer.status !== 'promoted') {
    stored = newest('reopened');
  }
  if (!stored) return { who: me, at: new Date().toISOString(), reason, colleague: false };
  const { by } = stored;
  const facts = { at: stored.at ?? null, reason: stored.reason ?? reason };
  // The server stores "anonymous" for a press with no user.
  if (by && by === (me ?? 'anonymous')) return { ...facts, who: me, colleague: false };
  return { ...facts, who: by && by !== 'anonymous' ? actorWords(by) : 'An analyst', colleague: true };
}

/** The receipt line of a reopen of a closed lead. */
export function leadReopenedWords(id: number, who: string | null | undefined, at: string | null | undefined): string {
  return `${leadWho(who)} reopened lead ${id}${atUtc(at)}.`;
}
