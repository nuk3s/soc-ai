import type { EntityObservation, Lead } from './api';
import { huntOutcome, OUTCOME_LABELS, type HuntOutcomeKey } from './labels';
import { HUNT_RUNNING } from './leadState';
import { LEAD_OUTCOME_WORDS } from './leadWords';
import { plural } from './plural';
import type { HostActivity, TruePositiveParts } from './types';
import { earlierPartWords } from './truePositiveParts';

// ---------------------------------------------------------------------------
// The first lines of the host page: what waits on this host, and what the
// verdicts of the last seven days found (dogfood 2026-10-06, hosts S3 and
// architecture change 4).
//
// The range attacker's page opened on "has appeared on the network. Nothing
// else is known about it yet." and "ALERTS 7D 0 · nothing fired". Lower on
// the page sat six alert verdicts, five of them true positives, and a lead
// whose hunt found threats. The page held the facts and led with the one
// sentence that said there were none. These rules build the first screen
// from the facts the page holds: open leads first, then the verdicts, then
// identity.
// ---------------------------------------------------------------------------

/** One sentence, with the in-app link that proves it when it has one. */
export interface SituationLine {
  text: string;
  to?: string;
  /** `alarm` for a threat or a true positive, else `info`. */
  tone: 'alarm' | 'info';
  /** The scope of the line, in visible words. The page has a 24h and a 7d
   *  button, and these lines follow neither, so each line says what it
   *  covers. A hover title is not a label. */
  scope?: string;
  /** The count of the items that a link to a list opens. With a count of
   *  one the link names one item: "Open the investigation" (seams Y7). */
  count?: number;
}

/** The scope words of the lead lines. A backlog keeps its full scope. */
export const SCOPE_OPEN_LEADS = 'at any age';
/** The scope words of the verdict lines. The observations read is 7 days,
 *  the window of the Alerts card. */
export const VERDICT_DAYS = 7;
export const SCOPE_VERDICTS = `last ${VERDICT_DAYS} days`;
/** The scope words of a page of 24 hours, the label of `pageWindow`. */
export const SCOPE_DAY = 'last 24 hours';
/** The days and the scope words of the verdict lines for a page window. The
 *  host page read the observations of its old 24h and 7d buttons (dogfood
 *  2026-11-17, AB1). */
export function verdictWindow(range: '24h' | '7d'): { days: number; scope: string } {
  return range === '7d' ? { days: VERDICT_DAYS, scope: SCOPE_VERDICTS } : { days: 1, scope: SCOPE_DAY };
}

/** The lead statuses that still wait on soc-ai or on the analyst. */
const OPEN = new Set(['open', 'hunting']);

type OpenState = 'decision' | 'new' | 'queued' | 'hunting' | 'campaign';

function openState(lead: Lead): OpenState {
  // A lead of a campaign waits on its campaign. The Hosts list and Needs you
  // leave it out of the leads that wait, and this page said "Lead 11 waits
  // on a decision." in red (skeptic round 4, objects-w1).
  if (lead.campaign) return 'campaign';
  if (lead.hunt_status && !HUNT_RUNNING.has(lead.hunt_status)) return 'decision';
  if (lead.status === 'hunting' || lead.hunt_status) return 'hunting';
  if (lead.hunt_queued) return 'queued';
  return 'new';
}

/** The order an analyst reads open leads in: what waits on a decision, what
 *  nobody has touched, what soc-ai is about to hunt, what a hunt holds now. */
const URGENCY: Record<OpenState, number> = { decision: 0, new: 1, queued: 2, hunting: 3, campaign: 4 };

/** The rank of a finished hunt's outcome among the leads that wait on a
 *  decision: a threat first, then a hunt that could not read part of the
 *  data, then a hunt that could not run, then a clean hunt. The hero
 *  headlined a clean lead above a lead whose hunt found a threat (dogfood
 *  2026-10-19, R4-D7). */
function outcomeRank(lead: Lead): number {
  if (openState(lead) !== 'decision') return 0;
  const key = leadOutcomeKey(lead);
  const label = (lead.hunt_outcome_label ?? '').trim().toLowerCase();
  if (THREAT_KEYS.has(key ?? '') || (lead.hunt_threat_count ?? 0) > 0 || (!key && label.startsWith('threat'))) return 0;
  // A threat finding that needs more info waits on the analyst before a gap.
  // So does a hunt that states a suspicion (design 2026-11-24).
  if (key === 'not_confirmed' || key === 'suspicious') return 1;
  // A hunt that gave no answer waits before a hunt that could not run and a
  // clean hunt. The server sends no_answer for a hunt whose every finding is
  // a visibility gap, where an older server sent the gap code.
  if (key === 'no_threat_gap' || key === 'no_answer' || (!key && label.includes('visibility gap'))) return 2;
  if (key === 'could_not_run' || (!key && label.startsWith('could not run'))) return 3;
  return 4;
}

/** The codes of a hunt that found or confirmed a threat. */
const THREAT_KEYS: ReadonlySet<string> = new Set(['threat_found', 'threats_confirmed']);

/** The outcome code of the hunt of a lead, in the keys of lib/labels.ts. The
 *  lead store codes and the verdict codes both map. */
function leadOutcomeKey(lead: Pick<Lead, 'hunt_status' | 'hunt_outcome'>): HuntOutcomeKey | null {
  return lead.hunt_outcome ? huntOutcome({ status: lead.hunt_status, outcome: lead.hunt_outcome }) : null;
}

/** The sentence for the outcome of a finished hunt.
 *
 *  The code decides, in the words of the one outcome map of a lead
 *  (lib/leadWords LEAD_OUTCOME_WORDS). This page had a word set of its own,
 *  and it turned "No threat confirmed" into "Its hunt found no threat." over
 *  a finding that needed more info (study 2026-11-22). An older server that
 *  sends the label alone keeps the words of the label. */
export function huntOutcomeSentence(
  lead: Pick<Lead, 'hunt_status' | 'hunt_outcome' | 'hunt_outcome_label'>,
): string {
  const key = leadOutcomeKey(lead);
  if (key === 'no_threat_gap') return 'Its hunt found no threat. Part of the data could not be read.';
  if (key === 'could_not_run') return 'Its hunt could not run.';
  if (key && LEAD_OUTCOME_WORDS[key]) return `Its hunt ${LEAD_OUTCOME_WORDS[key]}.`;
  const text = (lead.hunt_outcome_label ?? '').trim();
  const folded = text.toLowerCase();
  if (!text) return 'Its hunt finished.';
  if (folded.startsWith(OUTCOME_LABELS.not_confirmed.label.toLowerCase())) {
    return `Its hunt ${LEAD_OUTCOME_WORDS.not_confirmed}.`;
  }
  if (folded.startsWith('threat')) return `Its hunt ${LEAD_OUTCOME_WORDS.threat_found}.`;
  if (folded.includes('visibility gap')) return 'Its hunt found no threat. Part of the data could not be read.';
  if (folded.startsWith('no threat')) return `Its hunt ${LEAD_OUTCOME_WORDS.no_threat}.`;
  if (folded.startsWith('could not run')) return 'Its hunt could not run.';
  return `Its hunt finished: ${text}.`;
}

/** The sentence for one open lead. `demo` is true in the public demo, which
 *  starts no hunt: the line then promises none, as the lead page does
 *  (lib/leadWords leadWaitSentence). */
export function leadLine(lead: Lead, demo = false): SituationLine {
  const to = `/leads/${lead.id}`;
  switch (openState(lead)) {
    case 'decision': {
      const outcome = huntOutcomeSentence(lead);
      const key = leadOutcomeKey(lead);
      const threat = key
        ? THREAT_KEYS.has(key)
        : (lead.hunt_outcome_label ?? '').trim().toLowerCase().startsWith('threat');
      return {
        text: `Lead ${lead.id} waits on a decision. ${outcome}`,
        to,
        tone: threat ? 'alarm' : 'info',
      };
    }
    case 'campaign': {
      const id = lead.campaign?.id;
      return { text: `Lead ${lead.id} waits on campaign ${id}.`, to: `/campaigns/${id}`, tone: 'info' };
    }
    case 'queued':
      return {
        text: demo
          ? `Lead ${lead.id} waits on auto-hunt. The demo starts no hunt.`
          : `Lead ${lead.id} is new. soc-ai starts its hunt within a minute.`,
        to,
        tone: 'info',
      };
    case 'hunting':
      return { text: `Lead ${lead.id} is under a hunt now.`, to, tone: 'info' };
    default:
      return { text: `Lead ${lead.id} is new. It waits on a hunt or a decision.`, to, tone: 'info' };
  }
}

/** The open leads on the host, the most urgent first. */
export function openLeads(leads: readonly Lead[]): Lead[] {
  return leads
    .filter((l) => OPEN.has(l.status))
    .sort(
      (a, b) =>
        URGENCY[openState(a)] - URGENCY[openState(b)] || outcomeRank(a) - outcomeRank(b) || b.id - a.id,
    );
}

/** The lead lines: the most urgent lead in full, then a count of the rest.
 *
 *  `total` is the server's count of the open leads on the host. The rows
 *  stop at a limit, and the count does not. Without it the rows count. */
export function leadLines(leads: readonly Lead[], total?: number | null, demo = false): SituationLine[] {
  const open = openLeads(leads);
  if (open.length === 0) return [];
  const lines = [{ ...leadLine(open[0], demo), scope: SCOPE_OPEN_LEADS }];
  const all = typeof total === 'number' ? Math.max(total, open.length) : open.length;
  if (all > 1) {
    const rest = all - 1;
    lines.push({
      text: `${plural(rest, 'more open lead')} ${rest === 1 ? 'names' : 'name'} this host.`,
      tone: 'info',
      scope: SCOPE_OPEN_LEADS,
    });
  }
  return lines;
}

/** The line of the Work row when the read of the open leads failed. The row
 *  holds other lines, so the analyst reads that the leads are not known. */
export const LEADS_READ_FAILED_LINE: SituationLine = {
  text: 'The leads of this host are not known. The read failed.',
  tone: 'info',
};

/** The sentence after the campaign line of a machine that is no party of
 *  the campaign. */
export const NOT_A_PARTY_WORDS = 'This machine is not a party of the campaign.';

/** "7 true positive investigations of this host are in campaign 1. The
 *  campaign waits on your decision." */
export function waitingInCampaignWords(n: number, campaignId: number | null, campaigns: number): string {
  const subject = `${plural(n, 'true positive investigation')} of this host ${n === 1 ? 'is' : 'are'}`;
  if (campaignId !== null) return `${subject} in campaign ${campaignId}. The campaign waits on your decision.`;
  return `${subject} in ${campaigns.toLocaleString()} campaigns. Each campaign waits on your decision.`;
}

/** The scope words of the investigation line. The count covers every
 *  investigation of the machine. */
export const SCOPE_INVESTIGATIONS = 'at any age';

/** The investigation line: the true positives of the machine, over all
 *  time, with the filtered list as its proof. No line without a true
 *  positive: the Investigations block below the hero holds the count.
 *
 *  With `parts` (round "decide once", DC5) the line splits. The true
 *  positives that wait are an alarm line that opens them. The true positives
 *  in a decided campaign are a neutral line that opens the campaign. A
 *  superseded true positive is in neither line. */
export function investigationLines(
  total: number,
  truePositives: number,
  to: string,
  parts?: TruePositiveParts | null,
  partyCampaigns?: ReadonlySet<number> | null,
): SituationLine[] {
  if (total <= 0 || truePositives <= 0) return [];
  if (parts) {
    const lines: SituationLine[] = [];
    const join = to.includes('?') ? '&' : '?';
    // One read of "waits" on every surface (review 2026-12-05, objects-2):
    // the rule of Needs you, which the Hosts row counts too. A true positive
    // that a campaign with no decision holds waits on the campaign, so it is
    // a line of its own that opens the campaign. An older server sends no
    // split, and the line keeps the one count.
    const inCampaign = Math.min(parts.waitingInCampaign ?? 0, parts.waiting);
    const own = parts.waiting - inCampaign;
    if (own > 0) {
      lines.push({
        text:
          parts.waitingInCampaign === undefined
            ? `${plural(own, 'true positive investigation')} of this host ${own === 1 ? 'waits' : 'wait'}.`
            : `${plural(own, 'true positive investigation')} of this host ${own === 1 ? 'waits' : 'wait'} on you.`,
        to:
          parts.waitingInCampaign === undefined
            ? `${to}${join}verdict=true_positive&waits=true`
            : `${to}${join}view=needs_you&verdict=true_positive`,
        tone: 'alarm',
        scope: SCOPE_INVESTIGATIONS,
        count: own,
      });
    }
    if (inCampaign > 0) {
      const cs = parts.waitingCampaigns ?? [];
      const [one] = cs;
      // The engine can hold the investigation in a campaign where the
      // machine is no party. The Campaigns block of the page then does not
      // list the campaign, and the campaign page says the same (walk 3,
      // objects-x3).
      const noParty = cs.length === 1 && !!one && !!partyCampaigns && !partyCampaigns.has(one.id);
      lines.push({
        text: `${waitingInCampaignWords(inCampaign, cs.length === 1 && one ? one.id : null, Math.max(1, cs.length))}${
          noParty ? ` ${NOT_A_PARTY_WORDS}` : ''
        }`,
        to: cs.length === 1 && one ? `/campaigns/${one.id}` : '/campaigns?decision=waits',
        tone: 'alarm',
        scope: SCOPE_INVESTIGATIONS,
        count: cs.length,
      });
    }
    // The earlier decision of a reopened campaign covered them (W2).
    const earlier = parts.earlier ?? 0;
    if (earlier > 0) {
      const cs = parts.earlierCampaigns ?? [];
      const [one] = cs;
      lines.push({
        text: earlierPartWords({
          investigations: earlier,
          campaigns: Math.max(1, cs.length),
          decision: cs.length === 1 && one ? one.decision : null,
          decidedAt: cs.length === 1 && one ? one.decidedAt : null,
        }, `${plural(earlier, 'true positive investigation')} of this host`),
        to: cs.length === 1 && one ? `/campaigns/${one.id}` : '/campaigns',
        tone: 'info',
        scope: SCOPE_INVESTIGATIONS,
        count: cs.length,
      });
    }
    if (parts.decided > 0) {
      const [only] = parts.campaigns;
      lines.push({
        text: `${plural(parts.decided, 'true positive investigation')} of this host ${parts.decided === 1 ? 'is' : 'are'} in a decided campaign.`,
        to: parts.campaigns.length === 1 && only ? `/campaigns/${only.id}` : '/campaigns?decision=decided',
        tone: 'info',
        scope: SCOPE_INVESTIGATIONS,
        count: parts.campaigns.length,
      });
    }
    return lines;
  }
  return [
    {
      text: `${plural(truePositives, 'investigation')} of this host reached a true positive verdict.`,
      to,
      tone: 'alarm',
      scope: SCOPE_INVESTIGATIONS,
      count: truePositives,
    },
  ];
}

/** The sentence on the true positives among the investigations of a machine
 *  when none of them waits. */
function noneWaitsWords(tp: number): string {
  if (tp === 0) return 'None reached a true positive verdict.';
  return tp === 1
    ? '1 reached a true positive verdict, and it does not wait.'
    : `${tp.toLocaleString()} reached a true positive verdict, and none of them waits.`;
}

/** The count of the investigations of all time beside a lead line or a
 *  verdict line, when no true positive waits. The Work row with no line
 *  states the count (noWorkLine). A lead line hid it: 10.20.30.42 read "Lead 9
 *  waits on a decision." and not its 2 true positives that do not wait (walk
 *  O17). No line when a true positive waits: its alarm line names it. */
export function investigationCountLine(
  total: number,
  truePositives: number,
  to: string,
  parts?: TruePositiveParts | null,
): SituationLine | null {
  if (total <= 0) return null;
  // Without the parts, each true positive has the alarm line of
  // investigationLines.
  const waiting = parts ? parts.waiting : truePositives;
  if (waiting > 0) return null;
  return {
    text: `${plural(total, 'investigation')} ${total === 1 ? 'names' : 'name'} this machine. ${noneWaitsWords(truePositives)}`,
    to,
    tone: 'info',
    scope: SCOPE_INVESTIGATIONS,
    count: total,
  };
}

/** "in the last 24 hours", "1 day ago", "5 days ago". An age under one day is
 *  not "today": the event can be of the day before. */
export function daysAgo(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return 'at an unknown time';
  const ms = now - new Date(iso).getTime();
  if (!Number.isFinite(ms)) return 'at an unknown time';
  const days = Math.floor(ms / 86_400_000);
  if (days <= 0) return 'in the last 24 hours';
  return days === 1 ? '1 day ago' : `${days} days ago`;
}

/** The alert verdicts the observations hold, one per alert: the true positives
 *  and the alerts that need more information. The server records no
 *  observation for a false positive (observe_alert_verdict in
 *  soc_ai/hunting/sources.py). */
export function alertVerdicts(observations: readonly EntityObservation[]): EntityObservation[] {
  return observations.filter((o) => o.source === 'alert' && !!o.verdict);
}

/** The noun of `alertVerdicts`. The Alerts card of the host page counts the same
 *  alerts, so both say the same words. */
export const INVESTIGATED_ALERT = 'investigated alert';

/** When a set of verdicts happened: "5 days ago" when all fall on one day,
 *  else "the newest 2 days ago". */
function whenPhrase(rows: readonly EntityObservation[], now: number): string {
  const days = new Set(rows.map((o) => daysAgo(o.born_at, now)));
  const newest = rows.reduce<string | null>(
    (best, o) => (o.born_at && (!best || o.born_at > best) ? o.born_at : best),
    null,
  );
  return days.size <= 1 ? daysAgo(newest, now) : `the newest ${daysAgo(newest, now)}`;
}

/** The count of the true positives that `investigationLines` states, for
 *  `verdictLines`. It is 0 when a true positive of the host is in no line: the
 *  analyst handled it, an authorization holds it, or its verdict does not
 *  stand. An alert of the window can be that one, so its line stays. A
 *  superseded investigation has a newer one, which holds the verdict. */
export function statedTruePositives(truePositives: number, parts?: TruePositiveParts | null): number {
  if (!parts) return truePositives;
  const unstated = parts.authorized + (parts.handled ?? 0) + parts.other;
  return unstated > 0 ? 0 : parts.waiting + (parts.earlier ?? 0) + parts.decided;
}

/** The verdict lines: the true positives first, then the verdicts that need
 *  more information. "5 investigated alerts with the verdict True positive, 5
 *  days ago." On a page of 24
 *  hours the scope beside the line states the time, so the text leaves it out:
 *  the line stated the last 24 hours two times (HHC2-05).
 *
 *  `stated` is the count of the true positives that the investigation lines
 *  state. When they state as many as the alerts or more, the alert line is
 *  left out: one true positive read as two (HHC2-06). */
export function verdictLines(
  observations: readonly EntityObservation[],
  now = Date.now(),
  scope: string = SCOPE_VERDICTS,
  stated = 0,
): SituationLine[] {
  const verdicts = alertVerdicts(observations);
  const lines: SituationLine[] = [];
  const when = (rows: readonly EntityObservation[]) => (scope === SCOPE_DAY ? '' : `, ${whenPhrase(rows, now)}`);
  const tp = verdicts.filter((o) => o.verdict === 'true_positive');
  if (tp.length > stated) {
    lines.push({
      text: `${plural(tp.length, INVESTIGATED_ALERT)} with the verdict True positive${when(tp)}.`,
      tone: 'alarm',
      scope,
    });
  }
  const nmi = verdicts.filter((o) => o.verdict === 'needs_more_info');
  if (nmi.length > 0) {
    lines.push({
      text: `${plural(nmi.length, INVESTIGATED_ALERT)} with the verdict Needs more info${when(nmi)}.`,
      tone: 'info',
      scope,
    });
  }
  return lines;
}

// ── The behavior line of the host page (design refresh 2026-11-22) ──────────

/** One departure from the baseline: a live observation of a profile analytic. */
export interface Departure {
  id: number;
  /** The sentence of the observation. */
  summary: string;
  /** The start of the departure, ISO-8601 UTC. Null when the row holds none. */
  at: string | null;
  /** The end of the departure. Absent when the server sends no window. */
  end?: string | null;
  /** The lead that holds the observation, when one does. */
  leadId: number | null;
}

/** The behavior of a machine in the window of the page, in one line. */
export interface BehaviorLine {
  /** `usual`: a baseline exists and no departure is on record. `departed`:
   *  one or more departures. `unknown`: soc-ai has no baseline. `silent`:
   *  the window holds no event of the machine. `loading`: the read is in
   *  work. `failed`: the read failed, and no read is in work. */
  state: 'usual' | 'departed' | 'unknown' | 'silent' | 'loading' | 'failed';
  text: string;
  departures: Departure[];
}

/** What the live read of the page window holds for the machine. `events`:
 *  a connection record, a logon or an alert. `silent`: none of them.
 *  `loading`: the read of the window is in work. `unknown`: the read failed. */
export type WindowEvents = 'events' | 'silent' | 'loading' | 'unknown';

/** The events of the machine in the window of the live read. `inWork` is
 *  false when the read of the window failed. */
export function windowEventsOf(
  activity: Pick<HostActivity, 'volume' | 'users' | 'alerts' | 'alerts_7d' | 'newest_event'> | null,
  inWork: boolean,
): WindowEvents {
  if (!activity) return inWork ? 'loading' : 'unknown';
  const records = (activity.volume ?? []).some((p) => p.events > 0) || !!activity.newest_event;
  const logons = (activity.users?.length ?? 0) > 0;
  // An older server sends no alert count of the window. The count of 7 days
  // then stands in, and the row keeps its older claim.
  const alerts = (activity.alerts ?? activity.alerts_7d ?? 0) > 0;
  return records || logons || alerts ? 'events' : 'silent';
}

/** The departures among the observations of a machine: each live
 *  observation of a profile analytic, newest first. A shadow observation is
 *  a trial of the analytic and no departure. The Hosts list counts the same
 *  rows. The time is the start of the events. `born_at` is the time of the
 *  sweep, and the mark of the chart stood hours after the spike (HHC-43). An
 *  older server sends no window, and `born_at` then stands in. */
export function departuresOf(
  observations: readonly Pick<
    EntityObservation,
    | 'id'
    | 'source'
    | 'shadow'
    | 'summary'
    | 'born_at'
    | 'first_seen_at'
    | 'lead_id'
    | 'kind'
    | 'verdict'
    | 'event_start'
    | 'event_end'
  >[],
): Departure[] {
  return observations
    .filter((o) => o.source === 'profile' && !o.shadow)
    .map((o) => ({
      id: o.id,
      summary: (o.summary ?? '').trim() || o.kind,
      at: o.event_start ?? o.born_at ?? o.first_seen_at ?? null,
      end: o.event_end,
      leadId: o.lead_id,
    }))
    .sort((a, b) => (b.at ?? '').localeCompare(a.at ?? ''));
}

/**
 * The behavior line: whether the machine behaves as usual.
 *
 * The host page had no line on usual behavior (usability study 2026-11-22,
 * C13). The line reads the observations of the page window. A machine with
 * no measured dimension in its profile has no baseline: the line says so,
 * and it does not say "as usual". `loaded` is false while the read is in
 * work, and the line then states no result. `failed` is true when the read
 * of the window failed: the line read "soc-ai reads the observations" with
 * no end, and no read was in work (review R40).
 *
 * `events` is what the live read of the window holds. A machine silent for
 * 51 days read "The machine behaves as usual." beside "No connection records
 * for this host in the last 24h" (walk O3): no departure was measured
 * because no event was there to measure. The claim of usual behavior waits
 * for the read of the events. A failed read of the events keeps the result
 * of the observations.
 *
 * `clear` is true when the Work box holds no true positive, no lead and no
 * campaign (`workIsClear`). "The machine behaves as usual." stood above a true
 * positive of today, an open lead and a campaign that waits (WK-07). The line
 * then states only what soc-ai measured (decision D-25).
 */
export function behaviorOf(
  observations: Parameters<typeof departuresOf>[0],
  profile: readonly { coverage: string }[] | null | undefined,
  scope: string,
  loaded: boolean,
  failed = false,
  events: WindowEvents = 'unknown',
  clear = false,
): BehaviorLine {
  if (!loaded && failed) {
    return { state: 'failed', text: 'soc-ai could not read the observations of this machine.', departures: [] };
  }
  if (!loaded) return { state: 'loading', text: 'soc-ai reads the observations of this machine.', departures: [] };
  const departures = departuresOf(observations);
  if (departures.length > 0) {
    const n = departures.length;
    return {
      state: 'departed',
      text: `${n === 1 ? '1 departure' : `${n.toLocaleString()} departures`} from the baseline in the ${scope}.`,
      departures,
    };
  }
  const measured = (profile ?? []).some((d) => d.coverage === 'measured');
  if (!measured) {
    return {
      state: 'unknown',
      text: 'soc-ai has no baseline for this machine. It cannot tell a departure from usual behavior.',
      departures,
    };
  }
  if (events === 'loading') return { state: 'loading', text: 'soc-ai reads the events of this machine.', departures };
  if (events === 'silent') {
    return {
      state: 'silent',
      text: `The machine sent no event to the grid in the ${scope}. soc-ai cannot compare this window with the baseline.`,
      departures,
    };
  }
  return {
    state: 'usual',
    text: `${clear ? 'The machine behaves as usual. ' : ''}soc-ai measured no departure from the baseline in the ${scope}.`,
    departures,
  };
}

/** The work that the page knows of for a machine. */
export interface WorkHeld {
  leads: ReadState;
  investigations: ReadState;
  openLeads: number;
  /** The true positives among the investigations at any age. */
  truePositives: number;
  /** The campaigns that hold the machine. */
  campaigns: number;
  observations: readonly Pick<EntityObservation, 'source' | 'verdict'>[];
}

/** Whether the machine has no true positive, no lead and no campaign. A read
 *  in work or a failed read is not clear, so "The machine behaves as usual."
 *  never shows first and then goes away. */
export function workIsClear(w: WorkHeld): boolean {
  return (
    w.leads === 'read' &&
    w.investigations === 'read' &&
    w.openLeads === 0 &&
    w.truePositives === 0 &&
    w.campaigns === 0 &&
    !w.observations.some((o) => o.source === 'alert' && o.verdict === 'true_positive')
  );
}

// ── The Work row with no line that waits (review of the design refresh, R5) ──

/** The state of one read that feeds the Work row. */
export type ReadState = 'read' | 'loading' | 'failed';

/** The three reads of the Work row, and the counts of the reads that
 *  answered. */
export interface WorkReads {
  leads: ReadState;
  investigations: ReadState;
  verdicts: ReadState;
  /** The investigations of the machine over all time, any verdict. */
  investigationCount: number;
  /** The true positives among them. */
  truePositives: number;
  /** The scope words of the page window: "last 7 days". */
  verdictScope: string;
}

/** The Work row when no line waits: the state of the reads and one text. */
export interface NoWorkLine {
  state: ReadState;
  text: string;
}

const READ_WORDS: Record<'leads' | 'investigations' | 'verdicts', string> = {
  leads: 'the open leads',
  investigations: 'the investigations',
  verdicts: 'the alert verdicts',
};

function andList(words: readonly string[]): string {
  return words.length <= 1 ? (words[0] ?? '') : `${words.slice(0, -1).join(', ')} and ${words[words.length - 1]}`;
}

/**
 * The text of the Work row when no line waits.
 *
 * The row read "No lead, no verdict and no investigation of this machine is
 * on record." for a machine with four false-positive investigations, and
 * while the reads were in work or after they failed. The leads read holds
 * the open leads only, and the verdicts read holds the page window only. The
 * text states each read in its own scope: a read in work states no count, a
 * failed read is named, and a read that answered states its count.
 */
export function noWorkLine(r: WorkReads): NoWorkLine {
  const reads = ['leads', 'investigations', 'verdicts'] as const;
  const inWork = reads.filter((k) => r[k] === 'loading');
  if (inWork.length > 0) {
    return { state: 'loading', text: `soc-ai reads ${andList(inWork.map((k) => READ_WORDS[k]))} of this machine.` };
  }
  const failed = reads.filter((k) => r[k] === 'failed');
  const sentences: string[] = [];
  if (failed.length > 0) {
    sentences.push(`soc-ai could not read ${andList(failed.map((k) => READ_WORDS[k]))} of this machine.`);
  }
  // A row with no line has no open lead: an open lead gives a line.
  const none: string[] = [];
  if (r.leads === 'read') none.push('no open lead');
  if (r.investigations === 'read' && r.investigationCount === 0) none.push('no investigation');
  if (none.length > 0) sentences.push(`This machine has ${andList(none)}.`);
  if (r.investigations === 'read' && r.investigationCount > 0) {
    const n = r.investigationCount;
    // The count covers all time, and the page window can list none of them
    // (review V5). The sentence states the scope words of the investigation
    // lines of the hero.
    sentences.push(`${plural(n, 'investigation')} ${SCOPE_INVESTIGATIONS} ${n === 1 ? 'names' : 'name'} this machine.`);
    sentences.push(noneWaitsWords(r.truePositives));
  }
  if (r.verdicts === 'read') {
    // The server records an observation for a true positive and for an alert
    // that needs more information, and each one gives a line. It records none
    // for a false positive, so the read cannot tell that no verdict exists.
    sentences.push(
      `The ${r.verdictScope} hold no ${INVESTIGATED_ALERT} with the verdict True positive or Needs more info on this machine.`,
    );
  }
  return { state: failed.length > 0 ? 'failed' : 'read', text: sentences.join(' ') };
}
