import { plainEvidence } from './hostDossier';
import { huntOutcomeSentence } from './hostSituation';
import { addressClass } from './ip';
import { verdictLabel } from './labels';
import { closedByHunt, closedOnVerdicts, leadState } from './leadState';
import { anchoredSummary } from './observationWords';
import { plural } from './plural';
import type { EntityDetail, EntityNewestLead, EntityType } from './types';

// ---------------------------------------------------------------------------
// The first lines of the entity page: who is this, and should I worry.
//
// The page held a timeline and two counts. A user named in a live lead, an
// external address in a confirmed true positive and a domain all opened on
// the same shape, and none of them said what the value was (dogfood
// 2026-10-06, S5).
// ---------------------------------------------------------------------------

/** The chip word for each type. */
export const ENTITY_TYPE_LABEL: Record<EntityType, string> = {
  address: 'address',
  external_address: 'external address',
  host: 'host',
  user: 'user',
  domain: 'domain',
  name: 'name',
};

/** The type the page states. An older server sends `kind` alone. */
export function entityType(data: Pick<EntityDetail, 'kind' | 'type'>): EntityType {
  if (data.type) return data.type;
  return data.kind === 'ip' ? 'address' : 'name';
}

/** True when the sentence of the value says no more than the type chip: a
 *  plain external address, a user, and a domain with no joined address. The
 *  chip and the top bar say it too. */
export function identityRestatesType(data: EntityDetail): boolean {
  switch (entityType(data)) {
    case 'external_address': {
      const cls = addressClass(data.value);
      return cls !== 'loopback' && cls !== 'link-local';
    }
    case 'user':
      return true;
    case 'domain':
      return (data.domain_machines ?? 0) <= 0;
    default:
      return false;
  }
}

/** The types whose page starts with the answer. No machine holds such a
 *  value, and the chip says what it is (walk 3, objects-x13; dogfood
 *  2026-12-25, HHC-20). */
const ANSWER_FIRST: ReadonlySet<EntityType> = new Set<EntityType>(['external_address', 'user', 'domain']);

/** True when the answer stands above the sentence of the value. A value with
 *  no record keeps its sentence first. */
export function answerLeads(data: EntityDetail): boolean {
  return ANSWER_FIRST.has(entityType(data)) && !nothingKnown(data);
}

/** One sentence: what the value is. */
export function identityLine(data: EntityDetail): string {
  const v = data.value;
  switch (entityType(data)) {
    case 'external_address': {
      // A loopback and a link-local address keep the type, and the sentence
      // names the class (walk 2026-11-23, K3). A documentation address reads
      // external: the demo and the range use those ranges for an attacker.
      const cls = addressClass(v);
      const named = cls === 'loopback' || cls === 'link-local' ? `a ${cls}` : 'an external';
      // The chip and the top bar name an external address too, so the
      // sentence adds no second sentence for it (walk 3, objects-x13). A
      // loopback and a link-local address keep the second sentence: the chip
      // says "external" and the sentence names another class.
      return cls === 'loopback' || cls === 'link-local'
        ? `${v} is ${named} address. It is outside the internal ranges.`
        : `${v} is ${named} address.`;
    }
    case 'address': {
      if (!data.host_key) return `${v} is an internal address. No machine holds it.`;
      const name = (data.host_name ?? '').trim();
      return name ? `${v} is an internal address of the machine ${name}.` : `${v} is an internal address of a machine.`;
    }
    case 'host':
      return `${v} is a host name.`;
    case 'user':
      return `${v} is a user account.`;
    case 'domain': {
      const n = data.domain_machines ?? 0;
      return n > 0
        ? `${v} is a domain. ${plural(n, 'address', 'addresses')} ${n === 1 ? 'is' : 'are'} joined to it.`
        : `${v} is a domain.`;
    }
    default:
      return `${v} is a name. soc-ai does not know what it names.`;
  }
}

/** The keys of the machine the counts read, for the line under the counts.
 *  Empty when no machine holds the value: the counts then read the value
 *  alone. The machine key is an internal id and stays off the line. */
export function machineKeysShown(data: EntityDetail): string[] {
  if (!data.host_key) return [];
  const keys = (data.machine_keys ?? []).filter((k) => k && k !== data.host_key);
  return keys.length > 1 ? keys : [];
}

/** "The counts cover every key of the machine: a, b and c." */
export function machineKeysLine(keys: readonly string[]): string {
  const list = keys.length > 1 ? `${keys.slice(0, -1).join(', ')} and ${keys[keys.length - 1]}` : keys.join('');
  return `The counts cover every key of the machine: ${list}.`;
}

/** True when nothing soc-ai holds names the value. */
export function nothingKnown(data: EntityDetail): boolean {
  const s = data.summary;
  return (
    s.investigationCount === 0 &&
    s.huntFindingCount === 0 &&
    (s.leadCount ?? 0) === 0 &&
    (s.observationCount ?? 0) === 0
  );
}

/** The scope of the true-positive count of the entity page. The server counts
 *  an investigation when its alert names the value, or another key of its
 *  machine, at one end of the flow or as the host
 *  (soc_ai/store/investigations.py, entity_match_sql). An investigation that
 *  names the value only inside its evidence is not in the count. An external
 *  address page read "No investigation reached a true-positive verdict." for
 *  the peer of a download in a true positive (walk of production 2026-11-23,
 *  P7). */
const TP_SCOPE = 'whose alert names it as source, destination or host';

/** The newest observation as a sentence: "1 observation in the last 24 hours:
 *  a non-machine account requests directory replication: DCSync (4
 *  documents)." The page names the value, so the sentence leaves it out. */
function newestObservationLine(data: EntityDetail, windowLabel?: string | null): string | null {
  const newest = data.summary.newestObservation;
  const text = plainEvidence(anchoredSummary(newest?.summary ?? '', newest?.at))
    .replace(`: ${data.value} (`, () => ' (')
    .trim()
    .replace(/\.$/, '');
  if (!newest || !text) return null;
  const n = Math.max(1, data.summary.observationCount ?? 0);
  const head = `${plural(n, 'observation')} in the ${windowLabel ?? `last ${ENTITY_OBSERVATION_DAYS} days`}`;
  const shadow = newest.shadow ? ' A shadow analytic wrote it.' : '';
  // The server sends an observation with the mark only when each one has it.
  const benign = newest.dismissed_reason ? ' An analyst marked it benign.' : '';
  const which = newest.newer_dismissed ? 'The newest one that no analyst marked benign' : 'The newest one';
  // An article after the colon has a small letter. Another first word can be
  // a name, and it keeps its letters.
  return n === 1
    ? `${head}: ${text.replace(/^(An?|The) /, (word) => word.toLowerCase())}.${shadow}${benign}`
    : `${head}. ${which} states: ${text}.${shadow}${benign}`;
}

/** The result of the hunt of a lead. A hunt that did not confirm a threat can
 *  hold findings with no answer, and the sentence states their count: "Its
 *  hunt did not confirm a threat: 1 finding needs more info." A threat that
 *  the hunt claims and that no investigation judged states its count too:
 *  "Its hunt found a threat: 1 finding has no verdict yet." */
function leadHuntSentence(lead: EntityNewestLead): string {
  const sentence = huntOutcomeSentence(lead);
  const counts = (lead.hunt_outcome_label ?? '').split(' · ').slice(1).join(', ').trim();
  const open = lead.findings_without_verdict ?? 0;
  const detail =
    lead.hunt_outcome === 'not_confirmed'
      ? counts
      : lead.hunt_outcome === 'threats' && open > 0
        ? `${plural(open, 'finding')} ${open === 1 ? 'has' : 'have'} no verdict yet`
        : '';
  return detail ? `${sentence.replace(/\.$/, '')}: ${detail}.` : sentence;
}

/** The state and the result of the newest lead: "soc-ai closed lead 4. Its
 *  hunt did not confirm a threat." */
export function newestLeadLine(lead: EntityNewestLead): string {
  const state = leadState(lead);
  const result = state !== 'in_progress' && lead.hunt_status ? ` ${leadHuntSentence(lead)}` : '';
  if (state === 'fleet_condition') return `Lead ${lead.id} is a fleet condition. It waits on no decision.`;
  if (state === 'dismissed' || state === 'promoted') {
    if (lead.dismissed_reason === 'campaign_closed' || lead.dismissed_reason === 'campaign_authorized') {
      return `soc-ai closed lead ${lead.id} with its campaign.${result}`;
    }
    const act =
      closedByHunt(lead) || closedOnVerdicts(lead)
        ? 'soc-ai closed'
        : state === 'dismissed'
          ? 'An analyst dismissed'
          : 'An investigation closed';
    return `${act} lead ${lead.id}.${result}`;
  }
  const open = `Lead ${lead.id} is open.`;
  // A lead of a campaign waits on the campaign, as on the host page.
  if (lead.campaign_id != null) return `${open} It waits on campaign ${lead.campaign_id}.`;
  if (state === 'in_progress') return `${open} A hunt reads it now.`;
  return result ? `${open}${result}` : `${open} It waits on a hunt or a decision.`;
}

/** The newest hunt finding on the value. The line of the counts keeps the
 *  number, because the number has a bound. */
function newestFindingLine(data: EntityDetail, of: string): string | null {
  const findings = data.timeline.filter((item) => item.kind === 'hunt_finding' && item.title.trim());
  if (findings.length === 0) return null;
  const title = plainEvidence(findings[0].title.trim().replace(/\.$/, ''));
  const head = findings.length === 1 ? 'A hunt finding' : 'The newest hunt finding';
  const verdict = findings[0].finding_verdict;
  // An investigation can clear the finding, so the line states its verdict.
  const judged = verdict ? ` Its investigation has the verdict ${verdictLabel(verdict).toLowerCase()}.` : '';
  return `${head}${of} states: ${title}.${judged}`;
}

/** The sentences that answer "should I worry". The newest observation and
 *  the newest lead come first, because the page of a user held its one fact
 *  in the last panel (dogfood 2026-12-25, HHC-20). A sentence on what did not
 *  occur shows only when no other sentence does. Empty when nothing is known:
 *  the page says that in its own line. */
export function worryLines(data: EntityDetail, windowLabel?: string | null): string[] {
  if (nothingKnown(data)) return [];
  const s = data.summary;
  const tp = s.truePositiveCount ?? 0;
  const open = s.openLeadCount ?? 0;
  // Under the page window the counts read the window, and each line names it
  // (bulk plan, decision 45; lane D2).
  const of = windowLabel ? ` of the ${windowLabel}` : '';
  const newest = s.newestLead ?? null;
  const newestIsOpen = !!newest && ['new', 'in_progress', 'hunted'].includes(leadState(newest));
  const lines = [
    newestObservationLine(data, windowLabel),
    // One open lead that is the newest lead has its own sentence below.
    open > 0 && !(open === 1 && newestIsOpen)
      ? `${plural(open, 'open lead')}${of} ${open === 1 ? 'names' : 'name'} it. A lead waits on a hunt or a decision.`
      : null,
    newest ? newestLeadLine(newest) : null,
    newestFindingLine(data, of),
    tp > 0 ? `${plural(tp, 'investigation')}${of} ${TP_SCOPE} reached a true positive verdict.` : null,
  ].filter((line): line is string => !!line);
  return lines.length > 0
    ? lines
    : [`No open lead${of} names it. No investigation${of} ${TP_SCOPE} reached a true positive verdict.`];
}

/** The line of the aside "What waits on you" of an entity page (walk
 *  2026-12-06, objects-w6). Null when the server sends no count: the page
 *  then cannot say that nothing waits. */
export function entityWaitLine(
  waiting: number | null | undefined,
  noun: string,
  opts: { anyAge?: boolean } = {},
): string | null {
  if (waiting == null) return null;
  // The count reads every age under a page window, as Needs you does, and
  // the line states it (lane D2). With nothing that waits, no count is in
  // view, so the sentence itself holds the age (HHC-20). Needs you holds a
  // true positive and a verdict that needs more info, so the line names the
  // investigation and no verdict (HHC-45).
  // An open lead waits too and is not in the count, so the sentence names the
  // investigations.
  if (waiting <= 0) return `No investigation that names this ${noun} waits on you${opts.anyAge ? ', at any age' : ''}.`;
  return `${plural(waiting, 'investigation')} that ${waiting === 1 ? 'names' : 'name'} this ${noun} ${
    waiting === 1 ? 'waits' : 'wait'
  } on you.${opts.anyAge ? ' The count reads investigations at any age.' : ''}`;
}

/** The links of the wait line. Together they open each investigation of the
 *  count. The Investigations list, filtered on the value, holds the ones
 *  whose alert names it. Any other one has a link of its own. */
export function entityWaitLinks(
  summary: Pick<EntityDetail['summary'], 'waitingCount' | 'waitingDirect'>,
  listHref: string,
): { to: string; text: string }[] {
  const waiting = summary.waitingCount ?? 0;
  const direct = summary.waitingDirect ?? [];
  const listed = waiting - direct.length;
  const links = direct.map(({ id, title }) => ({
    to: `/investigation/${encodeURIComponent(id)}`,
    text: waiting === 1 ? 'Open the investigation' : `Open ${plainEvidence(title)}`,
  }));
  if (listed <= 0) return links;
  const all = listed === 1 ? 'Open the investigation' : 'Open the investigations';
  return [{ to: listHref, text: links.length > 0 ? `Open ${plural(listed, 'investigation')} in the list` : all }, ...links];
}

/** The facts of the footer that the worry lines already state. The footer
 *  stated "2 investigations of all time" and "latest verdict True positive"
 *  under "2 investigations ... reached a true-positive verdict." (walk
 *  2026-12-06, objects-w6). The line of the newest observation states the
 *  count of the observations. */
export function factsStatedAbove(s: EntityDetail['summary']): {
  investigations: boolean;
  observations: boolean;
  latestVerdict: boolean;
} {
  const tp = s.truePositiveCount ?? 0;
  return {
    observations: !!s.newestObservation?.summary.trim(),
    investigations: tp > 0 && s.investigationCount === tp,
    latestVerdict: tp > 0 && s.latestVerdict === 'true_positive',
  };
}

// The windows of the four counts of the entity page, as
// soc_ai/api/webui/routes_entity.py reads them. The investigation count is a
// SQL count of all time. The hunt findings come from the newest complete hunts
// (_HUNT_SCAN_LIMIT), the leads from the newest leads (_LEAD_SCAN_LIMIT), and
// the observations from the last days (_OBSERVATION_DAYS).
// tests/test_entity_count_windows.py holds these numbers to the server.
export const ENTITY_HUNT_SCAN = 100;
export const ENTITY_LEAD_SCAN = 500;
export const ENTITY_OBSERVATION_DAYS = 30;

/** The counts of the facts line. With no page window each count holds its
 *  window in words: "4 investigations of all time". The page time filter scopes the traffic and
 *  the alert count. The line read "4 investigations · 0 observations" under
 *  a page set to 7 days, and the windows were all time and 30 days (walk of
 *  production 2026-11-23, P8). */
export function countWindowWords(
  s: EntityDetail['summary'],
  windowLabel?: string | null,
): { key: 'investigations' | 'hunt-findings' | 'leads' | 'observations'; text: string }[] {
  // Under the page window each count reads the window (lane D2). The line
  // names the window one time at its start, and a count of 0 stays out
  // (decision D-18). The hunt findings keep the bound of the server.
  if (windowLabel) {
    const { investigationCount, huntFindingCount, leadCount = 0, observationCount = 0 } = s;
    const counts: { key: 'investigations' | 'hunt-findings' | 'leads' | 'observations'; n: number; text: string }[] = [
      { key: 'investigations', n: investigationCount, text: plural(investigationCount, 'investigation') },
      {
        key: 'hunt-findings',
        n: huntFindingCount,
        text: `${plural(huntFindingCount, 'hunt finding')} in the newest ${ENTITY_HUNT_SCAN} complete hunts`,
      },
      { key: 'leads', n: leadCount, text: plural(leadCount, 'lead') },
      { key: 'observations', n: observationCount, text: plural(observationCount, 'observation') },
    ];
    return counts.filter((c) => c.n > 0).map(({ key, text }) => ({ key, text }));
  }
  return [
    { key: 'investigations', text: `${plural(s.investigationCount, 'investigation')} at any age` },
    {
      key: 'hunt-findings',
      text: `${plural(s.huntFindingCount, 'hunt finding')} of the newest ${ENTITY_HUNT_SCAN} complete hunts`,
    },
    { key: 'leads', text: `${plural(s.leadCount ?? 0, 'lead')} of the newest ${ENTITY_LEAD_SCAN} leads` },
    {
      key: 'observations',
      text: `${plural(s.observationCount ?? 0, 'observation')} of the last ${ENTITY_OBSERVATION_DAYS} days`,
    },
  ];
}

/** The line for a value soc-ai holds nothing on. */
export function nothingKnownLine(value: string, windowLabel?: string | null): string {
  // Under the page window the line names the window: an older record can
  // name the value (lane D2).
  if (windowLabel) {
    return `No investigation, hunt finding, lead or observation of the ${windowLabel} names ${value}. A wider window on the time filter shows older records.`;
  }
  return `soc-ai knows nothing about ${value} yet. No investigation, hunt finding, lead or observation names it.`;
}
