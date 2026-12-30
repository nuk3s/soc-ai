// ---------------------------------------------------------------------------
// The words of a campaign: one label for each stored value, and the sentences
// the campaign page builds from the structure.
//
// One map per value, so the list page, the campaign page and a later surface
// say the same word. The stored value stays in the API and in the address.
// ---------------------------------------------------------------------------

import { isMachineKey } from './hostDossier';
import { UNKNOWN } from '../components/Kpi';
import type {
  CampaignAuthorization,
  CampaignAuthorizationRecord,
  CampaignBeyondMachine,
  CampaignBeyondWhy,
  CampaignChange,
  CampaignLadderStep,
  CampaignMemberAction,
  CampaignChangeDetail,
  CampaignCloseScope,
  CampaignCloseReason,
  CampaignDecision,
  CampaignDetection,
  CampaignEvents,
  CampaignEventsSource,
  CampaignJoin,
  CampaignLink,
  CampaignMember,
  CampaignMemberKind,
  CampaignNamedHost,
  CampaignPairEvents,
  CampaignParty,
  CampaignRelatedSession,
  CampaignRole,
  CampaignSinceDecision,
  CampaignStage,
  CampaignState,
  CampaignStatus,
  CampaignTier,
  HostCampaignRole,
  InvestigationCampaign,
} from './api';
import { campaignState, stateWaits } from './campaignDecision';
import { STAGE_LABEL, stageLabel } from './campaignStage';
import { plural } from './plural';
import { verdictLabel } from './labels';
import { formatDuration, utcStamp, utcWindow } from './timeRange';

/** The five stages, lowest first. */
export const STAGE_ORDER: readonly CampaignStage[] = [
  'reconnaissance',
  'attempt',
  'access',
  'action',
  'movement',
];

// The name of a stage is in lib/campaignStage.ts, because the bell reads it.
export { STAGE_LABEL, stageLabel };

/** The links in the order the engine tries them, the seed first. */
export const LINK_ORDER: readonly CampaignLink[] = [
  'seed',
  'session',
  'actor',
  'artifact',
  'documents',
  'target_source',
  'named_pair',
  'included',
];

export const LINK_LABEL: Record<CampaignLink, string> = {
  seed: 'First confirmed attack',
  session: 'Same connection',
  actor: 'Same attacking machine',
  artifact: 'Same rule, CVE or request',
  documents: 'Same records',
  target_source: 'The target then acted',
  named_pair: 'Named by the finding',
  included: 'Included by an analyst',
};

export const ROLE_LABEL: Record<CampaignRole, string> = {
  actor: 'Actor',
  target: 'Target',
};

/** The part a machine plays in a campaign, on its host page. */
export const HOST_ROLE_LABEL: Record<HostCampaignRole, string> = {
  actor: 'Actor',
  target: 'Target',
  both: 'Actor and target',
};

/** How soc-ai knows the machine behind an address. */
export const JOIN_LABEL: Record<CampaignJoin, string> = {
  agent: 'agent report',
  dhcp: 'DHCP lease',
  network: 'network record',
};

export const TIER_LABEL: Record<CampaignTier, string> = {
  alert: 'Alert',
  analytic: 'Analytic',
  scheduled_hunt: 'Scheduled hunt',
  lead_hunt: 'Lead hunt',
  hunt: 'Hunt',
};

export const STATUS_LABEL: Record<CampaignStatus, string> = {
  open: 'Open',
  ended: 'Ended',
  withdrawn: 'Withdrawn',
  merged: 'Merged',
};

/** The type of an investigation of the campaign. */
export const MEMBER_TYPE_LABEL: Record<CampaignMemberKind, string> = {
  alert: 'Alert',
  finding: 'Finding',
  lead: 'Lead',
};

/** The word for a value off its map: the stored word itself. A new value
 *  from a newer server reads as its own word and does not take the page down. */
function label<K extends string>(map: Record<K, string>, value: K): string {
  return map[value] ?? String(value);
}

export const linkLabel = (l: CampaignLink) => label(LINK_LABEL, l);
export const roleLabel = (r: CampaignRole) => label(ROLE_LABEL, r);
export const hostRoleLabel = (r: HostCampaignRole) => label(HOST_ROLE_LABEL, r);
export const joinLabel = (j: CampaignJoin) => label(JOIN_LABEL, j);
export const tierLabel = (t: CampaignTier) => label(TIER_LABEL, t);
export const statusLabel = (s: CampaignStatus) => label(STATUS_LABEL, s);
export const memberTypeLabel = (k: CampaignMemberKind) => label(MEMBER_TYPE_LABEL, k);

/** The name of a machine: its name, then its address, then its key. */
export function partyName(p: {
  machineKey: string;
  name: string | null;
  address?: string | null;
  addresses?: string[];
}): string {
  return p.name?.trim() || p.address || p.addresses?.[0] || p.machineKey;
}

/** The other investigation of a link sentence: the words, and the run id
 *  that the console puts behind a link with the id in its hover. */
export interface LinkOther {
  runId: string | null;
  words: string;
}

/** The pieces of the link sentence (W5): the words before and after the
 *  other investigation, the other investigation, and the hover of the
 *  sentence. The table puts the id of the other investigation behind a link
 *  and the id of a connection in the hover. The link column read
 *  "investigation 01M7BH..." and "connection 1:NI0d..." (dogfood
 *  2026-11-19, D13). */
export interface LinkPieces {
  before: string;
  other: LinkOther | null;
  after: string;
  title?: string;
}

const ARTIFACT_WORDS: Record<string, string> = { rule: 'the rule', cve: 'the vulnerability', http: 'the web request' };

/** A shared artifact in words: "rule: X" reads "the rule X". */
export function artifactWords(artifact: string | null | undefined): string {
  const value = artifact?.trim();
  if (!value) return UNKNOWN;
  const m = /^(rule|cve|http):\s*(.+)$/i.exec(value);
  if (m) return `${ARTIFACT_WORDS[m[1].toLowerCase()]} ${m[2].trim()}`;
  return value;
}

/** Why the investigation is part of the campaign, in pieces (W5). `names`
 *  maps a machine key to the name of its machine, for evidence that names
 *  no machine. `labels` maps a run id to the label of that investigation:
 *  the sentence then names the other investigation by its label, else
 *  "another investigation of the campaign". An id tells the analyst
 *  nothing. */
export function linkPieces(
  member: Pick<CampaignMember, 'link' | 'evidence'>,
  names: Readonly<Record<string, string>> = {},
  labels: Readonly<Record<string, string>> = {},
): LinkPieces {
  const e = member.evidence;
  const label = e.memberRunId ? labels[e.memberRunId]?.trim() : '';
  const runId = e.memberRunId || null;
  const other = (start: boolean): LinkOther => ({
    runId,
    words: label
      ? `${start ? 'The' : 'the'} investigation "${label}"`
      : `${start ? 'Another' : 'another'} investigation of the campaign`,
  });
  const machine =
    e.machineName?.trim() || (e.machineKey ? (names[e.machineKey] ?? e.machineKey) : UNKNOWN);
  const one = (text: string): LinkPieces => ({ before: text, other: null, after: '' });
  switch (member.link) {
    case 'seed':
      return one('This investigation is the first confirmed attack. It started the campaign.');
    case 'session':
      return {
        before: 'This investigation shares a connection with ',
        other: other(false),
        after: '.',
        title: e.communityId ? `Connection ${e.communityId}` : undefined,
      };
    case 'actor':
      return {
        before: `The attacking machine ${machine} is the source of this investigation and of `,
        other: other(false),
        after: '.',
      };
    case 'artifact':
      return { before: `This investigation shares ${artifactWords(e.artifact)} with `, other: other(false), after: '.' };
    case 'documents':
      return one('Each record that this investigation cites is between machines of the campaign.');
    case 'target_source':
      return one(`${machine} is a target of the campaign. Then ${machine} acted as the source of this investigation.`);
    case 'named_pair':
      return {
        before: `The finding names ${machine} and the target, and it cites no single record. `,
        other: other(true),
        after: ` proves an attack of ${machine} on that target.`,
      };
    case 'included':
      return { before: 'An analyst included this investigation in the campaign of ', other: other(false), after: '.' };
    default:
      return one('');
  }
}

/** Why the investigation is part of the campaign, in one or two sentences:
 *  the pieces of `linkPieces` as one text. */
export function linkSentence(
  member: Pick<CampaignMember, 'link' | 'evidence'>,
  names: Readonly<Record<string, string>> = {},
  labels: Readonly<Record<string, string>> = {},
): string {
  const p = linkPieces(member, names, labels);
  return `${p.before}${p.other?.words ?? ''}${p.after}`;
}

/** What soc-ai can read on the machine. */
export function coverageSentence(party: Pick<CampaignParty, 'hasAgent'>): string {
  return party.hasAgent
    ? 'This machine has an agent.'
    : 'This machine has no agent. soc-ai cannot read processes or files on it.';
}

/** The cell of the Coverage column: "Agent" or "No agent". The sentence of
 *  coverageSentence is the hover of the cell, and the table states the
 *  consequence of no agent once under it (review 2026-12-05, objects-8). */
export function coverageWord(party: Pick<CampaignParty, 'hasAgent'>): string {
  return party.hasAgent ? 'Agent' : 'No agent';
}

/** The one line under the machines table when a machine has no agent. */
export const NO_AGENT_NOTE = 'soc-ai cannot read processes or files on a machine with no agent.';

/** The tier that saw a stage first, and the time from the event to the
 *  verdict. A row with no span states the tier alone. */
export function detectionSentence(row: Pick<CampaignDetection, 'tier' | 'seconds'>): string {
  const first = `${tierLabel(row.tier)} saw it first.`;
  const span = formatDuration(row.seconds);
  return span ? `${first} The verdict came ${span} after the event.` : first;
}

/** One authorization line under the bottom line of a campaign. `total` is
 *  the count of the investigations of the campaign.
 *
 *  `own` is the authorization on the campaign, which the decision bar
 *  states. With one in force, a stored record with a rule list is an earlier
 *  record, and the line says so. On production the two records had one name,
 *  and the page read "53 investigations inside" until 12-01 beside "covers 24
 *  of the 54 investigations" until 11-20 as two statements of one
 *  authorization (2026-11-19). */
export function authorizationSentence(
  a: CampaignAuthorization,
  total: number,
  own?: Pick<CampaignAuthorizationRecord, 'label' | 'state'> | null,
): string {
  // A revoke ends each mark, so a revoked record keeps none.
  if (a.state === 'revoked') return `The authorization ${a.label} is revoked.`;
  if (a.state !== 'active') {
    // A record whose term ended keeps the mark on its investigations until a
    // revoke. Beside the authorization on the campaign, it is the earlier
    // record: the page stated "is expired" next to "It expires" of the
    // record in force, as two statements of one authorization (2026-11-22).
    const ended = a.expiresAt ? `expired ${utcStamp(a.expiresAt)}` : 'expired';
    const keeps =
      a.memberRuns === 1
        ? '1 investigation keeps its mark.'
        : `${plural(a.memberRuns, 'investigation')} keep its mark.`;
    if (own?.state === 'active') {
      return own.label === a.label
        ? `An earlier authorization has the same name, ${a.label}. It ${ended}. ${keeps}`
        : `The earlier authorization ${a.label} ${ended}. ${keeps}`;
    }
    return `The authorization ${a.label} ${ended}. ${keeps}`;
  }
  const covers = `covers ${a.memberRuns.toLocaleString()} of the ${plural(total, 'investigation')}`;
  const expires = `It expires ${utcStamp(a.expiresAt)}.`;
  if (own?.state === 'active') {
    return own.label === a.label
      ? `An earlier authorization has the same name, ${a.label}. It lists rules and ${covers}. ${expires}`
      : `The earlier authorization ${a.label} lists rules and ${covers}. ${expires}`;
  }
  return `The authorization ${a.label} ${covers}. ${expires}`;
}

/** The words of one session line after the two machine names, which the page
 *  renders as links: " port 22: 14 events, 2026-10-23 03:10 to 03:40 UTC." */
export function sessionTail(s: Pick<CampaignRelatedSession, 'port' | 'documents' | 'firstAt' | 'lastAt'>): string {
  const port = s.port != null ? ` port ${s.port}` : '';
  return `${port}: ${plural(s.documents, 'event')}, ${utcWindow(s.firstAt, s.lastAt)}.`;
}

/** One named host under "Related, not proven". */
export function namedSentence(n: CampaignNamedHost): string {
  return (
    `${n.value}: named in ${plural(n.documents, 'event')} of the campaign. ` +
    'No stored event shows a target in a connection to it.'
  );
}

/** The alerts from a target that soc-ai judged false positive. Empty for none. */
export function falsePositiveSentence(count: number): string {
  if (count <= 0) return '';
  return count === 1
    ? 'soc-ai judged 1 alert from a target as false positive. It is no part of the campaign.'
    : `soc-ai judged ${plural(count, 'alert')} from a target as false positive. They are no part of the campaign.`;
}

export const alertsWords = (n: number) => plural(n, 'alert');
export const findingsWords = (n: number) => plural(n, 'finding');

/** The alerts of an arrow and the count of its rules: "47 alerts of 3 rules". */
export function alertsOfRules(alerts: number, rules: number): string {
  return `${alertsWords(alerts)} of ${plural(rules, 'rule')}`;
}

/** The alerts between two machines that no confirmed rule holds. Empty for none. */
export function otherAlertsSentence(n: number): string {
  return n > 0 ? `soc-ai did not confirm ${plural(n, 'other alert')} between these machines.` : '';
}

/** Every grid record between the two machines of an arrow. */
export function recordsSentence(n: number): string {
  return `${plural(n, 'grid record')} between the two machines.`;
}

/** ", counted at 2026-11-18 12:40 UTC" for a stored count that can
 *  be behind its campaign, else empty (SD5). Each surface that shows the
 *  stored count states it the same way. */
export function gridReadWords(c: { alertsBehind?: boolean; alertsReadAt?: string | null }): string {
  return c.alertsBehind && c.alertsReadAt ? `, counted at ${utcStamp(c.alertsReadAt)}` : '';
}

/** The two counts of the alert events between the machines of a campaign
 *  (G5). The confirmed rules are the rules of its true positive
 *  investigations, and the header counts their alerts. The other rules are
 *  each rule that soc-ai judged otherwise or did not judge. The fold
 *  "Alerts" lists both, so it names both counts. */
export function alertCounts(events: Pick<CampaignEvents, 'alerts' | 'rules' | 'pairs'> | null | undefined): {
  confirmedAlerts: number;
  confirmedRules: number;
  otherAlerts: number;
  otherRules: number;
} {
  const pairs = events?.pairs ?? [];
  const other = new Set(
    pairs.flatMap((p) => (p.rules ?? []).filter((r) => r.verdict !== 'true_positive').map((r) => r.name)),
  );
  return {
    confirmedAlerts: events?.alerts ?? 0,
    confirmedRules: events?.rules ?? 0,
    otherAlerts: pairs.reduce((n, p) => n + (p.otherAlerts ?? 0), 0),
    otherRules: other.size,
  };
}

/** The words of the fold "Alerts": "3 confirmed rules, 2 other rules". */
export function alertsFoldDetail(events: Pick<CampaignEvents, 'alerts' | 'rules' | 'pairs'> | null | undefined): string {
  const c = alertCounts(events);
  const confirmed = plural(c.confirmedRules, 'confirmed rule');
  return c.otherRules > 0 ? `${confirmed}, ${plural(c.otherRules, 'other rule')}` : confirmed;
}

/** A part of the value of a fact: words, or a datum that the page sets in
 *  mono (a count or a time). */
export interface FactPart {
  text: string;
  data?: boolean;
}

/** One labeled fact of the part Activity of the campaign header. */
export interface FactRow {
  key: 'confirmed' | 'other' | 'records' | 'stored' | 'late';
  label: string;
  parts: FactPart[];
}

const datum = (text: string): FactPart => ({ text, data: true });

/** "903 alerts": the count is a datum, the noun is a word. */
function countParts(n: number, one: string, many = `${one}s`): FactPart[] {
  return [datum(n.toLocaleString()), { text: ` ${n === 1 ? one : many}` }];
}

/** The labeled facts of the events of a campaign, one line each. Empty when
 *  the campaign holds no events. The facts were one dim paragraph of six
 *  sentences of counts, and the reader could not find one fact in it (review
 *  2026-12-06, round 3, O1). The facts count no hunt finding: the fold
 *  Findings states its own count with what it counts, and the header and the
 *  fold showed "2 hunt findings" and "Findings 5" in one screen (review
 *  2026-12-06, objects-6). The machines that are no party go under the bottom
 *  line, see `outsideFacts`.
 *
 *  With `partyKeys`, a grid read that puts alerts on a machine that is no
 *  party counts only the pairs whose two ends are parties, and the words say
 *  "between the parties". The list said "949 records between the machines"
 *  under a note that the same 949 alerts went to a machine that is no party
 *  (walk 2026-12-06, objects-w3 and shell-w11). The note under the bottom
 *  line states the rest. */
export function eventsFactRows(events: CampaignEvents | null | undefined, partyKeys?: Iterable<string>): FactRow[] {
  if (!events) return [];
  if (events.source === 'grid') {
    const parties = partyKeys ? new Set(partyKeys) : null;
    const pairs = events.pairs ?? [];
    const outside =
      parties && parties.size > 0 ? pairs.filter((p) => !parties.has(p.source) || !parties.has(p.target)) : [];
    if (outside.length > 0) return partyFactRows(events, pairs.filter((p) => !outside.includes(p)), outside);
    const c = alertCounts(events);
    const rows: FactRow[] = [];
    const read =
      events.behind && events.readAt
        ? [{ text: ', counted at ' }, datum(utcStamp(events.readAt))]
        : [];
    rows.push({
      key: 'confirmed',
      label: 'Confirmed alerts',
      parts: [...countParts(c.confirmedAlerts, 'alert'), { text: ' of ' }, ...countParts(c.confirmedRules, 'rule'), ...read],
    });
    if (c.otherAlerts > 0 && c.otherRules > 0) {
      rows.push({
        key: 'other',
        label: 'Not confirmed',
        parts: [...countParts(c.otherAlerts, 'alert'), { text: ' of ' }, ...countParts(c.otherRules, 'other rule')],
      });
    }
    if (typeof events.records === 'number') {
      rows.push({
        key: 'records',
        label: 'Grid records',
        parts: [...countParts(events.records, 'record'), { text: ' between the machines' }],
      });
    }
    return rows;
  }
  if (events.source === 'stored') {
    return [
      {
        key: 'stored',
        label: 'Alert events',
        parts: [...countParts(events.alerts ?? 0, 'alert event'), { text: ' that the investigations hold' }],
      },
    ];
  }
  return [];
}

/** The facts of a grid read with a pair to a machine that is no party: the
 *  counts of the pairs whose two ends are parties. The whole counts less the
 *  outside pairs, so a cap on the pairs of the read cannot lower them. */
function partyFactRows(
  events: CampaignEvents,
  inside: readonly CampaignPairEvents[],
  outside: readonly CampaignPairEvents[],
): FactRow[] {
  const between = { text: ' between the parties' };
  const read =
    events.behind && events.readAt ? [{ text: ', counted at ' }, datum(utcStamp(events.readAt))] : [];
  const alerts = Math.max(0, (events.alerts ?? 0) - outside.reduce((n, p) => n + p.alerts, 0));
  const rules = new Set(
    inside.flatMap((p) => (p.rules ?? []).filter((r) => r.verdict === 'true_positive').map((r) => r.name)),
  ).size;
  const rows: FactRow[] = [
    {
      key: 'confirmed',
      label: 'Confirmed alerts',
      parts:
        alerts > 0
          ? [...countParts(alerts, 'alert'), { text: ' of ' }, ...countParts(rules, 'rule'), between, ...read]
          : [{ text: 'No confirmed alert between the parties' }, ...read],
    },
  ];
  const other = inside.reduce((n, p) => n + (p.otherAlerts ?? 0), 0);
  const otherRules = new Set(
    inside.flatMap((p) => (p.rules ?? []).filter((r) => r.verdict !== 'true_positive').map((r) => r.name)),
  ).size;
  if (other > 0 && otherRules > 0) {
    rows.push({
      key: 'other',
      label: 'Not confirmed',
      parts: [...countParts(other, 'alert'), { text: ' of ' }, ...countParts(otherRules, 'other rule'), between],
    });
  }
  if (typeof events.records === 'number') {
    const records = Math.max(0, events.records - outside.reduce((n, p) => n + (p.records ?? 0), 0));
    rows.push({ key: 'records', label: 'Grid records', parts: [...countParts(records, 'record'), between] });
  }
  return rows;
}

/** The words of a fact row, for a test or a hover. */
export function factText(row: Pick<FactRow, 'parts'>): string {
  return row.parts.map((p) => p.text).join('');
}

/** The sentence on the machines of the alert pairs that are no party, for
 *  the line under the bottom line. The engine stores the bottom line at the
 *  build, and its last sentence counts the investigations beyond the
 *  target. The grid read of an earlier set of parties can still
 *  send alerts to a machine that is no party, so the page states that fact
 *  next to the bottom line (review 2026-12-06, round 3, O1). Empty when each
 *  end of each pair is a party, and for a campaign with no events. */
export function outsideFacts(
  events: Pick<CampaignEvents, 'source' | 'pairs' | 'readAt' | 'behind'> | null | undefined,
  partyKeys: Iterable<string>,
): string {
  if (!events || (events.source !== 'grid' && events.source !== 'stored')) return '';
  // The line "Confirmed alerts" states a grid read that is behind. The note
  // states the read only when that line does not.
  const readAt = events.source === 'grid' && !events.behind ? events.readAt : null;
  return outsideWords(outsideMachines(events.pairs ?? [], partyKeys), readAt);
}

/** The address of a machine key for a machine that is no party: the key
 *  `ip:10.0.0.5` reads "10.0.0.5". Any other key reads as it is. */
export function machineKeyWords(key: string): string {
  return key.startsWith('ip:') ? key.slice(3) : key;
}

/** The hover text of a machine in the Alerts table that is no party. */
export const NOT_A_PARTY_TITLE = 'This machine is not a party of this campaign. soc-ai counted alerts on it.';

/** A machine at one end of an alert pair that is no party of the campaign. */
export interface OutsideMachine {
  key: string;
  /** The alerts of the confirmed rules on the pairs that touch the machine:
   *  the count that the Campaigns list and Needs you state. */
  alerts: number;
  /** The alerts of every other rule on those pairs. The two counts sum to
   *  the rows of the Alerts table. The note summed every rule, 949 alerts,
   *  and the list said 903 for the same machine (skeptic round 4,
   *  objects-w3). */
  other: number;
  /** True when the machine is the target of a pair, and the source. */
  to: boolean;
  from: boolean;
}

/** The machines of the alert pairs that are no party of the campaign.
 *  An ended campaign keeps the grid read of an earlier set of parties: a
 *  rebuild dropped 10.99.0.50 from campaign 1, and the Alerts table still
 *  sent 903 alerts to it under a title that named one target (review
 *  2026-12-06, objects-f1). The page names such a machine. */
export function outsideMachines(
  pairs: readonly Pick<CampaignPairEvents, 'source' | 'target' | 'rules' | 'alerts' | 'otherAlerts'>[],
  partyKeys: Iterable<string>,
): OutsideMachine[] {
  const parties = new Set(partyKeys);
  const out = new Map<string, OutsideMachine>();
  for (const pair of pairs) {
    const all = (pair.rules ?? []).reduce((n, r) => n + r.alerts, 0);
    const confirmed = typeof pair.alerts === 'number' ? pair.alerts : all;
    const other = typeof pair.otherAlerts === 'number' ? pair.otherAlerts : Math.max(0, all - confirmed);
    for (const [key, to] of [
      [pair.target, true],
      [pair.source, false],
    ] as const) {
      if (parties.has(key)) continue;
      const m = out.get(key) ?? { key, alerts: 0, other: 0, to: false, from: false };
      if (to) m.to = true;
      else m.from = true;
      // A pair between two machines that are no parties counts once for each.
      m.alerts += confirmed;
      m.other += other;
      out.set(key, m);
    }
  }
  return [...out.values()].sort(
    (a, b) => b.alerts + b.other - (a.alerts + a.other) || a.key.localeCompare(b.key),
  );
}

/** The alert count of a campaign in one phrase, with the part between the
 *  parties: "903 alerts" when each alert is between the parties, "903
 *  alerts, all outside the parties" when none is, and "40 alerts between
 *  the parties, 863 outside" for a mix. A grid read of an earlier set of
 *  parties can put alerts on a machine that is no party (objects-w3). The
 *  list row read "0 alerts" and the host page "903 alerts" for one campaign
 *  (walk 3, objects-x4), so both surfaces state this phrase. An earlier
 *  server sends no party count, and the phrase states the whole count. */
export function campaignAlertsWords(alerts: number, partyAlerts?: number | null): string {
  const party = partyAlerts == null ? alerts : Math.min(Math.max(partyAlerts, 0), alerts);
  const outside = alerts - party;
  if (outside === 0) return plural(alerts, 'alert');
  if (party === 0) return `${plural(alerts, 'alert')}, all outside the parties`;
  return `${plural(party, 'alert')} between the parties, ${outside.toLocaleString()} outside`;
}

/** The hover text of the alert count of a campaign. */
export function rowAlertsTitle(readAt: string | null | undefined): string {
  const read = readAt ? ` soc-ai counted the alerts at ${utcStamp(readAt)}.` : '';
  return `The alert events of the confirmed rules of the campaign.${read}`;
}

/** Line 3 of a campaign row that waits on a decision: the words of the item
 *  on Needs you (walk 2026-12-06, objects-w15). The link opens the campaign
 *  page, which holds the three decisions. */
export const DECIDE_CAMPAIGN = 'Decide on the campaign';
export const DECIDE_CAMPAIGN_WRITES =
  'soc-ai stores the decision. Close can acknowledge the alerts and Case opens a case in Security Onion.';

/** The note on the alerts of machines that are no party: "903 alerts go to
 *  10.99.0.50. 10.99.0.50 is not a party of this campaign." Empty when each
 *  end of each pair is a party. `readAt` adds the time of the grid read. */
export function outsideWords(outside: readonly OutsideMachine[], readAt?: string | null): string {
  if (outside.length === 0) return '';
  const lines = outside.map((m) => {
    // The confirmed rules and the other rules, each with its count.
    const parts = [
      m.alerts > 0 ? `${alertsWords(m.alerts)} of the confirmed rules` : '',
      m.other > 0 ? `${alertsWords(m.other)} of other rules` : '',
    ].filter(Boolean);
    const subject = parts.length > 0 ? parts.join(' and ') : alertsWords(0);
    const one = parts.length < 2 && m.alerts + m.other === 1;
    const to = one ? 'goes to' : 'go to';
    const from = one ? 'comes from' : 'come from';
    const verb = m.to && m.from ? `${to} or ${from}` : m.to ? to : from;
    return `${subject} ${verb} ${machineKeyWords(m.key)}.`;
  });
  const names = outside.map((m) => machineKeyWords(m.key));
  const who =
    names.length === 1
      ? `${names[0]} is not a party of this campaign.`
      : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]} are not parties of this campaign.`;
  const read = readAt ? ` soc-ai counted the alerts at ${utcStamp(readAt)}.` : '';
  return `${lines.join(' ')} ${who}${read}`;
}

/** The caption of the attack graph on the alerts of a machine that is no
 *  party: "949 alerts go to 10.99.0.50, which is not a party of the
 *  campaign." The brief stated 903 and 46 alerts to 10.99.0.50 above a
 *  graph that showed none (walk 4, objects-y4). The graph draws no node
 *  for it: the party rule stays. Empty when each end is a party. */
export function graphOutsideCaption(outside: readonly OutsideMachine[]): string {
  return outside
    .filter((m) => m.alerts + m.other > 0)
    .map((m) => {
      const n = m.alerts + m.other;
      const one = n === 1;
      const to = one ? 'goes to' : 'go to';
      const from = one ? 'comes from' : 'come from';
      const verb = m.to && m.from ? `${to} or ${from}` : m.to ? to : from;
      return `${plural(n, 'alert')} ${verb} ${machineKeyWords(m.key)}, which is not a party of the campaign.`;
    })
    .join(' ');
}

/** The line above the timeline. Empty for a source with no timeline. */
export function timelineNote(source: CampaignEventsSource | null | undefined): string {
  const tail = 'Times are in UTC. Drag across the chart to zoom in.';
  if (source === 'grid') return `The marks count the alerts of the grid. ${tail}`;
  if (source === 'stored') {
    return `soc-ai could not read the grid. The marks count the alerts that its investigations hold. ${tail}`;
  }
  return '';
}

/** The end of the span of a campaign: the later of its last investigation
 *  event and the last alert event of a confirmed rule (G1). A later alert
 *  of a rule of the campaign gets no investigation of its own. An earlier
 *  server sends no `lastActivity`, and the span ends at the last event. */
export function lastActivityOf(c: { lastEvent: string; lastActivity?: string | null }): string {
  return c.lastActivity ?? c.lastEvent;
}

/** The end of the activity of a campaign, for the part Activity of the
 *  header (CB1). An ended campaign states when it ended and why: "Ended
 *  2026-09-11 04:46 UTC, after 8 days with no new event". An open campaign
 *  states when it ends: one horizon after the last activity. The open line
 *  said "Quiet since <time>" too, and the period and the line "Last event"
 *  state that time (review 2026-12-06, round 3, O1). A merged or a withdrawn
 *  campaign, and an earlier server that sends no `endsAt`, give null. */
export function activityEnd(c: {
  status: string;
  lastEvent: string;
  lastActivity?: string | null;
  endsAt?: string | null;
}): { label: string; at: string; tail: string } | null {
  if (!c.endsAt) return null;
  if (c.status === 'ended') {
    // Whole days only: 8.64 days rounded up to "9 days" read as a count from
    // a time that no line of the page showed (review 2026-12-06, objects-f10).
    const quiet = Math.floor((Date.parse(c.endsAt) - Date.parse(lastActivityOf(c))) / 86_400_000);
    return { label: 'Ended', at: c.endsAt, tail: quiet >= 1 ? `after ${plural(quiet, 'day')} with no new event` : '' };
  }
  if (c.status !== 'open') return null;
  return { label: 'Ends', at: c.endsAt, tail: 'if no new event comes' };
}

/** The activity line of a campaign on the Campaigns list, beside its
 *  decision chip (CB1): "Quiet since <time>. Ends after <time> with no new
 *  event." or "Ended <time>, after N days with no new event.". The header
 *  states the same end as a labeled fact, see `activityEnd`. */
export function activityWords(c: Parameters<typeof activityEnd>[0]): string {
  const end = activityEnd(c);
  if (!end) return '';
  if (end.label === 'Ended') return end.tail ? `Ended ${utcStamp(end.at)}, ${end.tail}.` : `Ended ${utcStamp(end.at)}.`;
  return `Quiet since ${utcStamp(lastActivityOf(c))}. Ends after ${utcStamp(end.at)} with no new event.`;
}

/** The last activity of a campaign when it is later than each time that
 *  the page draws: the last alert of the grid read and the
 *  last investigation event. The period ended at 13:19 while the Alerts
 *  table, the timeline and the Machines fold stopped near 00:40, and no
 *  line named the 13:19 point (review 2026-12-06, objects-f10). Null when
 *  the page shows the last activity. */
export function lateActivityAt(c: {
  lastEvent: string;
  lastActivity?: string | null;
  events?: Pick<CampaignEvents, 'lastAlertAt'> | null;
}): string | null {
  if (!c.lastActivity || !c.events) return null;
  const last = Date.parse(c.lastActivity);
  const shown = Math.max(Date.parse(c.lastEvent) || 0, Date.parse(c.events.lastAlertAt ?? '') || 0);
  if (!Number.isFinite(last) || last - shown < 60_000) return null;
  return c.lastActivity;
}

/** The fact row of a late last activity, see `lateActivityAt`. */
export function lateActivityRow(c: Parameters<typeof lateActivityAt>[0]): FactRow | null {
  const at = lateActivityAt(c);
  if (!at) return null;
  return {
    key: 'late',
    label: 'Last alert',
    parts: [datum(utcStamp(at)), { text: '. The alert count of this page does not include this alert.' }],
  };
}

/** The investigations that a campaign holds: each member whose verdict does
 *  not differ (G5). The fold "Investigations" counts them, and each line
 *  that states "of the N investigations" reads the same count. */
export function heldInvestigations(members: readonly { verdictDiffers: boolean }[]): number {
  return members.filter((m) => !m.verdictDiffers).length;
}

/** The span of a campaign in UTC, from the first event to the last activity. */
export function campaignSpan(c: { firstEvent: string; lastEvent: string; lastActivity?: string | null }): string {
  return utcWindow(c.firstEvent, lastActivityOf(c));
}

/** The highest stage that a finding inside a mark proves. */
export function provedWords(stage: CampaignStage): string {
  return `soc-ai proved: ${stageLabel(stage)}`;
}

export const RELATED_EMPTY = 'soc-ai found no related investigation, connection, or host.';
export const VERDICT_STANDS = 'This investigation is on a connection of the campaign. Its verdict stands.';
/** The one line over the fold "Verdicts that differ". The sentence stood on
 *  each row and hid the rule names (dogfood 1.6.3, CI-23). An included row has
 *  a note of its own. Null when each row is an included one. */
export function verdictsStandWords(onConnection: number, included: number): string | null {
  if (onConnection === 0) return null;
  if (included > 0) return 'Each investigation with no note is on a connection of the campaign. Each verdict stands.';
  if (onConnection === 1) return VERDICT_STANDS;
  return 'These investigations are on a connection of the campaign. Each verdict stands.';
}
/** The note of an investigation that an analyst included: "analyst-1 included
 *  this investigation on 2026-11-15 09:04 UTC. Its verdict stands." The stored
 *  include states the person and the time, so a merge of campaigns keeps them
 *  (dogfood 1.6.3, CI-08). */
export function includedVerdictWords(m: Pick<CampaignMember, 'includedBy' | 'includedAt'>): string {
  const when = m.includedAt ? ` on ${utcStamp(m.includedAt)}` : '';
  return `${m.includedBy?.trim() || 'An analyst'} included this investigation${when}. Its verdict stands.`;
}
/** A stage that no investigation proves. It claims no search: soc-ai holds no
 *  record of whether something looked for the stage. */
export const NOT_PROVEN = 'Not proven';
/** A stage with no proof of its own that a later stage needs. */
export const NO_OWN_PROOF = 'No investigation proves this stage itself.';
/** Why a stage holds an earlier time than its own first proof. */
export function heldByWords(later: CampaignStage): string {
  return `${stageLabel(later)} needs this stage and has proof at this time.`;
}
/** The first proof of the stage itself, when a later stage proves it earlier. */
export function ownProofWords(stamp: string): string {
  return `First proof of this stage itself: ${stamp}.`;
}
/** The hover of the mark of a stage on the timeline. A stage with no earlier
 *  hold sits at the first proof of the stage itself. A stage that a later
 *  stage holds sits at the earlier "by" time of the ladder, and the sentence
 *  states both times (dogfood 2026-11-17, N11). `firstAt` is null for a
 *  stage that no investigation proves itself. */
export function stageFlagWords(
  stage: CampaignStage,
  firstAt: string | null,
  heldBy: { at: string; stage: CampaignStage } | null,
): string {
  const own = firstAt ? utcStamp(firstAt, { seconds: true }) : null;
  if (!heldBy) return `${stageLabel(stage)}: ${own ?? UNKNOWN}.`;
  const proof = own ? ownProofWords(own) : NO_OWN_PROOF;
  return `${stageLabel(stage)} by ${utcStamp(heldBy.at, { seconds: true })}. ${heldByWords(heldBy.stage)} ${proof}`;
}
/** The hover of the second mark of an inferred stage: its own first proof. */
export function stageOwnProofWords(stage: CampaignStage, firstAt: string): string {
  return `${stageLabel(stage)}. ${ownProofWords(utcStamp(firstAt, { seconds: true }))}`;
}
/** The key of the stage marks of the timeline. */
export const FLAG_KEY = {
  proof: 'First proof of a stage',
  inferred: 'Inferred time of a stage',
  own: 'First proof of an inferred stage',
} as const;
/** The key of an alert mark of the timeline, and the rule of its color. Each
 *  alert mark of a machine wore Reconnaissance, even a mark before the first
 *  proof, and the graph drew the arrow of the same alerts grey (O9). */
export const TIMELINE_ALERT_KEY = 'Alerts of a machine';
export const TIMELINE_COLOR_RULE =
  'The color of an alert mark is the highest stage that the alert investigations of its machine prove. ' +
  'A finding inside the mark can raise the stage.';
/** The hover text of the key of an inferred stage. */
export const FLAG_INFERRED_TITLE =
  'A later stage needs this stage and has earlier proof. The mark states the time of that proof.';
export const BEYOND_MARK = 'Beyond the first target';
/** The link from a finding to the hunt that found it. */
export const VIEW_HUNT = 'View hunt';
/** The link from a reached stage to the investigation that proves it. */
export const VIEW_EVIDENCE = 'View the evidence';
/** The hover of a rule of the Alerts table of a campaign: the link opens the
 *  Alerts page on the rule over the period of the campaign (CB5). */
export const RULE_ALERTS_TITLE =
  'Open the Alerts page on this rule over the period of the campaign. The Alerts page reads every machine.';
/** The link from the Machines table of a campaign to the Investigations list
 *  with the filter of the campaign (CB5). */
export const OPEN_IN_INVESTIGATIONS = 'Open in Investigations';
export const OPEN_IN_INVESTIGATIONS_TITLE =
  'Open the Investigations list with the investigations that this campaign holds.';

/** The verdict cell of a rule that no investigation judged. */
export const NOT_JUDGED = 'Not judged';
/** The line over the Alerts table for the rules whose investigation is in no
 *  list of the page (dogfood 1.6.3, CI-22). The line gives no reason: the
 *  engine joins only the connections of a true positive, near in time, and
 *  the page does not know the connections of such an investigation. */
export function unlistedRulesWords(n: number): string {
  if (n === 0) return '';
  return `${plural(n, 'rule')} ${n === 1 ? 'has' : 'have'} a verdict from an investigation that is in no list on this page. Open the rule to see its alerts.`;
}
export const CAMPAIGNS_EMPTY =
  'No campaign. A campaign forms from a true positive alert or finding with a known source machine and target machine.';

export const NO_PROVEN_STAGE = 'No proven stage';

/** The words of the stage meter: "Stage reached: Access, 3 of 5". A stage off
 *  the sequence, from a newer server, reads as its own word with no place. */
export function stageMeterWords(stage: CampaignStage | null | undefined): string {
  const head = stageReachedWords(stage);
  const place = stage ? STAGE_ORDER.indexOf(stage) : -1;
  return place < 0 ? head : `${head}, ${place + 1} of ${STAGE_ORDER.length}`;
}

/** The word on the chip of a row that is part of a campaign. */
export const CAMPAIGN_CHIP_WORD = 'Campaign';

/** The hover text of a row whose verdict differs from its campaign. */
export const CHIP_DIFFERS = 'Listed in this campaign. The verdict differs.';

/** The word of a campaign state chip, and of the campaign chip of a row,
 *  for a campaign that waits on a decision. */
export const CHIP_WAITS = 'Waits';

/** The visible words of the campaign chip of a row: "Campaign 2 · Closed".
 *  The state is the decision in force, else the activity status (DC4). A
 *  campaign that waits on a decision reads "Campaign 2 · Waits", the rule of
 *  the Campaigns list: amber marks a wait, and a plain state such as "Ended"
 *  is no wait word (design system 2026-12-05, the amber rule). */
export function campaignChipLabel(
  c: Pick<InvestigationCampaign, 'id' | 'status' | 'decision' | 'state' | 'beyondAuthorization' | 'beyondWaits'>,
): { head: string; state: string; waits: boolean } {
  // The investigation of the row is beyond the authorization of its
  // campaign. The row read "Campaign 2 · Authorized" (final review F6). The
  // server states the wait on its own: after an Escalate the investigation is
  // still beyond the authorization, and it waits on nothing.
  const beyond = !!c.beyondAuthorization;
  const waits = beyond ? c.beyondWaits === true : stateWaits(c);
  return {
    head: `${CAMPAIGN_CHIP_WORD} ${c.id}`,
    state: `· ${beyond ? OUTSIDE_MARK : waits ? CHIP_WAITS : stateLabel(campaignState(c))}`,
    waits,
  };
}

/** The hover sentence of the chip of an investigation beyond the authorization. */
export const CHIP_BEYOND = 'The authorization does not cover this investigation.';
/** The second sentence, while the investigation waits. */
export const CHIP_BEYOND_WAITS = 'It waits on a decision.';

/** The accessible name and the hover text of the campaign chip of a row: the
 *  visible words, the title and the stage, and the differs sentence when the
 *  verdict differs. "Campaign 2 · Closed: actor-a against web-1. Stage
 *  reached: Access, 3 of 5." A campaign that waits states its activity
 *  status too: "Campaign 2 · Waits: actor-a against web-1. State: Ended.
 *  Stage reached: Access, 3 of 5." */
export function campaignChipWords(
  c: Pick<
    InvestigationCampaign,
    'id' | 'title' | 'stage' | 'differs' | 'status' | 'decision' | 'state' | 'beyondAuthorization' | 'beyondWaits'
  >,
): string {
  const label = campaignChipLabel(c);
  const state = c.beyondAuthorization
    ? ` ${CHIP_BEYOND}${label.waits ? ` ${CHIP_BEYOND_WAITS}` : ''}`
    : label.waits
      ? ` State: ${stateLabel(campaignState(c))}.`
      : '';
  const head = `${label.head} ${label.state}: ${c.title.trim()}.${state} ${stageMeterWords(c.stage)}.`;
  return c.differs ? `${head} ${CHIP_DIFFERS}` : head;
}

/** The stage in words with no place: "Stage reached: Access". */
export function stageReachedWords(stage: CampaignStage | null | undefined): string {
  return stage ? `Stage reached: ${stageLabel(stage)}` : NO_PROVEN_STAGE;
}

/** The link from a page that names a campaign to the campaign page. */
export const OPEN_CAMPAIGN = 'Open the campaign';

/** The sentence in the place of the campaign strip when the investigation left
 *  its campaign after a write, around the title. The second sentence is for a
 *  write that changed the verdict (dogfood 1.6.3, CI-09). */
export const STRIP_LEFT = { before: 'This investigation is not in the campaign ', after: ' now.' } as const;
export const STRIP_LEFT_VERDICT = ' The verdict changed.';

/** The two halves of the sentence of the campaign strip, around the title:
 *  "Part of the campaign {title}." or, for a verdict that differs, "Listed
 *  in the campaign {title}. The verdict differs." Such an investigation is on
 *  a connection of the campaign or an analyst included it, and the payload
 *  does not state which. */
export function campaignStripWords(differs: boolean): { before: string; after: string } {
  return differs
    ? { before: 'Listed in the campaign ', after: '. The verdict differs.' }
    : { before: 'Part of the campaign ', after: '.' };
}

/** "and 4 more" after the targets of a list row. Empty for none. */
export function moreWords(n: number): string {
  return n > 0 ? `and ${n} more` : '';
}

// ── Decisions ───────────────────────────────────────────────────────────────

/** The reasons of a close, in the order the dialog lists them. */
export const CLOSE_REASONS: readonly CampaignCloseReason[] = [
  'handled_outside',
  'accepted_risk',
  'test_over',
  'false_positive',
];

/** The words of each reason. A close as a false positive changes no verdict.
 *  The server then puts the close before the story of the bottom line. */
export const CLOSE_REASON_LABEL: Record<CampaignCloseReason, string> = {
  handled_outside: 'Handled outside soc-ai',
  accepted_risk: 'Accepted risk',
  test_over: 'Test that is over',
  false_positive: 'False positive',
};

export const closeReasonLabel = (r: CampaignCloseReason) => label(CLOSE_REASON_LABEL, r);

/** The button that opens the close dialog. */
export const CLOSE_ACTION = 'Close with a reason';
/** The button that clears a close. */
export const REOPEN_ACTION = 'Open again';
export const ACKNOWLEDGE_REST_ACTION = 'Acknowledge the remaining alerts';
/** The row "Waits on the analyst" of a closed campaign when the grid gave no
 *  count of the close scope. The row then claims no wait and no lack of one. */
export const ACKNOWLEDGE_UNREAD = 'soc-ai could not count the alerts that the close left to acknowledge.';
/** What a press of Open again writes, stated before the press. */
export const REOPEN_CONFIRM =
  'Open again clears the close. The campaign then waits on your decision. soc-ai writes an audit record.';
export const DECISION_FAILED = 'soc-ai did not store the decision. Try again.';

/** The state line of a campaign with no decision. */
export function waitsSentence(since: string | null | undefined): string {
  return since
    ? `This campaign waits on your decision since ${utcStamp(since)}.`
    : 'This campaign waits on your decision.';
}

/** The state line of a decision: "admin closed this campaign on 2026-11-14
 *  21:00 UTC. Reason: Test that is over." */
export function decisionSentence(d: Pick<CampaignDecision, 'type' | 'reason' | 'by' | 'at'>): string {
  const who = d.by?.trim() || 'An analyst';
  const when = utcStamp(d.at);
  switch (d.type) {
    case 'closed': {
      const reason = d.reason ? ` Reason: ${closeReasonLabel(d.reason)}.` : '';
      return `${who} closed this campaign on ${when}.${reason}`;
    }
    case 'authorized':
      return `${who} authorized this campaign on ${when}.`;
    case 'case':
      return `${who} opened a Security Onion case for this campaign on ${when}.`;
    default:
      return `${who} decided on this campaign on ${when}.`;
  }
}

// ── The case of a campaign ──────────────────────────────────────────────────

/** The button that opens the dialog of the case. */
export const CASE_ACTION = 'Open one case';
/** The link to the page of the case in Security Onion. */
export const CASE_LINK = 'Open the case';
/** The button that clears a request whose answer soc-ai could not read. */
export const CASE_RETRY_ACTION = 'Try again';
/** The state line of a request whose answer soc-ai could not read. */
export const CASE_PENDING = 'soc-ai could not read the answer of Security Onion.';
export const CASE_PENDING_DETAIL =
  'The case can exist in Security Onion. soc-ai sends no second request while the answer is unknown.';
/** The head of a failed case on the decision bar. It is true for each cause:
 *  a refusal of Security Onion, an audit stop with no call, and a press that
 *  an analyst cleared. The answer of the press follows it and names the cause.
 *  The head said "Security Onion refused the case." for each cause, and after
 *  an audit stop the next sentence said "Nothing changed in Security Onion."
 *  (review and walk 2026-12-13). */
export const CASE_FAILED = 'soc-ai holds no case for this campaign.';
/** The words of a failed case with no answer on record. The server states the
 *  same sentence (soc_ai/campaigns/case.py failure_of). */
export const CASE_FAILED_NO_REASON = 'Security Onion opened no case.';
/** The button that clears the decision of a campaign with a case. "Open
 *  again" beside "Open the case" read as "open the case again" (range walk
 *  2026-11-22, w14), so the button names the campaign. The page then says
 *  "Opened again" (E-15). */
export const CASE_REOPEN_ACTION = 'Open the campaign again';
/** What a press of Open the campaign again writes on a campaign with a case. */
export const CASE_REOPEN_CONFIRM =
  'The press clears the decision. The case stays in Security Onion, and a later Record the case records it again. The campaign then waits on your decision. soc-ai writes an audit record.';
export const CASE_RETRY_FAILED = 'soc-ai did not clear the request. Try again.';

/** The title of the case in Security Onion: "soc-ai campaign: {title}". */
export function caseTitleWords(title: string): string {
  return `soc-ai campaign: ${title.trim()}`;
}

/** What a press of Try again writes, stated before the press. */
export function caseRetryConfirm(title: string): string {
  return (
    'Look at the Cases page of Security Onion first. ' +
    `Press Try again only if no case has the title "${caseTitleWords(title)}". ` +
    'Try again clears the request and writes an audit record. You can then open the case again.'
  );
}

/** The state line of a campaign with a case: "A case is open in Security
 *  Onion since 2026-11-15 09:00 UTC, opened by analyst-2." */
export function caseOpenSentence(
  c: { openedAt?: string | null; by?: string | null } | null | undefined,
  decision?: Pick<CampaignDecision, 'by' | 'at'> | null,
  what = 'A case is open in Security Onion',
): string {
  const who = c?.by?.trim() || decision?.by?.trim() || 'an analyst';
  return `${what} since ${utcStamp(c?.openedAt || decision?.at || null)}, opened by ${who}.`;
}

/** The line of a request whose answer soc-ai could not read: when, and who asked. */
export function casePendingSince(c: { openedAt?: string | null; by?: string | null }): string {
  if (!c.openedAt) return '';
  const who = c.by?.trim();
  return who
    ? `${who} asked for the case on ${utcStamp(c.openedAt)}.`
    : `soc-ai asked for the case on ${utcStamp(c.openedAt)}.`;
}

/** The answer of a failed case as a sentence. The server sends the words
 *  that the analyst read on the press, with the next step at the end, so no
 *  label such as "Reason:" goes in front. A row of an older release holds a
 *  reason with no stop: "Security Onion answered 500" reads
 *  "Security Onion answered 500.". */
export function caseFailureWords(failure: string | null | undefined): string {
  const text = failure?.trim();
  if (!text) return '';
  return `${text}${/[.!?]$/.test(text) ? '' : '.'}`;
}

/** "21 alerts attached". */
export function caseAttachedWords(n: number): string {
  return `${plural(n, 'alert')} attached`;
}

/** The sentence under the case on the verdicts that a person set after the
 *  case opened. The case said "2 alerts attached" and the graph "1 alert"
 *  after an override, and no line connected the two (CI-20). The newest
 *  verdict of each investigation counts, and a true positive changes no
 *  count. A verdict counts only when it names this case: the case then holds
 *  the alert of the investigation. A related investigation was never on the
 *  case, so its verdict explains no difference. A verdict of an older server
 *  names no case. Empty for none. */
export function caseLaterVerdictsWords(
  actions: readonly CampaignMemberAction[] | null | undefined,
  theCase: { id?: string | null; openedAt: string },
): string {
  if (!theCase.id) return '';
  const newest = new Map<string, CampaignMemberAction>();
  for (const a of actions ?? []) {
    if (a.action !== 'verdict' || !a.verdict) continue;
    const held = newest.get(a.runId);
    if (!held || Date.parse(a.at) > Date.parse(held.at)) newest.set(a.runId, a);
  }
  const later = [...newest.values()].filter(
    (a) =>
      a.caseId === theCase.id && a.verdict !== 'true_positive' && Date.parse(a.at) > Date.parse(theCase.openedAt),
  );
  if (later.length === 0) return '';
  const counts = new Map<string, number>();
  for (const a of later) {
    const word = verdictLabel(a.verdict).toLowerCase();
    counts.set(word, (counts.get(word) ?? 0) + 1);
  }
  const parts = [...counts]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([word, n]) => `${plural(n, 'investigation')} to ${word}`);
  const names = new Set(later.map((a) => a.by?.trim() ?? ''));
  const who = names.size === 1 ? [...names][0] : '';
  const by = who || (later.length === 1 ? 'An analyst' : 'Analysts');
  const list = parts.length > 1 ? `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}` : parts[0];
  return `${by} set ${list} after the case opened. The case keeps its alerts.`;
}

/** "2 comments by soc-ai". */
export function caseCommentsWords(n: number): string {
  return `${plural(n, 'comment')} by soc-ai`;
}

// The dialog "Open one case". It shows the case that soc-ai sends, and what the
// press writes, before the press.
export const CASE_TITLE = 'Open one case';
export const CASE_INTRO = 'The press writes one case to Security Onion. The box shows the case that soc-ai sends.';
/** The intro of the dialog when the campaign holds a case already. The press
 *  writes no case then, so the intro does not say that it writes one
 *  (review 2026-12-05, objects-16). */
export const CASE_INTRO_EXISTING = 'The box shows the case that Security Onion holds for this campaign.';
/** The heading of the box: a case that does not exist yet, and one that
 *  Security Onion holds (CI-48). */
export const CASE_NEW_HEADING = 'The case for Security Onion';
export const CASE_HELD_HEADING = 'The case in Security Onion';
export const CASE_READING = 'soc-ai counts the alerts for the case.';
export const CASE_UNREAD = 'soc-ai cannot count the alerts for the case.';
/** The alerts that the case takes: the rule of the server
 *  (routes_campaign_case.attach_plan). The cap has its own line
 *  (caseCappedSentence). */
const CASE_TAKES = 'the alerts of the true positive investigations that are not acknowledged and not on a case';
/** The rule alone, for a count that soc-ai cannot read. */
export const CASE_ALERTS_RULE = `The case takes ${CASE_TAKES}.`;
/** The cap of the server, for a count that soc-ai cannot read. The press is
 *  possible in that state, and it attaches at most this number when the grid
 *  answers it (review 2026-11-22, C9). A known count needs no such line: it
 *  is exact, and a count at the cap has caseCappedSentence. The number is
 *  ATTACH_CAP of soc_ai/campaigns/case.py, which tests/test_campaign_case.py
 *  holds at 25. The scope route sends no cap. */
export const CASE_ALERTS_CAP = 25;
export const CASE_ALERTS_CAP_RULE = `The case takes at most ${CASE_ALERTS_CAP} alerts, the newest first.`;
export const CASE_SKIPPED_HEADING = 'Skipped';
export const CASE_NOTE_TAIL = 'A note is optional. It goes into the description of the case.';
// The press records the case that Security Onion holds as the decision of
// soc-ai. "Record the case" under the line "Security Onion holds the case"
// read as if the case were not recorded (walk 3, objects-x6).
export const CASE_SUBMIT_EXISTING = 'Record the case as the decision';
/** The line of a case that Security Onion holds while soc-ai holds no
 *  decision. The case id follows the first sentence. */
export const KNOWN_CASE_LEAD = 'Security Onion holds the case';
export const KNOWN_CASE_NO_DECISION = 'soc-ai holds no decision for this campaign.';

/** The sentence of the engine for a campaign with no investigation beyond
 *  the target (soc_ai/campaigns/words.py). It states no absence, because no
 *  search looked for more (WK-32, decision D-14). */
export const NO_PROOF_BEYOND_TARGET = 'soc-ai has no proof of activity beyond the target.';
/** The sentence of a server of an earlier release. */
const OLD_NO_ACTIVITY_BEYOND_TARGET = 'No activity beyond the target.';

/** The bottom line of the engine as the header shows it. The last sentence
 *  counts the investigations beyond the target. When the grid read puts
 *  alerts on a machine that is no party, the next line states that machine,
 *  and the two sentences read as a contradiction in one frame (walk 3,
 *  objects-x6). The header then drops that last sentence, in the words of
 *  this release or of an earlier one. The match is exact, so a later change
 *  of the engine words leaves the bottom line whole. */
export function shownBottomLine(bottomLine: string, outside: string): string {
  const text = bottomLine.trim();
  const last = [NO_PROOF_BEYOND_TARGET, OLD_NO_ACTIVITY_BEYOND_TARGET].find((s) => text.endsWith(s));
  if (!outside || !last) return bottomLine;
  return text.slice(0, text.length - last.length).trim();
}
export const CASE_OPEN_FAILED = 'soc-ai did not open the case. Try again.';

/** The count of the alerts that go on the case, and the rule behind the
 *  count, in one sentence. A count soc-ai cannot read is no zero.
 *
 *  The preview read "No alert goes on the case." beside "soc-ai takes the
 *  alerts of the true positive alert investigations, the newest first, and
 *  at most 25." (range walk 2026-11-22, w14). The count was right: the
 *  campaign held 2 alert investigations, with 1 alert acknowledged and 1 on a
 *  case. A count of 0 now states which of the two reasons holds. `skipped` is
 *  the skipped part of the scope. */
export function caseAlertsSentence(
  n: number | null,
  skipped?: { acknowledged: number; escalated: number } | null,
): string {
  if (n === null) return CASE_UNREAD;
  if (n === 0) {
    const decided = (skipped?.acknowledged ?? 0) + (skipped?.escalated ?? 0);
    if (decided === 0) {
      return 'No alert goes on the case: the grid holds no alert of a true positive investigation of this campaign.';
    }
    return decided === 1
      ? 'No alert goes on the case: the 1 alert of the true positive investigations is acknowledged or on a case.'
      : `No alert goes on the case: the ${decided.toLocaleString()} alerts of the true positive investigations are acknowledged or on a case.`;
  }
  const head = n === 1 ? '1 alert goes on the case' : `${n.toLocaleString()} alerts go on the case`;
  return `${head}: ${CASE_TAKES}.`;
}

/** The line of the close dialog when the grid read puts alerts on a machine
 *  that is no party: the note on the machines, then what the close takes
 *  (review 2026-12-06, objects-r1). */
export function scopeOutsideSentence(outside: readonly OutsideMachine[]): string {
  if (outside.length === 0) return '';
  return `${outsideWords(outside)} The close takes no alert of a machine that is no party.`;
}

/** The line under a count that reached the cap of the server. */
export function caseCappedSentence(n: number): string {
  return `The campaign holds more alerts. The case takes the ${n.toLocaleString()} newest.`;
}

/** The alerts that the case skips, one sentence for each reason with a count. */
export function caseSkippedLines(s: { acknowledged: number; escalated: number; noAlert: number }): string[] {
  const out: string[] = [];
  if (s.acknowledged > 0) {
    out.push(s.acknowledged === 1 ? '1 alert is acknowledged.' : `${plural(s.acknowledged, 'alert')} are acknowledged.`);
  }
  if (s.escalated > 0) {
    out.push(s.escalated === 1 ? '1 alert is on a case.' : `${plural(s.escalated, 'alert')} are on a case.`);
  }
  if (s.noAlert > 0) {
    out.push(
      s.noAlert === 1
        ? '1 record is not a Security Onion alert.'
        : `${plural(s.noAlert, 'record')} are not Security Onion alerts.`,
    );
  }
  return out;
}

/** The case that the campaign holds already. */
export function caseExistingSentence(id: string): string {
  return `Security Onion holds the case ${id} of this campaign.`;
}

/** The case that Security Onion holds for a campaign, from its newest
 *  `case` change: the id and the address. A reopen clears `campaign.case`,
 *  and the bar read "Open one case" while the dialog said "The press opens
 *  no second case" (review 2026-12-06, objects-f4). The dialog reads the
 *  case again and stays the authority. */
export function knownCase(changes: readonly CampaignChange[] | null | undefined): { id: string; url: string | null } | null {
  let newest: CampaignChange | null = null;
  for (const ch of changes ?? []) {
    if (ch.type !== 'case' || !ch.detail?.caseId) continue;
    if (!newest || Date.parse(ch.at) > Date.parse(newest.at)) newest = ch;
  }
  return newest ? { id: newest.detail.caseId as string, url: newest.detail.url ?? null } : null;
}

/** What the press of "Open one case" writes. `alerts` is the count of the
 *  scope, or null when soc-ai cannot read it. A campaign with a case gets no
 *  second one. The intro of the dialog names Security Onion. */
export function caseWritesLines(alerts: number | null, existing: boolean): string[] {
  if (existing) {
    return [
      'The press opens no second case in Security Onion.',
      'soc-ai records the decision Case on the campaign and one audit record.',
    ];
  }
  const what =
    alerts === 0
      ? 'soc-ai writes one case with no alert and one audit record.'
      : `soc-ai writes one case, ${
          alerts === null ? 'the alerts that soc-ai can read' : alertsWords(alerts)
        } acknowledged and escalated, and one audit record.`;
  return [
    what,
    'A higher stage or a new machine adds one comment to the case.',
    'A case changes no verdict.',
  ];
}

// ── The authorization on a campaign ─────────────────────────────────────────

/** The button that opens the dialog of an authorization. Admin only. */
export const AUTHORIZE_ACTION = 'Record authorized activity';
/** The button that revokes the authorization. */
export const REVOKE_ACTION = 'Revoke';
/** What a revoke writes, stated before the press. */
export const REVOKE_CONFIRM =
  'Revoke clears the mark of each investigation inside. The campaign then waits on your decision as one item. soc-ai writes an audit record.';
export const REASON_REQUIRED = 'A reason is required.';
/** The mark beside the label of a reason that a write needs. The dialog of
 *  the verdict override shows the same mark (CI-26). */
export const REASON_MARK = 'required · recorded';

/** True when the expiry is in the past at `now`, or the server states it. */
export function authorizationExpired(
  a: Pick<CampaignAuthorizationRecord, 'state' | 'expiresAt'>,
  now: number = Date.now(),
): boolean {
  if (a.state === 'expired') return true;
  const t = Date.parse(a.expiresAt);
  return !Number.isNaN(t) && t <= now;
}

/** The state line of an authorized campaign: "admin authorized this campaign
 *  on 2026-11-14 21:00 UTC: Red team test. It expires 2026-11-21 21:00 UTC." */
export function authorizedSentence(
  a: Pick<CampaignAuthorizationRecord, 'label' | 'by' | 'at' | 'expiresAt' | 'state'>,
  decision?: Pick<CampaignDecision, 'by' | 'at'> | null,
  now: number = Date.now(),
): string {
  const who = a.by?.trim() || decision?.by?.trim() || 'An analyst';
  const when = utcStamp(a.at || decision?.at || null);
  const label = a.label.trim();
  const head = label
    ? `${who} authorized this campaign on ${when}: ${label}.`
    : `${who} authorized this campaign on ${when}.`;
  if (a.state === 'revoked') return `${head} The authorization is revoked.`;
  return authorizationExpired(a, now)
    ? `${head} It expired ${utcStamp(a.expiresAt)}.`
    : `${head} It expires ${utcStamp(a.expiresAt)}.`;
}

/** The line at the top of the block "Activity beyond the authorization"
 *  (CB4): the count, and the count that waits on the analyst. A server that
 *  sends no `waits` gives the count alone. */
export function beyondBlockSentence(rows: readonly { waits?: boolean }[]): string {
  const n = rows.length;
  const head =
    n === 1
      ? '1 investigation is beyond the authorization.'
      : `${plural(n, 'investigation')} are beyond the authorization.`;
  if (rows.every((r) => r.waits === undefined)) return head;
  const w = rows.filter((r) => r.waits === true).length;
  if (n === 1) return `${head} ${w ? 'It waits on you.' : 'It waits on nothing.'}`;
  if (w === 0) return `${head} None of them waits on you.`;
  return `${head} ${w.toLocaleString()} of them ${w === 1 ? 'waits' : 'wait'} on you.`;
}

/** The start of the line of the action that waits on a row beyond the
 *  authorization. The Needs you row states the same action. */
export const BEYOND_ACTION_LEAD = 'Waits on you: ';
/** A row beyond the authorization that waits on nothing: the analyst decided on it. */
export const BEYOND_NOTHING_WAITS = 'Nothing waits on you for this investigation.';

/** "47 investigations inside". */
export function insideWords(n: number): string {
  return `${plural(n, 'investigation')} inside`;
}

// "Activity beyond the authorization": the one alarm of an authorized campaign.
export const BEYOND_TITLE = 'Activity beyond the authorization';
export const BEYOND_TAIL = 'Each one keeps normal handling. Its actions wait on you, and it raises its bell row.';
export const BEYOND_SHOW = 'Show the investigations';

/** "Activity beyond the authorization: 2 investigations." */
export function beyondSentence(n: number): string {
  return `${BEYOND_TITLE}: ${plural(n, 'investigation')}.`;
}

export const BEYOND_WHY_LABEL: Record<CampaignBeyondWhy, string> = {
  source: 'The source is not a listed machine.',
  target: 'The target is not a listed machine.',
  expired: 'The event is after the expiry of the authorization.',
  machine: 'The investigation names a machine that the authorization does not list.',
};

export const beyondWhyWords = (w: CampaignBeyondWhy) => label(BEYOND_WHY_LABEL, w);

// The reason line of one investigation beyond the authorization names the
// machine: the address or the name that soc-ai read, and the machine of the
// Hosts data that carries it today.
export const BEYOND_MACHINE_OPEN = 'Open the machine';
const NOT_LISTED = 'The authorization does not list this machine.';
const BEYOND_READ: Record<'finding' | 'report', string> = {
  finding: 'The finding names',
  report: 'The report names',
};

/** "The report names mainsrv. mainsrv is 10.20.30.5. The authorization does not
 *  list this machine." With no machine behind the reason, the label of the
 *  reason. */
export function beyondReasonWords(why: CampaignBeyondWhy, machine?: CampaignBeyondMachine | null): string {
  const found = machine?.found?.trim();
  if (!machine || !found) return beyondWhyWords(why);
  const name = machine.name?.trim() || null;
  const isAddress = machine.address === found;
  if (machine.place === 'source' || machine.place === 'target') {
    const end = machine.place;
    if (why === 'machine') {
      return name
        ? `The ${end} address ${found} now belongs to ${name}. ${NOT_LISTED}`
        : `No machine of the Hosts data has the ${end} address ${found} now. The authorization lists the machine that had this address.`;
    }
    const role = end === 'source' ? 'an actor' : 'a target';
    const who = name ? `${name} at ${found}` : found;
    return `The ${end} is ${who}. The authorization does not list this machine as ${role}.`;
  }
  const head = `${BEYOND_READ[machine.place]} ${found}.`;
  if (machine.carriers > 1) {
    return `${head} ${machine.carriers.toLocaleString()} machines have this name. The authorization lists none of them.`;
  }
  if (isAddress) {
    if (machine.carriers === 0) {
      return `${head} No machine of the Hosts data has this address. The authorization does not list this address.`;
    }
    return name ? `${head} ${found} is ${name}. ${NOT_LISTED}` : `${head} ${NOT_LISTED}`;
  }
  if (machine.carriers === 0) {
    return `${head} soc-ai knows no machine for this name. The authorization does not list this name.`;
  }
  if (!machine.address) return `${head} Another machine has this name. ${NOT_LISTED}`;
  return name && name.toLowerCase() !== found.toLowerCase()
    ? `${head} ${found} is a name of ${name} at ${machine.address}. ${NOT_LISTED}`
    : `${head} ${found} is ${machine.address}. ${NOT_LISTED}`;
}

/** The words of the graphics for an authorization. */
export const LISTED_MARK = 'Listed in the authorization';
export const OUTSIDE_MARK = 'Beyond the authorization';
/** The key of the count mark on an arrow of the attack graph. */
export const OUTSIDE_COUNT_MARK = 'Investigations beyond the authorization';

/** The line of an arrow tooltip for the investigations outside. */
export function outsideLinkSentence(n: number): string {
  return `${OUTSIDE_MARK}: ${plural(n, 'investigation')}.`;
}

/** The name of the band of the period on the timeline. */
export function periodBandWords(label: string, startsAt: string, endsAt: string): string {
  const name = label.trim() ? `The period of the authorization ${label.trim()}` : 'The period of the authorization';
  return `${name}: ${utcWindow(startsAt, endsAt)}.`;
}

/** The word of the expiry beside its mark on the timeline. */
export function expiryMarkLabel(expired: boolean): string {
  return expired ? 'Expired' : 'Expires';
}

// Exclude, Include and Undo on the folds of the campaign page. Each one
// states what it writes before the press.
export const EXCLUDE_ACTION = 'Exclude';
export const EXCLUDE_CONFIRM =
  'Exclude takes this investigation out of the campaign. It then gets normal handling: its actions wait on you, and it is a Needs you item of its own. soc-ai writes an audit record.';
export const INCLUDE_ACTION = 'Include';
export const INCLUDE_CONFIRM =
  'Include adds this investigation to the campaign. It then shows under Verdicts that differ. The verdict and the stage stay the same. The investigation stays an item of its own in Needs you until a person decides on it. soc-ai writes an audit record.';
export const UNDO_ACTION = 'Undo';
// The control of an excluded investigation reads Include: it includes the
// investigation again (range walk 2026-11-22, w18).
export const INCLUDE_AGAIN_CONFIRM =
  'Include clears the exclude. The campaign can hold this investigation again. soc-ai writes an audit record.';
// The exclude scope of the server, while the confirm waits for it, and the
// sentence of an exclude that withdraws the campaign (w1).
export const EXCLUDE_SCOPE_READING = 'soc-ai checks what the exclude does to the campaign.';
// The read of the scope failed. The confirm says so: with no sentence, it
// reads as the confirm of an exclude that keeps the campaign (X8).
export const EXCLUDE_SCOPE_FAILED =
  'soc-ai could not check what the exclude does to the campaign. The exclude can withdraw the campaign.';
export const EXCLUDE_WITHDRAWS_ONLY = 'This is the only investigation of the campaign. The campaign is then withdrawn.';
export const EXCLUDE_WITHDRAWS = 'No other investigation holds the campaign. The campaign is then withdrawn.';
// A withdrawal of a campaign that holds a decision. The server refuses an
// Include on a withdrawn campaign, so the confirm states it (Y1).
export const EXCLUDE_WITHDRAWS_DECIDED =
  'The decision on the campaign then covers no investigation. soc-ai has no undo for a withdrawal.';

/** The sentence of the confirm for the scope of an exclude, or null when the
 *  campaign stays. */
export function excludeScopeWords(
  scope: { withdraws: boolean; only: boolean; decided?: boolean } | null,
): string | null {
  if (!scope?.withdraws) return null;
  const words = scope.only ? EXCLUDE_WITHDRAWS_ONLY : EXCLUDE_WITHDRAWS;
  return scope.decided ? `${words} ${EXCLUDE_WITHDRAWS_DECIDED}` : words;
}

/** The line of a campaign that the campaign hunt loop hunts at its next
 *  wake. A decision can start that hunt (w15). */
export const HUNT_DUE_WORDS = 'soc-ai starts a hunt on this campaign.';

/** The line of a withdrawn campaign. It states the facts and no way back:
 *  the server refuses an Include on a withdrawn campaign (Y1). */
export const WITHDRAWN_WORDS =
  'soc-ai withdrew this campaign. No investigation holds it. soc-ai handles each excluded investigation as an investigation of its own. A new true positive between these machines forms a new campaign.';
/** A decision of a withdrawn campaign covers no investigation. The row
 *  "Decision in force" states it after the stored decision: the row stated
 *  the stored authorization as a decision that holds (review of the design
 *  refresh, M6). */
export const WITHDRAWN_DECISION_WORDS = 'The decision on this campaign covers no investigation.';
export const UNDO_INCLUDE_CONFIRM =
  'Undo clears the include. The investigation then joins the campaign only by a link of its own. soc-ai writes an audit record.';
export const EXCLUDED_TITLE = 'Excluded';
export const AUTHORIZED_CHIP = 'Authorized';
export const AUTHORIZED_CHIP_TITLE = 'The authorization of the campaign covers this investigation.';
export const INCLUDED_CHIP = 'Included';
export const INCLUDED_CHIP_TITLE = 'An analyst included this investigation in the campaign.';
export const OVERRIDE_FAILED = 'soc-ai did not store the change. Try again.';

/** " Reason: A backup job." after the sentence of an override. Empty for none. */
function reasonTail(text: unknown): string {
  return writtenTail('Reason', text);
}

/** What a person wrote, as a sentence after a head: " Note: New traffic." */
function writtenTail(head: string, text: unknown): string {
  const words = typeof text === 'string' ? text.trim() : '';
  return words ? ` ${head}: ${words}${/[.!?]$/.test(words) ? '' : '.'}` : '';
}

/** The line of one excluded investigation: "analyst-2 excluded it on
 *  2026-11-14 21:30 UTC. Reason: A backup job." */
export function excludedSentence(e: { by: string | null; at: string; reason: string }): string {
  const who = e.by?.trim() || 'An analyst';
  return `${who} excluded it on ${utcStamp(e.at)}.${reasonTail(e.reason)}`;
}

// The dialog "Record authorized activity". It states what the press writes
// before the press, and what still waits on the analyst as plainly as what stops.
export const AUTHORIZE_TITLE = 'Record authorized activity';
export const AUTHORIZE_READING = 'soc-ai reads the machines and the investigations of the campaign.';
export const AUTHORIZE_ADMIN_ONLY = 'Only an admin can record authorized activity.';
export const AUTHORIZE_DRAFT_FAILED = 'soc-ai could not read the campaign for the authorization. Try again.';
export const AUTHORIZE_FAILED = 'soc-ai did not store the authorization. Try again.';
export const AUTHORIZE_NEEDS_BOTH = 'List at least one actor and one target.';
export const AUTHORIZE_LABEL_REQUIRED = 'A label is required.';
export const AUTHORIZE_LISTED = 'Listed';
export const AUTHORIZE_NOT_LISTED = 'Not listed. Its investigations still wait on you and raise alerts.';
export const AUTHORIZE_QUIET_TAIL = 'Their actions stop waiting. They raise no bell row, no webhook and no lead.';
export const AUTHORIZE_QUIET_TAIL_ONE = 'Its actions stop waiting. It raises no bell row, no webhook and no lead.';
export const AUTHORIZE_LOUD_TAIL = 'Each one waits on you, raises its bell row and its webhook, and forms its lead.';
export const AUTHORIZE_LATER =
  'A later event between listed machines is inside until the expiry. Any other event is outside. It still waits on you and raises alerts.';
export const AUTHORIZE_WRITES = [
  'soc-ai stores the authorization on the campaign and an audit record.',
  'soc-ai marks each investigation inside. The campaign holds the decision Authorized.',
  'No verdict changes. The model never reads an authorization.',
] as const;

/** "47 investigations are inside. 21 of them wait on a decision today." For
 *  one: "1 investigation is inside. It waits on a decision today." */
export function insideSentence(inside: number, waiting: number): string {
  const head = inside === 1 ? '1 investigation is inside.' : `${plural(inside, 'investigation')} are inside.`;
  if (inside === 0) return head;
  if (inside === 1) return `${head} It waits on ${waiting > 0 ? 'a' : 'no'} decision today.`;
  return waiting === 1
    ? `${head} 1 of them waits on a decision today.`
    : `${head} ${waiting.toLocaleString()} of them wait on a decision today.`;
}

/** "2 are outside." The tail under it states what an outside investigation
 *  does, so the sentence does not say it twice (review 2026-12-05, objects-16). */
export function outsideSentence(outside: number): string {
  return outside === 1 ? '1 is outside.' : `${outside.toLocaleString()} are outside.`;
}

/** The line over the counts when the admin unlisted a machine: the server
 *  counts the scope with every machine listed. */
export const COUNTS_ALL_LISTED = 'The counts are for the scope with every machine listed.';

/** The investigations of the campaign with an unlisted machine as an end. */
export function unlistedSentence(n: number): string {
  if (n <= 0) return 'No investigation of the campaign has an unlisted machine as the source or the target.';
  return n === 1
    ? '1 investigation has an unlisted machine as the source or the target. It is outside. It still waits on you and raises alerts.'
    : `${plural(n, 'investigation')} have an unlisted machine as the source or the target. They are outside. They still wait on you and raise alerts.`;
}

/** "The period: 2026-10-24 00:40 UTC to 2026-11-21 21:00 UTC." */
export function authorizationPeriodSentence(startsAt: string, expiresAt: string): string {
  return `The period: ${utcStamp(startsAt)} to ${utcStamp(expiresAt)}. The period starts at the first event of the campaign.`;
}

/** The line under the expiry field. */
export function expiryLimitSentence(maxExpiresAt: string): string {
  return `The latest expiry is ${utcStamp(maxExpiresAt)}.`;
}

/** Rule 9: a stored authorization with a rule list that covers part of the campaign. */
export function earlierRecordSentence(e: { label: string; covers: number; of: number }): string {
  return `The authorization ${e.label} covers ${e.covers.toLocaleString()} of ${plural(e.of, 'investigation')}.`;
}

/** The dialog of an investigation sends the admin to its campaign. */
export const ON_CAMPAIGN_ACTION = 'Record it on the campaign';

/** Why the dialog of an investigation sends the admin to its campaign. */
export function onCampaignWords(title: string): string {
  return (
    `This investigation is part of the campaign ${title.trim()}. ` +
    'Record the authorization on the campaign. It lists the machines and covers the alert investigations and the finding investigations of the campaign.'
  );
}

/** The note of a decision, as the analyst wrote it. Empty for no note. */
export function decisionNote(note: string | null | undefined): string {
  const text = note?.trim();
  return text ? `Note: ${text}` : '';
}

/** The result of the acknowledgement that followed a close. A scope that
 *  soc-ai could not read is no count of 0. The sentence names the person of
 *  the press (panel, F6). A change of an earlier release names none. */
export function acknowledgedSentence(d: Pick<CampaignChangeDetail, 'alerts' | 'failed' | 'already' | 'unread' | 'by'>): string {
  if (d.unread) {
    const asked = d.by?.trim() ? `${d.by.trim()} asked for the acknowledge. ` : '';
    return `${asked}soc-ai could not read the alerts of the campaign from the grid. It acknowledged no alert in Security Onion.`;
  }
  const already = d.already ?? 0;
  const failed = d.failed ?? 0;
  return [
    `${d.by?.trim() || 'soc-ai'} acknowledged ${plural(Math.max(0, (d.alerts ?? 0) - already), 'alert')} in Security Onion.`,
    ...(already > 0 ? [`Another press acknowledged ${plural(already, 'alert')}.`] : []),
    ...(failed > 0 ? [`soc-ai could not acknowledge ${plural(failed, 'alert')}.`] : []),
  ].join(' ');
}

// The close dialog. It states what the press writes before the press.
export const CLOSE_TITLE = 'Close the campaign';
export const CLOSE_SUBMIT = 'Close the campaign';
export const REOPENS_SENTENCE = 'New activity opens this campaign again.';
export const NO_VERDICT_CHANGE = 'A close changes no verdict.';
export const NOTE_OPTIONAL = 'A note is optional.';
export const SCOPE_COUNTING = 'soc-ai counts the alerts that the close acknowledges.';
export const SCOPE_UNREAD = 'soc-ai cannot read the count.';
export const SCOPE_NONE = 'No alert of this campaign waits for an acknowledge.';

/** The label of the acknowledgement box: "Acknowledge 1,083 alerts of 7
 *  rules in Security Onion". With no count, the label names no number. */
export function acknowledgeLabel(scope: Pick<CampaignCloseScope, 'alerts' | 'rules'>): string {
  if (scope.alerts === null) return 'Acknowledge the alerts of the confirmed rules in Security Onion';
  const rules = typeof scope.rules === 'number' ? ` of ${plural(scope.rules, 'rule')}` : '';
  return `Acknowledge ${alertsWords(scope.alerts)}${rules} in Security Onion`;
}

/** Why the count of the close is lower than the count of the header: the
 *  close takes no alert that Security Onion holds as acknowledged or on a
 *  case. Empty when the counts agree or one is unknown (review 2026-12-05,
 *  objects-16). */
export function scopeGapSentence(scopeAlerts: number | null, headerAlerts: number | null): string {
  if (scopeAlerts === null || headerAlerts === null || scopeAlerts >= headerAlerts) return '';
  return `The header counts ${alertsWords(headerAlerts)}. The close takes no alert that is acknowledged or on a case.`;
}

/** The line under a count that reached the cap of the server. */
export function scopeCappedSentence(alerts: number): string {
  return `The count stops at ${alertsWords(alerts)}. More alerts can exist.`;
}

/** What the press of the close writes. `alerts` is the count of the scope,
 *  or null when soc-ai cannot read it. */
export function closeWritesSentence(acknowledge: boolean, alerts: number | null): string {
  const head = 'soc-ai stores the close and an audit record.';
  if (!acknowledge) return head;
  const what = alerts === null ? 'the alerts of the confirmed rules' : alertsWords(alerts);
  return `${head} Then soc-ai acknowledges ${what} in Security Onion.`;
}

// The changes of a campaign: the Changes fold and the markers of the timeline.

/** The sentence of the reopen of an Undo of a bulk Dismiss. */
export const UNDO_REOPEN_WORDS = (who: string): string =>
  `${who} pressed Undo on the bulk press. The close of the press ended, and the campaign waits as before the close.`;

/** The mark of both changes of an undone pair in the Changes fold. */
export const UNDONE_MARK = 'Undone';

/** The word of a decision, a reopen, a case or a comment of soc-ai beside
 *  its marker on the timeline. */
export function changeMarkLabel(c: Pick<CampaignChange, 'type' | 'detail'>): string {
  if (c.type === 'reopened')
    return c.detail?.cause === 'revoked' ? 'Revoked' : c.detail?.cause === 'undo' ? 'Undo' : 'Opened again';
  if (c.type === 'case') return 'Case';
  if (c.type === 'case_comment') return 'Comment';
  switch (c.detail.decision) {
    case 'authorized':
      return 'Authorized';
    case 'case':
      return 'Case';
    default:
      return 'Closed';
  }
}

/** The changes that the fold lists. One press of "Open one case" writes a
 *  request and then the case, with one `intentId`. The case states both, so
 *  the request leaves the list (dogfood 1.6.3, CI-21). A request with no case
 *  stays: it has no answer, or it failed. */
export function listedChanges(changes: readonly CampaignChange[]): CampaignChange[] {
  const press = (c: CampaignChange) => (c.detail as { intentId?: string | null } | undefined)?.intentId || null;
  const opened = new Set(changes.filter((c) => c.type === 'case').map(press));
  return changes.filter((c) => c.type !== 'case_intent' || press(c) === null || !opened.has(press(c)));
}

/** A lower stage: "The stage went from Attempt to Reconnaissance." The server
 *  states the same words (soc_ai/campaigns/since_decision.py stage_sentence). */
function stageFallWords(from: CampaignStage | null | undefined, to: CampaignStage | null | undefined): string {
  if (!from) return 'The campaign went to a lower stage.';
  return to
    ? `The stage went from ${stageLabel(from)} to ${stageLabel(to)}.`
    : `The stage was ${stageLabel(from)}. No stage has proof now.`;
}

/** One change of a campaign in one or two sentences. A type from a newer
 *  server reads as its own word. */
export function changeSentence(
  c: Pick<CampaignChange, 'type' | 'detail'>,
  labels: Readonly<Record<string, string>> = {},
): string {
  const d = c.detail ?? {};
  const who = d.by?.trim() || 'An analyst';
  // The change names its investigation by its label. An id tells the analyst nothing.
  const named = d.runId && labels[d.runId]?.trim() ? `the investigation "${labels[d.runId].trim()}"` : 'an investigation';
  switch (c.type) {
    case 'formed':
      return 'soc-ai formed the campaign.';
    case 'stage':
      return d.from && d.to
        ? `The stage went from ${stageLabel(d.from)} to ${stageLabel(d.to)}.`
        : d.to
          ? `The campaign reached the stage ${stageLabel(d.to)}.`
          : 'The campaign reached a higher stage.';
    case 'stage_lowered':
      return stageFallWords(d.from, d.to);
    case 'party': {
      const names = (d.names ?? []).filter((n) => n.trim());
      if (names.length === 0) return 'A new machine joined the campaign.';
      return names.length === 1
        ? `A new machine joined the campaign: ${names[0]}.`
        : `${names.length} new machines joined the campaign: ${names.join(', ')}.`;
    }
    case 'decided':
      if (d.decision === 'authorized') {
        const label = d.label?.trim().replace(/\.$/, '');
        const ends = d.expiresAt ? ` The authorization expires at ${utcStamp(d.expiresAt)}.` : '';
        return `${who} authorized the campaign${label ? `: ${label}` : ''}.${ends}`;
      }
      if (d.decision === 'case') return `${who} opened a Security Onion case for the campaign.`;
      // A close stores one of the three reasons. The map reads any other value as its own word.
      return `${who} closed the campaign.${d.reason ? ` Reason: ${closeReasonLabel(d.reason as CampaignCloseReason)}.` : ''}`;
    case 'reopened':
      switch (d.cause) {
        case 'activity':
          return 'A later event opened the campaign again.';
        case 'stage':
          return 'A higher stage opened the campaign again.';
        case 'party':
          return 'A new machine opened the campaign again.';
        case 'analyst':
          return `${who} opened the campaign again.${writtenTail('Note', d.note)}`;
        case 'revoked':
          return `${who} revoked the authorization.${reasonTail(d.reason)} The campaign waits on a decision again.`;
        case 'undo':
          return UNDO_REOPEN_WORDS(who);
        default:
          return 'The campaign opened again.';
      }
    case 'acknowledged':
      return acknowledgedSentence(d);
    case 'beyond': {
      const head = `${named.charAt(0).toUpperCase()}${named.slice(1)} is beyond the authorization.`;
      return d.why ? `${head} ${beyondWhyWords(d.why)}` : head;
    }
    case 'excluded':
      return `${who} excluded ${named} from the campaign.${reasonTail(d.reason)}`;
    case 'included':
      return `${who} included ${named} in the campaign.${reasonTail(d.reason)}`;
    case 'case_intent':
      return d.by?.trim() ? `${d.by.trim()} asked Security Onion for one case.` : 'soc-ai asked Security Onion for one case.';
    case 'case': {
      const theCase = d.caseId?.trim() ? `the case ${d.caseId.trim()}` : 'a case';
      const alerts =
        typeof d.alerts === 'number' ? (d.alerts === 0 ? ' with no alert' : ` with ${alertsWords(d.alerts)}`) : '';
      return `${who} opened ${theCase} in Security Onion${alerts}.`;
    }
    case 'case_failed':
      // The answer of the press names the cause. A fixed head "Security Onion
      // refused the case." was false after an audit stop and after a cleared
      // press (review and walk 2026-12-13).
      return caseFailureWords(typeof d.reason === 'string' ? d.reason : null) || CASE_FAILED_NO_REASON;
    case 'case_comment': {
      const theCase = d.caseId?.trim() ? `the case ${d.caseId.trim()}` : 'the case';
      const what = d.for === 'stage' ? ' for a higher stage' : d.for === 'party' ? ' for a new machine' : '';
      return `soc-ai added a comment to ${theCase}${what}.`;
    }
    default:
      return String(c.type);
  }
}

/** One act of a person on one investigation of the campaign (panel, F6). An
 *  action from a newer server reads as its own word. The press can be on the
 *  page of the rule, so it is a press for the investigation. The case of a
 *  finding does not always hold the alert, so its sentence names no alert. */
export function memberActionSentence(a: CampaignMemberAction): string {
  const who = a.by?.trim() || 'An analyst';
  const named = a.label.trim() ? `the investigation "${a.label.trim()}"` : 'an investigation';
  const theCase = a.caseId?.trim() ? `the case ${a.caseId.trim()}` : 'a case';
  switch (a.action) {
    case 'verdict': {
      const label = a.verdict ? verdictLabel(a.verdict).toLowerCase() : '';
      return `${who} set the verdict of ${named}${label ? ` to ${label}` : ''}.`;
    }
    case 'acknowledged':
      if (a.already === null) {
        return `${who} pressed Acknowledge for ${named}. The record does not state whether the press acknowledged the alert.`;
      }
      return a.already
        ? `${who} pressed Acknowledge for ${named}. The alert was acknowledged in Security Onion before the press.`
        : `${who} acknowledged the alert of ${named} in Security Onion.`;
    case 'escalated':
      if (a.already === null) {
        return `${who} pressed Escalate to case for ${named}. The record does not state whether the press put the alert on ${theCase}.`;
      }
      return a.already
        ? `${who} pressed Escalate to case for ${named}. Security Onion held ${theCase} for it before the press.`
        : `${who} escalated ${named} to ${theCase} in Security Onion.`;
    case 'commented':
      return `${who} added a comment to ${theCase} from ${named}.`;
    default:
      return `${who}: ${a.action}. This is ${named}.`;
  }
}

/** The accessible name of a marker on the timeline: the time and the change. */
export function changeMarkWords(c: Pick<CampaignChange, 'type' | 'detail' | 'at'>): string {
  return `${utcStamp(c.at)}: ${changeSentence(c)}`;
}

/** The word of the one state chip of a campaign (DC1, round "decide once").
 *  The state is the decision in force, else the activity status. */
export const STATE_LABEL: Record<CampaignState, string> = {
  open: 'Open',
  ended: 'Ended',
  closed: 'Closed',
  authorized: 'Authorized',
  case: 'Case',
  merged: 'Merged',
  withdrawn: 'Withdrawn',
};

export const stateLabel = (s: CampaignState) => label(STATE_LABEL, s);

/** The activity rule of an open and of an ended campaign, with no stop. */
const OPEN_RULE =
  'This campaign has an investigation event or an alert of a confirmed rule in the last 8.6 days';
const ENDED_RULE =
  'This campaign has no investigation event and no alert of a confirmed rule in the last 8.6 days';

/** The one-sentence hover text of the state chip. `waits` is true when the
 *  payload states that no decision is in force. An older server states no
 *  decision, and the sentence then claims no wait. Open and Ended state the
 *  end rule of the server (round 4, E1): a campaign ends one horizon, 207
 *  hours or 8.6 days, after its last activity. The last activity is the later of the
 *  last investigation event and the last alert of a confirmed rule. */
export function stateChipTitle(
  c: {
    state: CampaignState;
    waits: boolean;
    authorization?: Pick<CampaignAuthorizationRecord, 'expiresAt' | 'state'> | null;
    caseOpenedAt?: string | null;
    /** The campaign ended: its last activity is more than one horizon old. */
    ended?: boolean;
    /** The investigations beyond the authorization. Absent reads as none. */
    beyond?: number | null;
  },
  now: number = Date.now(),
): string {
  switch (c.state) {
    case 'open':
      return c.waits
        ? `${OPEN_RULE}, and it waits on your decision.`
        : `${OPEN_RULE}.`;
    case 'ended':
      return c.waits
        ? `${ENDED_RULE}, and it waits on your decision.`
        : `${ENDED_RULE}.`;
    case 'closed':
      // An ended campaign reads no grid and takes no new investigation, so
      // no activity opens it again (production 2026-11-19, campaigns 1 and 3).
      return c.ended
        ? `An analyst closed this campaign, and it ended. ${ENDED_RULE}. New activity starts a new campaign.`
        : 'An analyst closed this campaign, and new activity opens it again.';
    case 'authorized': {
      const a = c.authorization;
      // The text states an investigation that waits only when one waits.
      const n = c.beyond ?? 0;
      const waits = n > 0 ? ` ${beyondWaitWords(n)}` : '';
      if (!a || a.state === 'revoked') return `An authorization covers this campaign.${waits}`;
      return authorizationExpired(a, now)
        ? `The authorization of this campaign expired ${utcStamp(a.expiresAt)}.${waits || ' A later event keeps normal handling.'}`
        : `An authorization covers this campaign until ${utcStamp(a.expiresAt)}.${waits}`;
    }
    case 'case':
      return c.caseOpenedAt
        ? `A Security Onion case holds this campaign since ${utcStamp(c.caseOpenedAt)}.`
        : 'A Security Onion case holds this campaign.';
    case 'merged':
      return 'Another campaign took in this campaign.';
    case 'withdrawn':
      return 'soc-ai withdrew this campaign.';
    default:
      return '';
  }
}

/** "1 investigation beyond it waits on you." for the hover text of the chip
 *  "Authorized". */
export function beyondWaitWords(n: number): string {
  return n === 1
    ? '1 investigation beyond it waits on you.'
    : `${plural(n, 'investigation')} beyond it wait on you.`;
}

/** The alarm of a list row: "2 beyond the authorization". */
export function beyondCountWords(n: number): string {
  return `${n.toLocaleString()} beyond the authorization`;
}

/** The hover text of the alarm of a list row. */
export function beyondCountTitle(n: number): string {
  return n === 1
    ? '1 investigation is beyond the authorization. It keeps normal handling and waits on you.'
    : `${plural(n, 'investigation')} are beyond the authorization. Each one keeps normal handling and waits on you.`;
}

/** The filter of the Campaigns list. */
export const FILTER_WAITS = 'Waits on you';
export const FILTER_WAITS_TITLE = 'The campaigns with no decision.';
/** The authorized campaigns with an investigation beyond the authorization.
 *  Needs you counts the investigation, and no campaign, so the filter is not
 *  part of "Waits on you" (verify 2026-12-22). */
export const FILTER_BEYOND = 'Beyond the authorization';
export const FILTER_BEYOND_TITLE = 'The campaigns with an investigation beyond the authorization.';
export const CAMPAIGNS_NONE_BEYOND = 'No campaign has an investigation beyond its authorization.';
export const FILTER_ALL = 'All';
export const CAMPAIGNS_NONE_WAIT = 'No campaign waits on you.';
export const FILTER_DECIDED = 'Decided';
export const FILTER_DECIDED_TITLE = 'The campaigns with a decision in force: closed, authorized or with a case.';
export const CAMPAIGNS_NONE_DECIDED = 'No campaign holds a decision.';
/** The line of the list with the filter of the decided campaigns. The
 *  Decided line of the Confirmed threats panel counts a window, and this
 *  list has none (dogfood 2026-11-17, N15). */
export const CAMPAIGNS_DECIDED_ALL = 'The list shows every decided campaign, from any time.';

/** The note on an action card of an investigation that a campaign holds,
 *  around the title: "Part of the campaign {title}. Decide on the campaign." */
export const ACTION_CAMPAIGN_NOTE = { before: 'Part of the campaign ', after: '. Decide on the campaign.' } as const;

/** The sentence the strip adds for a closed campaign. */
export const STRIP_CLOSED = ' An analyst closed the campaign.';
/** The sentence and the hover text of the strip for an investigation that
 *  the authorization of its campaign does not cover. */
export const STRIP_BEYOND = ' The authorization of the campaign does not cover this investigation.';
export const STRIP_BEYOND_TITLE =
  'An authorization covers the campaign. This investigation is beyond it, so it keeps normal handling and waits on you.';

// ── The leads and the hunts of a campaign ───────────────────────────────────

/** The fold of the leads and the hunts: what soc-ai did about the activity. */
export const LEADS_HUNTS_TITLE = 'Leads and hunts';
/** The tag of a lead whose every observation is an alert that the campaign holds. */
export const LEAD_OF_CAMPAIGN = 'Lead of this campaign';
/** The hover text of that tag. */
export const LEAD_OF_CAMPAIGN_TITLE =
  'Each observation of this lead is an alert of an investigation that the campaign holds. The lead closes with the campaign.';
/** The link from a row of the campaign page to a lead. */
export const OPEN_LEAD = 'Open the lead';
/** A lead of the campaign with no hunt of its own, while the campaign has hunts. */
export const LEAD_COVERED = 'The hunts of the campaign cover this lead.';
/** An open lead of a campaign with a decision in force. A case closes no lead,
 *  so the lead stays open, and it waits on no one (panel, L10). */
export const LEAD_DECIDED = 'The decision on the campaign covers this lead.';
/** A lead with no hunt at all. The words of the lead page. */
export const LEAD_NOT_HUNTED = 'No hunt ran on this lead.';
/** A related lead is no lead of the campaign. */
export const RELATED_LEAD_NOTE = 'This lead keeps normal handling.';
export const LEADS_HEADING = 'Leads';
export const HUNTS_HEADING = 'Hunts';
export const HUNTS_LANE = 'Hunts';
export const CHANGES_LANE = 'Changes';
export const HUNT_MARKS_LABEL =
  'The hunts and the changes of the campaign, over time. A filled change mark can start a hunt.';
/** The hover line of a change mark for a change that starts no hunt. */
export const CHANGE_STARTS_NO_HUNT = 'This change starts no hunt.';

/** The line under a list of hunts that reached the cap of the server. */
export function huntsCapSentence(cap: number): string {
  return `The list shows the ${cap.toLocaleString()} newest hunts.`;
}

/** What started a hunt, by the class that the server stores. */
export const HUNT_STARTER_LABEL: Record<string, string> = {
  campaign: 'Campaign hunt',
  lead: 'Lead hunt',
  schedule: 'Scheduled hunt',
  analyst: 'Manual hunt',
  catalog: 'Catalog sweep',
};

/** The words for a starter. A value from a newer server reads "Hunt". */
export function huntStarterLabel(starter: string | null | undefined): string {
  return HUNT_STARTER_LABEL[starter ?? ''] ?? 'Hunt';
}

/** The counts after the title of the fold: "2 leads, 3 hunts". */
export function leadsHuntsDetail(leads: number, hunts: number): string {
  return [leads > 0 ? plural(leads, 'lead') : null, hunts > 0 ? plural(hunts, 'hunt') : null]
    .filter(Boolean)
    .join(', ');
}

/** The line of a hunt finding that a campaign holds. */
export function heldFindingSentence(title: string): string {
  return `Held by the campaign ${title.trim()}: no new stage, no new machine, no later event.`;
}

/** The hover text of "Open an investigation" on a finding that a campaign holds. */
export const HELD_FINDING_OPEN_TITLE =
  'The campaign holds this finding. soc-ai opened no investigation for it. Open one by hand to check the finding again.';

/** The line of the header of a hunt of a campaign, around the title of the campaign. */
export const HUNT_ON_CHANGE = { before: 'soc-ai started this hunt on a change of the campaign ', after: '.' } as const;
export const HUNT_IN_CAMPAIGN = { before: 'This hunt is part of the campaign ', after: '.' } as const;

// ── The answer of a hunt that read a campaign or a lead (LH2, LH3) ──────────

/** The words of the answer of a hunt for a campaign or a lead that it read:
 *  the sentence of the page, the word of a list and the label of the mark on
 *  the timeline. The outcome comes from stored facts: the server reads the
 *  findings, their campaign links and the machines of the subject.
 *
 *  One function gives all three (SD4). The answer `no_new_event` states its
 *  baseline: the hunt found no activity that the campaign or the lead does
 *  not hold. "found no new event" read as a contradiction beside a campaign
 *  that opened again for new activity on the same day (2026-11-18). */
export function huntAnswerWords(
  subject: 'campaign' | 'lead',
  a: HuntFindingFacts & { huntAt?: string | null; findingTitle?: string | null },
): { sentence: string; word: string; mark: string } {
  const read = `The hunt of ${utcStamp(a.huntAt ?? null)} read this ${subject}`;
  const title = (a.findingTitle ?? '').trim().replace(/\.$/, '');
  const named = title ? `: ${title}` : '';
  if (a.outcome === 'new_activity') {
    const verdict = huntFindingWords(a);
    return {
      sentence:
        subject === 'campaign'
          ? `${read} and found new activity${named}.${verdict ? ` ${verdict}` : ''}`
          : `${read} and found a threat on a machine of this lead${named}.`,
      word: 'Found new activity',
      mark: 'Hunt: new activity',
    };
  }
  if (a.outcome === 'continues' && subject === 'campaign') {
    return {
      sentence: `${read} and found the known activity of this campaign again.`,
      word: 'Found the known activity again',
      mark: 'Hunt: known activity',
    };
  }
  const held = `no activity that the ${subject} does not hold`;
  return {
    sentence:
      subject === 'campaign'
        ? `${read}. It found ${held}.`
        : `${read}. It found no activity on its machines that the lead does not hold.`,
    word: `Found ${held}`,
    mark: `Hunt: ${held}`,
  };
}

/** The facts of the finding behind an answer of new activity (CB3). The
 *  server sends them for a campaign. A lead and an earlier server send none. */
export interface HuntFindingFacts {
  outcome: string;
  findingVerdict?: string | null;
  findingConfidence?: number | null;
  findingWaits?: boolean;
  /** Where the investigation of a finding with no verdict stands, as the hunt
   *  page states it (`investigationStatus`). The campaign page reads it from
   *  the hunt. Absent until the console read it. */
  findingStatus?: string | null;
}

/** The statuses of a finding that no investigation answers and that nothing
 *  moves on: the hunt page holds the control "Open an investigation" for it. */
const STUCK_FINDING_WORDS: Record<string, string> = {
  failed: 'The investigation of the finding failed.',
  cancelled: 'The investigation of the finding stopped before a verdict.',
  over_cap: 'The hunt reached its cap and opened no investigation for the finding.',
};

/** The link of an answer whose finding is stuck: the hunt page holds the control. */
export const STUCK_FINDING_LINK = 'Open the hunt to investigate the finding';

/** True for new activity whose finding has no verdict and no investigation
 *  that goes on: it failed, it stopped, or the hunt reached its cap (O5). */
export function huntAnswerStuck(a: HuntFindingFacts): boolean {
  return (
    a.outcome === 'new_activity' && !a.findingVerdict && STUCK_FINDING_WORDS[a.findingStatus ?? ''] !== undefined
  );
}

/** True when a count shows the item of the answer: a true positive that waits
 *  on the analyst by the rule of Needs you. The row "Waits on the analyst"
 *  states an answer as work only then (browser walk 2026-11-23, O5). */
export function huntAnswerCounted(a: HuntFindingFacts): boolean {
  return a.outcome === 'new_activity' && a.findingVerdict === 'true_positive' && a.findingWaits === true;
}

/** The verdict of the investigation of the finding behind new activity:
 *  "The investigation of the finding: false positive 0.62.". A true positive
 *  that waits adds "It waits on you.". A finding with no verdict yet states
 *  it, or states the investigation that failed. An answer with no verdict
 *  field states nothing. */
export function huntFindingWords(a: HuntFindingFacts): string {
  if (a.outcome !== 'new_activity' || a.findingVerdict === undefined) return '';
  if (!a.findingVerdict) return STUCK_FINDING_WORDS[a.findingStatus ?? ''] ?? 'The finding has no verdict yet.';
  const label = verdictLabel(a.findingVerdict).toLowerCase();
  const conf = typeof a.findingConfidence === 'number' ? ` ${a.findingConfidence.toFixed(2)}` : '';
  const words = `The investigation of the finding: ${label}${conf}.`;
  return a.findingVerdict === 'true_positive' && a.findingWaits === true ? `${words} It waits on you.` : words;
}

/** True when an answer raises the alarm: new activity whose finding is a true
 *  positive that waits, or has no verdict yet. A finding with another verdict,
 *  and a true positive that waits on nothing, read calm. An answer with no
 *  verdict field, from a lead or an earlier server, reads as no verdict yet. */
export function huntAnswerAlarm(a: HuntFindingFacts): boolean {
  if (a.outcome !== 'new_activity') return false;
  if (!a.findingVerdict) return true;
  return a.findingVerdict === 'true_positive' && a.findingWaits === true;
}

/** The one sentence of the answer of a hunt for a campaign or a lead. */
export function huntAnswerSentence(
  subject: 'campaign' | 'lead',
  a: HuntFindingFacts & { huntAt: string | null; findingTitle: string | null },
): string {
  return huntAnswerWords(subject, a).sentence;
}

/** The hover of the answer line and of the answer mark on the timeline. */
export const HUNT_ANSWER_TITLE =
  'soc-ai records one answer for each campaign and each open lead that a complete hunt read. ' +
  'The answer comes from the findings of the hunt and the machines of the campaign or the lead. ' +
  'It does not come from the text of the model.';

/** The word of an answer in a list: the fold "Leads and hunts" and the
 *  other hunts of a lead. */
export function huntAnswerWord(subject: 'campaign' | 'lead', outcome: string): string {
  return huntAnswerWords(subject, { outcome }).word;
}

/** The short word of the answer mark on the timeline of the campaign. */
export function huntAnswerMarkLabel(outcome: string): string {
  return huntAnswerWords('campaign', { outcome }).mark;
}

// ── The campaign of a lead on the lead page (LH4) ───────────────────────────

/** "This lead is part of campaign 2: {title}." The words around the link. */
export function leadCampaignParts(c: { id: number; title: string }): { before: string; link: string; after: string } {
  return { before: `This lead is part of campaign ${c.id}: `, link: c.title.trim().replace(/\.$/, ''), after: '.' };
}

/** The person of a decision (P-09). "The analyst" stays for a decision with no
 *  name and for a console with no sign-in, as in the sentences of the server. */
function deciderWords(by: string | null | undefined): string {
  const name = by?.trim();
  return !name || name === 'anonymous' ? 'The analyst' : name;
}

/** The decision of the campaign of a lead, in one sentence. */
export function leadCampaignDecisionSentence(c: {
  decision: string | null;
  decided_at: string | null;
  decided_by?: string | null;
}): string {
  const on = c.decided_at ? ` on ${utcStamp(c.decided_at)}` : '';
  const who = deciderWords(c.decided_by);
  if (c.decision === 'closed') return `${who} closed the campaign${on}.`;
  if (c.decision === 'authorized') return `${who} authorized the activity of the campaign${on}.`;
  if (c.decision === 'case') return `${who} opened a case for the campaign${on}.`;
  return 'The campaign waits for a decision of the analyst.';
}

/** The line of a lead that soc-ai closed with its campaign. The lead closes
 *  when it joins a decided campaign, which can be days after the decision,
 *  so the line states the time of the close of the lead (dogfood N4).
 *
 *  The words follow the state of the campaign at read time (W4): "soc-ai
 *  closed this lead on {time}, when admin closed its campaign. The campaign
 *  opened again on {time}." Lead 73 read "Its campaign is closed" beside the
 *  chip "Campaign 2 · Open". The lead stays closed. */
export function closedWithCampaignSentence(c: {
  decision: string | null;
  closed_at?: string | null;
  closed_by_decision?: string | null;
  closed_by?: string | null;
  reopened_at?: string | null;
}): string {
  const on = c.closed_at ? ` on ${utcStamp(c.closed_at)}` : '';
  const who = c.closed_by?.trim() || 'the analyst';
  const which = c.closed_by_decision ?? c.decision;
  const act = which === 'authorized' ? `${who} authorized the activity of its campaign` : `${who} closed its campaign`;
  const again = c.reopened_at ? ` The campaign opened again on ${utcStamp(c.reopened_at)}.` : '';
  return `soc-ai closed this lead${on}, when ${act}.${again}`;
}

/** The reason of a lead that soc-ai closed with its campaign, beside its
 *  status (W4): "An analyst closed the campaign. The campaign opened
 *  again" when the campaign opened again after the close. */
export function campaignCloseReasonWords(label: string, c: { reopened_at?: string | null } | null | undefined): string {
  return c?.reopened_at ? `${label.replace(/\.$/, '')}. The campaign opened again` : label;
}

/** "3 observations of this lead are authorized activity: {label}." */
export function authorizedPartSentence(p: { label: string; observations: number }): string {
  const verb = p.observations === 1 ? 'is' : 'are';
  return `${plural(p.observations, 'observation')} of this lead ${verb} authorized activity: ${p.label.trim().replace(/\.$/, '')}.`;
}

// ── An investigation of a decided campaign (OW4) ────────────────────────────

/** "morgan closed the campaign on 2026-11-15 14:02 UTC. No action
 *  waits." for an investigation that a campaign with a decision in force
 *  holds, else null. The card and the step strip of the investigation page
 *  read it. They asked for an escalate under a campaign that the analyst had
 *  closed (dogfood 2026-11-17, N12). */
export function campaignDecidedNoWait(
  c: { decision?: string | null; decidedAt?: string | null; decidedBy?: string | null } | null | undefined,
): string | null {
  const d = c?.decision;
  if (d !== 'closed' && d !== 'authorized' && d !== 'case') return null;
  return `${leadCampaignDecisionSentence({ decision: d, decided_at: c?.decidedAt ?? null, decided_by: c?.decidedBy })} No action waits.`;
}

// ── What is new since the earlier decision (SD3) ────────────────────────────
//
// A campaign that opened again states the earlier decision and what is new
// since it, so the analyst decides on the difference. The server reads the
// facts once (soc_ai/campaigns/since_decision.py). The server states the same
// facts with the same words in the Needs you row and the bell line.

/** The day of a time in UTC: "2026-11-15". */
function utcDay(iso: string | null | undefined): string {
  return utcStamp(iso).split(' ')[0];
}

const SINCE_CAUSE_WORDS: Record<string, string> = {
  activity: 'new activity',
  stage: 'a higher stage',
  party: 'a new machine',
};

const SINCE_DECISION_NOUN: Record<string, string> = {
  closed: 'close',
  authorized: 'authorization',
  case: 'case',
};

/** "Opened again on 2026-11-18 13:02 UTC by new activity." The words follow
 *  the cause. A press of a person names the person and what the person wrote:
 *  "Opened again on {time} by morgan. Note of morgan: New traffic." and
 *  "Opened again on {time}. admin revoked the authorization. Reason: The test
 *  ended early." An older server sends no note. */
export function sinceReopenSentence(
  s: Pick<CampaignSinceDecision, 'cause' | 'reopenedAt' | 'reopenedBy' | 'reopenedNote'>,
): string {
  const at = utcStamp(s.reopenedAt);
  const by = s.reopenedBy?.trim();
  if (s.cause === 'analyst')
    return `Opened again on ${at} by ${by || 'an analyst'}.${writtenTail(by ? `Note of ${by}` : 'Note', s.reopenedNote)}`;
  if (s.cause === 'revoked')
    return `Opened again on ${at}. ${by || 'An analyst'} revoked the authorization.${reasonTail(s.reopenedNote)}`;
  return `Opened again on ${at} by ${SINCE_CAUSE_WORDS[s.cause] ?? 'new activity'}.`;
}

/** "casey closed it on 2026-11-15: Test that is over." The words follow the decision. */
export function sinceEarlierSentence(s: Pick<CampaignSinceDecision, 'earlier'>): string {
  const e = s.earlier;
  const who = e.by?.trim() || 'The analyst';
  const on = e.at ? ` on ${utcDay(e.at)}` : '';
  const reason = e.label?.trim() ? `: ${e.label.trim()}.` : '.';
  if (e.decision === 'authorized') return `${who} authorized it${on}${reason}`;
  if (e.decision === 'case') return `${who} opened a case for it${on}.`;
  return `${who} closed it${on}${reason}`;
}

/** The note of the earlier decision, or null. A note that soc-ai does not
 *  know states nothing. */
export function sinceNoteSentence(s: Pick<CampaignSinceDecision, 'earlier'>): string | null {
  const note = s.earlier.noteKnown ? s.earlier.note?.trim() : '';
  return note ? `Note of the decision: ${note.replace(/\.$/, '')}.` : null;
}

const SINCE_FIRST: Record<string, [string, string]> = {
  true_positive: ['true positive investigation', 'true positive investigations'],
  false_positive: ['false positive investigation', 'false positive investigations'],
  needs_more_info: ['investigation that needs more info', 'investigations that need more info'],
  inconclusive: ['inconclusive investigation', 'inconclusive investigations'],
};
const SINCE_REST: Record<string, [string, string]> = {
  true_positive: ['true positive', 'true positives'],
  false_positive: ['false positive', 'false positives'],
  needs_more_info: ['that needs more info', 'that need more info'],
  inconclusive: ['inconclusive', 'inconclusive'],
};

function joinWords(words: string[]): string {
  if (words.length <= 1) return words.join('');
  return `${words.slice(0, -1).join(', ')} and ${words[words.length - 1]}`;
}

function sinceMachine(m: { name: string | null; address: string | null; machineKey: string }): string {
  return m.name?.trim() || m.address || m.machineKey;
}

/** "New: 5 true positive investigations and 1 false positive from actor-a,
 *  2026-11-18 12:55 to 13:12 UTC. An authorization holds 3." With no new
 *  investigation the line states the boundary. */
export function sinceNewSentence(
  s: Pick<CampaignSinceDecision, 'investigations' | 'verdicts' | 'actors' | 'firstEvent' | 'lastEvent' | 'authorized' | 'boundary' | 'earlier'> &
    Partial<Pick<CampaignSinceDecision, 'outsideTruePositives' | 'outsideNames' | 'authorizations'>>,
): string {
  if (s.investigations === 0) {
    return `No investigation of the campaign has an event after ${utcStamp(s.boundary)}.`;
  }
  const parts = s.verdicts.map(({ verdict, count }, i) => {
    const [one, many] = (i === 0 ? SINCE_FIRST : SINCE_REST)[verdict] ??
      (i === 0 ? ['investigation with no verdict', 'investigations with no verdict'] : ['with no verdict', 'with no verdict']);
    return plural(count, one, many);
  });
  const counted = parts.length ? joinWords(parts) : plural(s.investigations, 'investigation with no verdict', 'investigations with no verdict');
  const actors = s.actors.map(sinceMachine);
  const source = actors.length ? ` from ${joinWords(actors)}` : '';
  const span = s.firstEvent && s.lastEvent ? `, ${utcWindow(s.firstEvent, s.lastEvent)}` : '';
  const held = sinceAuthorizationSentence(s);
  return `New: ${counted}${source}${span}.${held ? ` ${held}` : ''}`;
}

/** The most rule names that one sentence lists. A count states the rest. */
const SINCE_NAMES_MAX = 5;

function sinceNames(names: readonly string[]): string {
  if (names.length <= SINCE_NAMES_MAX) return joinWords([...names]);
  return joinWords([...names.slice(0, SINCE_NAMES_MAX), `${(names.length - SINCE_NAMES_MAX).toLocaleString()} more`]);
}

/** What the authorizations hold of the new investigations, and what they do
 *  not hold (W1): "An authorization holds 3. It does not hold 2 true
 *  positives: rule-a and rule-b." After a close, each authorization in force
 *  states its name and its end. Empty when no authorization holds a new
 *  investigation. The server states the same words
 *  (soc_ai/campaigns/since_decision.py authorization_sentence). */
export function sinceAuthorizationSentence(
  s: Pick<CampaignSinceDecision, 'authorized' | 'earlier'> &
    Partial<Pick<CampaignSinceDecision, 'outsideTruePositives' | 'outsideNames' | 'authorizations'>>,
): string {
  if (s.authorized <= 0) return '';
  const holding = s.authorizations ?? [];
  const named = s.earlier.decision === 'closed' && holding.length > 0 && holding.every((h) => h.state === 'active');
  const parts = named
    ? holding.map(
        (h) =>
          `The authorization ${h.label.trim().replace(/\.$/, '')} holds ${h.investigations.toLocaleString()}.` +
          (h.expiresAt ? ` It expires ${utcStamp(h.expiresAt)}.` : ''),
      )
    : [`An authorization holds ${s.authorized.toLocaleString()}.`];
  const outside = s.outsideTruePositives ?? 0;
  if (outside > 0) {
    const names = s.outsideNames ?? [];
    const who = holding.length <= 1 ? 'It does not hold' : 'No authorization holds';
    parts.push(`${who} ${plural(outside, 'true positive')}${names.length ? `: ${sinceNames(names)}.` : '.'}`);
  }
  return parts.join(' ');
}

/** The line of the hunt that the reopen started, with the words of the hunt
 *  page (W1): "The reopen started the hunt of 2026-11-18 13:05 UTC: 1
 *  confirmed · 1 false positive · 0 not judged · of 2 threat findings." */
export function sinceReopenHuntSentence(h: { startedAt: string; status: string; outcome: string | null }): string {
  const head = `The reopen started the hunt of ${utcStamp(h.startedAt)}`;
  if (h.outcome?.trim()) return `${head}: ${h.outcome.trim().replace(/\.$/, '')}.`;
  if (h.status === 'running' || h.status === 'investigating') return `${head}. The hunt runs.`;
  return `${head}.`;
}

/** "The stage did not change.", "The stage rose from Attempt to Access." or,
 *  for a fall, "The stage went from Attempt to Reconnaissance." */
export function sinceStageSentence(s: Pick<CampaignSinceDecision, 'stageRose' | 'stageBefore' | 'stageNow'>): string {
  const rank = (stage: CampaignStage | null) => (stage ? STAGE_ORDER.indexOf(stage) : -1);
  if (rank(s.stageNow) < rank(s.stageBefore)) return stageFallWords(s.stageBefore, s.stageNow);
  if (!s.stageRose || !s.stageNow) return 'The stage did not change.';
  const now = stageLabel(s.stageNow);
  return s.stageBefore ? `The stage rose from ${stageLabel(s.stageBefore)} to ${now}.` : `The stage rose to ${now}.`;
}

/** "New machine: web-2." or null when the earlier decision held each machine. */
export function sinceMachinesSentence(s: Pick<CampaignSinceDecision, 'newMachines'>): string | null {
  if (s.newMachines.length === 0) return null;
  return `${s.newMachines.length === 1 ? 'New machine' : 'New machines'}: ${joinWords(s.newMachines)}.`;
}

/** "6 new investigations since the close of 2026-11-15." */
export function sinceCountWords(s: Pick<CampaignSinceDecision, 'investigations' | 'earlier'>): string {
  const noun = SINCE_DECISION_NOUN[s.earlier.decision] ?? 'decision';
  const on = s.earlier.at ? ` of ${utcDay(s.earlier.at)}` : '';
  return `${plural(s.investigations, 'new investigation')} since the ${noun}${on}.`;
}

/** "5 true positives and 1 false positive": the verdicts of the new
 *  investigations (W3). */
export function sinceSplitWords(s: Pick<CampaignSinceDecision, 'verdicts'>): string {
  return joinWords(
    s.verdicts.map(({ verdict, count }) => {
      const [one, many] = SINCE_REST[verdict] ?? ['with no verdict', 'with no verdict'];
      return plural(count, one, many);
    }),
  );
}

type SinceCountFacts = Pick<CampaignSinceDecision, 'investigations' | 'earlier' | 'verdicts' | 'authorized'> &
  Partial<Pick<CampaignSinceDecision, 'outsideTruePositives' | 'outsideNames' | 'authorizations'>>;

/** The count of the new investigations with their split (W3): "6 new
 *  investigations since the close of 2026-11-15: 5 true positives and 1
 *  false positive. An authorization holds 3." The server states the same
 *  words in the bell (since_decision.py count_split_words). */
export function sinceCountSplitWords(s: SinceCountFacts): string {
  const count = sinceCountWords(s);
  const split = sinceSplitWords(s);
  const line = s.investigations > 0 && split ? `${count.slice(0, -1)}: ${split}.` : count;
  const held = sinceAuthorizationSentence(s);
  return held ? `${line} ${held}` : line;
}

/** The one line of a Confirmed threats row: "Opened again on 2026-11-18. 6
 *  new investigations since the close of 2026-11-15: 5 true positives and 1
 *  false positive. An authorization holds 3." */
export function sinceThreatLine(s: SinceCountFacts & Pick<CampaignSinceDecision, 'reopenedAt'>): string {
  return `Opened again on ${utcDay(s.reopenedAt)}. ${sinceCountSplitWords(s)}`;
}

/** The chip of the banner of a reopened campaign. */
export const SINCE_CHIP = 'Opened again';
export const SINCE_CHIP_TITLE =
  'An analyst made a decision on this campaign, and the campaign opened again. The lines state the earlier decision and what is new since it.';
/** The control that shows only the new investigations of the campaign. */
export const SHOW_NEW_ACTION = 'Show the new investigations';
/** The chip of a new investigation in the table of the campaign. */
export const NEW_CHIP = 'New';
export const NEW_CHIP_TITLE = 'The event of this investigation is after the earlier decision.';

/** The line over the table that shows only the new investigations. */
export function showingNewWords(s: Pick<CampaignSinceDecision, 'investigations' | 'earlier'>): string {
  return `Showing the ${sinceCountWords(s)}`;
}

/** The hover of the band on the timeline after the earlier decision. */
export function sinceBandWords(s: Pick<CampaignSinceDecision, 'boundary' | 'earlier'>): string {
  const noun = SINCE_DECISION_NOUN[s.earlier.decision] ?? 'decision';
  return `After ${utcStamp(s.boundary)}: the activity that the earlier ${noun} does not cover.`;
}

/** "The grid holds 20 later alert events of 2 rules until 2026-11-19 15:08
 *  UTC. They take the verdict of these investigations." Null with no later
 *  alert event. The server states the same line in Needs you (G2). */
export function sinceLaterSentence(
  s: Pick<CampaignSinceDecision, 'investigations' | 'laterAlerts' | 'laterRules' | 'laterLastAt'>,
): string | null {
  return laterWords(s, s.investigations > 0 ? 'these investigations' : 'the investigations of the campaign');
}

function laterWords(
  s: { laterAlerts?: number; laterRules?: number; laterLastAt?: string | null },
  whose: string,
): string | null {
  const n = s.laterAlerts ?? 0;
  if (n <= 0) return null;
  const rules = plural(Math.max(1, s.laterRules ?? 0), 'rule');
  const until = s.laterLastAt ? ` until ${utcStamp(s.laterLastAt)}` : '';
  return `The grid holds ${plural(n, 'later alert event')} of ${rules}${until}. ${n === 1 ? 'It takes' : 'They take'} the verdict of ${whose}.`;
}

/** The later alert events beside the answer of a hunt for a campaign (G6).
 *  "It found no activity that the campaign does not hold" states what the
 *  hunt read. A later alert of a rule of the campaign gets no investigation,
 *  so the line states them from the stored grid read. Null with none. */
export function campaignLaterSentence(
  e: { laterAlerts?: number; laterRules?: number; laterLastAt?: string | null } | null | undefined,
): string | null {
  return e ? laterWords(e, 'the investigations of the campaign') : null;
}

// ── The header of the campaign page (design refresh 2026-11-22) ─────────────

/** The names of the three rows of the header. The header held six lines
 *  with no label, and it mixed the past decision with the open question
 *  (usability study 2026-11-22, C4 and C11). */
/** The fold under the timeline and the graph that holds the labeled facts
 *  of the activity and the order of events (walk 2026-12-06, objects-w4). */
export const ACTIVITY_FOLD_TITLE = 'Activity and order of events';

export const HEADER_ROW = {
  activity: 'Activity',
  decision: 'Decision in force',
  // The investigation, the lead and the hunt page name this block "What
  // waits on you". The campaign page said "Waits on the analyst" for the
  // same block (seams 2026-12-06, S8).
  waits: 'What waits on you',
  /** The aside of a closed campaign with alerts left to acknowledge. The
   *  rest of a close is no wait: Needs you does not count it. */
  followUp: 'Follow-up',
  order: 'Order of events',
} as const;

/** The row "Decision in force" of a campaign with no decision. */
export const NO_DECISION = 'None. The campaign has no decision.';
/** The same row for a campaign that is merged or withdrawn. */
export const NO_DECISION_INACTIVE = 'None. The campaign is not active.';
/** The row "Waits on the analyst" with nothing in it. */
/** What the count of the fold Findings counts. The header counts the hunt
 *  findings of the grid read, and the fold counts the true positive
 *  investigations of findings and leads, so the two numbers differ (review
 *  2026-12-05, objects-6). */
export const FINDINGS_FOLD_DETAIL = 'true positive investigations of hunt findings and leads';
export const NOTHING_WAITS = 'Nothing of this campaign waits on you.';
/** The one name of the marks at an edge of the timeline: "5 decisions after
 *  the activity." (review 2026-12-06, objects-r2). The name stated the newest
 *  mark with its time too. The decision in force states that time, and the
 *  reopen time showed four times in one screen (walk 2026-12-06, objects-w5
 *  and shell-w7). The hover of the newest mark keeps its name and time. */
export function offAxisWords(
  n: number,
  side: 'before' | 'after',
  others: { comments?: number; hunts?: number; expiries?: number } = {},
): string {
  // `n` counts the decisions, the reopens and the case, as Order of events
  // does. The other marks have their own names: the edge read "13 decisions"
  // beside "Case, 10 more decisions, Opened again" (review 2026-12-06,
  // objects-f14), and then "1 other mark" for the hunt (dogfood 2, CI2-06).
  const parts = [
    [n, 'decision', 'decisions'],
    [others.comments ?? 0, 'comment', 'comments'],
    [others.hunts ?? 0, 'hunt', 'hunts'],
    [others.expiries ?? 0, 'expiry', 'expiries'],
  ] as const;
  const what = joinWords(parts.filter(([count]) => count > 0).map(([count, one, many]) => plural(count, one, many)));
  return `${what} ${side} the activity.`;
}

/** The row "Order of events" with no step: no proven stage, no decision and
 *  no hunt. A merged campaign showed three rows and no fourth (O14). */
export const NO_ORDER = 'None.';

/** The word of the activity: the status of the campaign, with no decision in it. */
export function activityStateWord(status: string): string {
  switch (status) {
    case 'open':
      return 'Open';
    case 'ended':
      return 'Ended';
    case 'merged':
      return 'Merged';
    case 'withdrawn':
      return 'Withdrawn';
    default:
      return status;
  }
}

/** One step of the order line: a stage, a decision or the answer of a hunt. */
export interface OrderStep {
  key: string;
  label: string;
  /** ISO-8601 UTC. */
  at: string;
  /** True for a stage that a later stage proves at this time. */
  inferred: boolean;
  type: 'stage' | 'decision' | 'hunt' | 'more';
  stage?: CampaignStage;
  /** The count of decisions that a step of type `more` stands for. */
  count?: number;
}

/** The order of events of a campaign, oldest first: the time of each stage,
 *  each decision and each reopen, and the newest hunt that read the campaign.
 *  A stage that a later stage holds takes the earlier "by" time of the
 *  ladder, as on the timeline, so Access never shows after Action on the
 *  target (usability study 2026-11-22, C6). Two steps at one time keep the
 *  order of the stages. */
export function orderOfEvents(c: {
  ladder: readonly Pick<CampaignLadderStep, 'stage' | 'reached' | 'firstAt' | 'heldBy'>[];
  changes?: readonly CampaignChange[] | null;
  answers?: readonly { huntId: string; huntAt: string | null; outcome: string }[] | null;
}): OrderStep[] {
  const steps: (OrderStep & { t: number; rank: number })[] = [];
  c.ladder.forEach((s, rank) => {
    const own = s.reached && s.firstAt ? Date.parse(s.firstAt) : Number.NaN;
    const by = s.heldBy ? Date.parse(s.heldBy.at) : Number.NaN;
    const inferred = !Number.isNaN(by) && (Number.isNaN(own) || by < own);
    const t = inferred ? by : own;
    if (Number.isNaN(t)) return;
    steps.push({
      key: `stage-${s.stage}`,
      label: stageLabel(s.stage),
      at: new Date(t).toISOString(),
      inferred,
      type: 'stage',
      stage: s.stage,
      t,
      rank,
    });
  });
  for (const change of c.changes ?? []) {
    if (change.type !== 'decided' && change.type !== 'reopened' && change.type !== 'case') continue;
    // An undone pair is no step: the campaign reads as before the press.
    if (change.undone === true) continue;
    const t = Date.parse(change.at);
    if (Number.isNaN(t)) continue;
    steps.push({
      key: `change-${change.id}`,
      label: changeMarkLabel(change),
      at: change.at,
      inferred: false,
      type: 'decision',
      t,
      rank: 100,
    });
  }
  const answer = c.answers?.[0];
  const answerAt = answer?.huntAt ? Date.parse(answer.huntAt) : Number.NaN;
  if (answer && !Number.isNaN(answerAt)) {
    steps.push({
      key: `hunt-${answer.huntId}`,
      label: huntAnswerMarkLabel(answer.outcome),
      at: answer.huntAt as string,
      inferred: false,
      type: 'hunt',
      t: answerAt,
      rank: 200,
    });
  }
  return steps
    .sort((a, b) => a.t - b.t || a.rank - b.rank)
    .map(({ t: _t, rank: _rank, ...step }) => step);
}

/** The order line with a long run of decisions cut to its first and last
 *  step and one step "5 more decisions" between them. Each close and each
 *  reopen added two steps, and the line of campaign 1 held 9 steps that
 *  repeated the Changes fold (review 2026-12-06, objects-7). A run of three
 *  or fewer decisions stays whole. */
export function compactOrder(steps: readonly OrderStep[]): OrderStep[] {
  const out: OrderStep[] = [];
  let i = 0;
  while (i < steps.length) {
    let j = i;
    while (j < steps.length && steps[j].type === 'decision') j += 1;
    const run = j - i;
    if (run >= 4) {
      out.push(steps[i]);
      out.push({
        key: `more-${steps[i].key}`,
        label: `${(run - 2).toLocaleString('en-US')} more decisions`,
        at: steps[j - 2].at,
        inferred: false,
        type: 'more',
        count: run - 2,
      });
      out.push(steps[j - 1]);
      i = j;
    } else if (run > 0) {
      out.push(...steps.slice(i, j));
      i = j;
    } else {
      out.push(steps[i]);
      i += 1;
    }
  }
  return out;
}

/** The words of one step for a reader of the screen: "Access by 2026-11-22
 *  09:43 UTC, inferred from a later stage." */
export function orderStepWords(step: OrderStep): string {
  if (step.type === 'more') return `${step.label}. The Changes fold lists each one.`;
  const when = utcStamp(step.at);
  return step.inferred ? `${step.label} by ${when}, inferred from a later stage.` : `${step.label} at ${when}.`;
}

// ---------------------------------------------------------------------------
// The words of what waits in a fold of the campaign page (review 2026-12-05,
// objects-8). Seven folds of equal weight said nothing about where the open
// work is. Each fold that holds work states it in the header row.
// ---------------------------------------------------------------------------

/** The investigations of a campaign that waits on a decision. "Wait on the
 *  decision" read as an order beside the fold title (walk 3, objects-x15). */
export const FOLD_WAITS_DECISION = 'Waits on your decision';

/** "2 wait on you": the investigations beyond the authorization that wait. */
export function foldWaitsOnYou(n: number): string | null {
  return n > 0 ? `${n.toLocaleString()} ${n === 1 ? 'waits' : 'wait'} on you` : null;
}

/** "1 needs more info": the related investigations with that verdict. */
export function foldNeedsMoreInfo(n: number): string | null {
  return n > 0 ? `${n.toLocaleString()} ${n === 1 ? 'needs' : 'need'} more info` : null;
}

/** "1 open lead waits on your decision": the open leads of a campaign with
 *  no decision. The words name the party, as the fold of the investigations
 *  does (panel, L10). */
export function foldOpenLeads(n: number): string | null {
  return n > 0 ? `${n.toLocaleString()} open ${n === 1 ? 'lead waits' : 'leads wait'} on your decision` : null;
}

/** The tail of an exclusion that is no longer in force: the investigation
 *  is a member of the campaign again. The undo of an exclusion writes no
 *  change of its own, so Changes listed the exclusion and the table still
 *  showed the investigation, with no word between them (review 2026-12-05,
 *  objects-4). */
export const EXCLUSION_LIFTED = 'The exclusion is no longer in force. The investigation is in the campaign again.';

/** The ids of the changes "excluded" that no longer hold: the newest
 *  exclusion of an investigation that the campaign holds again, with no
 *  later inclusion that states it. */
export function liftedExclusions(
  changes: readonly CampaignChange[],
  members: ReadonlySet<string>,
  excluded: ReadonlySet<string>,
): Set<number> {
  const out = new Set<number>();
  const seen = new Set<string>();
  // Newest first, as the server sends the changes. Sort to be sure.
  const ordered = [...changes].sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
  for (const c of ordered) {
    const runId = typeof c.detail?.runId === 'string' ? c.detail.runId : null;
    if (!runId || seen.has(runId)) continue;
    if (c.type === 'included') {
      seen.add(runId);
      continue;
    }
    if (c.type !== 'excluded') continue;
    seen.add(runId);
    if (members.has(runId) && !excluded.has(runId)) out.add(c.id);
  }
  return out;
}

/** The line under the title of the Campaigns page: the count and its
 *  window. "3 campaigns at any age. 1 waits on you." The list holds the
 *  open and the ended campaigns. The word "active" is a store term: the
 *  head called an ended campaign active above a row that read "Ended"
 *  (review 2026-12-06, shell-f2). */
export function campaignsSentence(total: number, waiting: number): string {
  const head = `${plural(total, 'campaign')} at any age.`;
  if (total === 0) return head;
  return `${head} ${waiting === 0 ? 'None waits on you.' : `${waiting.toLocaleString()} ${waiting === 1 ? 'waits' : 'wait'} on you.`}`;
}

/** The detail of a campaign row on Needs you, with the server sentence
 *  "Stage reached: <stage>." taken off its start when the row shows the
 *  stage chip of that same stage. The row stated the stage three times: the
 *  chip, the meter and this sentence (seam X5). The match is exact: a
 *  sentence of another stage, a detail with no stage sentence, or a row with
 *  no stage chip keeps its words. The server writes the sentence in
 *  soc_ai/campaigns/words.py stage_sentence. */
export function detailWithoutStage(detail: string, stage: CampaignStage | null | undefined): string {
  if (!stage || !(stage in STAGE_LABEL)) return detail;
  const sentence = `Stage reached: ${STAGE_LABEL[stage]}.`;
  const text = detail.trimStart();
  if (!text.startsWith(sentence)) return detail;
  return text.slice(sentence.length).trimStart();
}

/** The words of the back link. A host page is named by its machine: the
 *  link read "Host", one letter from "Hosts" (walk 4, objects-y2). The name
 *  of a party of the campaign comes first, then the address of the key. A
 *  key that holds no address keeps the word "Host". */
export function backLabel(
  back: { path: string; label: string },
  parties: readonly { machineKey: string; name: string | null; addresses: string[] }[],
): string {
  const m = back.path.split(/[?#]/, 1)[0].match(/\/hosts\/([^/]+)\/?$/);
  if (!m) return back.label;
  let key: string;
  try {
    key = decodeURIComponent(m[1]);
  } catch {
    return back.label;
  }
  const party = parties.find((p) => p.machineKey === key);
  if (party) return partyName(party);
  if (key.startsWith('ip:')) return key.slice(3);
  return isMachineKey(key) ? back.label : key;
}

// ── The page window, the archive and the bulk bar of the list (bulk plan) ───

/** The header sentence of the list under a window of the page: "3 campaigns
 *  with a last event in the last 7 days. 1 waits on you." The window `all`
 *  keeps the words of `campaignsSentence`: "at any age". */
export function campaignsWindowSentence(
  total: number,
  waiting: number,
  windowWords: string | null,
  /** The decided campaigns with an investigation beyond the authorization.
   *  Needs you, the sidebar and the bell count such an investigation, and no
   *  campaign, so the sentence states them apart from the campaigns that wait
   *  on a decision. */
  beyond = 0,
): string {
  const tail =
    total === 0 || beyond === 0
      ? ''
      : beyond === 1
        ? ' 1 has activity beyond its authorization.'
        : ` ${beyond.toLocaleString()} have activity beyond their authorizations.`;
  if (!windowWords) return campaignsSentence(total, waiting) + tail;
  const head = `${plural(total, 'campaign')} with a last event in the ${windowWords}.`;
  if (total === 0) return head;
  return `${head} ${waiting === 0 ? 'None waits on you.' : `${waiting.toLocaleString()} ${waiting === 1 ? 'waits' : 'wait'} on you.`}${tail}`;
}

/** The line of the decided list under a window of the page. */
export const CAMPAIGNS_DECIDED_WINDOW =
  'The list shows the decided campaigns with a last event in the window of the page.';
/** The empty list under a window of the page. */
export const CAMPAIGNS_NONE_IN_WINDOW = 'No campaign has its last event in the window of the page.';
/** The chip of the Archived view and its hover. */
export const CAMPAIGNS_ARCHIVED_CHIP_TITLE =
  'Show the archived campaigns only. A campaign with a new event leaves the archive.';
/** The line above the Archived view. */
export const CAMPAIGNS_ARCHIVED_LINE =
  'The list shows the archived campaigns. A campaign with a new event leaves the archive. Restore puts a campaign back.';
/** The empty Archived view. */
export const CAMPAIGNS_ARCHIVED_EMPTY = 'No campaign is in the archive.';
/** The header sentence of the Archived view. An archived campaign waits on
 *  no one, so the sentence states no wait. */
export function campaignsArchivedSentence(total: number, windowWords: string | null): string {
  const noun = total === 1 ? 'archived campaign' : 'archived campaigns';
  const head = `${total.toLocaleString()} ${noun}`;
  return windowWords ? `${head} with a last event in the ${windowWords}.` : `${head}.`;
}
/** The control of the list head that selects every campaign of the list. */
export const SELECT_ALL_CAMPAIGNS = 'Select all campaigns';
/** Its hover. */
export const SELECT_ALL_CAMPAIGNS_TITLE =
  'Select each campaign of the list. The bulk bar then acts on all campaigns that match the filter of the page.';
/** The name of the checkbox of one row. */
export const selectCampaignLabel = (title: string): string => `Select the campaign ${title}`;
/** The hover of the checkbox of one row. */
export const SELECT_CAMPAIGN_TITLE = 'Select this campaign for a bulk action.';
