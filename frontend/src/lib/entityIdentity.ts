import { addressClass } from './ip';
import { plural } from './plural';
import type { EntityDetail, EntityType } from './types';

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
 *  plain external address. The chip and the top bar say it too. */
export function identityRestatesType(data: EntityDetail): boolean {
  if (entityType(data) !== 'external_address') return false;
  const cls = addressClass(data.value);
  return cls !== 'loopback' && cls !== 'link-local';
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

/** The sentences that answer "should I worry", strongest first. Empty when
 *  nothing is known: the page says that in its own line. */
export function worryLines(data: EntityDetail, windowLabel?: string | null): string[] {
  if (nothingKnown(data)) return [];
  const s = data.summary;
  const lines: string[] = [];
  const tp = s.truePositiveCount ?? 0;
  const open = s.openLeadCount ?? 0;
  // Under the page window the counts read the window, and each line names it
  // (bulk plan, decision 45; lane D2).
  const of = windowLabel ? ` of the ${windowLabel}` : '';
  if (open > 0) {
    lines.push(
      `${plural(open, 'open lead')}${of} ${open === 1 ? 'names' : 'name'} it. A lead waits on a hunt or a decision.`,
    );
  }
  if (tp > 0) {
    lines.push(`${plural(tp, 'investigation')}${of} ${TP_SCOPE} reached a true-positive verdict.`);
  }
  if (lines.length === 0) {
    lines.push(`No open lead${of} names it. No investigation${of} ${TP_SCOPE} reached a true-positive verdict.`);
  }
  return lines;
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
  // the line states it (lane D2).
  const age = opts.anyAge ? ' The count reads every age.' : '';
  if (waiting <= 0) return `Nothing waits on you for this ${noun}.${age}`;
  return `${plural(waiting, 'true positive investigation')} that ${waiting === 1 ? 'names' : 'name'} this ${noun} ${
    waiting === 1 ? 'waits' : 'wait'
  } on you.${age}`;
}

/** The facts of the footer that the worry lines already state. The footer
 *  stated "2 investigations of all time" and "latest verdict True positive"
 *  under "2 investigations ... reached a true-positive verdict." (walk
 *  2026-12-06, objects-w6). */
export function factsStatedAbove(s: EntityDetail['summary']): { investigations: boolean; latestVerdict: boolean } {
  const tp = s.truePositiveCount ?? 0;
  return {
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

/** The four counts of the facts line, each with its window in words: "4
 *  investigations of all time". The page time filter scopes the traffic and
 *  the alert count. The line read "4 investigations · 0 observations" under
 *  a page set to 7 days, and the windows were all time and 30 days (walk of
 *  production 2026-11-23, P8). */
export function countWindowWords(
  s: EntityDetail['summary'],
  windowLabel?: string | null,
): { key: 'investigations' | 'hunt-findings' | 'leads' | 'observations'; text: string }[] {
  // Under the page window each count reads the window (lane D2). The hunt
  // findings and the leads keep the scan of the server.
  if (windowLabel) {
    return [
      { key: 'investigations', text: `${plural(s.investigationCount, 'investigation')} of the ${windowLabel}` },
      {
        key: 'hunt-findings',
        text: `${plural(s.huntFindingCount, 'hunt finding')} of the ${windowLabel} in the newest ${ENTITY_HUNT_SCAN} complete hunts`,
      },
      { key: 'leads', text: `${plural(s.leadCount ?? 0, 'lead')} of the ${windowLabel}` },
      { key: 'observations', text: `${plural(s.observationCount ?? 0, 'observation')} of the ${windowLabel}` },
    ];
  }
  return [
    { key: 'investigations', text: `${plural(s.investigationCount, 'investigation')} of all time` },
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
