import { machineRoleView, nameSourceLabel } from './hostDossier';
import { VERDICT } from './tokens';
import type { CampaignRow, Lead } from './api';
import { STATUS_LABEL, stageLabel } from './campaignWords';
import type { AlertGroup, EntitySearchHit, InvestigationRow, MachineRow } from './types';

/**
 * One machine hit in the palette: "<name> · <primary address> · <role>".
 * A machine with no name leads with its address. An unknown role says
 * nothing, because "unknown" on every row is noise.
 */
export function machineHitLabel(row: MachineRow): string {
  const role = machineRoleView(row.role);
  const parts = [row.name?.trim() || null, row.primary_ip, role.state === 'unknown' ? null : role.text];
  return parts.filter((p): p is string => !!p).join(' · ');
}

/** The second line of a machine hit: the key soc-ai holds it under, and
 *  where its name came from. Two machines with the same name and address
 *  read apart on this line. */
/** A machine key in words: the address of an "ip:" key alone, "MAC" and
 *  "agent" as words. The line read "Machine ip:10.99.0.30" (walk 3,
 *  2026-12-06, shell-x15). */
export function machineKeyWords(key: string): string {
  return key.replace(/^ip:/, '').replace(/^mac:/, 'MAC ').replace(/^agent:/, 'agent ');
}

export function machineHitDetail(row: MachineRow): string {
  const source = nameSourceLabel(row.name_source);
  return [`Machine ${machineKeyWords(row.key)}`, source ? `name from ${source}` : null]
    .filter((p): p is string => !!p)
    .join(' · ');
}

/** One entity result for the ⌘K palette: an investigation or an alert group
 * matched by rule-name fragment or IP. `detail` is the second line. Two hits
 * with the same label read apart on it (dogfood 2026-10-06, 7.3). */
export interface EntityHit {
  group: 'Investigations' | 'Alerts';
  label: string;
  detail: string;
  to: string;
}

/** The endpoint pair of a flow, for a second line. */
function endpoints(src: string | null | undefined, dst: string | null | undefined): string | null {
  const a = (src ?? '').trim();
  const b = (dst ?? '').trim();
  if (a && b && a !== '\u2014' && b !== '\u2014') return `${a} → ${b}`;
  if (a && a !== '\u2014') return a;
  if (b && b !== '\u2014') return b;
  return null;
}

const CAP = 8;
const MIN_QUERY = 2;

/**
 * Case-insensitive substring search over investigations (name, src/dst IP, id)
 * and alert groups (name, src/dst IP). The palette's static commands cover
 * screens/actions; this covers "the thing I'm looking at" — typing a rule
 * fragment or an IP must find it (dogfood 2026-07-15: "teardrop" → No matches
 * while the rule was on screen). Investigations rank first: they carry a
 * permalink; a group hit lands on the Alerts queue.
 */
export function searchEntities(
  q: string,
  invs: InvestigationRow[],
  groups: AlertGroup[],
): EntityHit[] {
  const query = q.trim().toLowerCase();
  if (query.length < MIN_QUERY) return [];

  const hits: EntityHit[] = [];
  for (const r of invs) {
    if (hits.length >= CAP) break;
    const hay = `${r.name} ${r.host} ${r.dst ?? ''} ${r.id}`.toLowerCase();
    if (!hay.includes(query)) continue;
    const conf = r.conf != null ? ` ${r.conf.toFixed(2)}` : '';
    hits.push({
      group: 'Investigations',
      // The palette renders a plain-text label, so the synth-eval marker rides
      // it as the badge's exact wording — a planted run surfaced by ⌘K must
      // never read as real activity.
      // The verdict is the label the badge shows, never the raw enum.
      label: `${r.name} · ${VERDICT[r.verdict]?.label ?? r.verdict}${conf} · ${r.when}${r.isSynthEval ? ' · Synthetic evaluation data' : ''}`,
      detail: [endpoints(r.host, r.dst), `Investigation ${r.id}`].filter(Boolean).join(' · '),
      to: `/investigation/${r.id}`,
    });
  }
  for (const g of groups) {
    if (hits.length >= CAP) break;
    const hay = `${g.name} ${g.src ?? ''} ${g.dst ?? ''}`.toLowerCase();
    if (!hay.includes(query)) continue;
    hits.push({
      group: 'Alerts',
      label: `${g.name} · ×${g.count} · ${g.sev}`,
      detail: endpoints(g.src, g.dst) ?? 'Alert group',
      to: '/alerts',
    });
  }
  return hits;
}

/** The palette group each server hit sits in. */
export const SERVER_HIT_GROUP: Record<EntitySearchHit['type'], 'Users' | 'Domains' | 'Addresses' | 'Hunts'> = {
  user: 'Users',
  domain: 'Domains',
  address: 'Addresses',
  external_address: 'Addresses',
  hunt: 'Hunts',
};

/**
 * A result set that belongs to one query. The palette shows a set only while
 * the box still holds the query it answers. A set from the previous query
 * stayed pinned above "No matches" on the next keystroke (dogfood 2026-10-06,
 * 7.5).
 */
export interface QueryResult<T> {
  q: string;
  rows: T[];
}

/** The rows of a result set when it answers the query in the box, else none. */
export function rowsFor<T>(result: QueryResult<T>, q: string): T[] {
  return result.q === q.trim() ? result.rows : [];
}

/**
 * The words of a query. Each word must match on its own, so "settings agent"
 * and "lead 11" find what the two words name together. A leading "#" on a
 * number goes: "#11" is 11.
 */
export function queryWords(q: string): string[] {
  return q
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .map((w) => w.replace(/^#(?=\d)/, ''))
    .filter(Boolean);
}

/**
 * Whether every word of a query names one record. `noun` is the type of the
 * record ("campaign", "lead"): that word and its plural match every record.
 * After the noun, a word of digits is the number of the record and nothing
 * else, so "lead 11" finds lead 11 and not lead 110 or a lead on 10.1.10.11.
 * With no noun, a word of digits also matches a part of a field.
 */
function namesRecord(words: string[], noun: string, id: number, fields: string[]): boolean {
  const hay = fields.join(' ').toLowerCase();
  const isNoun = (w: string) => w === noun || w === `${noun}s`;
  const numbered = words.some(isNoun);
  return words.every((w) => {
    if (isNoun(w)) return true;
    if (/^\d+$/.test(w)) return w === String(id) || (!numbered && hay.includes(w));
    return hay.includes(w);
  });
}

/** A palette hit on a campaign or a lead. */
export interface RecordHit {
  group: 'Campaigns' | 'Leads';
  label: string;
  detail: string;
  to: string;
}

/** At most this many campaigns and this many leads in the palette. */
const RECORD_CAP = 5;

/** A record whose number is a word of the query comes first. */
function byNumberFirst<T extends { id: number }>(rows: T[], words: string[]): T[] {
  const exact = (r: T) => (words.includes(String(r.id)) ? 0 : 1);
  return [...rows].sort((a, b) => exact(a) - exact(b));
}

/**
 * The campaigns that a query names: by number ("campaign 1"), by title, or
 * by the name or the address of a party ("10.99"). The palette found hosts
 * and investigations on an address, and not the campaign of that address
 * (review 2026-12-06, shell-w5).
 */
export function searchCampaigns(q: string, rows: CampaignRow[]): RecordHit[] {
  const words = queryWords(q);
  if (q.trim().length < MIN_QUERY || words.length === 0) return [];
  const hits = rows.filter((c) =>
    namesRecord(words, 'campaign', c.id, [
      c.title,
      ...[...c.actors, ...c.targets].flatMap((p) => [p.name ?? '', p.address ?? '']),
    ]),
  );
  return byNumberFirst(hits, words)
    .slice(0, RECORD_CAP)
    .map((c) => ({
      group: 'Campaigns',
      label: c.title,
      detail: [`Campaign ${c.id}`, c.stage ? stageLabel(c.stage) : null, STATUS_LABEL[c.status] ?? c.status]
        .filter(Boolean)
        .join(' · '),
      to: `/campaigns/${c.id}`,
    }));
}

/** The state word of a lead on its second line. */
const LEAD_STATUS_WORD: Record<string, string> = {
  open: 'Open',
  hunting: 'Hunting',
  dismissed: 'Dismissed',
  promoted: 'Promoted',
  fleet_condition: 'Fleet condition',
};

/** "jump01 at 10.20.0.50", or the first entity as stored, or the number. */
function leadLabel(l: Lead): string {
  const value = l.entities[0]?.[1];
  if (!value) return `Lead ${l.id}`;
  const name = l.machine_names?.[value];
  return name && name !== value ? `${name} at ${value}` : value;
}

/**
 * The leads that a query names: by number ("lead 11"), by an entity of the
 * lead ("10.99"), by the host name of an entity ("jump01"), or by the type of
 * an observation. The label is the first entity of the lead, with its host
 * name first when the Hosts data names it, as on the Hunts page. The second line holds the
 * number and the hunt result or the state.
 */
export function searchLeads(q: string, leads: Lead[]): RecordHit[] {
  const words = queryWords(q);
  if (q.trim().length < MIN_QUERY || words.length === 0) return [];
  const hits = leads.filter((l) =>
    namesRecord(words, 'lead', l.id, [
      ...l.entities.flatMap((e) => [e[1] ?? '', l.machine_names?.[e[1] ?? ''] ?? '']),
      ...(l.kind_labels ?? l.kinds),
    ]),
  );
  return byNumberFirst(hits, words)
    .slice(0, RECORD_CAP)
    .map((l) => ({
      group: 'Leads',
      label: leadLabel(l),
      detail: [`Lead ${l.id}`, l.hunt_outcome_label || LEAD_STATUS_WORD[l.status] || l.status].join(' · '),
      to: `/leads/${l.id}`,
    }));
}
