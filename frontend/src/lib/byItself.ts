// The words of what soc-ai did by itself in the range of Needs you (plan
// 1.7.0-rc2, P-03 and P-04). `GET /by-itself` gives the counts and the rows.

import type { ByItselfRow } from '../components/queue/ByItselfList';
import type { ByItself, ByItselfWork } from './api';
import { outcomeMeta } from './labels';

const n = (v: number) => v.toLocaleString('en-US');
const count = (v: number, one: string, many = `${one}s`) => `${n(v)} ${v === 1 ? one : many}`;

function series(parts: readonly string[]): string {
  if (parts.length <= 2) return parts.join(' and ');
  return `${parts.slice(0, -1).join(', ')}, and ${parts[parts.length - 1]}`;
}

/** Each part of the work with a count, the most useful first. */
function parts(d: ByItself): string[] {
  return [
    d.investigated > 0 && `investigated ${count(d.investigated, 'alert')}`,
    d.closed > 0 && `closed ${n(d.closed)}`,
    d.campaigns > 0 && `formed ${count(d.campaigns, 'campaign')}`,
    d.hunts > 0 && `started ${count(d.hunts, 'hunt')}`,
    d.leadsOpened > 0 && `opened ${count(d.leadsOpened, 'lead')}`,
    d.leadsClosed > 0 && `closed ${count(d.leadsClosed, 'lead')}`,
  ].filter((p): p is string => p !== false);
}

/** The button of the counts line: "By itself, soc-ai investigated 23 alerts
 *  and closed 9". The first two parts keep the line short, and the list
 *  states each part. */
export function byItselfWords(d: ByItself): string {
  // "closed 9" needs the noun of the part before it.
  const all = parts(d.investigated > 0 ? d : { ...d, closed: 0 });
  if (d.investigated === 0 && d.closed > 0) all.unshift(`closed ${count(d.closed, 'alert')}`);
  return all.length > 0 ? `By itself, soc-ai ${series(all.slice(0, 2))}` : 'soc-ai did no work by itself';
}

/** "Last 7 days. soc-ai investigated 23 alerts, closed 9, and formed 2 campaigns." */
export function byItselfSummary(range: string, d: ByItself): string {
  const all = parts(d.investigated > 0 ? d : { ...d, closed: 0 });
  if (d.investigated === 0 && d.closed > 0) all.unshift(`closed ${count(d.closed, 'alert')}`);
  return all.length > 0 ? `${range}. soc-ai ${series(all)}.` : `${range}.`;
}

/** ": A; B; and 3 more rules." or "." with no name. A name can hold a comma. */
function names(w: ByItselfWork, noun: string): string {
  const more = w.subjectsTotal - w.subjects.length;
  // The name of a hunt can be a sentence with its full stop.
  const list = [...w.subjects.map((s) => s.replace(/\.$/, '')), ...(more > 0 ? [count(more, `more ${noun}`)] : [])];
  return list.length > 0 ? `: ${list.length > 2 ? `${list.slice(0, -1).join('; ')}; and ${list[list.length - 1]}` : list.join(' and ')}.` : '.';
}

/** " Results: No threat found (2) and Threat found (1)." in the words of the
 *  hunt pages. */
function endings(w: ByItselfWork): string {
  const known = Object.entries(w.endings).filter(([, v]) => v > 0);
  if (known.length === 0) return '';
  return ` Results: ${series(known.map(([key, v]) => `${ENDING_WORDS[key] ?? outcomeMeta(key).label} (${n(v)})`))}.`;
}

/** The endings that the hunt pages have no words for, or other words. */
const ENDING_WORDS: Record<string, string> = { running: 'In progress', not_read: 'Not read' };

const HUNT_WORK: Record<string, string> = {
  hunt_schedule: 'Scheduled hunts',
  hunt_lead: 'Hunts from leads',
  hunt_campaign: 'Hunts from campaigns',
};

function rowWords(w: ByItselfWork): Pick<ByItselfRow, 'work' | 'result'> & { open: string } {
  switch (w.type) {
    case 'investigation':
      return {
        work: 'Investigations',
        result: `Investigated ${count(w.count, 'alert')} of ${count(w.subjectsTotal, 'rule')}${names(w, 'rule')}`,
        open: 'Open Investigations',
      };
    case 'acknowledge':
      return {
        work: 'Automatic acknowledge',
        result:
          `Closed ${count(w.count, 'alert')} in Security Onion as false positive${names(w, 'rule')} ` +
          'Each one keeps its investigation.',
        open: `Review the ${n(w.count)}`,
      };
    case 'campaign':
      return { work: 'Campaigns', result: `Formed ${count(w.count, 'campaign')}${names(w, 'campaign')}`, open: 'Open Campaigns' };
    case 'lead_opened':
      return { work: 'Leads opened', result: `Opened ${count(w.count, 'lead')}${names(w, 'lead')}`, open: 'Open the leads' };
    case 'lead_closed':
      return { work: 'Leads closed', result: `Closed ${count(w.count, 'lead')}${names(w, 'lead')}`, open: 'Open the closed leads' };
    default:
      if (HUNT_WORK[w.type]) {
        return {
          work: HUNT_WORK[w.type],
          result: `Started ${count(w.count, 'hunt')}${names(w, 'subject')}${endings(w)}`,
          open: 'Open the hunts',
        };
      }
      // A type of a newer server.
      return { work: sentenceCase(w.type), result: `soc-ai did this ${count(w.count, 'time')}${names(w, 'name')}`, open: 'Open the list' };
  }
}

/** The part of the work that the page of the link does not list. */
function archivedWords(w: ByItselfWork): string {
  const held = w.archived ?? 0;
  if (held <= 0) return '';
  if (held >= w.count) return w.count === 1 ? ' It is in the archive now.' : ` All ${n(w.count)} are in the archive now.`;
  return held === 1
    ? ' 1 of them is in the archive now, and the page of the link leaves it out.'
    : ` ${n(held)} of them are in the archive now, and the page of the link leaves them out.`;
}

function sentenceCase(code: string): string {
  const words = code.replace(/_/g, ' ').trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** The rows of the list. The link is the `href` of the server as it is. */
export function byItselfRows(d: ByItself): ByItselfRow[] {
  return d.rows.map((w) => {
    const { work, result, open } = rowWords(w);
    return { id: w.type, newestAt: w.at, work, result: `${result}${archivedWords(w)}`, link: { label: open, to: w.href } };
  });
}

const UNKNOWN_WORDS: Record<string, string> = {
  alerts_checked: 'soc-ai does not store how many alerts a sweep checked.',
  superseded_verdicts: 'The list leaves out the verdicts that a newer investigation replaced.',
  inherited_acknowledge_times:
    'The list leaves out the alerts that soc-ai closed on an earlier verdict, because it stores no time for them.',
  acknowledges_in_person_investigations:
    'The list leaves out the alerts that soc-ai closed in an investigation that a person started.',
  catalog_hunts: 'The list leaves out the hunts of the catalog.',
  hunt_opened_investigations: 'The list leaves out the investigations that a hunt opened.',
};

/** What the list cannot say. A code that the console does not know keeps its
 *  own words. */
export function byItselfLimit(codes: readonly string[]): string | null {
  const words = codes.map((c) => UNKNOWN_WORDS[c] ?? `The list leaves out one more fact: ${c.replace(/_/g, ' ')}.`);
  return words.length > 0 ? words.join(' ') : null;
}
