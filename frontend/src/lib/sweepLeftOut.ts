import type { AutoTriageStatus } from './api';

/** The newest alerts of one rule that the plan of a sweep reads
 *  (EVENTS_PER_RULE in soc_ai/webui/autotriage.py). */
export const EVENTS_PER_RULE = 20;

const n = (v: number) => v.toLocaleString('en-US');

/** What the plan of a sweep left out, in sentences (review 3, Q11).
 *
 *  The plan reads the newest 20 alerts of each rule, so a burst over many
 *  machines past those 20 got no investigation, and nothing said so. The cap
 *  of one sweep also cut pairs with no word on the status. An older server
 *  sends neither count, and the list is then empty. */
export function sweepLeftOutSentences(s: Pick<AutoTriageStatus, 'events_not_read' | 'pairs_over_cap'>): string[] {
  const out: string[] = [];
  const unread = s.events_not_read ?? 0;
  if (unread > 0) {
    out.push(
      `The plan did not read ${n(unread)} ${unread === 1 ? 'alert' : 'alerts'} of these rules. ` +
        `It reads the newest ${EVENTS_PER_RULE} alerts of each rule.`,
    );
  }
  const cut = s.pairs_over_cap ?? 0;
  if (cut > 0) {
    out.push(
      `The cap of one sweep left out ${n(cut)} alert ${cut === 1 ? 'pair' : 'pairs'}. The next sweep can take ${cut === 1 ? 'it' : 'them'}.`,
    );
  }
  return out;
}
