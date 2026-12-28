// The words of one hunt in the fold "Leads and hunts" of a campaign.
//
// They stand apart from campaignWords.ts, which the entry chunk holds. Only
// the campaign page reads these words, so they load with that page.
import { huntStarterLabel } from './campaignWords';
import { plural } from './plural';
import { utcStamp } from './timeRange';
import type { HuntOutcome } from './types';

/** The outcomes that a hunt with no threat finding states after its count. */
const HUNT_OUTCOME_WORDS: { [K in HuntOutcome]?: string } = {
  no_answer: 'no answer',
  suspicious: 'suspicious',
  could_not_run: 'could not run',
};

/** "2 findings, 1 threat finding", "4 findings, no threat finding", "No finding".
 *  A hunt with no answer reads "1 finding, no answer": "no threat finding"
 *  told it as a hunt that found nothing hostile (F8). A stopped hunt with no
 *  finding reads "No finding", because its status states the stop. */
export function huntFindingsWords(findings: number, threats: number, outcome?: HuntOutcome | null): string {
  const result = outcome ? HUNT_OUTCOME_WORDS[outcome] : undefined;
  if (!(findings > 0)) return result && outcome !== 'could_not_run' ? `No finding, ${result}` : 'No finding';
  const second = threats > 0 ? plural(threats, 'threat finding') : (result ?? 'no threat finding');
  return `${plural(findings, 'finding')}, ${second}`;
}

/** The words of one hunt, for its mark and its hover: "Campaign hunt,
 *  2026-10-28 22:52 UTC: 2 findings, 1 threat finding. Complete." */
export function huntMarkWords(
  h: {
    starter: string;
    startedAt: string | null;
    findings: number;
    threatFindings: number;
    outcome?: HuntOutcome | null;
  },
  status: string,
): string {
  return `${huntStarterLabel(h.starter)}, ${utcStamp(h.startedAt)}: ${huntFindingsWords(h.findings, h.threatFindings, h.outcome)}. ${status}.`;
}
