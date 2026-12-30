import {
  HUNT_CLEAN_REASON,
  labelTail,
  LEAD_OUTCOME_WORDS,
  leadAnswerSetsTone,
  REASON_LABEL,
} from "./leadWords";
import { type InvestigationCampaign } from "./api";
import { stateWaits } from "./campaignDecision";
import { huntOutcome, outcomeLabel } from "./labels";
import { CLOSE_RULE } from "./tooltips";
import { plural } from "./plural";

// ---------------------------------------------------------------------------
// The state of a lead: pure helpers and words.
//
// Moved out of components/LeadsStrip.tsx (seams Y11), so Needs you and the
// lead queue import the lead state without the whole leads list.
// LeadsStrip.tsx re-exports every name.
// ---------------------------------------------------------------------------

/** The stored status of a fleet condition lead. */
export const FLEET_CONDITION_STATUS = "fleet_condition";

/** The reasons the server accepts. The strip has no lead detail to read them
 *  from, so it carries the list the route validates against. */
export const DISMISS_REASONS = Object.keys(REASON_LABEL);

/** True when a campaign holds the lead and the lead is open. The analyst
 *  decides on the campaign, so the lead asks for no decision of its own. */
export function heldByCampaign(lead: {
  status: string;
  campaign?: InvestigationCampaign | null;
}): boolean {
  return (
    Boolean(lead.campaign) &&
    lead.status !== "dismissed" &&
    lead.status !== "promoted"
  );
}

/** True when a campaign holds the open lead and waits on a decision. */
export function leadCampaignWaits(lead: Parameters<typeof heldByCampaign>[0]): boolean {
  return heldByCampaign(lead) && stateWaits(lead.campaign!);
}

export { HUNT_CLEAN_REASON };

/** The pill names whose conclusion it states: the lead hunt. A pill read
 *  "Closed. No threat confirmed." above a true positive of another
 *  investigation on the card (dogfood 2026-11-17, F12). The words come from
 *  the one outcome map of a lead (lib/leadWords LEAD_OUTCOME_WORDS). */
export const HUNT_CLOSED_LABEL = `Closed. The lead hunt ${LEAD_OUTCOME_WORDS.no_threat}.`;

/** The sentence of a close on false positive verdicts. The hunt stated a
 *  threat, so "found no threat" was false (dogfood 2026-12-27, HHC2-02). The
 *  server prints the same sentence (closed_on_verdicts_label). */
const VERDICTS_CLOSED_LABEL = `Closed. The lead hunt ${LEAD_OUTCOME_WORDS.no_threat_confirmed}.`;

/** An earlier version closed a lead on a hunt that now reads "No answer". The
 *  lead stays closed, and the pill names the result of its hunt (owner
 *  decision 2026-11-23). */
export const HUNT_CLOSED_NO_ANSWER_LABEL = `Closed. The lead hunt ${LEAD_OUTCOME_WORDS.no_answer}.`;

export function closedByHunt(lead: {
  status: string;
  dismissed_reason?: string | null;
}): boolean {
  return (
    lead.status === "dismissed" && lead.dismissed_reason === HUNT_CLEAN_REASON
  );
}

/** True when soc-ai closed the lead because every finding of its hunt has a
 *  verdict (R3-D5). The server sends the flag. A lead page with the history
 *  reads it from the newest close when the flag is absent. */
export function closedOnVerdicts(lead: {
  status: string;
  closed_by_hunt_verdicts?: boolean;
  decisions?: { action: string; by?: string | null; reason?: string | null }[];
}): boolean {
  if (lead.status !== "promoted") return false;
  if (typeof lead.closed_by_hunt_verdicts === "boolean")
    return lead.closed_by_hunt_verdicts;
  const close = [...(lead.decisions ?? [])]
    .reverse()
    .find((d) => d.action === "promoted");
  return close?.by === SYSTEM_HUNT_ACTOR && close?.reason === "finding_verdict";
}

/** The hand the server signs a close on the hunt's verdicts with. */
export const SYSTEM_HUNT_ACTOR = "system:hunt";

/** The pill words of a close on the hunt's verdicts: the verdict count when
 *  the server sends it. */
export function closedOnVerdictsLabel(
  label: string | null | undefined,
): string {
  const words = (label ?? "").trim().replace(/\.$/, "");
  // A clean answer of the lead hunt names the lead hunt. A label with counts
  // keeps its counts.
  if (words === outcomeLabel("no_threat_confirmed")) {
    return VERDICTS_CLOSED_LABEL;
  }
  // A hunt that did not confirm a threat names the lead hunt too, and keeps
  // the count of the findings that need more info. The pill read "Closed. 0
  // confirmed · 1 not judged · of 1 threat finding." beside "Hunt result:
  // confirmed no threat" (study 2026-11-22, D1).
  if (words.startsWith(outcomeLabel("not_confirmed"))) {
    return `Closed. The lead hunt ${labelTail(words)}.`;
  }
  return words ? `Closed. ${words}.` : `Closed. ${CLOSE_RULE}`;
}

/** A hunt that is still going. Any other status is a hunt that has stopped,
 *  and the lead is no longer waiting on it. This is the server's rule for
 *  `needs_decision` too, so the pill and the tab agree: a set of finished
 *  statuses drifted from it, and a cancelled or interrupted hunt sat on the
 *  Needs decision tab while the pill read "In progress" and hid every act.
 *  A hunt that investigates its findings is in progress too: the tab In
 *  progress listed such a lead with the pill "Hunted" (P-09, review 1). The
 *  set equals HUNT_RUNNING_STATUSES of soc_ai/store/leads.py, and
 *  tests/test_hunts_and_leads.py pins the two. */
export const HUNT_RUNNING = new Set(["running", "queued", "investigating"]);

/** The six states of a lead. The state is what the pill says and what the
 *  actions follow. */
export type LeadState =
  | "new"
  | "in_progress"
  | "hunted"
  | "dismissed"
  | "promoted"
  | "fleet_condition";

/** The state of one lead, from the record. A finished hunt reads Hunted:
 *  "Hunting" said the hunt was still running, so a lead that had already been
 *  answered sat in the strip and nobody read the answer. */
export function leadState(lead: {
  status: string;
  hunt_status?: string | null;
  hunt_id?: string | null;
}): LeadState {
  if (lead.status === "dismissed") return "dismissed";
  if (lead.status === "promoted") return "promoted";
  // A fleet condition is a status of its own. Every status this function did
  // not name fell to "new", so 47 of 70 leads on production read "New" and
  // sat in no tab (review 2026-11-12, F1). A hunt or a dismissal moves the
  // lead to another stored status, so this state holds no hunt.
  if (lead.status === FLEET_CONDITION_STATUS) return "fleet_condition";
  if (lead.hunt_status && !HUNT_RUNNING.has(lead.hunt_status)) return "hunted";
  if (lead.status === "hunting" || lead.hunt_status) return "in_progress";
  return "new";
}

/** The word on the pill of a new lead that closed before and opened again.
 *  The lead keeps the state New and its actions. The pill read "New" over a
 *  lead that a hunt closed 49 days before (study 2026-11-22, D7). */
export const REOPENED_LABEL = "Reopened";

export const REOPENED_TITLE =
  "Reopened: the lead closed and opened again. No hunt ran on it since then.";

/** The word on the pill. The outcome of a finished hunt rides beside Hunted,
 *  because "Hunted" alone left an analyst to open the hunt to learn whether it
 *  found anything. */
export const LEAD_STATE_LABEL: Record<LeadState, string> = {
  new: "New",
  in_progress: "In progress",
  hunted: "Hunted",
  dismissed: "Dismissed",
  promoted: "Promoted",
  fleet_condition: "Fleet condition",
};

/** True when the loop owns this lead's next move. Auto-hunt is on, the lead
 *  has never been hunted, and the hunt starts within a minute. Nothing waits
 *  on the analyst, and a bare New pill said the opposite. */
export function huntQueued(lead: {
  status: string;
  hunt_queued?: boolean;
  hunt_status?: string | null;
  hunt_id?: string | null;
  campaign?: InvestigationCampaign | null;
}): boolean {
  // A lead of a campaign waits on no hunt: the hunts of the campaign cover it.
  return (
    lead.hunt_queued === true &&
    leadState(lead) === "new" &&
    !heldByCampaign(lead)
  );
}

/** The words the pill states for a lead whose newest hunt found no threat
 *  while an earlier hunt on the same lead found one. */
export const EARLIER_THREAT_LABEL = "An earlier hunt found a threat";

/** True when an earlier hunt on the lead found a threat and the newest did not.
 *  The pill read the newest hunt alone, so a lead that held a true-positive
 *  exploit read "No threat observed" in green. The worst outcome on record
 *  wins. A newest hunt that found or confirmed a threat is no earlier
 *  threat: the count of threats includes the newest hunt, and the pill read
 *  "Earlier threat" over a threat that the newest hunt confirmed (review
 *  hunt-r1). */
export function earlierThreat(lead: {
  hunt_threat_count?: number;
  hunt_outcome?: string | null;
}): boolean {
  const newest = huntOutcome({ outcome: lead.hunt_outcome });
  return (
    (lead.hunt_threat_count ?? 0) > 0 &&
    newest !== "threat_found" &&
    newest !== "threats_confirmed"
  );
}

/** The short words of the worst-on-record rule: an earlier hunt found a
 *  threat and the newest did not. The red stays, and the words say whose. */
export const EARLIER_THREAT_SHORT = "Earlier threat";

/** The short words of a hunt outcome on the compact pill of a lead row. The
 *  server prints the same words in Related objects (LEAD_PILL_WORDS of
 *  soc_ai/api/webui/routes_hunts.py, pinned by tests/test_hunts_and_leads.py). The
 *  row has a state column of 128 px, and the whole words read in the hover. */
export const SHORT_OUTCOME: Readonly<Record<string, string>> = {
  threat_found: "Threat found",
  threats_confirmed: "Threat confirmed",
  no_threat: "No threat",
  no_threat_confirmed: "No threat",
  not_confirmed: "Not confirmed",
  no_answer: "No answer",
  suspicious: "Suspicious",
  // The words hold for an error, a cancel, a restart and a hunt with no step.
  // The row sentence states which one (decision D-22).
  could_not_run: "Hunt stopped",
};

/** The words of a hunt that found no threat on a lead with a true positive
 *  alert. "No threat" in green contradicted the verdict on the same page
 *  (dogfood 2026-12-27, HHC2-02, decision E-18). */
export const HUNT_FOUND_NO_THREAT = "Hunt found no threat";

/** The short words of a clean result over a true positive alert. A hunt whose
 *  threat findings are all false positives did state a threat, so it reads
 *  the label of the hunt page. The server prints the same words
 *  (LEAD_PILL_OVER_THREAT of soc_ai/api/webui/routes_hunts.py). */
const OVER_THREAT_WORDS: Readonly<Record<string, string>> = {
  no_threat: HUNT_FOUND_NO_THREAT,
  no_threat_confirmed: outcomeLabel("no_threat_confirmed"),
};

/** The short words of a lead whose hunt has a clean result while an alert of
 *  the lead has a true positive verdict. Undefined for each other lead. The
 *  pill with these words wears the neutral tone. */
export function overThreatWords(
  lead: Parameters<typeof closeKeyOf>[0] & { true_positive_alerts?: number },
): string | undefined {
  if ((lead.true_positive_alerts ?? 0) <= 0) return undefined;
  return OVER_THREAT_WORDS[closeKeyOf(lead) ?? ""];
}

/** The outcome of the newest hunt of a lead. A close by the clean-hunt rule is
 *  a close with no threat, whatever an older server sends as the outcome. */
function closeKeyOf(lead: {
  status: string;
  dismissed_reason?: string | null;
  hunt_status?: string | null;
  hunt_outcome?: string | null;
}): string | null {
  const key = huntOutcome({
    status: lead.hunt_status,
    outcome: lead.hunt_outcome,
  });
  return closedByHunt(lead) && key !== "no_answer" ? "no_threat" : key;
}

/** The outcome of a lead that soc-ai closed, in a few words: "No
 *  threat", "Threat confirmed", "No answer". Undefined for a lead that soc-ai
 *  did not close, and for a close whose verdicts oppose the hunt answer (the
 *  row sentence states both facts). */
export function closedOutcomeShort(lead: {
  status: string;
  dismissed_reason?: string | null;
  hunt_status?: string | null;
  hunt_outcome?: string | null;
  hunt_answer?: string | null;
  true_positive_alerts?: number;
  closed_by_hunt_verdicts?: boolean;
  decisions?: { action: string; by?: string | null; reason?: string | null }[];
}): string | undefined {
  const closed =
    closedByHunt(lead) || (closedOnVerdicts(lead) && !leadAnswerSetsTone(lead));
  if (!closed) return undefined;
  const over = overThreatWords(lead);
  if (over) return over;
  const key = closeKeyOf(lead);
  return key ? SHORT_OUTCOME[key] : undefined;
}

/** The name of each action on a lead. The strip and the lead page read the
 *  same words: "Start a hunt" here and "Hunt this lead" there taught an analyst
 *  that the two screens did different things.
 *
 *  A lead offers no "Open an investigation". The hunt investigates what it
 *  finds, so the one manual control of that name sits on a finding with no
 *  investigation (owner, 2026-10-07). "Promote" beside "Hunt" read as two
 *  words for one act. */
export const LEAD_ACTION = {
  hunt: "Hunt this lead",
  /** The same act on a lead whose hunt the loop already owns. The word is
   *  different because the act is: it does not wait for the loop. */
  huntNow: "Hunt now",
  dismiss: "Dismiss",
  viewHunt: "View hunt",
  readHunt: "Read hunt",
  huntAgain: "Hunt again",
  reopen: "Reopen",
  /** A link to an investigation that exists. "Open investigation" sat one
   *  article away from the control that starts one. */
  viewInvestigation: "View investigation",
} as const;

/** A threat the lead's hunt found, for the Dismiss form. `titles` names the
 *  open threat findings when the page holds the hunt. The strip holds only
 *  the outcome, so its list is empty. */
export interface DismissThreat {
  huntId: string | null;
  titles: string[];
  /** True when only an earlier hunt of the lead found the threat, and the
   *  newest hunt found none (review 2026-12-06, hunt-x13). */
  earlier?: boolean;
}

/** The warning above a dismissal of a lead whose hunt found a threat
 *  (R3-I4). Dismiss does not close the finding. */
export function dismissThreatText(threat: DismissThreat): string {
  const [first, ...rest] = threat.titles;
  const named = first
    ? `The hunt of this lead found a threat: ${first.replace(/\.$/, "")}.${
        rest.length
          ? ` It found ${plural(rest.length, "more threat finding")}.`
          : ""
      }`
    : threat.earlier
      ? "An earlier hunt of this lead found a threat."
      : "The hunt of this lead found a threat.";
  return `${named} Dismiss closes the lead. The threat finding stays open on the hunt.`;
}

/** True when a hunt on the lead left a threat finding open: the attached
 *  hunt, or an earlier one. A hunt that did not confirm a threat holds a
 *  threat finding that needs more info, and the lead page names that finding
 *  in the same warning (openThreatTitles). */
export function leadFoundThreat(lead: {
  hunt_outcome?: string | null;
  hunt_threat_count?: number;
}): boolean {
  if ((lead.hunt_threat_count ?? 0) > 0) return true;
  const key = huntOutcome({ outcome: lead.hunt_outcome });
  return (
    key === "threat_found" ||
    key === "threats_confirmed" ||
    key === "not_confirmed"
  );
}

/** True when a hunt on the lead found a threat and the newest hunt did not:
 *  the threat is from an earlier hunt. */
export function leadThreatIsEarlier(lead: {
  hunt_outcome?: string | null;
  hunt_threat_count?: number;
}): boolean {
  if ((lead.hunt_threat_count ?? 0) <= 0) return false;
  const key = huntOutcome({ outcome: lead.hunt_outcome });
  return !(key === "threat_found" || key === "threats_confirmed" || key === "not_confirmed");
}

/** The undo of a dismissal on a lead row: the reopen route of the lead page. */
export const REOPEN_UNDO_LABEL = "Reopen the lead";
