import {
  closedByHunt,
  closedOnVerdicts,
  closedOnVerdictsLabel,
  closedOutcomeShort,
  EARLIER_THREAT_LABEL,
  EARLIER_THREAT_SHORT,
  earlierThreat,
  heldByCampaign,
  HUNT_CLOSED_LABEL,
  HUNT_CLOSED_NO_ANSWER_LABEL,
  HUNT_FOUND_NO_THREAT,
  huntQueued,
  LEAD_STATE_LABEL,
  leadState,
  type LeadState,
  overThreatWords,
  REOPENED_LABEL,
  REOPENED_TITLE,
  SHORT_OUTCOME,
} from "../lib/leadState";
import {
  PILL_CLOSED_BY_HUNT,
  PILL_CLOSED_BY_HUNT_NO_ANSWER,
  PILL_CLOSED_ON_VERDICTS,
  PILL_DISMISSED,
  PILL_FLEET_CONDITION,
  PILL_HUNT_QUEUED,
  PILL_HUNT_QUEUED_DEMO,
  PILL_HUNTED,
  PILL_IN_PROGRESS,
  PILL_NEW,
  PILL_PROMOTED,
} from "../lib/tooltips";
import { useDemo } from "../lib/demo";
import { StateChip, stateTone, type StateTone } from "./ui/Chip";
import { type InvestigationCampaign } from "../lib/api";
import { huntOutcome, outcomeLabel, outcomeMeta } from "../lib/labels";
import { leadAnswerSetsTone } from "../lib/leadWords";
import { LEAD_OF_CAMPAIGN_TITLE } from "../lib/campaignWords";

// ---------------------------------------------------------------------------
// The state pill of one lead.
//
// Moved out of components/LeadsStrip.tsx (seams Y11), so Needs you and the
// lead queue import the lead state without the whole leads list.
// LeadsStrip.tsx re-exports every name.
// ---------------------------------------------------------------------------

export const LEAD_STATE_TITLE: Record<LeadState, string> = {
  new: PILL_NEW,
  in_progress: PILL_IN_PROGRESS,
  hunted: PILL_HUNTED,
  dismissed: PILL_DISMISSED,
  promoted: PILL_PROMOTED,
  fleet_condition: PILL_FLEET_CONDITION,
};

// The tone of each state on the StateChip (design system, 2026-12-05,
// finding system-3). A known hunt outcome reads its tone from lib/labels.ts,
// so a threat is never green. In progress is a job in progress. Every other
// state waits on no decision of its own, so it wears no colour of work: a
// colour states a condition and nothing else.
export const LEAD_STATE_TONE: Record<LeadState, StateTone> = {
  new: "neutral",
  in_progress: "info",
  hunted: "neutral",
  dismissed: "neutral",
  promoted: "neutral",
  fleet_condition: "neutral",
};

/** The state pill of one lead. The strip and the lead page render this one
 *  component, so a lead never wears two different words.
 *
 *  `compact` is the pill of a lead row (components/ui/Row): one or two words
 *  in a column of 128 px. The whole words are in `data-label`, and the row
 *  sentence states the answer (review 2026-12-05, hunt-2). */
export function LeadStatePill({
  lead,
  compact = false,
}: {
  compact?: boolean;
  lead: {
    hunt_answer?: string | null;
    status: string;
    hunt_status?: string | null;
    hunt_id?: string | null;
    hunt_outcome_label?: string | null;
    hunt_outcome?: string | null;
    hunt_threat_count?: number;
    true_positive_alerts?: number;
    hunt_queued?: boolean;
    dismissed_reason?: string | null;
    closed_by_hunt_verdicts?: boolean;
    decisions?: {
      action: string;
      by?: string | null;
      reason?: string | null;
    }[];
    campaign?: InvestigationCampaign | null;
    reopened?: boolean;
  };
}) {
  const demo = useDemo();
  const state = leadState(lead);
  // A new lead that closed before reads Reopened. It keeps the state and the
  // actions of a new lead.
  const reopened = state === "new" && lead.reopened === true;
  // A lead of a campaign waits on the campaign. Its pill wears the neutral
  // tone: the blue of New and In progress says that the lead needs somebody.
  const held = heldByCampaign(lead);
  const queued = huntQueued(lead);
  const byHunt = closedByHunt(lead);
  const onVerdicts = closedOnVerdicts(lead);
  // The outcome of the attached hunt, in the words and the colour of the one
  // label map. An earlier threat on record outranks a newer clean answer.
  const key = huntOutcome({
    status: lead.hunt_status,
    outcome: lead.hunt_outcome,
  });
  const worst = state === "hunted" && earlierThreat(lead);
  const toned =
    (state === "hunted" || onVerdicts) && (worst || key)
      ? outcomeMeta(worst ? "threat_found" : key)
      : null;
  // The verdicts set the tone of the pill, over a hunt answer that states the
  // opposite too (decision D-39). The row states both facts in words.
  const split = !worst && leadAnswerSetsTone(lead);
  // An earlier version closed a lead on a hunt that now reads "No answer".
  const byHuntNoAnswer = byHunt && key === "no_answer";
  // A close by the clean-hunt rule is a close with no threat, so it wears the
  // green of done, the same as a close on false-positive verdicts (hunt-5).
  // The compact pill of a closed lead reads the one word "Closed", so it
  // wears one tone: the word "Closed" in grey, green and red read as three
  // states (review 2026-12-06, N3). The row states the outcome in words
  // (closedOutcomeWords), and the lead page pill keeps its colour, because
  // its words name the outcome.
  const closedCompact = compact && (byHunt || onVerdicts);
  // The green of a clean hunt narrows to a lead with no true positive alert:
  // a chip must not contradict a verdict on the same page (decision E-18).
  const overThreat = worst ? undefined : overThreatWords(lead);
  const tone: StateTone =
    closedCompact || ((toned || byHunt) && overThreat)
      ? "neutral"
      : toned && !split
        ? stateTone(toned.tone)
        : byHunt && !byHuntNoAnswer
          ? "ok"
          : held
            ? "neutral"
            : LEAD_STATE_TONE[state];
  // The tail of the pill names who holds the lead next. A finished hunt names
  // the worst outcome on record. A queued hunt names the loop. A closure by
  // the rule is one sentence, with no tail. An older server sends the label
  // alone, and the pill then prints it.
  const outcomeWords = worst
    ? EARLIER_THREAT_LABEL
    : key
      ? outcomeLabel(key)
      : lead.hunt_outcome_label;
  const outcome =
    state === "hunted" && outcomeWords ? ` · ${outcomeWords}` : "";
  const tail = byHunt || onVerdicts ? "" : queued ? " · hunt queued" : outcome;
  const title = byHunt
    ? byHuntNoAnswer
      ? PILL_CLOSED_BY_HUNT_NO_ANSWER
      : PILL_CLOSED_BY_HUNT
    : onVerdicts
      ? PILL_CLOSED_ON_VERDICTS
      : queued
        ? demo
          ? PILL_HUNT_QUEUED_DEMO
          : PILL_HUNT_QUEUED
        : held
          ? LEAD_OF_CAMPAIGN_TITLE
          : reopened
            ? REOPENED_TITLE
            : LEAD_STATE_TITLE[state];
  const head = byHunt
    ? byHuntNoAnswer
      ? HUNT_CLOSED_NO_ANSWER_LABEL
      : HUNT_CLOSED_LABEL
    : onVerdicts
      ? closedOnVerdictsLabel(lead.hunt_outcome_label)
      : reopened
        ? REOPENED_LABEL
        : LEAD_STATE_LABEL[state];
  // "Hunt stopped" states the state and the outcome in one: "Hunted" over a
  // hunt that did not finish says that the hunt read the lead.
  const stopped = state === "hunted" && !worst && key === "could_not_run";
  // "Hunt found no threat" names the hunt, so no "Hunted" stands before it.
  const namesHunt = state === "hunted" && overThreat === HUNT_FOUND_NO_THREAT;
  const full = stopped
    ? SHORT_OUTCOME.could_not_run
    : namesHunt
      ? HUNT_FOUND_NO_THREAT
      : `${head}${tail}`;
  const short =
    byHunt || onVerdicts
      ? "Closed"
      : queued
        ? "Hunt queued"
        : reopened
          ? REOPENED_LABEL
          : state === "hunted"
            ? worst
              ? // One lead wears one word on the row and on the lead page
                // (review 2026-12-06, N1). The red stays.
                EARLIER_THREAT_SHORT
              : overThreat || (key && SHORT_OUTCOME[key]) || LEAD_STATE_LABEL.hunted
            : LEAD_STATE_LABEL[state];
  // The pill of the lead page states the state and the outcome in two or
  // three words, with no period (hunt-5). The whole sentence is in data-label
  // and in the hover, and the brief states the answer.
  const closedShort = closedOutcomeShort(lead);
  const words =
    byHunt || onVerdicts
      ? closedShort
        ? `Closed · ${closedShort}`
        : "Closed"
      : state === "hunted" && !stopped && !namesHunt && short !== LEAD_STATE_LABEL.hunted
        ? `${LEAD_STATE_LABEL.hunted} · ${short}`
        : full;
  return (
    <StateChip
      tone={tone}
      testId="lead-status"
      data-lead-state={state}
      data-reopened={reopened || undefined}
      data-campaign={held || undefined}
      data-label={full}
      title={
        compact || words === full
          ? title
          : `${full}${full.endsWith(".") ? "" : "."} ${title}`
      }
      pulse={state === "in_progress" && !toned}
    >
      {compact ? short : words}
    </StateChip>
  );
}
