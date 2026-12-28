import { AlertTriangle, ChevronDown, ChevronRight, History, X } from 'lucide-react';
import { Button, ButtonLink } from './ui/Button';
import { BulkBar, pressClearsSelection } from './BulkBar';
import { NavArrow } from './ui/NavArrow';
import { Receipt } from './ui/Receipt';
import { Row } from './ui/Row';
import { SectionHead } from './ui/SectionHead';
import React, { useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';

import {
  ApiError,
  bulkDismissLeads,
  emitNeedsYouChanged,
  bulkDismissLeadsAgain,
  bulkHuntLeads,
  bulkReopenLeads,
  dismissLead,
  getLeadBulkHuntPlan,
  getLeadCounts,
  getLeads,
  getNeedsYou,
  huntLead,
  reopenLead,
  type InvestigationCampaign,
  type Lead,
  type LeadBulkHuntPlan,
  type LeadBulkPress,
  type LeadBulkResult,
  type LeadQuery,
  type LeadStatusFilter,
} from '../lib/api';
import { DemoRefusal, actionsClosed, demoBlocked, demoRefusal, useDemo } from '../lib/demo';
import { huntOutcome, outcomeLabel } from '../lib/labels';
import { formedFromBacktest, holdSentence } from '../lib/leadDecisions';
import { observationsReason } from '../lib/leadReason';
import {
  campaignLeadSentence,
  huntAgainClose,
  huntedSummaries,
  leadPrimary,
  openCampaignWords,
  leadHuntResult,
  leadRowSentence,
  moreEntityWords,
  repeatsAfterCloseLine,
  verdictToDecide,
  withStop,
  CAMPAIGN_REASON_LABEL,
  REASON_LABEL,
  dismissReasonLabel,
  leadClosedWords,
  leadDecisionFacts,
  leadDismissedWords,
  leadReopenedWords,
  type LeadDecisionFacts,
} from '../lib/leadWords';
import { useSession } from '../shell/Session';
import { LeadVerdictAsk } from './LeadVerdictAsk';
import { plural } from '../lib/plural';
import { ago, timeTitle, type PageWindow } from '../lib/timeRange';
import {
  ACTION_HUNT,
  ACTION_HUNT_NOW,
  ACTION_REOPEN,
  CHIP_CLOSED_BY_HUNT,
  CHIP_CLOSED_ON_VERDICTS,
  CHIP_DISMISS_REASON,
  CHIP_LEFT_TO_YOU,
  CHIP_ONE_SIGNAL_REPEATED,
  CHIP_RELATED,
  FLEET_CONDITION_LINE,
  INVESTIGATION_GONE,
  LEAD_ACTION_EFFECT,
  LEAD_LEGEND,
  PILL_FLEET_CONDITION,
  REPEATS_AFTER_CLOSE,
  TAB_ALL,
  TAB_CLOSED,
  TAB_FLEET_CONDITION,
  TAB_IN_PROGRESS,
  TAB_NEEDS_DECISION,
  DISMISS_REASON_EFFECT,
  leadsOfCampaignNote,
  leadsQueuedNote,
} from '../lib/tooltips';
import { useAsync } from '../lib/useAsync';
import { useNeedsYouCount } from '../lib/needsYou';
import { useListSelection } from '../lib/useListSelection';
import { useModalSurface } from '../lib/useModalSurface';
import { isEditableTarget, LEAD_ROW_KEY_HELP, nextFocusIndex, resolveLeadKey } from '../lib/triageKeys';
import { useRowKeyHelp } from '../shell/pageKeys';
import { useOptionalShell } from '../shell/ShellContext';
import { CampaignChip } from './campaign/CampaignChip';
import { Checkbox } from './Controls';
import { HowLeadsWork, leadStatusLegend } from './HowLeadsWork';
import { ToolText } from './ToolText';
import { FilterChip, filterChipClass, filterChipCountClass } from './ListToolbar';
import { EmptyState, ErrorState, SkeletonRows } from './States';
import { DataToken } from './ui/Chip';
import {
  FLEET_CONDITION_STATUS,
  DISMISS_REASONS,
  heldByCampaign,
  HUNT_CLEAN_REASON,
  HUNT_CLOSED_LABEL,
  HUNT_CLOSED_NO_ANSWER_LABEL,
  closedByHunt,
  closedOnVerdicts,
  closedOnVerdictsLabel,
  HUNT_RUNNING,
  type LeadState,
  leadState,
  leadCampaignWaits,
  REOPENED_LABEL,
  REOPENED_TITLE,
  LEAD_STATE_LABEL,
  huntQueued,
  EARLIER_THREAT_LABEL,
  earlierThreat,
  EARLIER_THREAT_SHORT,
  closedOutcomeShort,
  LEAD_ACTION,
  type DismissThreat,
  dismissThreatText,
  leadFoundThreat,
  leadThreatIsEarlier,
  REOPEN_UNDO_LABEL,
} from '../lib/leadState';
import { LeadStatePill } from './LeadStatePill';
import { DismissReasonEffect, DismissLeadForm } from './DismissLeadForm';
import { useChatActionRefresh } from '../lib/chatActions';
import { TimeText } from './TimeText';
import { PressError } from './PressError';
import { useFormInPlace } from '../lib/useInlineConfirmFocus';

// The lead state, the pill and the dismiss form live in their own files
// (seams Y11). The names stay exported here, so every older import works.
export {
  FLEET_CONDITION_STATUS,
  DISMISS_REASONS,
  heldByCampaign,
  HUNT_CLEAN_REASON,
  HUNT_CLOSED_LABEL,
  HUNT_CLOSED_NO_ANSWER_LABEL,
  closedByHunt,
  closedOnVerdicts,
  closedOnVerdictsLabel,
  leadState,
  leadCampaignWaits,
  REOPENED_LABEL,
  REOPENED_TITLE,
  LEAD_STATE_LABEL,
  huntQueued,
  EARLIER_THREAT_LABEL,
  earlierThreat,
  EARLIER_THREAT_SHORT,
  closedOutcomeShort,
  LeadStatePill,
  LEAD_ACTION,
  dismissThreatText,
  leadFoundThreat,
  leadThreatIsEarlier,
  DismissReasonEffect,
  DismissLeadForm,
  REOPEN_UNDO_LABEL,
};
export type { LeadState, DismissThreat };


// ---------------------------------------------------------------------------
// Leads — several observations that together are worth looking at.
//
// A lead is a hunt the system is proposing. The tabs read by what the analyst
// must do, not by what the record holds: Needs decision, In progress, Closed,
// All. The tab is a filter. The pill is the state. The actions follow the
// state. The lead page wears the same pill and the same action names, so it
// imports both from here.
//
// Shadow leads are shown with their flag rather than hidden: the design does
// not let anything here trigger a playbook before a shadow week has been read,
// and a week nobody can read is not a shadow week.
// ---------------------------------------------------------------------------

/** The block the chevron folds. The anchor `leads` stays on the strip, so a
 *  link still reaches the header of a folded section. */
const LEADS_BODY_ID = 'leads-body';

/** The sentence under the shortcut sheet while the lead list has row keys. */
const LEAD_KEY_NOTE =
  'The row keys act on the highlighted lead. h opens a confirm and starts no hunt. The keys do not fire while you type in a field.';

/** The live weight at which a lead forms (soc_ai/hunting/weight.py,
 *  DEFAULT_LEAD_THRESHOLD). The card states it beside the weight at formation,
 *  so the number has a scale (dogfood 2026-10-06). */
export const LEAD_FORMS_AT = 0.85;

/** The hosts one departure may be on before its lead is a fleet condition
 *  (soc_ai/hunting/leads.py, DEFAULT_SPAN_CAP). */
export const LEAD_SPAN_CAP = 8;

/** One label per dismissal reason. The lead page reads the same map, so one
 *  reason reads the same word wherever an analyst meets it. */

/** What a dismissal by an analyst does to the observations, in one line.
 *
 *  The store consumes the observations of a closed lead, and a repeat of one
 *  refreshes the same row, so the repeats stay on the closed lead. A new
 *  observation is a new row, and it can form a new lead at once. No time
 *  window applies. `entity` names the host or the account. */
export function dismissEffect(entity: string | null, opts: { undo?: boolean } = {}): string {
  const on = entity ? ` on ${entity}` : '';
  const effect =
    'The observations on this lead and their repeats form no new lead. ' + `A new observation${on} can form a new lead.`;
  return opts.undo === false ? effect : `${effect} Select Reopen to undo.`;
}

// The reason words live in lib/leadWords.ts. The names stay exported here, so
// the imports of the older callers keep working.
export { CAMPAIGN_REASON_LABEL, REASON_LABEL, dismissReasonLabel };


/** The toast after a dismiss on the Leads list (O6). */
export function dismissedToastWords(id: number, reason: string): string {
  return `Lead ${id} is dismissed. Reason: ${dismissReasonLabel(reason)}.`;
}

/** The reason the grid-gap review writes on each hit it marks benign. No form
 *  offers it, and no lead takes it. The note names the gap and its hours. */
export const GRID_GAP_REASON = 'grid_gap';

/** The line on a hit or an observation that somebody marked benign: "Marked
 *  benign by jordan: A known change. It counts toward no lead." A mark of the
 *  grid-gap review states its note: "Grid gap from ... to ...". */
export function benignLine(mark: {
  dismissed_by?: string | null;
  dismissed_reason?: string | null;
  dismissed_note?: string | null;
}): string {
  const by = mark.dismissed_by ? ` by ${mark.dismissed_by}` : '';
  const reason =
    mark.dismissed_reason === GRID_GAP_REASON
      ? mark.dismissed_note || 'A grid gap'
      : (REASON_LABEL[mark.dismissed_reason ?? ''] ?? mark.dismissed_reason);
  return `Marked benign${by}: ${reason}. It counts toward no lead.`;
}
/** The settle rule closes a lead on a clean hunt only, so the closure names
 *  that outcome in the words of lib/labels.ts. */
export const HUNT_CLOSED_OUTCOME = `${outcomeLabel('no_threat')}.`;
/** The hand the server signs that closure with reads as the product on screen. */
export const HUNT_CLOSED_ACTOR = 'soc-ai';

/** The word each lead status wears on screen. The API values do not change:
 *  they stay open, hunting, dismissed and promoted. */
export const LEAD_STATUS_LABEL: Record<string, string> = {
  open: 'New',
  hunting: 'Hunting',
  dismissed: 'Closed',
  promoted: 'Closed',
  fleet_condition: 'Fleet condition',
};

/** The screen word for one lead status. An unknown status reads as itself. */
export function leadStatusLabel(status: string): string {
  return LEAD_STATUS_LABEL[status] ?? status.replace(/_/g, ' ');
}

/** The word beside the pill on a lead the loop leaves to the analyst. */
export const LEFT_TO_YOU_LABEL = 'left to you';

/** True when the loop starts no hunt on this lead while the setting is on.
 *
 *  The loop takes every new lead but three: a shadow lead, a reopened lead and
 *  a lead with no documents. The server states which by sending `hunt_queued`
 *  false on a lead it will not take, so the rule reads the flag rather than
 *  working the three exclusions out again on the screen.
 *
 *  With the setting off the loop leaves every lead, and a chip on all of them
 *  says nothing about any one of them. */
export function leftToYou(
  lead: { status: string; hunt_queued?: boolean; hunt_id?: string | null; campaign?: InvestigationCampaign | null },
  autoHunt: boolean,
): boolean {
  // The loop leaves a lead of a campaign to the campaign, not to the analyst.
  return autoHunt && lead.hunt_queued === false && lead.status === 'open' && !lead.hunt_id && !heldByCampaign(lead);
}

/** The hover of the backtest chip, in the words of the mark the server stores. */
export const CHIP_FORMED_FROM_BACKTEST =
  'This lead formed from a backtest replay. A backtest replay is a measurement on an alert ' +
  'an analyst already closed. It is not live evidence.';

/** A grey chip on a lead that formed from backtest replays only. The strip and
 *  the lead page render this one chip. */
export function FormedFromBacktestChip({ testId }: { testId?: string }) {
  return (
    <span
      data-testid={testId ?? 'lead-backtest-chip'}
      title={CHIP_FORMED_FROM_BACKTEST}
      className="inline-flex flex-none items-center gap-1 whitespace-nowrap text-meta text-dim"
    >
      {/* A fact of the lead: plain dim text with no box (design system,
          2026-12-05, finding system-3). */}
      <History size={11} strokeWidth={2.25} aria-hidden />
      Formed from a backtest replay
    </span>
  );
}

/** True when the lead counts in the Needs you count of leads: it waits on a
 *  decision of the analyst. A lead that waits on auto-hunt, a lead of a
 *  campaign and a fleet condition wait on no decision of the lead. */
export function waitsOnDecision(lead: Lead): boolean {
  const state = leadState(lead);
  if (heldByCampaign(lead)) return false;
  return state === 'hunted' || (state === 'new' && !huntQueued(lead));
}

/** What a promoted lead reads in place of the View investigation link when the
 *  investigation it names has gone. A label, not a sentence, so it sits with
 *  the other action words; its sentence is `INVESTIGATION_GONE`. */
export const INVESTIGATION_GONE_LABEL = 'The investigation no longer exists';

/** The actions a New lead offers while its hunt sits in the loop's queue.
 *  Hunt drops to a secondary act under its own word, because the hunt is
 *  already coming and this button only makes it come sooner. */
export const LEAD_QUEUED_ACTIONS: string[] = [LEAD_ACTION.dismiss, LEAD_ACTION.huntNow];

/** The actions each state offers, in the order they are read. */
export const LEAD_STATE_ACTIONS: Record<LeadState, string[]> = {
  new: [LEAD_ACTION.hunt, LEAD_ACTION.dismiss],
  in_progress: [LEAD_ACTION.viewHunt],
  hunted: [LEAD_ACTION.readHunt, LEAD_ACTION.dismiss, LEAD_ACTION.huntAgain],
  dismissed: [LEAD_ACTION.reopen],
  promoted: [LEAD_ACTION.reopen, LEAD_ACTION.viewInvestigation],
  fleet_condition: [LEAD_ACTION.hunt, LEAD_ACTION.dismiss],
};

/** The five tabs, in the order an analyst reads them: what waits on a
 *  decision, what is being worked, what is finished, what waits on no
 *  decision, everything. */
export type LeadTab = 'needs_decision' | 'in_progress' | 'closed' | 'fleet_condition' | 'all';

export const LEAD_TABS: { id: LeadTab; label: string; title: string }[] = [
  { id: 'needs_decision', label: 'Needs decision', title: TAB_NEEDS_DECISION },
  { id: 'in_progress', label: 'In progress', title: TAB_IN_PROGRESS },
  { id: 'closed', label: 'Closed', title: TAB_CLOSED },
  { id: 'fleet_condition', label: 'Fleet condition', title: TAB_FLEET_CONDITION },
  { id: 'all', label: 'All', title: TAB_ALL },
];

/** The tabs that hold one state each. With the All tab they are every tab.
 *  Their counts sum to the All count, less the leads that wait on auto-hunt. */
export const LEAD_STATE_TABS: LeadTab[] = ['needs_decision', 'in_progress', 'closed', 'fleet_condition'];

/** The count on each tab, or null for a count the server did not answer. */
export type LeadTabCounts = Record<LeadTab, number | null>;

/** The leads the All tab holds and no other tab holds: new leads that wait
 *  on auto-hunt. Null while a count is missing. Never under 0: the five
 *  counts are five reads, and a lead can move between two of them. */
export function leadsOutsideTabs(
  counts: LeadTabCounts | null | undefined,
  inCampaign = 0,
): number | null {
  if (!counts || counts.all === null) return null;
  let inTabs = 0;
  for (const tab of LEAD_STATE_TABS) {
    const n = counts[tab];
    if (n === null) return null;
    inTabs += n;
  }
  // A lead of a campaign is in no state tab, and it waits on no hunt.
  return Math.max(0, counts.all - inTabs - inCampaign);
}

const isLeadTab = (v: unknown): v is LeadTab => LEAD_TABS.some((t) => t.id === v);

/** One line under the tabs. The four words are a taxonomy, and a taxonomy
 *  nobody can read is a filter an analyst guesses at. */
export const STATUS_LEGEND = LEAD_LEGEND;

/** The legend, with the sentence auto-hunt adds. With the loop on, New no
 *  longer means "hunt it": it means the hunt is coming. */
export function statusLegend(autoHunt: boolean): string {
  return leadStatusLegend(autoHunt);
}

/**
 * Whether the auto-hunt loop is running, read from the leads themselves.
 *
 * `GET /config` carries the `lead_auto_hunt` setting, and it is an admin-only
 * route: an analyst's Hunts page would spend a guaranteed 403 on every load to
 * learn one boolean. So the strip reads the leads it already has. A lead that
 * carries `hunt_queued` is a lead the loop has taken, which only happens while
 * the setting is on.
 *
 * The derivation is one-way on purpose. A queued lead proves the loop runs. No
 * queued lead proves nothing, because the loop may simply have caught up, so
 * the legend keeps its standing words rather than claiming the setting is off.
 */
export function autoHuntOn(leads: readonly { hunt_queued?: boolean }[]): boolean {
  return leads.some((l) => l.hunt_queued === true);
}

/** The older status word, kept for the surfaces that have not moved to the
 *  pill yet. A new surface renders `LeadStatePill` instead: the pill states the
 *  state, the outcome and the sentence that explains both. */
export function leadRowStatus(lead: { status: string; hunt_status?: string | null }): string {
  if (lead.hunt_status && !HUNT_RUNNING.has(lead.hunt_status)) return 'Hunted';
  return leadStatusLabel(lead.status);
}

const EMPTY_STATE: Record<LeadTab, string> = {
  needs_decision:
    'No lead waits on a decision. Every lead is under a hunt, or closed, or none has formed.',
  in_progress: 'No hunt is running on a lead.',
  closed: 'No closed leads. No analyst closed a lead, and soc-ai closed none.',
  fleet_condition: `No fleet condition. No departure is on more than ${LEAD_SPAN_CAP} hosts at one time.`,
  all: 'No leads. No entity has observations of two types, a finding, or a repeated single type.',
};

/** The scope of each tab, in visible words. The Hunts page and the host page
 *  both have a time filter, and the leads follow neither: a backlog keeps its
 *  full scope. The two tabs of open work say "all open". The tabs that hold
 *  closed leads or fleet conditions say "at any age": "All time" is the name
 *  of a preset of the time filter (HHC-33). */
export const TAB_SCOPE: Record<LeadTab, string> = {
  needs_decision: 'all open',
  in_progress: 'all open',
  closed: 'at any age',
  fleet_condition: 'at any age',
  all: 'at any age',
};

/** The tabs that hold history. On the Hunts page they read the window of the
 *  page, on the newest observation of each lead. The two tabs of open work
 *  read every age, because a lead that waits is work at any age (lab round
 *  2026-11-22, WI1). The All tab reads every age too: in the window it read
 *  "All 0" beside "Needs decision 5", and a lead closed a minute ago with
 *  older observations was in no tab (browser walk 2026-11-23, O6). */
export const WINDOWED_LEAD_TABS: ReadonlySet<LeadTab> = new Set<LeadTab>([
  'closed',
  'fleet_condition',
  // The All tab obeys the window of the page (decision 45 of the bulk plan).
  // The two tabs of open work state "at any age" on screen, so the All count
  // beside them reads as a count of the window.
  'all',
]);

/** The tabs of open work. Under a page window they read every age and state
 *  "at any age" on screen. */
export const ANY_AGE_LEAD_TABS: ReadonlySet<LeadTab> = new Set<LeadTab>(['needs_decision', 'in_progress']);

/** The scope words of a tab. With no page window, the words of the host page. */
export function tabScope(tab: LeadTab, windowLabel: string | null): string {
  if (!windowLabel) return TAB_SCOPE[tab];
  return WINDOWED_LEAD_TABS.has(tab) ? windowLabel : 'at any age';
}

/** The empty line of a tab that reads the page window. */
const WINDOW_EMPTY: Partial<Record<LeadTab, string>> = {
  closed: 'No lead closed in the',
  fleet_condition: 'No fleet condition with an observation in the',
};

/** The rule of the window after the empty line of the Closed tab. The list
 *  route reads the newest observation and the time of a dismissal, so a lead
 *  that the analyst dismissed in the window is in the tab (O6, hunt-3). */
// The rule of the window itself is in the hover of the time filter (review
// 2026-12-06, N8). The empty line names the way to every age.
const CLOSED_WINDOW_RULE = 'A wider window on the time filter shows the older closed leads.';

/** The empty line of a tab under a page window. */
export function windowEmptyText(tab: LeadTab, label: string, closedAnyAge: number | null = null): string | null {
  const head = WINDOW_EMPTY[tab];
  if (!head) return null;
  if (tab !== 'closed') return `${head} ${label}.`;
  // The count at any age, so "Closed 0" does not read as no closed lead
  // (review 2026-12-06, hunt-x2).
  const anyAge =
    closedAnyAge && closedAnyAge > 0
      ? ` At any age, ${closedAnyAge} ${closedAnyAge === 1 ? 'lead is' : 'leads are'} closed.`
      : '';
  return `${head} ${label}.${anyAge} ${CLOSED_WINDOW_RULE}`;
}

/** The count beside the heading, in the tab's own word. */
function countText(tab: LeadTab, n: number): string {
  if (tab === 'needs_decision') return `${n} ${n === 1 ? 'needs' : 'need'} a decision`;
  if (tab === 'in_progress') return `${n} in progress`;
  if (tab === 'closed') return plural(n, 'closed lead');
  if (tab === 'fleet_condition') return plural(n, 'fleet condition');
  return plural(n, 'lead');
}

/** The chip of the Archived view of the leads, its hover, and the line over
 *  the view. The Hunts list has the same view (lane D). The leads had no
 *  path to an archived lead after the Undo toast closed (lane D2). */
export const LEADS_ARCHIVED_CHIP = 'Archived';
export const LEADS_ARCHIVED_TITLE =
  'Show the archived leads of this window. Select a lead and press Restore to put it back on the list.';
export const LEADS_ARCHIVED_NOTE =
  'The list shows the archived leads of this window. Restore puts a lead back on the list.';
/** The address param of the view. The hunt list of the same page keeps
 *  `archived` for its own view. */
export const LEADS_ARCHIVED_PARAM = 'leads_archived';

/** The scope of the Archived view with no page window: a host filter
 *  reads every age of the host (review of lane H 2026-12-15). */
function archivedScope(host: boolean): string {
  return host ? 'of this host at any age' : 'at any age';
}

/** The line over the Archived view. With no window the view reads every
 *  age, and the line says so. The line said "of this window" under a host
 *  filter, and the heading of the same view said "at any age". */
export function archivedNoteText(windowLabel: string | null, host: boolean): string {
  return windowLabel
    ? LEADS_ARCHIVED_NOTE
    : `The list shows the archived leads ${archivedScope(host)}. Restore puts a lead back on the list.`;
}

/** The hover of the chip Archived, in the scope of the view. */
export function archivedTitleText(windowLabel: string | null, host: boolean): string {
  return windowLabel
    ? LEADS_ARCHIVED_TITLE
    : `Show the archived leads ${archivedScope(host)}. Select a lead and press Restore to put it back on the list.`;
}

/** The empty line of the Archived view. */
export function archivedEmptyText(windowLabel: string | null, host = false): string {
  if (windowLabel) return `No archived lead has an observation in the ${windowLabel}.`;
  return host ? 'No lead of this host is archived.' : 'No lead is archived.';
}

const HEADING_TITLE =
  'A lead forms in three cases. Two or more types reach a live weight of 0.85. One finding ' +
  'has no benign baseline. One type repeats to a stacked weight of 1.5, and the lead is marked ' +
  'one signal, repeated.';

/** The titles of the open threat findings of a hunt: a threat finding whose
 *  investigation did not clear it as a false positive. */
export function openThreatTitles(
  findings: readonly {
    title: string;
    category?: string;
    verdict?: string | null;
    investigation?: { verdict?: string | null } | null;
  }[],
): string[] {
  return findings
    .filter((f) => (f.category ?? 'threat') === 'threat')
    .filter((f) => (f.verdict ?? f.investigation?.verdict ?? null) !== 'false_positive')
    .map((f) => f.title);
}

/** The receipt of a decision on a lead row: the row stays in place after a
 *  dismissal, with the reason and the way back (review 2026-12-05, hunt-3).
 *  A close on the verdict and a reopen of a closed lead keep the row the
 *  same way (review hunt-r5, review 2026-12-06 hunt-w6). */
export interface LeadReceipt {
  /** The dismiss reason of a dismissal. Empty for the other writes. */
  reason: string;
  at: string | null;
  /** The person who decided: a colleague can have decided first (NY-06).
   *  Undefined with no user name. */
  who: string | undefined;
  /** The write of the row. Absent means a dismissal. */
  kind?: 'dismiss' | 'close' | 'reopen';
  /** A reopen of a dismissed lead: the reason and the note that the undo
   *  sends to the dismiss route again. Null when the close has no dismiss
   *  reason to restore, such as a close by soc-ai. */
  restore?: { reason: string; note: string | null } | null;
}

/** The undo of a reopen on a lead row: the dismiss route, with the reason
 *  and the note of the dismissal that the reopen undid. */
export const DISMISS_AGAIN_LABEL = 'Dismiss again';

/** The dismissal that a reopen of this lead undoes, or null. A close by
 *  soc-ai, such as the clean-hunt rule, a close with the campaign or a close
 *  on the verdicts, has no dismiss reason of an analyst to restore. The
 *  dismiss route refuses the reasons that soc-ai writes. */
export function reopenRestore(lead: Pick<Lead, 'status' | 'dismissed_reason'> & { dismissed_note?: string | null }): {
  reason: string;
  note: string | null;
} | null {
  const reason = lead.status === 'dismissed' ? lead.dismissed_reason : null;
  if (!reason || reason === HUNT_CLEAN_REASON || reason in CAMPAIGN_REASON_LABEL) return null;
  return { reason, note: lead.dismissed_note ?? null };
}

/**
 * One lead on the list, on the shared row (components/ui/Row, design system
 * of 2026-12-05, finding hunt-2).
 *
 * The state column holds the compact pill. The headline is the machine, and
 * it links to the lead page. Line 2 holds the facts of the lead as dim words
 * and one sentence: the answer of the hunt in two lines of 80 characters or
 * less (lib/leadWords.ts leadRowSentence). One dim line over the answer names
 * the activity, because an answer says "this activity" (dogfood 2026-12-25,
 * HHC-19). The weight, the list of observations and the whole answer are on
 * the lead page. Line 3 holds one primary: Read hunt
 * for a hunted lead, Open campaign for a hunted lead whose campaign waits, and
 * Hunt this lead for a lead with no hunt. Dismiss and Hunt again are quiet. The confirm of Hunt again and the Dismiss form open in
 * place of the buttons. A dismissal keeps the row in place with a receipt.
 */
function LeadRow({
  lead,
  autoHunt,
  onChanged,
  selectable = false,
  selected = false,
  onToggleSelect,
  receipt,
  onDismissed,
  onReopened,
  onClosed,
  onRowReopened,
  onRedismissed,
  active = false,
  emphasis = true,
  command = null,
}: {
  lead: Lead;
  /** The keyboard highlight of the list (hunt-17). */
  active?: boolean;
  /** The row holds its primary. Every row that waits on a decision does, on
   *  the Hunts list and on Needs you alike (review 2026-12-06, hunt-w4). A
   *  row that holds a receipt has no primary. */
  emphasis?: boolean;
  /** A row key of the list, for this row. `n` changes on each press. */
  command?: { kind: 'open' | 'dismiss' | 'hunt-again'; n: number } | null;
  /** Whether the loop runs. A lead the loop leaves says so beside its pill,
   *  and only a deployment whose loop runs has such a lead. */
  autoHunt: boolean;
  onChanged: () => void;
  /** The Hunts page selects leads for a bulk press. A host page does not. */
  selectable?: boolean;
  selected?: boolean;
  onToggleSelect?: () => void;
  /** The dismissal of this lead on this page, while the row holds it. */
  receipt?: LeadReceipt | null;
  /** The analyst dismissed the lead on this row. */
  onDismissed?: (decision: LeadDecisionFacts) => void;
  /** The analyst reopened the lead from the receipt. */
  onReopened?: () => void;
  /** The analyst closed the lead on the verdict of its investigation. */
  onClosed?: (decision: LeadDecisionFacts) => void;
  /** The analyst reopened the closed lead on this row. */
  onRowReopened?: (decision: LeadDecisionFacts) => void;
  /** The analyst dismissed the lead again from the receipt of a reopen. */
  onRedismissed?: () => void;
}) {
  const primary = lead.entities[0];
  const navigate = useNavigate();
  // The receipt line names the user, as the receipts of Needs you do.
  const who = useSession().me?.username;
  const [busy, setBusy] = useState(false);
  const [dismissing, setDismissing] = useState(false);
  // Cancel and Escape give the focus back to the button of the form.
  const dismissForm = useFormInPlace(dismissing, () => setDismissing(false));
  const [confirmAgain, setConfirmAgain] = useState(false);
  // Escape closes the confirm, and the focus goes back to Hunt again
  // (V1-H4). The Dismiss form beside it closed on Escape already.
  const huntAgainRef = useRef<HTMLButtonElement>(null);
  // The confirm opens in place of the buttons, so Hunt again is back in the
  // page only after the render that closes the confirm.
  const refocus = useRef(false);
  const closeConfirm = () => {
    refocus.current = true;
    setConfirmAgain(false);
  };
  useEffect(() => {
    if (confirmAgain || !refocus.current) return;
    refocus.current = false;
    huntAgainRef.current?.focus();
  }, [confirmAgain]);
  const [failed, setFailed] = useState<string | null>(null);
  // The sentence of a press that the demo refused: a status, and no fault.
  const [demoNote, setDemoNote] = useState<string | null>(null);
  const state = leadState(lead);
  const queued = huntQueued(lead);
  const held = heldByCampaign(lead);
  const huntPath = lead.hunt_id ? `/hunts/${lead.hunt_id}` : `/leads/${lead.id}`;
  // The row keys of the list. Enter reads the hunt. d opens the Dismiss
  // form, and h opens the confirm of Hunt again: neither writes by itself.
  useEffect(() => {
    if (!command || receipt) return;
    if (command.kind === 'open') {
      navigate(state === 'hunted' || state === 'in_progress' ? huntPath : `/leads/${lead.id}`);
    } else if (command.kind === 'dismiss' && (state === 'new' || state === 'hunted' || state === 'fleet_condition')) {
      setConfirmAgain(false);
      setDismissing(true);
    } else if (command.kind === 'hunt-again' && state === 'hunted') {
      setDismissing(false);
      setConfirmAgain(true);
    }
    // The press is the trigger, so the effect reads the nonce alone.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [command?.n]);
  useEffect(() => {
    if (!active) return;
    const row = document.querySelector(`[data-testid="lead-${lead.id}"]`);
    if (row && typeof row.scrollIntoView === 'function') row.scrollIntoView({ block: 'nearest' });
  }, [active, lead.id]);

  const run = async (work: () => Promise<void>, message: string) => {
    setBusy(true);
    setFailed(null);
    setDemoNote(null);
    try {
      await work();
    } catch (e) {
      const refused = demoRefusal(e);
      if (refused) {
        setDemoNote(refused);
        return;
      }
      // The house refusal shape is {reason, hint}, and the hint is the
      // sentence written for the analyst. The row printed its own "Try again."
      // over it, which told the analyst to repeat the act the server had just
      // refused and named the reason for.
      setFailed(e instanceof ApiError && e.reason ? e.message : message);
    } finally {
      setBusy(false);
    }
  };

  // The strip starts the hunt and opens it.
  const hunt = () =>
    run(async () => {
      const r = await huntLead(lead.id);
      navigate(`/hunts/${r.hunt_id}`);
    }, 'The hunt did not start. Try again.');

  // The row stays with a receipt and the undo (review 2026-12-06, hunt-w6).
  const reopen = () =>
    run(async () => {
      onRowReopened?.(leadDecisionFacts('reopen', await reopenLead(lead.id), who));
      onChanged();
    }, 'The lead was not reopened. Try again.');

  // The undo of the receipt of a reopen: the dismiss route with the reason
  // and the note of the dismissal that the reopen undid.
  const dismissFromReceipt = async (restore: { reason: string; note: string | null }) => {
    try {
      await dismissLead(lead.id, restore.reason, restore.note ?? undefined);
    } catch (e) {
      throw new Error(
        e instanceof ApiError && e.reason ? e.message : `Lead ${lead.id} was not dismissed. Open the lead page and try again.`,
      );
    }
    onRedismissed?.();
    onChanged();
  };

  // The undo of the receipt. A refusal shows in red under the receipt line.
  const reopenFromReceipt = async () => {
    try {
      await reopenLead(lead.id);
    } catch (e) {
      throw new Error(
        e instanceof ApiError && e.reason ? e.message : `Lead ${lead.id} did not reopen. Open the lead page and try again.`,
      );
    }
    onReopened?.();
    onChanged();
  };

  // The hunt result, on every row. The pill states the outcome of a hunted
  // lead only, and the sentence states what the hunt said.
  const huntResult = leadHuntResult(lead);
  // The activity that the finished hunt read, with no observation that is
  // newer than the hunt. A lead with no hunt states it in its one sentence.
  const hunted = huntedSummaries(lead);
  const reason =
    lead.hunt_status && !HUNT_RUNNING.has(lead.hunt_status) ? observationsReason(hunted.summaries, hunted.whole) : '';
  // Why the finished hunt did not settle the lead, and the repeats a closed
  // lead took after the close. The API sent both and the row printed neither.
  const hold = holdSentence(lead);
  const repeats = repeatsAfterCloseLine(lead);
  const closedBySocAi = closedByHunt(lead) || closedOnVerdicts(lead);
  const closedOutcome = closedOutcomeShort(lead);
  // The verdict of an investigation that the open lead waits on (hunt-f2).
  // A campaign that holds the lead owns the decision, so the row asks no
  // close (review hunt-r7).
  const verdictAsk = held ? null : verdictToDecide(lead);
  // The one primary of the lead, from the function the lead page and the
  // hunt page call (round 3, H5).
  const primaryAct = leadPrimary({
    state,
    queued,
    held,
    campaignWaits: leadCampaignWaits(lead),
    verdictToDecide: Boolean(verdictAsk),
    huntOutcome: huntOutcome({ status: lead.hunt_status, outcome: lead.hunt_outcome }),
  });

  // Each control names its lead: a list of controls reads the names alone.
  const named = (words: string) => `${words}: lead ${lead.id}`;
  const quiet = (label: string, onClick: () => void, title?: string, ref?: React.Ref<HTMLButtonElement>) => (
    <Button ref={ref} variant="quiet" size="sm" disabled={busy} onClick={onClick} title={title} aria-label={named(label)}>
      {label}
    </Button>
  );
  const openDismiss = () => {
    setConfirmAgain(false);
    setDismissing((v) => !v);
  };

  // The actions follow the state. A lead already under a hunt offered "Hunt
  // this lead", which starts a second one. A closed lead offered actions the
  // server answers 409 to. One primary for each row.
  let buttons: React.ReactNode = null;
  if (state === 'new' && queued) {
    // A queued lead is one the loop has taken. The analyst closes it, and
    // Hunt drops to a secondary act under its own word for the case where
    // the loop is behind.
    buttons = (
      <>
        {quiet(LEAD_ACTION.dismiss, openDismiss, undefined, dismissForm.openerRef)}
        {quiet(LEAD_ACTION.huntNow, () => void hunt(), ACTION_HUNT_NOW)}
      </>
    );
  } else if (state === 'new') {
    // A lead of a campaign asks for no act: the analyst decides on the
    // campaign. The hunt stays on offer as a secondary act.
    buttons = (
      <>
        <Button
          variant={held ? 'quiet' : emphasis ? 'primary' : 'secondary'}
          size="sm"
          disabled={busy}
          onClick={() => void hunt()}
          title={ACTION_HUNT}
          aria-label={named(LEAD_ACTION.hunt)}
        >
          {LEAD_ACTION.hunt}
        </Button>
        {quiet(LEAD_ACTION.dismiss, openDismiss, undefined, dismissForm.openerRef)}
      </>
    );
  } else if (state === 'fleet_condition') {
    // A fleet condition waits on no decision, so neither act is the primary
    // one. Both stay: the server takes a hunt and a dismissal.
    buttons = (
      <>
        {quiet(LEAD_ACTION.hunt, () => void hunt(), ACTION_HUNT)}
        {quiet(LEAD_ACTION.dismiss, openDismiss, undefined, dismissForm.openerRef)}
      </>
    );
  } else if (state === 'in_progress') {
    buttons = <NavArrow to={huntPath} aria-label={named(LEAD_ACTION.viewHunt)}>{LEAD_ACTION.viewHunt}</NavArrow>;
  } else if (state === 'hunted' && verdictAsk) {
    // The verdict of an investigation of a hunt finding waits on the
    // analyst. The row asks the question of the lead page and the hunt page,
    // with Close the lead as its primary (review 2026-12-05, hunt-f2). Read
    // hunt is the link of the row, as on the lead page.
    buttons = (
      <LeadVerdictAsk
        layout="row"
        leadId={lead.id}
        ask={verdictAsk}
        emphasis={emphasis}
        disabled={busy}
        testId={`lead-verdict-ask-${lead.id}`}
        effectsTestId={`lead-verdict-ask-effects-${lead.id}`}
        onChanged={(write, answer) => {
          // A close keeps the row with a receipt and the undo, as a
          // dismissal does (review hunt-r5).
          if (write === 'close') onClosed?.(leadDecisionFacts('close', answer, who));
          onChanged();
        }}
      >
        {quiet(LEAD_ACTION.dismiss, openDismiss, undefined, dismissForm.openerRef)}
        {/* The row names the way to the hunt, which the question is about.
            Hunt again left the row: five acts on one row was the most of
            any row, and the h key and the lead page keep Hunt again (review
            2026-12-06, hunt-x6). */}
        <NavArrow
          to={huntPath}
          data-testid={`lead-read-hunt-${lead.id}`}
          title={LEAD_ACTION_EFFECT.readHunt}
          aria-label={named(LEAD_ACTION.readHunt)}
        >
          {LEAD_ACTION.readHunt}
        </NavArrow>
      </LeadVerdictAsk>
    );
  } else if (state === 'hunted' && primaryAct === 'hunt-again') {
    // The newest hunt answered nothing. The row asks for Hunt again first,
    // as the lead page and the hunt page do (lib/leadWords.ts leadPrimary,
    // round 3, H5). Read hunt is the link after the acts.
    buttons = (
      <>
        <Button
          ref={huntAgainRef}
          aria-label={named(LEAD_ACTION.huntAgain)}
          variant={emphasis ? 'primary' : 'secondary'}
          size="sm"
          disabled={busy}
          onClick={() => {
            setDismissing(false);
            setConfirmAgain(true);
          }}
        >
          {LEAD_ACTION.huntAgain}
        </Button>
        {quiet(LEAD_ACTION.dismiss, openDismiss, undefined, dismissForm.openerRef)}
        <NavArrow to={huntPath} aria-label={named(LEAD_ACTION.readHunt)}>{LEAD_ACTION.readHunt}</NavArrow>
      </>
    );
  } else if (state === 'hunted') {
    // The campaign of the lead waits on a decision, so the primary opens it,
    // and Read hunt is the link after the acts (decision D-21).
    const openCampaign = primaryAct === 'campaign' && lead.campaign ? lead.campaign : null;
    const words = openCampaign ? openCampaignWords(openCampaign) : LEAD_ACTION.readHunt;
    buttons = (
      <>
        <ButtonLink to={openCampaign ? `/campaigns/${openCampaign.id}` : huntPath} variant={emphasis ? 'primary' : 'secondary'} size="sm" aria-label={named(words)}>
          {words}
        </ButtonLink>
        {quiet(LEAD_ACTION.dismiss, openDismiss, undefined, dismissForm.openerRef)}
        {quiet(
          LEAD_ACTION.huntAgain,
          () => {
            setDismissing(false);
            setConfirmAgain(true);
          },
          undefined,
          huntAgainRef,
        )}
        {openCampaign && <NavArrow to={huntPath} aria-label={named(LEAD_ACTION.readHunt)}>{LEAD_ACTION.readHunt}</NavArrow>}
      </>
    );
  } else if (state === 'dismissed' || state === 'promoted') {
    buttons = (
      <>
        {quiet(LEAD_ACTION.reopen, () => void reopen(), ACTION_REOPEN)}
        {/* A link goes to a page. This lead kept the id of an investigation
            the store no longer holds, so the link promised a page and landed
            on "No such investigation". Where there is no page there is no
            link. */}
        {state === 'promoted' &&
          lead.investigation_id &&
          (lead.investigation_exists === false ? (
            <span className="text-meta text-dim" title={INVESTIGATION_GONE}>
              {INVESTIGATION_GONE_LABEL}
            </span>
          ) : (
            <NavArrow
              to={`/investigation/${encodeURIComponent(lead.investigation_id)}`}
              aria-label={named(LEAD_ACTION.viewInvestigation)}
            >
              {LEAD_ACTION.viewInvestigation}
            </NavArrow>
          ))}
      </>
    );
  }

  // The confirm of Hunt again and the Dismiss form open in place of the
  // buttons, under the pointer (finding system-18).
  const decision = (
    <>
      {confirmAgain ? (
        // A second hunt on one lead is a real thing to want and a common
        // mis-click. The confirm names the hunt that already exists.
        // The sentence is dim, and the two controls of the one decision sit
        // together on the line under it, as in the Dismiss form (review
        // 2026-12-06, N9).
        <div
          className="flex basis-full flex-col gap-2"
          onKeyDown={(e) => {
            if (e.key !== 'Escape') return;
            e.stopPropagation();
            closeConfirm();
          }}
        >
          <span className="max-w-[80ch] text-meta text-dim" data-testid={`lead-hunt-again-confirm-${lead.id}`}>
            This lead has a hunt. Read{' '}
            <Link to={huntPath} className="text-accent hover:underline">
              that hunt
            </Link>{' '}
            first. {huntAgainClose(lead)}
          </span>
          <span className="flex flex-wrap items-center gap-2">
            <Button
              variant="primary"
              size="sm"
              disabled={busy}
              onClick={() => {
                setConfirmAgain(false);
                void hunt();
              }}
              aria-label={named('Start another hunt')}
            >
              Start another hunt
            </Button>
            {/* The keyboard lands on Cancel, so Enter starts nothing and Escape
                closes the confirm. */}
            <Button variant="quiet" size="sm" autoFocus onClick={closeConfirm} aria-label={named('Cancel')}>
              Cancel
            </Button>
          </span>
        </div>
      ) : dismissing ? (
        <div className="min-w-0 basis-full">
          <DismissLeadForm
            leadId={lead.id}
            reasons={DISMISS_REASONS}
            rowName={`lead ${lead.id}`}
            threat={
              leadFoundThreat(lead)
                ? { huntId: lead.hunt_id ?? null, titles: [], earlier: leadThreatIsEarlier(lead) }
                : null
            }
            onCancel={dismissForm.cancel}
            onDone={(reason, answer) => {
              setDismissing(false);
              // The row stays in place with its receipt, and the receipt
              // holds the way back (spec: Receipt). The list reads again
              // under it, and the Closed tab counts the lead at once.
              onDismissed?.(leadDecisionFacts('dismiss', answer, who, reason));
              onChanged();
            }}
          />
        </div>
      ) : (
        buttons
      )}
      {demoNote && (
        <DemoRefusal text={demoNote} className="basis-full" onDismiss={() => setDemoNote(null)} />
      )}
      {failed && (
        <PressError as="span" alert text={failed} className="basis-full text-meta text-danger" />
      )}
    </>
  );

  // Facts of the lead that are no answer: dim words, no box.
  const fact = 'text-meta text-faint';
  const data = (
    <>
      {/* The campaign that holds the lead. The analyst decides on it. */}
      <CampaignChip campaign={lead.campaign} testId={`lead-campaign-chip-${lead.id}`} />
      {/* A replay is a measurement on an alert an analyst already closed. A
          lead it formed reads as live work without the mark. */}
      {formedFromBacktest(lead) && <FormedFromBacktestChip testId={`lead-backtest-chip-${lead.id}`} />}
      {/* The loop starts a hunt on every new lead but three. This is the row
          that carries one of the three, and without it the analyst waits for
          a hunt that never comes. */}
      {leftToYou(lead, autoHunt) && (
        <span data-testid={`lead-left-to-you-${lead.id}`} className={fact} title={CHIP_LEFT_TO_YOU}>
          {LEFT_TO_YOU_LABEL}
        </span>
      )}
      {closedBySocAi ? (
        // The pill of a closed row is one neutral word, so the outcome of the
        // close reads here (review 2026-12-06, N3).
        <span
          data-testid={`lead-closed-by-${lead.id}`}
          className={fact}
          title={closedByHunt(lead) ? CHIP_CLOSED_BY_HUNT : CHIP_CLOSED_ON_VERDICTS}
        >
          closed by {HUNT_CLOSED_ACTOR}
          {closedOutcome ? `: ${closedOutcome.toLowerCase()}` : ''}
        </span>
      ) : (
        lead.status === 'dismissed' &&
        lead.dismissed_reason && (
          <span className={fact} title={CHIP_DISMISS_REASON}>
            reason: {dismissReasonLabel(lead.dismissed_reason)}
          </span>
        )
      )}
      {lead.entities.length > 1 && (
        // K6: counted by what they are. "entity" is the data model.
        <span className={fact}>and {moreEntityWords(lead.entities.slice(1))}</span>
      )}
      {/* One entity is one lead, and a coordinated attack is several leads.
          The link names them on the lead page. */}
      {(lead.related_count ?? 0) > 0 && (
        <Link
          data-testid={`lead-related-${lead.id}`}
          to={`/leads/${lead.id}`}
          title={CHIP_RELATED}
          className="text-meta text-accent hover:underline"
        >
          +{lead.related_count} related
        </Link>
      )}
      {lead.single_signal && (
        <span className={fact} title={CHIP_ONE_SIGNAL_REPEATED}>
          one signal, repeated
        </span>
      )}
      {lead.shadow && (
        <span className={fact} title="Recorded in shadow. No hunt starts from this lead by itself.">
          shadow
        </span>
      )}
      {/* The number that made the lead a fleet condition: the hosts that held
          the departure when the lead formed. */}
      {state === 'fleet_condition' && lead.scope_count > LEAD_SPAN_CAP && (
        <span data-testid={`lead-fleet-span-${lead.id}`} className={fact} title={PILL_FLEET_CONDITION}>
          one departure on {plural(lead.scope_count, 'host')}
        </span>
      )}
    </>
  );

  const hasFacts =
    Boolean(lead.campaign) ||
    formedFromBacktest(lead) ||
    leftToYou(lead, autoHunt) ||
    closedBySocAi ||
    (lead.status === 'dismissed' && Boolean(lead.dismissed_reason)) ||
    lead.entities.length > 1 ||
    (lead.related_count ?? 0) > 0 ||
    Boolean(lead.single_signal) ||
    Boolean(lead.shadow) ||
    (state === 'fleet_condition' && lead.scope_count > LEAD_SPAN_CAP);

  // The sentences under the actions: the campaign that decides the lead, why
  // the hunt did not settle it, the repeats after a close.
  const consequence =
    (held && lead.campaign) || hold || repeats ? (
      <>
        {held && lead.campaign && (
          <span data-testid={`lead-campaign-${lead.id}`} className="text-text-2">
            {campaignLeadSentence(lead.campaign)}
          </span>
        )}{' '}
        {hold && <span data-testid={`lead-hold-${lead.id}`}>{withStop(hold)}</span>}{' '}
        {repeats && (
          <span data-testid={`lead-repeats-${lead.id}`} title={REPEATS_AFTER_CLOSE}>
            {repeats}
          </span>
        )}
      </>
    ) : undefined;

  const decided = Boolean(receipt);
  return (
    <Row
      as="li"
      data-testid={`lead-${lead.id}`}
      data-active={active || undefined}
      active={active}
      decided={decided}
      select={
        selectable && decided ? (
          // A decided row keeps the column, so its text stays in line.
          <span aria-hidden className="block w-4" />
        ) : selectable ? (
          // The checkbox of the bulk press. A button with the checkbox role,
          // as on the other lists: Tab reaches it and space toggles it.
          <Checkbox
            checked={selected}
            onChange={() => onToggleSelect?.()}
            aria-label={`Select lead ${lead.id}`}
            title="Select this lead for a bulk action."
          />
        ) : undefined
      }
      selected={selected}
      state={<LeadStatePill lead={lead} compact />}
      // The wide column holds "Earlier threat" on one line. It wrapped to
      // two lines in the 96 px column.
      stateWidth="wide"
      to={`/leads/${lead.id}`}
      headlineTestId={`lead-headline-${lead.id}`}
      // The link holds the words "Lead N" as its own text, dim, and the
      // machine as a styled datum before them. A test or an analyst that
      // finds "Lead N" finds the link (review 2026-12-06, N5).
      headlineClassName={primary ? 'group text-meta font-normal text-faint' : undefined}
      headline={
        primary ? (
          <>
            {/* The host name leads, with the stored address after it, as on
                the lead page. The row named the address alone (review 2
                E3). */}
            <span
              data-testid={`lead-machine-${lead.id}`}
              className={`mr-1 font-mono text-body font-medium group-hover:text-accent ${decided ? 'text-dim' : 'text-text'}`}
            >
              {lead.machine_names?.[primary[1]] && lead.machine_names[primary[1]] !== primary[1] ? (
                <>
                  {lead.machine_names[primary[1]]}{' '}
                  <span className="font-normal text-faint">{primary[1]}</span>
                </>
              ) : (
                primary[1]
              )}
            </span>{' '}
            Lead {lead.id}
          </>
        ) : (
          <span className="font-mono">{`Lead ${lead.id}`}</span>
        )
      }
      // The sentence leads line 2, and the facts follow on their own line, so
      // a chip never squeezes the sentence into a narrow column.
      sentence={
        decided ? undefined : (
          <>
            {reason && (
              <span data-testid={`lead-reason-${lead.id}`} className="mb-0.5 block">
                {reason}
              </span>
            )}
            <span data-testid={`lead-hunt-result-${lead.id}`} data-hunt-result={huntResult.key}>
              <ToolText text={leadRowSentence(lead, huntResult, { closedBySocAi })} />
            </span>
            {hasFacts && <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1">{data}</span>}
          </>
        )
      }
      decision={decision}
      decisionLabel={`Actions for lead ${lead.id}`}
      consequence={consequence}
      right={
        <span
          className="whitespace-nowrap text-meta text-faint"
          title={lead.formed_at ? timeTitle(lead.formed_at) : undefined}
        >
          formed {ago(lead.formed_at)}
        </span>
      }
      receipt={
        receipt ? (
          receipt.kind === 'reopen' ? (
            <Receipt
              testId={`lead-receipt-${lead.id}`}
              undo={
                receipt.restore
                  ? {
                      label: DISMISS_AGAIN_LABEL,
                      rowName: `lead ${lead.id}`,
                      onUndo: () => dismissFromReceipt(receipt.restore as { reason: string; note: string | null }),
                      testId: `lead-receipt-undo-${lead.id}`,
                    }
                  : undefined
              }
            >
              <TimeText text={leadReopenedWords(lead.id, receipt.who, receipt.at)} />
            </Receipt>
          ) : (
            <Receipt
              testId={`lead-receipt-${lead.id}`}
              undo={{ label: REOPEN_UNDO_LABEL, rowName: `lead ${lead.id}`, onUndo: reopenFromReceipt, testId: `lead-receipt-undo-${lead.id}` }}
            >
              <TimeText text={receipt.kind === 'close'
                ? leadClosedWords(lead.id, receipt.who, receipt.at)
                : leadDismissedWords(lead.id, receipt.reason, receipt.who, receipt.at)} />
            </Receipt>
          )
        ) : undefined
      }
    />
  );
}

// ---------------------------------------------------------------------------
// Bulk decisions on the leads list (owner, 2026-10-20).
//
// Every lead decision was one lead at a time, so ten noise leads on one host
// cost about thirty clicks. The Hunts page selects leads the way the Alerts,
// Investigations and Hosts lists select rows: a checkbox on each row, one box
// for every row on the list, and the shared selection strip, sticky at the top
// of the strip. A press opens a confirm that states what it does, with counts.
// The result line names the outcome of each lead and offers Undo while the
// press can be undone. The server decides each lead again: the plan here
// states what the rows on screen say.
// ---------------------------------------------------------------------------

/** The three bulk acts. There is no bulk promotion: an investigation is one
 *  decision per case. */
export type LeadBulkAction = 'dismiss' | 'hunt' | 'reopen';

/** The hunts one press starts at most, when the server cannot be read. The
 *  server states its own cap (routes_lead_bulk.py, LEAD_BULK_HUNT_CAP). */
export const LEAD_BULK_HUNT_CAP = 3;

/** How long Undo stays on the result line after a press. */
export const LEAD_UNDO_WINDOW_MS = 120_000;
const UNDO_WINDOW_WORDS = '2 minutes';

/** The word on each bulk button. The single row uses the same words. */
export const LEAD_BULK_LABEL: Record<LeadBulkAction, string> = {
  dismiss: LEAD_ACTION.dismiss,
  hunt: 'Hunt',
  reopen: LEAD_ACTION.reopen,
};

/** The bulk acts each tab offers. A lead under a running hunt takes no
 *  decision, so In progress offers none. The Fleet condition tab offers no
 *  bulk hunt: one departure on many hosts is one question, and a hunt for
 *  each host asks it many times. */
export const LEAD_BULK_ACTIONS: Record<LeadTab, LeadBulkAction[]> = {
  needs_decision: ['dismiss', 'hunt'],
  in_progress: [],
  closed: ['reopen'],
  fleet_condition: ['dismiss'],
  all: ['dismiss', 'hunt', 'reopen'],
};

const BULK_TITLE: Record<LeadBulkAction, string> = {
  dismiss: 'Dismiss the selected leads with one reason. The confirm states the count.',
  hunt: `Start one hunt for each selected lead. One press starts at most ${LEAD_BULK_HUNT_CAP} hunts.`,
  reopen: 'Reopen the selected dismissed leads. Each lead goes back to Needs decision.',
};

const BULK_NONE_TITLE: Record<LeadBulkAction, string> = {
  dismiss:
    'No selected lead takes a dismissal. A closed lead, a shadow lead and a lead under a running hunt take none.',
  hunt: 'No selected lead takes a hunt. A closed lead, a shadow lead and a lead under a running hunt take none.',
  reopen: 'No selected lead takes a reopen. Only a dismissed lead reopens in bulk. A shadow lead does not.',
};

/** True while the lead's hunt runs. An investigating hunt still runs: it
 *  investigates its findings. */
function huntInFlight(lead: Lead): boolean {
  return (
    leadState(lead) === 'in_progress' ||
    (lead.hunt_status as string | null | undefined) === 'investigating'
  );
}

/** What a press does with the selected leads, from the rows on screen. */
export interface LeadBulkPlan {
  action: LeadBulkAction;
  /** The leads the press acts on, in list order. */
  act: Lead[];
  /** The leads the press skips, each with the code the server uses. */
  skip: { lead: Lead; code: string }[];
}

function skipCode(action: LeadBulkAction, lead: Lead): string | null {
  if (lead.shadow) return 'shadow';
  const state = leadState(lead);
  const closed = state === 'dismissed' || state === 'promoted';
  if (action === 'reopen') {
    if (!closed) return 'not_closed';
    return state === 'promoted' ? 'promoted' : null;
  }
  if (closed) return 'already_closed';
  return huntInFlight(lead) ? 'hunt_running' : null;
}

export function leadBulkPlan(action: LeadBulkAction, leads: readonly Lead[]): LeadBulkPlan {
  const act: Lead[] = [];
  const skip: { lead: Lead; code: string }[] = [];
  for (const lead of leads) {
    const code = skipCode(action, lead);
    if (code) skip.push({ lead, code });
    else act.push(lead);
  }
  return { action, act, skip };
}

/** "a", "a and b", "a, b and c". */
export function joinWords(parts: readonly string[]): string {
  if (parts.length <= 1) return parts[0] ?? '';
  return `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`;
}

/** The count of each code, in the order the codes first appear. */
function countCodes(codes: readonly string[]): [string, number][] {
  const out = new Map<string, number>();
  for (const code of codes) out.set(code, (out.get(code) ?? 0) + 1);
  return [...out.entries()];
}

/** The words for `n` leads that one skip code names. */
export function skipWords(code: string, n: number, cap: number = LEAD_BULK_HUNT_CAP): string {
  const leads = plural(n, 'lead');
  switch (code) {
    case 'shadow':
      return plural(n, 'shadow lead');
    case 'already_closed':
      return plural(n, 'closed lead');
    case 'not_closed':
      return plural(n, 'open lead');
    case 'hunt_running':
      return `${leads} with a hunt in progress`;
    case 'over_cap':
      return `${leads} over the cap of ${cap}`;
    case 'promoted':
      return `${leads} closed by an investigation`;
    case 'changed':
      return `${leads} that changed after the page loaded`;
    case 'not_found':
      return `${leads} not found`;
    case 'no_dismissal':
      return `${leads} with no dismissal to restore`;
    default:
      return `${leads} with the reason ${code}`;
  }
}

/** Why a skip code holds, for the codes whose words do not say it. */
const SKIP_WHY: Record<string, string> = {
  shadow: 'Decide on a shadow lead from its own row.',
  promoted: 'To reopen a lead that an investigation closed, use the row of that lead.',
};

function skipSentence(plan: LeadBulkPlan): string | null {
  if (!plan.skip.length) return null;
  const groups = countCodes(plan.skip.map((s) => s.code));
  const why = groups.map(([code]) => SKIP_WHY[code]).filter(Boolean);
  return [`The press skips ${joinWords(groups.map(([code, n]) => skipWords(code, n)))}.`, ...why].join(' ');
}

/**
 * Which selected leads the bulk actions of a tab skip, and why, for the bar.
 *
 * The bar read "8 leads selected · Dismiss (2) · Hunt (2)" and gave no reason
 * for the other six: the reason showed only on a button whose count was 0
 * (review 2026-11-12, F4). The sentence comes from the plan the buttons count
 * from, so the two cannot disagree.
 *
 * When every action skips the same leads, one sentence names them. When the
 * actions differ, each action states its own skips. Null when no action
 * skips a lead.
 */
export function bulkExcludedText(
  actions: readonly LeadBulkAction[],
  leads: readonly Lead[],
): string | null {
  const plans = actions.map((action) => {
    const groups = countCodes(leadBulkPlan(action, leads).skip.map((s) => s.code));
    return { action, groups, key: groups.map(([code, n]) => `${code}:${n}`).join(',') };
  });
  const skipping = plans.filter((p) => p.groups.length > 0);
  if (skipping.length === 0) return null;
  const words = (groups: [string, number][]) =>
    joinWords(groups.map(([code, n]) => skipWords(code, n)));
  const sentences: string[] = [];
  if (skipping.length === plans.length && plans.every((p) => p.key === plans[0].key)) {
    const total = plans[0].groups.reduce((sum, [, n]) => sum + n, 0);
    sentences.push(`${words(plans[0].groups)} ${total === 1 ? 'takes' : 'take'} no bulk action.`);
  } else {
    // The actions that skip the same leads share one sentence.
    const byKey = new Map<string, { labels: string[]; groups: [string, number][] }>();
    for (const p of skipping) {
      const entry = byKey.get(p.key) ?? { labels: [], groups: p.groups };
      entry.labels.push(LEAD_BULK_LABEL[p.action]);
      byKey.set(p.key, entry);
    }
    for (const { labels, groups } of byKey.values()) {
      sentences.push(
        `${joinWords(labels)} ${labels.length === 1 ? 'skips' : 'skip'} ${words(groups)}.`,
      );
    }
  }
  const codes = [...new Set(skipping.flatMap((p) => p.groups.map(([code]) => code)))];
  return [...sentences, ...codes.map((code) => SKIP_WHY[code]).filter(Boolean)].join(' ');
}

function offListSentence(offList: number): string | null {
  if (offList <= 0) return null;
  return offList === 1
    ? '1 selected lead left this list after a refresh. The press includes it.'
    : `${offList.toLocaleString()} selected leads left this list after a refresh. The press includes them.`;
}

function leadIdWords(leads: readonly Lead[]): string {
  return `${leads.length === 1 ? 'lead' : 'leads'} ${joinWords(leads.map((l) => String(l.id)))}`;
}

/** The sentences of the Dismiss confirm. */
export function dismissConfirmText(plan: LeadBulkPlan, offList = 0): string[] {
  const n = plan.act.length;
  const out: string[] = [`Dismiss ${plural(n, 'lead')}. Each lead gets the reason and the note below.`];
  const skip = skipSentence(plan);
  if (skip) out.push(skip);
  const off = offListSentence(offList);
  if (off) out.push(off);
  // Name each lead whose hunt found a threat. A count named no lead, and the
  // analyst could not tell which lead to keep (verify 2026-10-20).
  const threats = plan.act.filter(leadFoundThreat);
  if (threats.length === 1) {
    out.push(
      `An earlier hunt of lead ${threats[0].id} found a threat. ` +
        'Dismiss closes the lead. The threat finding stays open on the hunt.',
    );
  } else if (threats.length > 1) {
    out.push(
      `Earlier hunts of ${leadIdWords(threats)} found a threat. ` +
        'Dismiss closes each lead. Each threat finding stays open on its hunt.',
    );
  }
  out.push(
    'The observations on these leads and their repeats form no new lead. A new observation can form a new lead.',
  );
  out.push(`You can undo the dismissal from the result line for ${UNDO_WINDOW_WORDS}.`);
  return out;
}

/** What the Hunt confirm knows about hunt time: the server's plan, a read in
 *  progress, or a failed read. */
export type HuntPlanState = LeadBulkHuntPlan | 'loading' | 'failed';

export function huntCap(plan: HuntPlanState): number {
  return typeof plan === 'object' ? plan.cap : LEAD_BULK_HUNT_CAP;
}

/** The sentences of the Hunt confirm. */
export function huntConfirmText(plan: LeadBulkPlan, huntPlan: HuntPlanState, offList = 0): string[] {
  const cap = huntCap(huntPlan);
  const starts = plan.act.slice(0, cap);
  const rest = plan.act.length - starts.length;
  const out: string[] = [`Start ${plural(starts.length, 'hunt')} on ${leadIdWords(starts)}.`];
  out.push(`Each hunt is a model run. One press starts at most ${cap} hunts.`);
  if (huntPlan === 'loading') out.push('Reading the hunt time of this grid.');
  else if (huntPlan === 'failed') out.push('The console could not read the hunt time of this grid.');
  else if (huntPlan.typical_run == null) out.push('soc-ai has too few finished hunts to state a hunt time.');
  else {
    const t = huntPlan.typical_run;
    const span = t.lowMin === t.highMin ? `about ${t.lowMin}` : `${t.lowMin} to ${t.highMin}`;
    out.push(
      `Hunts on this grid take ${span} minutes. The time comes from the last ${plural(t.samples, 'finished hunt')}.`,
    );
  }
  if (rest > 0) out.push(`Press Hunt again for the other ${plural(rest, 'lead')}.`);
  const again = starts.filter((l) => leadState(l) === 'hunted').length;
  if (again > 0) {
    out.push(
      `${again.toLocaleString()} of these leads ${again === 1 ? 'has' : 'have'} a finished hunt. The press starts another hunt on each.`,
    );
  }
  const skip = skipSentence(plan);
  if (skip) out.push(skip);
  const off = offListSentence(offList);
  if (off) out.push(off);
  out.push('A hunt start has no Undo. You can cancel a hunt on its page.');
  return out;
}

/** The sentences of the Reopen confirm. */
export function reopenConfirmText(plan: LeadBulkPlan, offList = 0): string[] {
  const n = plan.act.length;
  const out: string[] = [
    `Reopen ${plural(n, 'lead')}. Each lead goes back to Needs decision.`,
    'The history of each lead keeps the dismissal.',
  ];
  const skip = skipSentence(plan);
  if (skip) out.push(skip);
  const off = offListSentence(offList);
  if (off) out.push(off);
  out.push(
    `You can undo the reopen from the result line for ${UNDO_WINDOW_WORDS}. ` +
      'Undo dismisses each lead again with its last reason.',
  );
  const byHunt = plan.act.filter(closedByHunt).length;
  if (byHunt > 0) {
    out.push(`Undo leaves open ${plural(byHunt, 'lead')} that soc-ai closed after a clean hunt.`);
  }
  return out;
}

/** The Undo a press offers: the write that reverses it, for the leads it
 *  wrote, with their change tokens. */
interface LeadBulkUndo {
  kind: 'reopen' | 'dismiss_again';
  ids: number[];
  seen: Record<string, string | null>;
  until: number;
}

/** One line in the sticky bar: a press, the Undo of a press, or a refusal. */
export interface LeadBulkEntry {
  result?: LeadBulkResult;
  /** How many leads the press sent. */
  sent: number;
  /** The dismissal reason of a Dismiss press. */
  reason?: string;
  /** Set on the answer of an Undo: the act it reversed. */
  undoOf?: 'dismiss' | 'reopen';
  /** A refusal of the whole press, or a failed Undo. */
  error?: string;
  undo?: LeadBulkUndo | null;
}

function undoFor(result: LeadBulkResult, now: number): LeadBulkUndo | null {
  const tokens = (rows: { id: number; updated_at?: string | null }[]) =>
    Object.fromEntries(rows.map((d) => [String(d.id), d.updated_at ?? null]));
  if (result.action === 'dismiss' && result.done.length) {
    return {
      kind: 'reopen',
      ids: result.done.map((d) => d.id),
      seen: tokens(result.done),
      until: now + LEAD_UNDO_WINDOW_MS,
    };
  }
  if (result.action === 'reopen') {
    // A close by the settle rule carries the rule's reason, and no analyst
    // dismissal can restore it.
    const back = result.done.filter((d) => DISMISS_REASONS.includes(d.previous_reason ?? ''));
    if (!back.length) return null;
    return {
      kind: 'dismiss_again',
      ids: back.map((d) => d.id),
      seen: tokens(back),
      until: now + LEAD_UNDO_WINDOW_MS,
    };
  }
  return null;
}

/** The sentence of the result line. */
export function bulkResultText(entry: LeadBulkEntry): string {
  if (!entry.result) return entry.error ?? '';
  const r = entry.result;
  const done = r.done.length;
  const of =
    done === entry.sent ? plural(done, 'lead') : `${done.toLocaleString()} of ${plural(entry.sent, 'lead')}`;
  const parts: string[] = [];
  if (r.action === 'dismiss') {
    const label = REASON_LABEL[entry.reason ?? ''] ?? entry.reason ?? '';
    parts.push(`Dismissed ${of} as "${label}".`);
  } else if (r.action === 'reopen') {
    parts.push(entry.undoOf === 'dismiss' ? `Undid the dismissal of ${of}.` : `Reopened ${of}.`);
  } else if (r.action === 'dismiss_again') {
    parts.push(`Undid the reopen of ${of}. Each lead has its last reason again.`);
  } else {
    parts.push(`Started ${plural(done, 'hunt')}.`);
  }
  if (r.skipped.length) {
    const cap = r.cap ?? LEAD_BULK_HUNT_CAP;
    const groups = countCodes(r.skipped.map((s) => s.reason));
    parts.push(`Skipped ${joinWords(groups.map(([code, n]) => skipWords(code, n, cap)))}.`);
  }
  if (r.failed.length) {
    parts.push(
      r.failed.length === 1
        ? '1 failed. It stays selected. Try it again.'
        : `${r.failed.length.toLocaleString()} failed. They stay selected. Try them again.`,
    );
  }
  if (entry.error) parts.push(entry.error);
  return parts.join(' ');
}

const CONFIRM_TITLE: Record<LeadBulkAction, string> = {
  dismiss: 'Dismiss leads',
  hunt: 'Hunt leads',
  reopen: 'Reopen leads',
};

/** The confirm of a bulk press. Escape and Cancel close it. A Dismiss takes
 *  one reason and one optional note for every lead. */
function LeadBulkConfirm({
  action,
  plan,
  offList,
  busy,
  onCancel,
  onConfirm,
}: {
  action: LeadBulkAction;
  plan: LeadBulkPlan;
  offList: number;
  busy: boolean;
  onCancel: () => void;
  onConfirm: (reason?: string, note?: string) => void;
}) {
  const [reason, setReason] = useState('');
  const [note, setNote] = useState('');
  const [huntPlan, setHuntPlan] = useState<HuntPlanState>('loading');
  useEffect(() => {
    if (action !== 'hunt') return;
    let alive = true;
    getLeadBulkHuntPlan()
      .then((p) => alive && setHuntPlan(p))
      .catch(() => alive && setHuntPlan('failed'));
    return () => {
      alive = false;
    };
  }, [action]);
  // The confirm keeps the modal contract: the row keys of the page under it
  // stop, focus moves in and comes back, and Tab stays inside (review
  // 2026-12-06, shell-r2). The capture handler below owns Escape.
  const dialogRef = useRef<HTMLDivElement>(null);
  useModalSurface({ open: true, onClose: onCancel, containerRef: dialogRef });
  // Esc cancels. Capture phase, so a drawer behind the confirm stays open.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      e.stopPropagation();
      onCancel();
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [onCancel]);

  const sentences =
    action === 'dismiss'
      ? dismissConfirmText(plan, offList)
      : action === 'hunt'
        ? huntConfirmText(plan, huntPlan, offList)
        : reopenConfirmText(plan, offList);
  const count = action === 'hunt' ? Math.min(plan.act.length, huntCap(huntPlan)) : plan.act.length;
  const goLabel =
    action === 'hunt'
      ? `Start ${plural(count, 'hunt')}`
      : `${LEAD_BULK_LABEL[action]} ${plural(count, 'lead')}`;
  const ready = count > 0 && !busy && (action !== 'dismiss' || !!reason);
  const reasonId = 'lead-bulk-reason';
  return (
    <div
      className="fixed inset-0 z-[70] flex items-center justify-center"
      style={{ background: 'rgba(0,0,0,.65)' }}
      onClick={(e) => {
        if (e.target === e.currentTarget) onCancel();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={CONFIRM_TITLE[action]}
        data-testid="lead-bulk-confirm"
        ref={dialogRef}
        className="relative w-[500px] max-w-[calc(100vw-32px)] rounded-panel border p-6"
        style={{ background: 'rgb(var(--surface-card))', borderColor: 'rgb(var(--border-2))' }}
      >
        <div className="mb-4 text-body font-semibold">{CONFIRM_TITLE[action]}</div>
        <div
          className="mb-4 flex items-start gap-2 rounded-control border px-3 py-2.5 text-body leading-[1.5]"
          style={
            action === 'hunt'
              ? { borderColor: 'rgba(210,153,34,.4)', background: 'rgba(210,153,34,.08)', color: '#e3b341' }
              : { borderColor: 'rgba(148,163,184,.32)', background: 'rgba(148,163,184,.08)', color: '#cbd5e1' }
          }
        >
          <AlertTriangle size={13} className="mt-px flex-none" />
          <div data-testid="lead-bulk-confirm-text" className="space-y-1.5">
            {sentences.map((line) => (
              <p key={line}>{line}</p>
            ))}
          </div>
        </div>
        {action === 'dismiss' && (
          <div className="mb-5 flex flex-wrap items-center gap-2 text-body">
            <label htmlFor={reasonId}>Reason</label>
            <select
              id={reasonId}
              // The keyboard lands on the reason. No reason is chosen when the
              // confirm opens, so one key press dismisses nothing.
              autoFocus
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              className="rounded-control border border-border bg-surface-2 px-2 py-1"
            >
              <option value="">Choose a reason</option>
              {DISMISS_REASONS.map((r) => (
                <option key={r} value={r} title={DISMISS_REASON_EFFECT[r]}>
                  {REASON_LABEL[r] ?? r}
                </option>
              ))}
            </select>
            <input
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Note, optional"
              aria-label="Note, optional"
              className="min-w-[200px] flex-1 rounded-control border border-border bg-surface-2 px-2 py-1"
            />
            <DismissReasonEffect reason={reason} />
          </div>
        )}
        <div className="flex justify-end gap-2.5">
          <button
            type="button"
            // The keyboard lands on Cancel when there is no reason to choose,
            // so Enter starts nothing.
            autoFocus={action !== 'dismiss'}
            onClick={onCancel}
            className="rounded-control border border-border-strong bg-surface-3 px-4 py-2 text-body font-semibold text-text-2 hover:text-text"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={!ready}
            onClick={() => onConfirm(reason || undefined, note.trim() || undefined)}
            className="rounded-control border border-accent bg-accent/15 px-4 py-2 text-body font-semibold text-[#cfe0ff] hover:bg-accent/25 disabled:opacity-50"
          >
            {busy ? 'Working' : goLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

/** The result line of the last press, in the sticky bar. It stays until the
 *  analyst closes it or a new press replaces it. Undo stays for the window. */
function LeadBulkResultLine({
  entry,
  undoBusy,
  onUndo,
  onClose,
}: {
  entry: LeadBulkEntry;
  undoBusy: boolean;
  onUndo: () => void;
  onClose: () => void;
}) {
  const [open, setOpen] = useState(false);
  const r = entry.result;
  const detail = r
    ? [
        ...(r.action === 'hunt'
          ? r.done.map((d) => ({ id: d.id, text: 'The hunt started.', hunt: d.hunt_id ?? null }))
          : []),
        ...r.skipped.map((s) => ({ id: s.id, text: s.hint, hunt: null as string | null })),
        ...r.failed.map((f) => ({ id: f.id, text: f.hint, hunt: null as string | null })),
      ]
    : [];
  const undo = entry.undo;
  return (
    <div
      data-testid="leads-bulk-result"
      role="status"
      className="mb-2 rounded-panel border border-accent-deep bg-surface-3 px-3 py-2 text-body text-text-2"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="min-w-0 flex-1 break-words">{bulkResultText(entry)}</span>
        {detail.length > 0 && (
          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            aria-expanded={open}
            className="flex items-center gap-1 text-meta font-semibold text-accent hover:underline"
          >
            {open ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
            {open ? 'Hide detail' : 'Show detail'}
          </button>
        )}
        {undo && (
          <button
            type="button"
            onClick={onUndo}
            disabled={undoBusy}
            title={
              undo.kind === 'reopen'
                ? 'Reopen the leads this press dismissed. A lead that changed after the press stays dismissed.'
                : 'Dismiss the reopened leads again with their last reason. A lead that changed after the press stays open.'
            }
            className="flex items-center gap-1.5 rounded-control border border-warn/40 px-3 py-1.5 text-body font-semibold text-warn hover:bg-warn/10 disabled:opacity-60"
          >
            {undoBusy ? 'Undoing' : `Undo (${undo.ids.length})`}
          </button>
        )}
        <button
          type="button"
          onClick={onClose}
          disabled={undoBusy}
          aria-label="Close the bulk result"
          title={undo ? 'Close this result. After you close it, you cannot undo the press from this page.' : 'Close this result.'}
          className="flex flex-none items-center rounded-control p-1 text-faint hover:text-text disabled:opacity-60"
        >
          <X size={13} />
        </button>
      </div>
      {open && detail.length > 0 && (
        <ul className="mt-1.5 space-y-0.5 text-meta text-dim">
          {detail.map((d) => (
            <li key={`${d.id}-${d.text}`}>
              <Link to={`/leads/${d.id}`} className="text-accent hover:underline">
                Lead {d.id}
              </Link>
              : {d.text}
              {d.hunt && (
                <>
                  {' '}
                  <Link
                    to={`/hunts/${encodeURIComponent(d.hunt)}`}
                    aria-label={`Open the hunt of lead ${d.id}`}
                    className="font-semibold text-accent hover:underline"
                  >
                    Open the hunt
                  </Link>
                </>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** The Hunts page with the leads of one host, on the All tab. "all leads"
 *  on a host page opened every lead of the estate (dogfood 2026-10-19,
 *  R4-I2). */
export function leadsHref(entityKey: string, label?: string | null): string {
  const p = new URLSearchParams();
  p.set(LEAD_ENTITY_PARAM, entityKey);
  if (label?.trim()) p.set(LEAD_ENTITY_LABEL_PARAM, label.trim());
  p.set('leads', 'all');
  return `/hunts?${p.toString()}#leads`;
}

/** The Hunts page parameters of the host filter. */
export const LEAD_ENTITY_PARAM = 'lead_entity';
export const LEAD_ENTITY_LABEL_PARAM = 'lead_entity_label';

export function LeadsStrip({
  entityKey: hostKey,
  entityLabel,
  className,
  status: firstTab = 'needs_decision',
  noun = 'host',
  paramBound = false,
  window: pageWindow,
  onRows,
  collapsed = false,
  onToggleCollapsed,
  rowKeys = false,
}: {
  /** The list takes the row keys of lib/triageKeys.ts (hunt-17). The Leads
   *  tab of the Hunts page turns them on. */
  rowKeys?: boolean;
  /** The entity the strip is mounted on. The server keeps the leads that name
   *  it, under every key of its machine: a lead on the host name belongs on
   *  the address's page too. */
  entityKey?: string;
  /** The name of the host, for the filter chip on the Hunts page. */
  entityLabel?: string | null;
  className?: string;
  /** The tab the strip opens on. A host page opens on All, because a lead
   *  under a hunt and a lead already closed both belong to the host. */
  status?: LeadTab;
  /** The word for the thing the strip is mounted on. A user account is not a
   *  host, and the heading said host on both. */
  noun?: string;
  /** On the Hunts page the tab lives in the address, so a reload keeps it and
   *  the Needs-you strip can jump straight to it. On a host page the strip
   *  holds its own tab: the address there describes the host. */
  paramBound?: boolean;
  /** The window of the page. The tabs that hold history read it, and the
   *  tabs of open work read every age. With none, every tab reads every age. */
  window?: PageWindow;
  /** The rows on screen, for a block below that has to say something about
   *  them. The hunt list uses it to name the leads that reach a hunt older
   *  than its window. One fetch, read twice. */
  onRows?: (rows: Lead[]) => void;
  /** The fold of the section. The page holds it, because a Needs-you link has
   *  to open this block before it scrolls to it. */
  collapsed?: boolean;
  /** When the page passes this, the header carries the chevron. */
  onToggleCollapsed?: () => void;
} = {}) {
  const [params, setParams] = useSearchParams();
  // On the Hunts page a host page link names one host. The strip keeps the
  // leads that name it until the analyst clears the chip.
  const paramEntity = paramBound ? (params.get(LEAD_ENTITY_PARAM) ?? '').trim() : '';
  const paramEntityLabel = (params.get(LEAD_ENTITY_LABEL_PARAM) ?? '').trim() || paramEntity;
  const entityKey = hostKey || paramEntity || undefined;
  const clearEntity = () => {
    const search = new URLSearchParams(params);
    search.delete(LEAD_ENTITY_PARAM);
    search.delete(LEAD_ENTITY_LABEL_PARAM);
    setParams(search, { replace: true });
  };
  const [localTab, setLocalTab] = useState<LeadTab>(firstTab);
  const wanted = params.get('leads');
  const tab: LeadTab = paramBound
    ? isLeadTab(wanted)
      ? wanted
      : 'needs_decision'
    : localTab;
  const setTab = (next: LeadTab) => {
    if (!paramBound) {
      setLocalTab(next);
      return;
    }
    const search = new URLSearchParams(params);
    if (next === 'needs_decision') search.delete('leads');
    else search.set('leads', next);
    setParams(search, { replace: true });
  };

  // The Archived view (`?leads_archived=only`). It lives in the address on
  // the Hunts page, so a reload keeps it. Restore is a press of the bulk
  // bar, so only the page with the bulk bar offers the view.
  const archivedOnly = paramBound && params.get(LEADS_ARCHIVED_PARAM) === 'only';
  const setArchivedOnly = (on: boolean) => {
    const search = new URLSearchParams(params);
    if (on) search.set(LEADS_ARCHIVED_PARAM, 'only');
    else search.delete(LEADS_ARCHIVED_PARAM);
    setParams(search, { replace: true });
  };

  const [reload, setReload] = useState(0);
  // A chat card changed records: read the leads again (lib/chatActions.ts).
  useChatActionRefresh(() => setReload((n) => n + 1));
  // The leads the analyst dismissed on this list, with the place of the row.
  // The row stays in place with its receipt after the list reads again, so
  // nothing moves under the pointer and the way back stays on the page
  // (review 2026-12-05, hunt-3). A new tab or a new host starts a new list.
  // `leaves` is true when the write takes the lead off this tab: a dismissal
  // or a close on a tab of open leads, a reopen on the Closed tab.
  const [receipts, setReceipts] = useState<
    Map<number, { lead: Lead; index: number; receipt: LeadReceipt; countAt?: number | null; leaves?: boolean }>
  >(
    () => new Map(),
  );
  // A host filter keeps every lead of the host. The host page link promises
  // all the leads of the host, and the scope words say "at any age".
  const win = paramEntity ? undefined : pageWindow;
  const queryOf = (t: LeadTab, inWindow = Boolean(win) && WINDOWED_LEAD_TABS.has(t)) => {
    const q: LeadQuery = {};
    if (entityKey) q.entity = entityKey;
    if (win && inWindow) Object.assign(q, win.bounds());
    return Object.keys(q).length ? q : undefined;
  };
  // 60 s, the cadence the hits block runs at. A lead forms on the profile sweep
  // and on every triage verdict, so 5 minutes was long enough for the strip to
  // disagree with the block beside it.
  //
  // On a host page the server keeps the leads that touch this host. The strip
  // read the newest 50 leads of the estate and filtered them here, so a host
  // lead older than those 50 never showed (2026-10-14).
  // The key of the read that the rows answer. After a press on a tab the
  // rows of the old tab stay until the new read answers, and an empty old
  // tab put its empty sentence under the head of a tab of 5 leads for up to
  // 900 ms (review 2026-12-07, objects-y3). The list shows its skeleton rows
  // until the read of the present key answers.
  const readKey = `${archivedOnly ? 'archived' : tab}|${reload}|${entityKey ?? ''}|${win?.key ?? ''}`;
  const answeredKeyRef = useRef<string | null>(null);
  // The key on screen now. useAsync drops a slow answer of an older key, so
  // that answer must not write its key either: it put the skeleton rows over
  // the answered empty list of the newer tab until the next poll (review
  // 2026-12-07, stale-key).
  const presentKeyRef = useRef(readKey);
  presentKeyRef.current = readKey;
  const leads = useAsync(
    async () => {
      const key = readKey;
      // The Archived view reads every status of the window: an archived lead
      // is in no tab of open work.
      const got = archivedOnly
        ? await getLeads('all', queryOf('all', Boolean(win)), { archived: 'only' })
        : await (() => {
            const q = queryOf(tab);
            return q ? getLeads(tab as LeadStatusFilter, q) : getLeads(tab as LeadStatusFilter);
          })();
      if (key === presentKeyRef.current) answeredKeyRef.current = key;
      return got;
    },
    [tab, reload, entityKey, win?.key, archivedOnly],
    { refetchInterval: 60_000 },
  );
  const readPending = leads.loading || answeredKeyRef.current !== readKey;
  // The true total of every tab. The rows stop at the server's limit, and the
  // heading counted the rows, so it never said more than 50. Each tab states
  // its count, so an analyst sees where every lead is without a click on each
  // tab: the tabs summed to 23 of 70 leads on production, and nothing said so
  // (review 2026-11-12, F1). A failed count is null, and its tab then states
  // no number. `async` turns a throw into a rejection.
  // The leads of the All tab that an active campaign holds, from the same read.
  const inCampaignRef = useRef(0);
  // The closed leads at any age, from the same read, for the empty line of
  // the Closed tab under a page window.
  const closedAnyAgeRef = useRef<number | null>(null);
  // With a page window, the two tabs of open work and the All tab state every
  // age, and the sum that finds the leads of no tab needs them in the window too.
  const openInWindowRef = useRef<{
    needs_decision: number | null;
    in_progress: number | null;
    all: number | null;
  } | null>(null);
  // One read answers every tab: one at any age, and with a page window one
  // more in the window. A host page sent a count for each tab, and the server
  // expanded the host to every key of its machine for each one (host page
  // speed, 2026-11-24).
  const tabCounts = useAsync(
    async (): Promise<LeadTabCounts> => {
      const read = async (inWindow: boolean) => {
        try {
          const q = queryOf('all', inWindow);
          return q ? await getLeadCounts(q) : await getLeadCounts();
        } catch {
          return null;
        }
      };
      const [anyAge, inWin] = await Promise.all([read(false), win ? read(true) : null]);
      const total = (answer: typeof anyAge, t: LeadTab) => answer?.counts?.[t as LeadStatusFilter]?.total ?? null;
      // The campaign count joins the sum, so it reads the window of the sum.
      const ofSum = win ? inWin : anyAge;
      if (ofSum) inCampaignRef.current = ofSum.counts?.all?.in_campaign ?? 0;
      closedAnyAgeRef.current = total(anyAge, 'closed');
      openInWindowRef.current = win
        ? { needs_decision: total(inWin, 'needs_decision'), in_progress: total(inWin, 'in_progress'), all: total(inWin, 'all') }
        : null;
      return Object.fromEntries(
        LEAD_TABS.map((t) => [t.id, total(win && WINDOWED_LEAD_TABS.has(t.id) ? inWin : anyAge, t.id)]),
      ) as LeadTabCounts;
    },
    [reload, entityKey, win?.key],
    { refetchInterval: 60_000 },
  );
  // The count of the Archived view, in the window of the page.
  const archivedCount = useAsync(
    async (): Promise<number | null> => {
      if (!archivedOnly) return null;
      try {
        const q = queryOf('all', Boolean(win));
        const answer = await getLeadCounts(q, { archived: 'only' });
        return answer.counts?.all?.total ?? null;
      } catch {
        return null;
      }
    },
    [archivedOnly, reload, entityKey, win?.key],
    { refetchInterval: 60_000 },
  );
  // The caller's callback, held in a ref so an inline arrow function in the
  // parent does not re-fire the effect below on every render.
  const onRowsRef = useRef(onRows);
  onRowsRef.current = onRows;
  const rows = leads.data ?? [];
  const tabCount = archivedOnly ? (archivedCount.data ?? null) : (tabCounts.data?.[tab] ?? null);
  // A lead dismissed here leaves every tab but Closed and All at the press.
  // The count of the server comes with the next poll, up to 3 s later, and
  // the header read "7 need a decision" while the tab, the sidebar and the
  // bell read 6 (round 3, H6). Until the count of the server moves, the
  // header takes each such lead off.
  // A reopen on the Closed tab takes the lead off that tab the same way
  // (review 2026-12-06, hunt-w6).
  const leaves = tab !== 'closed' && tab !== 'all';
  const leftHere = [...receipts.values()].filter((r) => r.leaves && r.countAt === tabCount).length;
  const listed = rows.filter((r) => !receipts.get(r.id)?.leaves).length;
  const totalCount = tabCount !== null ? Math.max(tabCount - leftHere, listed) : listed;
  // A lead that leaves an open tab at a press lands on Closed. The Closed
  // pill waited for the next count read, about 1 s after the other counts
  // moved (review 2026-12-06, hunt-x2). Until the count of the server moves,
  // the pill takes each such lead in.
  const closedPending = leaves ? leftHere : 0;
  const pillCount = (t: LeadTab, n: number): number => (t === 'closed' ? n + closedPending : n);
  // The short word of the page window, as the time filter prints it: "7d".
  const windowShort = win ? (/^\d+[mhd]$/.test(win.key) ? win.key : 'window') : '';
  const pillTitle = (t: LeadTab, title: string): string => {
    if (!win) return title;
    return WINDOWED_LEAD_TABS.has(t)
      ? `${title} The count reads the ${win.label}.`
      : `${title} The count holds leads at any age.`;
  };
  // The leads no tab but All holds. They wait on auto-hunt.
  const inCampaign = tabCounts.data ? inCampaignRef.current : 0;
  const openInWindow = tabCounts.data ? openInWindowRef.current : null;
  const outsideTabs = leadsOutsideTabs(
    tabCounts.data && openInWindow ? { ...tabCounts.data, ...openInWindow } : tabCounts.data,
    inCampaign,
  );
  // The rows, to the block that asked for them. The effect keys on the loaded
  // list, so a render the poll did not change does not re-announce it.
  const loaded = leads.data;
  useEffect(() => {
    if (loaded) onRowsRef.current?.(rows);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loaded]);
  const onHost = Boolean(hostKey);
  // The server states the setting. A queued lead is the fallback for an
  // older server: reading the rule off the queue said "off" the moment the
  // queue was empty, and the note under the header then said the opposite of
  // what the deployment does.
  const needsYou = useAsync(() => getNeedsYou().catch(() => null), [reload]);
  const autoHunt =
    typeof needsYou.data?.lead_auto_hunt === 'boolean'
      ? needsYou.data.lead_auto_hunt
      : autoHuntOn(leads.data ?? []);

  // ---- bulk decisions ------------------------------------------------------
  // The Hunts page only. A host page links to the Hunts page with the host
  // filter, and the bulk press runs there.
  const selectable = paramBound;
  const demo = useDemo();
  // A row that holds a receipt takes no part in a bulk press: its box shows
  // clear, and select-all took it, so a bulk Reopen sent the lead that the
  // analyst had dismissed a moment before (review parity-r6).
  const pickable = rows.filter((r) => !receipts.has(r.id));
  const sel = useListSelection(pickable.map((r) => String(r.id)));
  // The last row read for each lead. A selected lead that left the list after
  // a refresh keeps its row here, so the press still sends its change token
  // and the strip counts it as not on this page.
  const known = useRef(new Map<string, Lead>());
  for (const r of rows) known.current.set(String(r.id), r);
  const selectedLeads = sel.ids
    .map((id) => known.current.get(id))
    .filter((l): l is Lead => l !== undefined);
  // A new tab or a new host filter is a new list. The selection does not
  // follow it: a press acts on the list the analyst is reading.
  const clearSelection = sel.clear;
  useEffect(() => {
    clearSelection();
    setReceipts(new Map());
  }, [tab, entityKey, archivedOnly, clearSelection]);
  // The rows on screen: the list as read, with each decided row in its place.
  const shown: { lead: Lead; receipt: LeadReceipt | null }[] = rows.map((lead) => ({
    lead,
    receipt: receipts.get(lead.id)?.receipt ?? null,
  }));
  for (const [id, held] of [...receipts].sort((a, b) => a[1].index - b[1].index)) {
    if (!rows.some((r) => r.id === id)) shown.splice(Math.min(held.index, shown.length), 0, { lead: held.lead, receipt: held.receipt });
  }
  // The keyboard highlight and the row key that waits on the highlighted row.
  const shell = useOptionalShell();
  const [focusedId, setFocusedId] = useState<number | null>(null);
  const [command, setCommand] = useState<{ id: number; kind: 'open' | 'dismiss' | 'hunt-again'; n: number } | null>(null);
  const focusedIndex = focusedId == null ? -1 : shown.findIndex((r) => r.lead.id === focusedId);
  // The shell shortcut sheet lists the row keys while the key layer is on.
  useRowKeyHelp(LEAD_ROW_KEY_HELP, LEAD_KEY_NOTE, rowKeys && !collapsed);
  useEffect(() => {
    if (!rowKeys || collapsed) return;
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      // Enter on a focused control presses that control.
      if (e.key === 'Enter' && target && /^(A|BUTTON|SUMMARY)$/.test(target.tagName)) return;
      const row = focusedIndex >= 0 ? shown[focusedIndex] : undefined;
      const action = resolveLeadKey(e, {
        paletteOpen: shell?.paletteOpen ?? false,
        modalOpen: shell?.modalOpen ?? false,
        keyHelpOpen: shell?.shortcutsOpen ?? false,
        targetIsEditable: isEditableTarget(target),
        rowCount: shown.length,
        hasFocusedRow: row !== undefined,
      });
      if (!action) return;
      e.preventDefault();
      if (action.kind === 'move') {
        const next = nextFocusIndex(focusedIndex, action.delta, shown.length);
        setFocusedId(shown[next]?.lead.id ?? null);
        return;
      }
      if (!row) return;
      if (action.kind === 'toggle-select') {
        if (!row.receipt) sel.toggle(String(row.lead.id));
        return;
      }
      setCommand((c) => ({ id: row.lead.id, kind: action.kind, n: (c?.n ?? 0) + 1 }));
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });
  // hunt-f13: the receipt showed at the press, and the sidebar, the Hunts tab
  // and Needs you kept the old count until the next read. The strip marks the
  // count as Needs you does (lib/needsYou.tsx). A read that holds the write
  // ends the mark.
  const { mark } = useNeedsYouCount();
  // A decided lead leaves the bulk set: its row holds a receipt.
  const dropSelected = (id: number) => {
    if (sel.isSelected(String(id))) sel.toggle(String(id));
  };
  const holdReceipt = (lead: Lead, receipt: LeadReceipt, leavesTab: boolean) => {
    dropSelected(lead.id);
    // The values of this render, read at the call (the updater reads no ref).
    const index = rows.findIndex((r) => r.id === lead.id);
    const countAt = tabCount;
    setReceipts((m) => {
      const next = new Map(m);
      next.set(lead.id, { lead, index, receipt, countAt, leaves: leavesTab });
      return next;
    });
  };
  const dismissedHere = (lead: Lead, { who, at, reason }: LeadDecisionFacts) => {
    if (waitsOnDecision(lead)) mark?.('leads_needing_decision', -1);
    holdReceipt(lead, { reason, who, at, kind: 'dismiss' }, leaves);
  };
  // Close the lead on a row (review hunt-r5).
  const closedHere = (lead: Lead, { who, at }: LeadDecisionFacts) => {
    if (waitsOnDecision(lead)) mark?.('leads_needing_decision', -1);
    holdReceipt(lead, { reason: '', who, at, kind: 'close' }, leaves);
  };
  // Reopen on a closed row (review 2026-12-06, hunt-w6).
  const rowReopenedHere = (lead: Lead, { who, at }: LeadDecisionFacts) => {
    holdReceipt(
      lead,
      { reason: '', who, at, kind: 'reopen', restore: reopenRestore(lead) },
      tab === 'closed',
    );
  };
  // The undo of a reopen ended the receipt.
  const redismissedHere = (id: number) => {
    setReceipts((m) => {
      const next = new Map(m);
      next.delete(id);
      return next;
    });
  };
  const reopenedHere = (id: number) => {
    const held = receipts.get(id);
    if (held && waitsOnDecision(held.lead)) mark?.('leads_needing_decision', 1);
    setReceipts((m) => {
      const next = new Map(m);
      next.delete(id);
      return next;
    });
  };
  const [confirm, setConfirm] = useState<{ action: LeadBulkAction; leads: Lead[]; offList: number } | null>(
    null,
  );
  const opener = useRef<HTMLElement | null>(null);
  const [bulk, setBulk] = useState<LeadBulkEntry | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [undoBusy, setUndoBusy] = useState(false);
  // Undo ends with its window. The line stays until the analyst closes it.
  const undoUntil = bulk?.undo?.until;
  useEffect(() => {
    if (!undoUntil) return;
    const t = window.setTimeout(
      () => setBulk((b) => (b?.undo?.until === undoUntil ? { ...b, undo: null } : b)),
      Math.max(0, undoUntil - Date.now()),
    );
    return () => window.clearTimeout(t);
  }, [undoUntil]);

  const closeConfirm = () => {
    setConfirm(null);
    opener.current?.focus();
  };
  const openConfirm = (action: LeadBulkAction, el: HTMLElement) => {
    opener.current = el;
    setConfirm({ action, leads: selectedLeads, offList: sel.offPageCount });
  };
  const failedMessage = (e: unknown) =>
    e instanceof ApiError && e.reason
      ? e.message
      : 'The console got no answer. Read the list again to see what changed.';
  const undoFailedMessage = (e: unknown) =>
    e instanceof ApiError && e.reason
      ? `The undo did not complete. ${e.message} The list below shows the state of each lead now.`
      : 'The undo did not complete. The console got no answer. The list below shows the state of each lead now.';

  const runPress = async (reason?: string, note?: string) => {
    if (!confirm) return;
    const blocked = confirm.action === 'hunt' ? demoBlocked(demo) : actionsClosed(demo);
    if (blocked) {
      setBulk({ sent: 0, error: blocked });
      closeConfirm();
      return;
    }
    const press: LeadBulkPress = {
      ids: confirm.leads.map((l) => l.id),
      expected: confirm.leads.length,
      seen: Object.fromEntries(confirm.leads.map((l) => [String(l.id), l.updated_at])),
    };
    setBulkBusy(true);
    try {
      const result =
        confirm.action === 'dismiss'
          ? await bulkDismissLeads(press, reason ?? '', note)
          : confirm.action === 'reopen'
            ? await bulkReopenLeads(press)
            : await bulkHuntLeads(press);
      // The leads that did not land stay selected, so "try them again" is
      // one press.
      const failed = result.failed.map((f) => String(f.id));
      if (failed.length) sel.select(failed);
      else sel.clear();
      setBulk({ result, sent: press.ids.length, reason, undo: undoFor(result, Date.now()) });
    } catch (e) {
      setBulk({ sent: press.ids.length, error: failedMessage(e) });
    } finally {
      setBulkBusy(false);
      setConfirm(null);
      setReload((n) => n + 1);
    }
  };

  const runUndo = async () => {
    const entry = bulk;
    const undo = entry?.undo;
    if (!entry?.result || !undo) return;
    const blocked = actionsClosed(demo);
    if (blocked) {
      setBulk({ ...entry, error: blocked });
      return;
    }
    setUndoBusy(true);
    try {
      const press: LeadBulkPress = { ids: undo.ids, expected: undo.ids.length, seen: undo.seen };
      const result =
        undo.kind === 'reopen' ? await bulkReopenLeads(press) : await bulkDismissLeadsAgain(press);
      setBulk({
        result,
        sent: undo.ids.length,
        undoOf: entry.result.action === 'dismiss' ? 'dismiss' : 'reopen',
        undo: null,
      });
    } catch (e) {
      // The line says that the undo failed, and offers it no more. The list
      // reads the leads again below, so it shows the state of each lead
      // (verify 2026-10-20, V3-N8).
      setBulk({ ...entry, undo: null, error: undoFailedMessage(e) });
    } finally {
      setUndoBusy(false);
      setReload((n) => n + 1);
    }
  };

  const selecting = selectable && sel.count > 0;
  // Dismiss goes through the bulk bar, with Archive (decision 19 of the bulk
  // plan). Hunt and Reopen keep their own confirm here.
  // The Archived view offers Restore only.
  const bulkActions = archivedOnly ? [] : LEAD_BULK_ACTIONS[tab].filter((a) => a !== 'dismiss');
  // The selected leads for the bulk bar. `seen` is the change token that the
  // page read: the server skips a lead that changed since.
  const bulkTargets = selectedLeads.map((l) => ({
    type: 'lead' as const,
    id: String(l.id),
    seen: l.updated_at ?? undefined,
  }));
  // The selected leads a press skips, with the reason, in the bar.
  const bulkExcluded = selecting ? bulkExcludedText(bulkActions, selectedLeads) : null;

  // A host page drops the panel only when the host holds no lead at all. It
  // hid the panel when the tab on screen was empty, so a press on
  // "Needs decision 0" took the panel and its tabs away until a reload
  // (review 2026-12-06, objects-x1). An empty tab keeps the head and the
  // tabs and states its empty sentence. With no count, the first tab (All on
  // a host page) stands for the host. A row on screen always keeps the panel.
  const allCount = tabCounts.data?.all ?? null;
  const hostHasNoLead =
    Boolean(leads.data) && rows.length === 0 && (allCount === 0 || (allCount === null && tab === firstTab));
  if (onHost && hostHasNoLead) return null;
  return (
    <div
      id={paramBound ? 'leads' : undefined}
      className={`${className ?? 'mb-4'} rounded-panel border border-border bg-surface-1`}
      data-testid="leads-strip"
    >
      {/* The head of the list: the select-all box, then the one section
          head of the console (seams Y4): the name, the count with its
          window in the note role, and the tabs and links at the right. The
          strip kept its own recipe: a 13 px name with the count in the same
          line of text. The count and its window show once on the page
          (review 2026-12-05, hunt-7). */}
      {/* The selection of the leads goes to the one bar at the bottom of the
          window, so a tick moves no row under the pointer. The strip sat in
          the flow above the list and moved each row down 75 px (review
          2026-12-06, hunt-x12). It then lay over this head row (bulk-chat
          round 2). */}
      {/* The box is as tall as the line of the title and stands at the top,
          so it stays on that line when the filters wrap under it (HHC-36). */}
      <div className="relative flex min-h-[54px] flex-wrap items-start gap-x-3 gap-y-2 border-b border-border-2 px-4 py-3">
        {/* The box selects every lead on the list. A bulk action takes the
            selected leads. */}
        {selectable && !collapsed && pickable.length > 0 && (
          <span data-testid="leads-select-all" className="inline-flex min-h-7 items-center">
            <Checkbox
              checked={sel.allVisibleSelected}
              indeterminate={!sel.allVisibleSelected && sel.someVisibleSelected}
              onChange={sel.toggleAll}
              aria-label={`Select the ${plural(pickable.length, 'lead')} on this list`}
              title="Select every lead on this list. A bulk action takes the selected leads."
            />
          </span>
        )}
        <SectionHead
          flush
          className="min-w-0 flex-1"
          testId="leads-heading"
          titleTestId="leads-title"
          title={
            <span className="whitespace-nowrap" title={HEADING_TITLE}>
              {onHost ? `Leads on this ${noun}` : 'Leads'}
            </span>
          }
          note={
            leads.data ? (
              archivedOnly ? (
                <>
                  {plural(totalCount, 'archived lead')} ·{' '}
                  <span data-testid="leads-scope">{win?.label ?? 'at any age'}</span>
                </>
              ) : (
                <>
                  {countText(tab, totalCount)} · <span data-testid="leads-scope">{tabScope(tab, win?.label ?? null)}</span>
                </>
              )
            ) : undefined
          }
          open={onToggleCollapsed ? !collapsed : undefined}
          onToggle={onToggleCollapsed}
          controls={onToggleCollapsed ? LEADS_BODY_ID : undefined}
          toggleLabel={onToggleCollapsed ? `${collapsed ? 'Expand' : 'Collapse'} Leads` : undefined}
          actions={
            <>
              {/* The tabs filter a list. A folded section has none, so they go
                  with it and the count in the heading keeps the tab's own word. */}
              {!collapsed && !archivedOnly && (
                <span className="inline-flex flex-wrap items-center gap-x-1 gap-y-0.5">
                  {LEAD_TABS.map((t) => (
                    <button
                      key={t.id}
                      type="button"
                      aria-pressed={tab === t.id}
                      onClick={() => setTab(t.id)}
                      title={pillTitle(t.id, t.title)}
                      // The one filter chip of the console (seams 2026-12-06, S8).
                      className={filterChipClass(tab === t.id)}
                    >
                      {t.label}
                      {typeof tabCounts.data?.[t.id] === 'number' && (
                        // The heading states the count of the active tab in words,
                        // so its chip keeps the number for a screen reader only
                        // (review 2026-12-06, hunt-7: one count, once).
                        <span
                          data-testid={`leads-tab-count-${t.id}`}
                          className={
                            tab === t.id && leads.data ? 'sr-only' : filterChipCountClass(tab === t.id)
                          }
                        >
                          {pillCount(t.id, tabCounts.data[t.id] as number)}
                        </span>
                      )}
                      {/* A pill that reads the page window names it. The
                          other pills count every age, and a row of bare
                          numbers mixed the two (review 2026-12-06, hunt-x2). */}
                      {typeof tabCounts.data?.[t.id] === 'number' && win && WINDOWED_LEAD_TABS.has(t.id) && (
                        <span
                          data-testid={`leads-tab-window-${t.id}`}
                          className={tab === t.id && leads.data ? 'sr-only' : 'text-micro text-faint'}
                        >
                          {`· ${windowShort}`}
                        </span>
                      )}
                      {/* The two tabs of open work read every age under a
                          page window, and they say so on screen. A hover
                          mark alone did not state it (decision 45). */}
                      {win && ANY_AGE_LEAD_TABS.has(t.id) && (
                        <span data-testid={`leads-tab-anyage-${t.id}`} className="text-micro text-faint">
                          · at any age
                        </span>
                      )}
                    </button>
                  ))}
                </span>
              )}
              {/* The Archived view, as on the hunt list of the same page.
                  The press puts the tabs away, and a second press brings
                  them back. */}
              {selectable && !collapsed && (
                <FilterChip
                  testId="leads-archived-chip"
                  label={LEADS_ARCHIVED_CHIP}
                  active={archivedOnly}
                  title={archivedTitleText(win?.label ?? null, Boolean(paramEntity))}
                  onClick={() => {
                    sel.clear();
                    setArchivedOnly(!archivedOnly);
                  }}
                />
              )}
              {paramEntity && (
                <span data-testid="leads-entity-filter" className="inline-flex items-center gap-1">
                  <DataToken title={`The list shows the leads of ${paramEntityLabel}.`}>Host: {paramEntityLabel}</DataToken>
                  <Button variant="quiet" size="sm" aria-label="Clear the host filter" onClick={clearEntity} icon={<X size={12} />} />
                </span>
              )}
              {onHost && hostKey && (
                <NavArrow data-testid="leads-host-link" to={leadsHref(hostKey, entityLabel)}>
                  open in Hunts
                </NavArrow>
              )}
            </>
          }
        />
        {/* The four state tabs and these counts sum to the All count. */}
        {!collapsed && archivedOnly && (
          <span data-testid="leads-archived-note" className="basis-full text-meta text-dim">
            {archivedNoteText(win?.label ?? null, Boolean(paramEntity))}
          </span>
        )}
        {!collapsed && !archivedOnly && ((outsideTabs !== null && outsideTabs > 0) || inCampaign > 0) && (
          <span className="basis-full text-meta text-dim">
            {outsideTabs !== null && outsideTabs > 0 && (
              <span data-testid="leads-queued-note">{leadsQueuedNote(outsideTabs)}</span>
            )}{' '}
            {inCampaign > 0 && <span data-testid="leads-campaign-note">{leadsOfCampaignNote(inCampaign)}</span>}
          </span>
        )}
      </div>
      {/* The one bar at the bottom of the window: the count, Dismiss and
          Archive or Restore with the counts of the server, Hunt and Reopen
          with their own confirm, and Clear. It stays mounted, so a press in
          the background shows its progress and Stop after the selection is
          clear. */}
      {selectable && (
        <BulkBar
          testId="leads-bulk-bar"
          scope="leads"
          targets={bulkTargets}
          allMatching={null}
          matchingTotal={sel.count}
          verbs={archivedOnly ? ['restore'] : ['dismiss', 'archive']}
          onDone={(press) => {
            if (pressClearsSelection(press)) sel.clear();
            setReload((n) => n + 1);
            emitNeedsYouChanged();
          }}
          selection={{
            count: sel.count,
            // One form of the count on each page: "1 selected" (dogfood
            // round 2, R2-BAR-08).
            offPageCount: sel.offPageCount,
            onClearOffPage: sel.clearOffPage,
            onClear: sel.clear,
          }}
          extra={bulkActions.length > 0 ? (
            <>
              {bulkActions.map((action) => {
                const n = leadBulkPlan(action, selectedLeads).act.length;
                return (
                  <Button
                    key={action}
                    variant="secondary"
                    disabled={bulkBusy || n === 0}
                    onClick={(e) => openConfirm(action, e.currentTarget)}
                    title={n === 0 ? BULK_NONE_TITLE[action] : BULK_TITLE[action]}
                  >
                    {`${LEAD_BULK_LABEL[action]} (${n})`}
                  </Button>
                );
              })}
            </>
          ) : null}
          foot={
            <>
              {bulkExcluded && (
                <div data-testid="leads-bulk-excluded" className="text-meta text-dim">
                  {bulkExcluded}
                </div>
              )}
              {bulk && (
                <LeadBulkResultLine
                  entry={bulk}
                  undoBusy={undoBusy}
                  onUndo={() => {
                    void runUndo();
                  }}
                  onClose={() => setBulk(null)}
                />
              )}
            </>
          }
        />
      )}
      {collapsed ? (
        <div id={LEADS_BODY_ID} className="pb-2" />
      ) : (
        <div id={LEADS_BODY_ID}>
          {/* The result line of the last press, in the flow of the list. It
              shows after a write. The selection strip draws over the head
              row of the list (see there). */}
          {selectable && bulk && !selecting && (
            <div
              data-testid="leads-bulk-bar"
              className="sticky top-0 z-20 border-b border-border-faint bg-surface-1 px-4 pt-2"
            >
              {bulk && (
                <LeadBulkResultLine
                  entry={bulk}
                  undoBusy={undoBusy}
                  onUndo={() => {
                    void runUndo();
                  }}
                  onClose={() => setBulk(null)}
                />
              )}
            </div>
          )}
          {confirm && (
            <LeadBulkConfirm
              action={confirm.action}
              plan={leadBulkPlan(confirm.action, confirm.leads)}
              offList={confirm.offList}
              busy={bulkBusy}
              onCancel={closeConfirm}
              onConfirm={(reason, note) => {
                void runPress(reason, note);
              }}
            />
          )}
          {!leads.data || (shown.length === 0 && readPending && !leads.error) ? (
            // The one failed state and the one loading state of every list:
            // a Retry, and rows of fixed height that hold the place (review
            // 2026-12-06, objects-x1, shell-x4, hunt-x15). A list with no
            // row states no empty sentence while its read is pending
            // (objects-y3).
            leads.error ? (
              <div className="p-4">
                <ErrorState error={leads.error} label="the leads" onRetry={() => setReload((n) => n + 1)} />
              </div>
            ) : (
              <SkeletonRows label="Reading the leads" rows={4} />
            )
          ) : shown.length === 0 ? (
            // Absence is stated, with the reason it is not an all-clear, in
            // the one empty state of every list (review 2026-12-05, shell-f11).
            <EmptyState>
              {archivedOnly
                ? archivedEmptyText(win?.label ?? null, Boolean(paramEntity))
                : (win && windowEmptyText(tab, win.label, tabCounts.data ? closedAnyAgeRef.current : null)) ||
                  EMPTY_STATE[tab]}
            </EmptyState>
          ) : (
            <>
              <ul>
                {shown.map(({ lead, receipt }) => (
                  <LeadRow
                    key={lead.id}
                    lead={lead}
                    autoHunt={autoHunt}
                    onChanged={() => setReload((n) => n + 1)}
                    selectable={selectable}
                    selected={!receipt && sel.isSelected(String(lead.id))}
                    onToggleSelect={() => sel.toggle(String(lead.id))}
                    receipt={receipt}
                    onDismissed={(decision) => dismissedHere(lead, decision)}
                    onReopened={() => reopenedHere(lead.id)}
                    onClosed={(decision) => closedHere(lead, decision)}
                    onRowReopened={(decision) => rowReopenedHere(lead, decision)}
                    onRedismissed={() => redismissedHere(lead.id)}
                    active={rowKeys && lead.id === focusedId}
                    // Each row that waits on a decision holds its primary,
                    // as on Needs you. The keyboard place is the accent rail
                    // of the row, never the fill of a button (review
                    // 2026-12-06, hunt-w4, shell-w8, LEAD RULING).
                    emphasis={!receipt}
                    command={command && command.id === lead.id ? command : null}
                  />
                ))}
              </ul>
              {totalCount > rows.length && (
                <div
                  data-testid="leads-capped"
                  className="border-t border-border-faint px-4 py-2 text-meta text-faint"
                >
                  The list shows the newest {rows.length} of {plural(totalCount, 'lead')}.
                </div>
              )}
            </>
          )}
          {/* What a fleet condition is, under the list of the tab: it stood
              before the empty sentence (review 2026-12-06, hunt-x7). The line
              stays over an empty list. */}
          {tab === 'fleet_condition' && !archivedOnly && (
            <div
              data-testid="leads-fleet-line"
              className="border-t border-border-faint px-4 py-2 text-meta text-text-2"
            >
              {FLEET_CONDITION_LINE}
            </div>
          )}
        </div>
      )}
      {/* What a lead is, the four states and who starts a hunt, behind one
          closed disclosure at the end of the list (dogfood 2026-11-17, N8).
          No explainer comes before the first row (review 2026-12-05,
          hunt-15). The disclosure stays while the section is folded. */}
      <HowLeadsWork autoHunt={autoHunt} rowKeys={rowKeys} className="border-t border-border-2 px-4 py-2" />
    </div>
  );
}
