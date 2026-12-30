import {
  AlertTriangle,
  Briefcase,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  Crosshair,
  GitBranch,
  LayoutTemplate,
  type LucideIcon,
  MoreHorizontal,
  RotateCcw,
  RotateCw,
  Scale,
  Shield,
  Sparkles,
  Terminal,
  Wrench,
  X,
  Zap,
} from 'lucide-react';
import { Fragment, type ReactNode, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { DECIDE_ON_RULE, ruleDecisionHeadWords } from '../lib/ruleDecision';
import {
  INVESTIGATE_AGAIN,
  INVESTIGATE_WITH_QUESTIONS,
  INVESTIGATE_WITH_TOOLS,
  NO_UNDO,
  STARTING_INVESTIGATION,
  failedCauseWords,
} from '../lib/writeWords';
import { AskSocAiButton, investigationStarters } from '../components/AskPanel';
import { AuthorizedActivityDialog } from '../components/AuthorizedActivityDialog';
import { ConfidenceRing } from '../components/ConfidenceRing';
import { CitedLines } from '../components/CitedLines';
import { DocumentChip, DocumentDrawer, type CitedField } from '../components/DocumentDrawer';
import { StepRows } from '../components/StepRows';
import { DraftDetectionPane } from '../components/DraftDetectionPane';
import { FindingNameNote } from '../components/FindingNameNote';
import { EventTimelinePanel, eventTimelineMeta } from '../components/EventTimeline';
import { Markdown } from '../components/Markdown';
import { EntityGraph } from '../components/EntityGraph';
import { FLOW_DST_TONE, FLOW_SRC_TONE, HostLabel } from '../components/FlowBadge';
import { Panel } from '../components/Panel';
import { SectionHead } from '../components/ui/SectionHead';
import { SameFlowBlock, flowHoldsTruePositive, useSameFlowRead } from '../components/SameFlowPanel';
import { RelatedVerdicts, RelatedVerdictsWarning } from '../components/RelatedVerdicts';
import { KindBadge, RunClassChip, SeverityTag, SyntheticEvalBadge, VerdictPill } from '../components/Badges';
import { BacktestReplayChip, isBacktestReplay } from '../components/BacktestReplayChip';
import { Spinner } from '../components/States';
import {
  ACTION_VERB,
  ActionCard,
  CaseId,
  CasesText,
  PairCasesLine,
  escalateSpent,
  useHold,
  type ActionDecision,
  type ActionDismissalState,
} from '../components/ActionCard';
import { AboutFold } from '../components/AboutFold';
import { EntityLink, EntityRefLink } from '../components/EntityLink';
import { FlowStrip } from '../components/FlowStrip';
import { failedAfterReport, FALLBACK_SUMMARY_RE, investigationFlow } from '../lib/flowSteps';
import { objectiveParagraph } from '../lib/huntBrief';
import { guessEntityType } from '../lib/entityPath';
import {
  ApiError,
  ackGroup,
  type ActionScope,
  dismissAction,
  dismissInvestigationError,
  undoInvestigationErrorDismissal,
  draftInvestigationDetection,
  escalateGroup,
  executeAction,
  getAbout,
  downloadInvestigationExport,
  overrideVerdict as submitOverride,
  getMe,
  promoteFinding,
  requestMoreInfo,
  restoreAction,
  startHunt,
} from '../lib/api';
import { campaignHolds, stateWaits } from '../lib/campaignDecision';
import { OPEN_CAMPAIGN, campaignDecidedNoWait } from '../lib/campaignWords';
import { READ_INCOMPLETE, ackMarkState, ackMessage, escalateMessage } from '../lib/groupWriteMessages';
import { AUTHORIZED_MARK, authorizedSentence, markHolds } from '../lib/authorizedActivity';
import { actorWords } from '../lib/personWords';
import { plural } from '../lib/plural';
import { firstSentence } from '../lib/text';
import { impactWords } from '../lib/impactWords';
import { VERDICT_OPTIONS, confidenceWord, verdictLabel } from '../lib/labels';
import { useToast } from '../lib/toast';
import { earlierReceiptWords } from '../lib/earlierReceipts';
import { pressWrote } from '../lib/repeatedWrite';
import { gapLine } from '../lib/openQuestions';
import { plainHeadline, plainText, splitHeadline } from '../lib/headline';
import { toolLabel } from '../lib/toolLabels';
import { ToolText } from '../components/ToolText';
import {
  fieldChipLabel,
  fieldChipTitle,
  fieldWords,
  findingCitation,
  isSenderText,
  UNRESOLVED_CITATION,
  UNRESOLVED_DOCUMENT,
} from '../lib/citations';
import { INVESTIGATE_FOR_VERDICT, asSentence, failureAction, failureCause, failureKind } from '../lib/runFailure';
import {
  CHIP_SUBJECT_HUNT,
  ORACLE_REASON,
  SUBJECT_DOCUMENTS,
  SUBJECT_FINDING,
  SUBJECT_FINDINGS,
  SUBJECT_HUNT_CONTEXT,
  SUBJECT_HUNT_LINK,
  SUBJECT_LEAD,
  SUBJECT_OBJECTIVE,
  SUBJECT_OBJECTIVE_CONTEXT,
} from '../lib/tooltips';
import { useAsync } from '../lib/useAsync';
import { useSettingsLinks } from '../shell/settingsLinks';
import { useMediaQuery } from '../lib/useMediaQuery';
import { useChat, useChatScope } from '../lib/chatScope';
import { useVisitFold } from '../lib/visitFolds';
import { useDialogOverDrawer, useInlineConfirmFocus } from '../lib/useInlineConfirmFocus';
import { DRAWER_ESCALATE_TITLE, JOIN_SENTENCE } from '../lib/escalateScope';
import { citedEventIds, splitEventIds } from '../lib/eventIds';
import { DemoOriginChip } from '../components/DemoOriginChip';
import { DemoRefusal, actionsClosed, demoRefusal, useActionsClosed, useDemo } from '../lib/demo';
import { useDemoCopy } from '../lib/demoCopy';
import { withCaseNote } from '../lib/demoWords';
import { errorDismissedLine } from '../lib/errorDismissal';
import { stepTimeUtc, utcTimesInText, utcStamp } from '../lib/timeRange';
import { VERDICT } from '../lib/tokens';
import type {
  AlertMeta,
  AlertSibling,
  CaseLink,
  DetectionKind,
  EntityRef,
  HostSignal,
  Investigation as Inv,
  InvestigationSubject,
  InvMeta,
  OracleAdjudication,
  RecommendedAction,
  Severity,
  SummarySegment,
  TimelineStep,
} from '../lib/types';
import { UtcTime } from '../components/UtcTime';
import { RECORD_AS_DONE, SettledAck, recordsOnly } from '../components/SettledAck';
import { SettledCase } from '../components/SettledCase';
import { CloseNoVerdict, PutBackInNeedsYou } from '../components/CloseNoVerdict';
import {
  MARKED_HANDLED_LINE,
  MarkHandled,
  HandledReceipt,
  WORK_BY_HAND,
  WORK_BY_HAND_KEEP,
  workByHandBody,
} from '../components/MarkHandled';
import type { CampaignStage, HandledResult } from '../lib/api';
import { Brief, BriefSection, type BriefTone } from '../components/ui/Brief';
import { Button, ButtonLink } from '../components/ui/Button';
import { INLINE_LINK, NavArrow } from '../components/ui/NavArrow';
import { StateChip } from '../components/ui/Chip';
import { Receipt } from '../components/ui/Receipt';
import { cn } from '../lib/cn';
import { ARCHIVED_EFFECT, RESTORE_LABEL, archiveStateOf, archivedSentence, restoreRecord } from '../lib/archiveViews';
import { TimeText } from '../components/TimeText';
import { PressError } from '../components/PressError';


/** How long the page waits between two reads of the stored record of a case
 *  write that is in flight. */
export const ACTION_READ_MS = 2500;

/** The one look of a link inside a sentence on this page and in the drawer:
 *  accent text, weight 500, and an underline on hover. Four looks were in use,
 *  two with a fixed underline (review round 3, T6). The class lives beside
 *  NavArrow, so the hunt page reads it too. */
export { INLINE_LINK };

interface InvestigationProps {
  inv: Inv;
  layout?: 'drawer' | 'page';
  /** Called with the new investigation id when the analyst re-runs the hunt. */
  onReHunt?: (newId: string) => void;
  /** Called after a chat verdict proposal is applied, so the parent refetches inv.
   *  The page also calls it to read the stored record of a case write. */
  /** A write changed the investigation. The caller reads it again. A
   *  returned promise settles when the new read shows, and the page then
   *  shows the receipt of an override in the same render (review N6). */
  onVerdictApplied?: () => void | Promise<unknown>;
  /** Called with the detection (rule) name and its type after a successful
   * group-scoped ack — lets the Alerts list hide the group optimistically while
   * ES catches up. The ack covers the last 24 hours, and the list decides
   * whether its own window holds more. */
  onAcked?: (name: string, kind: Inv['kind']) => void;
  /** Called after an acknowledge on a card that wrote and can leave alerts of
   * the rule open. The Alerts list reads its rows again and hides none. */
  onAckedPart?: () => void;
  /** Show a same-flow sibling on the screen around the report. The Alerts
   *  drawer passes it. Without it, Show links to the Alerts list. */
  onShowSibling?: (sibling: AlertSibling) => void;
  /** More items of the overflow menu of the brief: the page adds Delete. */
  menuItems?: MoreItem[];
  /** A control that takes the place of the overflow menu, such as the
   *  confirm of a delete. */
  menuReplace?: ReactNode;
  /** A write of the screen around the report, shown under the label "Other
   *  actions" after what waits on the analyst. The Alerts drawer puts its
   *  escalate of the rule here, out of the strip of the drawer that holds
   *  Next. */
  waitsExtra?: ReactNode;
  /** A block of the page that stands right after the brief. The page puts the
   *  campaign strip here on a phone (CI-42). */
  afterBrief?: ReactNode;
  /** Stop the investigation in progress. The drawer passes it. */
  onCancelRun?: () => void;
  cancelling?: boolean;
}

/** One item of the overflow menu of the investigation brief. */
export interface MoreItem {
  key: string;
  label: string;
  /** A second line in mono, such as the id that the item copies. */
  hint?: string;
  icon?: ReactNode;
  onSelect: () => void;
  title?: string;
  disabled?: boolean;
  testId?: string;
  /** The item deletes: it shows in red on hover. */
  danger?: boolean;
}

/** The headline of an analyst verdict without the words "Verdict set by
 *  <user>:" that the server puts in front of the note. The brief states who
 *  set the verdict once, in its right column (triage-4). Null when the note
 *  is empty. */
export function analystNote(text: string, by: string | null | undefined): string | null {
  const who = (by ?? '').trim();
  const prefix = who ? `Verdict set by ${who}` : null;
  let rest: string | null = null;
  if (prefix && text.startsWith(prefix)) rest = text.slice(prefix.length);
  else {
    const m = text.match(/^Verdict set by [^:]+?(?=:|\.$)/);
    if (m) rest = text.slice(m[0].length);
  }
  if (rest === null) return text;
  rest = rest.replace(/^[:.]\s*/, '').trim();
  if (!rest) return null;
  return rest.charAt(0).toUpperCase() + rest.slice(1);
}

/** The type of the investigation, in words, for the meta line of the brief. */
export function investigationTypeWords(kind: DetectionKind, finding: boolean): string {
  if (kind === 'hunt') return finding ? 'Investigation of a hunt finding' : 'Investigation of a hunt';
  if (kind === 'suricata') return 'Investigation of a Suricata alert';
  if (kind === 'sigma') return 'Investigation of a Sigma alert';
  if (kind === 'notice') return 'Investigation of a Zeek notice';
  return 'Investigation of an alert';
}

/** The timeline groups in analyst words (dogfood 2026-10-06, first hour C2).
 *  The stored keys stay as they are: the colours and the counts read them. */
export const TIMELINE_GROUP_LABEL: Record<string, string> = {
  'Prefetch & pivots': 'Context gathered',
  'Indicator enrichment': 'Intel look-ups',
  'Tool calls': 'Follow-up queries',
  Validators: 'Checks',
  Decision: 'Verdict',
  // A template that did not match routes the investigation. It gives no
  // verdict, so it is not a "Verdict" step (triage-9).
  Routing: 'Route',
  // An acknowledge that soc-ai wrote, or held back. It is no verdict
  // (review 2026-12-05, triage-f14).
  Action: 'Action',
  Oracle: 'Oracle review',
};

// The fixed titles of the steps that the server files under a group of
// another kind (review 2026-12-05, triage-f14). The server keys stay as they
// are, so the page reads the title.
const ROUTE_TITLE = /^(No pattern matched|Templates do not run|No decision-template match)/;
const ACTION_TITLE = /^(Auto-acknowledge|Acknowledged (\d+ )?sibling)/;
const CONTEXT_TITLE = /^(soc-ai loaded the alert|Loaded the hunt subject|Loaded alert context)/;

/** The group of a step. The server files the unmatched template, and the
 *  template that does not run on a hunt, under "Decision". It files the
 *  auto-acknowledge steps there too, and the load of the alert under
 *  "Indicator enrichment". Their fixed titles tell them apart (triage-9). */
export function stepGroup(step: Pick<TimelineStep, 'group' | 'title'>): string {
  if (step.group === 'Decision' && ROUTE_TITLE.test(step.title)) return 'Routing';
  if (step.group === 'Decision' && ACTION_TITLE.test(step.title)) return 'Action';
  if (step.group === 'Indicator enrichment' && CONTEXT_TITLE.test(step.title)) return 'Prefetch & pivots';
  return step.group;
}

/** The stored text of a cancelled investigation before 2026-10-19. The
 *  runner now writes the plain form below. Old rows keep the old text, with
 *  its mechanics in a parenthesis (triage-21). */
const OLD_CANCEL_TITLE =
  /^Error: investigation cancelled before reaching a verdict \(client disconnect, shutdown, or an outer wall-clock cap\)\.?$/;
export const CANCEL_TITLE =
  'The investigation stopped before it reached a verdict. A client disconnect, a shutdown or an outer time limit stopped it.';

/** The title of a step as the page states it. */
export function stepTitle(step: Pick<TimelineStep, 'title'>): string {
  if (OLD_CANCEL_TITLE.test(step.title.trim())) return CANCEL_TITLE;
  // The group of the step reads "Verdict" beside it (AL-12). The server title
  // keeps the word for its other readers.
  return step.title.replace(/^Verdict: (.)/, (_all, first: string) => first.toUpperCase());
}

/** The fewest follow-up queries in a row that fold into one line. */
export const FOLD_QUERIES_AT = 3;

export type TimelineItem =
  | { kind: 'step'; step: TimelineStep }
  | { kind: 'queries'; key: string; steps: TimelineStep[] };

/** The timeline with each run of consecutive follow-up queries folded into
 *  one item. A run of 10 queries made 10 rows of the same type (triage-9). */
export function foldTimeline(steps: readonly TimelineStep[]): TimelineItem[] {
  const out: TimelineItem[] = [];
  let run: TimelineStep[] = [];
  const flush = () => {
    if (run.length >= FOLD_QUERIES_AT) out.push({ kind: 'queries', key: run[0].id, steps: run });
    else for (const step of run) out.push({ kind: 'step', step });
    run = [];
  };
  for (const step of steps) {
    if (step.group === 'Tool calls') run.push(step);
    else {
      flush();
      out.push({ kind: 'step', step });
    }
  }
  flush();
  return out;
}

const STEP_ICON: Record<string, LucideIcon> = {
  Routing: GitBranch,
  'Prefetch & pivots': GitBranch,
  'Indicator enrichment': Shield,
  'Tool calls': Terminal,
  Decision: LayoutTemplate,
  Action: Zap,
  Validators: CheckCircle2,
  Oracle: Sparkles,
  Error: AlertTriangle,
};

function fmt(s: number) {
  const m = Math.floor(s / 60);
  const x = s % 60;
  return `${m < 10 ? '0' : ''}${m}:${x < 10 ? '0' : ''}${x}`;
}

/** The banner on a run a newer run replaced (dogfood 2026-10-06,
 *  investigation S1). "Request more info" and "Re-run" start a new run, and
 *  the older page kept its verdict and its live buttons at a bookmarked URL.
 *  A Re-run of a hunt finding replaces the older run of the finding the same
 *  way, and the banner then names the finding (2026-10-30). */
export function supersededSentence(
  run: Pick<Inv, 'supersededRun'>['supersededRun'],
  subject: NewRunSubject = 'alert',
): string {
  if (run?.status === 'complete' && run.verdict) {
    const conf = run.conf != null ? ` (${run.conf.toFixed(2)})` : '';
    return `A newer investigation on this ${subject} reached ${verdictLabel(run.verdict).toLowerCase()}${conf}.`;
  }
  if (run?.status === 'running') return `A newer investigation on this ${subject} is in progress.`;
  return `A newer investigation on this ${subject} replaced this one.`;
}

/** Why every action on a replaced run is off. */
export const SUPERSEDED_LOCK = 'A newer investigation replaced this one. Act on the newer investigation.';

/** Why Re-run is off on a run whose recorded cause a re-run cannot change. */
export const PERMANENT_FAILURE_LOCK = 'A new investigation cannot change the recorded cause.';

/** The hint under the rationale of a true positive that turns into a false
 *  positive (review 2, B5). */
export const RATIONALE_REQUIRED_HINT = 'A change from true positive to false positive needs a reason. Write why the activity is benign.';

/** True when the override from `from` to `to` needs a rationale: a true
 *  positive that turns into a false positive (review 2, B5). */
export function rationaleRequiredFor(from: string | null | undefined, to: string): boolean {
  return from === 'true_positive' && to === 'false_positive';
}

/** The words of an unresolved tool citation. The part after the tool stays:
 *  it tells two citations of one tool apart. */
export function unresolvedToolWords(text: string, tool?: string | null): string {
  const m = /^\(?\s*(?:tool\s+)?(t_\w+)\s*:\s*(.+?)\s*\)?$/.exec(text.trim());
  return m ? `${toolLabel(m[1])}: ${m[2]}` : toolLabel(tool || text);
}

/** The note under the headline when citations of the verdict did not
 *  resolve. `fields` names the fields of the headline among them (B1).
 *  `total` counts all citations of the verdict: when none is in the evidence,
 *  "in part" is false (CI-04). */
export function headlineUnresolvedNote(unresolved: number, fields: readonly string[], total: number): string {
  const head =
    unresolved >= total
      ? 'No citation of this verdict is in the evidence of this investigation.'
      : unresolved === 1
        ? 'This verdict rests in part on 1 citation that is not in the evidence of this investigation.'
        : `This verdict rests in part on ${unresolved} citations that are not in the evidence of this investigation.`;
  if (fields.length === 0) return head;
  const list = fields.length === 1 ? fields[0] : `${fields.slice(0, -1).join(', ')} and ${fields[fields.length - 1]}`;
  return `${head} The headline names ${fields.length === 1 ? 'a field' : 'fields'} among them: ${list}.`;
}

/** The first line with the impact in the words of the impact chip: "Attack
 *  attempted." The server writes "Impact: attempted.", and the list row of
 *  the same investigation read "Attack attempted" (walk 2026-11-23, Q12). A
 *  line that does not state the impact of the run keeps its words. `stage` is
 *  the stage that the investigation proves: below Access the line says that
 *  the target answered (CI-06, CI2-11). */
export function firstLineChipWords(line: string, impact: string, stage?: CampaignStage | null): string {
  const meta = impactWords(impact, stage);
  return meta ? line.replace(`Impact: ${impact}.`, `${meta.label}.`) : line;
}

/** The verdict an analyst set on this run, or null when the model set it. */
export function analystVerdictOf(
  inv: Pick<Inv, 'resolution' | 'verdict'>,
): { verdict: string; by: string } | null {
  const r = inv.resolution;
  if (!r || (r.resolved_via !== 'manual' && r.resolved_via !== 'chat')) return null;
  return { verdict: inv.verdict, by: r.resolved_by || 'An analyst' };
}

/** The analyst verdict that stands on the alert, on any run of it. The
 *  server reads every run (V1-A3). An older server sends no field, and the
 *  page then reads the resolution of this run. */
export function standingAnalystOf(
  inv: Pick<Inv, 'id' | 'resolution' | 'verdict' | 'standingAnalystVerdict'>,
): { verdict: string; by: string; investigationId: string; at?: string | null } | null {
  const s = inv.standingAnalystVerdict;
  if (s) return { verdict: s.verdict, by: s.by || 'An analyst', investigationId: s.investigationId, at: s.at };
  const own = analystVerdictOf(inv);
  return own ? { ...own, investigationId: inv.id } : null;
}

/** The note on a run whose alert carries an analyst verdict on another run. */
export function standingAnalystSentence(a: { verdict: string; by: string; at?: string | null }): string {
  const when = a.at ? ` at ${utcStamp(a.at)}` : '';
  return `${a.by} set the verdict of this alert to ${verdictLabel(a.verdict).toLowerCase()} on another investigation${when}. That verdict stands.`;
}

/** The wait of an analyst verdict that is not settled and has no question. */
export function analystWaitLine(verdict: string): string {
  return `This ${verdictLabel(verdict).toLowerCase()} verdict keeps the investigation in Needs you.`;
}

/** The silence on the reputation is no clean result (P-10). */
export const REPUTATION_UNCHECKED =
  'soc-ai did not check the reputation of the addresses. No malware feed was loaded.';

/** The effect of the close beside its button. */
export const ANALYST_CLOSE_EFFECT = 'The close takes the investigation out of Needs you. The verdict stays.';

/** The head of the actions while a mark of the work by hand stands. */
/** The head of a wait block whose one open card waits on no one. The head
 *  names the state: "No action waits on you." stood above a card with two
 *  live buttons (review 2026-12-06, triage-y3). */
export const OPTIONAL_HEAD: Record<RecommendedAction['tag'], string> = {
  ack: 'One optional step: acknowledge the alert in Security Onion.',
  escalate: 'One optional step: open a Security Onion case for the alert.',
  comment: 'One optional step: add a comment to a Security Onion case.',
};
/** The head of an escalate whose alert is on a case: the press opens none. */
const OPTIONAL_RECORD_HEAD = 'One optional step: record the escalate as done.';
const NOTHING_WAITS = 'Nothing waits on you.';
/** The heading of the block on the page of a replaced investigation. The
 *  newer investigation holds what waits (CI-29). */
const RECORD_HEADING = 'This page is a record';
export const HANDLED_HEAD = 'An analyst marked this investigation as handled. No action waits on you.';

/** The codes of a block that a campaign causes: the case of the activity opens
 *  on the campaign, and a comment waits on that case. */
const CAMPAIGN_LOCKS = new Set(['campaign', 'no_campaign_case']);

/** The toggle of the cards that a rule blocks, after a mark. `byCampaign`: a
 *  campaign locks each of the cards, and the label says so (CI-41). */
export function lockedFoldLabel(n: number, open = false, byCampaign = false): string {
  const verb = open ? 'Hide' : 'Show';
  if (byCampaign) return `${verb} the ${n === 1 ? 'action' : `${n} actions`} that the campaign covers`;
  return n === 1 ? `${verb} the locked action` : `${verb} the ${n} locked actions`;
}

/** The two actions that start a new run of the alert from this page. */
export type NewRunAction = 'rerun' | 'request_info';

/** The name of the button that starts each one. */
const newRunName = (action: NewRunAction, hasQuestions: boolean): string =>
  action === 'request_info' && hasQuestions ? INVESTIGATE_WITH_QUESTIONS : INVESTIGATE_AGAIN;

/** What the run judged: an alert, or the claim of a hunt finding. */
export type NewRunSubject = 'alert' | 'finding';

/** What a new run can replace: the analyst verdict on any run of the alert,
 *  and, on a backtest replay, the live verdict of the alert. */
export interface NewRunStakes {
  analyst: { verdict: string; by: string; otherRun: boolean } | null;
  replay: boolean;
  live: { verdict?: string | null; conf?: number | null } | null;
}

/** What a new run does to the verdict of the alert, said before the run
 *  starts. One rule for Re-run and Request more info, on a live run and on a
 *  replay (R2-D1, R2-I5, V1-A2, V1-A3). Null when nothing needs a question.
 *
 *  A finding run judged the claim of a hunt finding. Its Re-run starts a new
 *  run of the finding, the hunt page then reads the new verdict, and the run
 *  makes no Security Onion write, so the alert words do not apply. */
export function newRunConfirmText(
  action: NewRunAction,
  stakes: NewRunStakes,
  subject: NewRunSubject = 'alert',
  /** False when the page lists no question: the button names none (CI-05). */
  hasQuestions = true,
): string[] | null {
  if (!stakes.analyst && !stakes.replay) return null;
  const lines: string[] = [];
  if (stakes.analyst) {
    lines.push(
      `${stakes.analyst.by} set the verdict of this ${subject} to ${verdictLabel(stakes.analyst.verdict).toLowerCase()}.`,
    );
    if (stakes.analyst.otherRun) lines.push(`That verdict is on another investigation of the ${subject}.`);
  }
  const name = `"${newRunName(action, hasQuestions)}"`;
  if (subject === 'finding' && !stakes.replay) {
    // The hunt page reads the newest run of the finding, so the new verdict
    // replaces the analyst verdict there. The buttons say the same.
    lines.push(
      `${name} starts a new investigation of the finding. The verdict of the new investigation then replaces the analyst verdict on the hunt page.`,
    );
    lines.push('The investigation with the analyst verdict stays as a record.');
    return lines;
  }
  if (stakes.replay) {
    lines.push('This investigation is a backtest replay.');
    const live = stakes.live;
    if (live?.verdict) {
      const at = live.conf != null ? ` at ${live.conf.toFixed(2)}` : '';
      lines.push(`The live verdict of the alert is ${verdictLabel(live.verdict).toLowerCase()}${at}.`);
    } else {
      lines.push('The alert has no live verdict.');
    }
    lines.push(`${name} starts a live investigation. The verdict of the new investigation becomes the live verdict of the alert.`);
  } else {
    lines.push(
      `${name} starts a new investigation. The new investigation can reach another verdict, and the alert then shows that verdict.`,
    );
  }
  if (stakes.analyst) {
    lines.push('soc-ai does not acknowledge an alert that an analyst set to true positive.');
  }
  return lines;
}

/** The direction of the flow in the collapsed entity bar (R2-D10). The server
 *  checks the two ends only, so an internal pair names no technique: a scan
 *  that reached nothing read "lateral movement" (decision D-08). */
export const GRAPH_SCOPE_LABEL: Record<string, string> = {
  lateral: 'internal to internal',
  inbound: 'inbound from an external source',
  outbound: 'outbound to an external host',
  external: 'external to external',
};

const GRAPH_SCOPE_SENTENCE: Record<string, string> = {
  lateral: 'Both ends of the connection are internal.',
  inbound: 'The connection is inbound from an external source.',
  outbound: 'The connection is outbound to an external host.',
  external: 'Both ends of the connection are external.',
};

/** "Verdict changed to true positive. Recorded under alice." */
export function overrideToast(verdict: string, by: string): string {
  return `Verdict changed to ${verdictLabel(verdict).toLowerCase()}. Recorded under ${by}.`;
}

/** The thresholds behind the confidence word, in the tooltip. */
export const CONFIDENCE_TIP =
  'The confidence of the verdict. High is 0.80 and above. Medium is 0.70 to 0.79. ' +
  'Low is under 0.70. Under 0.70 the Oracle can review the verdict, and soc-ai ' +
  'acknowledges no false positive by itself.';

/** What the severity chip on the verdict card is. */
export const RULE_SEVERITY_TIP =
  'Alert severity. Security Onion records this level on the alert. The rule that raised the alert sets it. ' +
  'It is not the confidence of the verdict. The rule metadata severity of a citation is a different field. ' +
  'The author of the rule writes it.';

/** The four Alert details rows the drawer shows first. */
const BRIEF_ROWS = new Set(['rule', 'source', 'dest', 'user']);

/** How long a run takes on this grid, in one or two sentences. */
export function runEstimate(t: Inv['typicalRun']): string {
  if (!t) return 'An investigation takes 1 to 5 minutes.';
  const span =
    t.lowMin === t.highMin
      ? `about ${t.medianMin} minute${t.medianMin === 1 ? '' : 's'}`
      : `${t.lowMin} to ${t.highMin} minutes`;
  return `An investigation on this grid takes ${span}. The median of the last ${t.samples} investigations is ${t.medianMin} minute${t.medianMin === 1 ? '' : 's'}.`;
}

/** The line in the place of the estimate after a read of the grid failed
 *  (panel 1.6.2, F4). A stall ran for nine minutes under "1 to 5 minutes". */
function stallLine(failed: number, limit: number | null | undefined): string {
  const reads = `${failed} ${failed === 1 ? 'read' : 'reads'} of the grid failed.`;
  return limit ? `${reads} The investigation can take up to ${limit} minutes.` : reads;
}

/** What the Oracle is, on hover of the word. */
export const ORACLE_TIP =
  'The Oracle is a second model. soc-ai sends it a verdict to review when the confidence is low.';

/** The question "Resolve in chat" asks. */
export const RESOLVE_PROMPT = 'What would resolve this verdict?';

/** The result of an acknowledge with nothing to write: the alerts are done in
 *  Security Onion, and the investigation holds the decision. */
const SETTLED_RECORDED = 'soc-ai recorded your decision. It wrote nothing to Security Onion.';
/** What the escalate of the settled bar does, said in its confirm step. */
const SETTLED_ESCALATE_SCOPE = `${DRAWER_ESCALATE_TITLE} ${JOIN_SENTENCE}`;

/** Why Re-run is off while a run is in flight (fleet P4, 2026-10-01). */
export const RERUN_BUSY_REASON =
  'An investigation is in progress. Wait for it to finish before you start another one.';

/** What Re-run does on the run of a hunt finding (2026-10-30). */
export const FINDING_RERUN_TIP =
  'This button starts a new investigation of the finding. This investigation stays as a record.';

/** Re-run on a finding run the page calls stuck. The server row still reads
 *  running, so the promote route returns this same run. */
export const FINDING_RUN_STILL_RUNS =
  'The server still runs this investigation. Wait for it to end, or cancel it.';

/** The headline of a pipeline fallback. The stored summary names the failed
 *  phase and the exception class, which is internal detail (fleet P11). */
export const FALLBACK_HEADLINE = 'The pipeline stopped. This investigation has no verdict.';


/** The count the page shows for tool calls: the rows of the "Tool calls"
 *  section. The backend counts the same rows, so the two cannot disagree. */
/** The ends of the alert, from its own fields, and the host that reported it.
 *
 *  The chip read the host name of the alert as the source and the source
 *  address as the destination when the alert named no destination. A grid
 *  node login failure read "source <node> to destination <attacker>". The
 *  reporter is named "on <host>" and never sits in a direction slot. */
export function alertEnds(
  inv: Pick<Inv, 'host' | 'ip' | 'srcIp' | 'dstIp' | 'reportedBy'>,
): { src: string | null; dst: string | null; on: string | null; title: string } | null {
  const shown = (v: string | null | undefined) => (v && v !== '\u2014' ? v : null);
  // An older server sends only the two display strings.
  const older = inv.srcIp === undefined && inv.dstIp === undefined && inv.reportedBy === undefined;
  const src = older ? shown(inv.host) : shown(inv.srcIp);
  const dst = older ? shown(inv.ip) : shown(inv.dstIp);
  const reporter = shown(inv.reportedBy);
  const on = reporter && reporter !== src && reporter !== dst ? reporter : null;
  if (!src && !dst && !on) return null;
  const title = [
    src ? `Source ${src}.` : 'The alert names no source.',
    dst ? `Destination ${dst}.` : 'The alert names no destination.',
    on ? `The host ${on} reported the alert.` : '',
  ]
    .filter(Boolean)
    .join(' ');
  return { src, dst, on, title };
}

export function toolCallCount(inv: Pick<Inv, 'timeline'>): number {
  return inv.timeline.filter((s) => s.group === 'Tool calls').length;
}

/** The hunt a promoted finding came from, named by the head line of its
 *  objective. The API cut the objective at 160 characters in the middle of a
 *  word, with no mark of the cut. The link shows the head line whole, with
 *  no "[lead 7]" mark, and the hover holds the whole objective. A deleted hunt
 *  reads as its id. */
function SourceHuntLink({ huntId, objective }: { huntId: string; objective?: string | null }) {
  const headline = objectiveParagraph(objective ?? '');
  return (
    <Link
      to={`/hunts/${huntId}`}
      data-testid="source-hunt-link"
      title={objective || undefined}
      className="break-words font-medium text-accent hover:underline"
    >
      {headline || huntId}
    </Link>
  );
}

/** An IPv4 address inside running text. */
const IPV4_IN_TEXT = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/;

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Split running text on the entities it names: every IPv4 address, and
 *  every value the run names (a host, a user, a domain) of three or more
 *  characters. Exported for tests. */
export function splitEntities(
  text: string,
  known: EntityRef[] = [],
): { t: 'text' | 'entity'; v: string; ref?: EntityRef }[] {
  const values = known.map((e) => e.value).filter((v) => v && v.length >= 3);
  const parts = [IPV4_IN_TEXT.source, ...values.sort((a, b) => b.length - a.length).map(escapeRe)];
  const re = new RegExp(`(${parts.join('|')})`, 'g');
  const out: { t: 'text' | 'entity'; v: string; ref?: EntityRef }[] = [];
  let last = 0;
  for (const m of text.matchAll(re)) {
    const at = m.index ?? 0;
    // A value inside a longer word is not that value: "dc01" in "dc01x".
    const before = text[at - 1] ?? ' ';
    const after = text[at + m[0].length] ?? ' ';
    if (/[\w.-]/.test(before) && !/^\d/.test(m[0])) continue;
    if (/[\w-]/.test(after) && !/^\d/.test(m[0])) continue;
    if (at > last) out.push({ t: 'text', v: text.slice(last, at) });
    out.push({ t: 'entity', v: m[0], ref: known.find((e) => e.value === m[0]) });
    last = at + m[0].length;
  }
  if (last < text.length) out.push({ t: 'text', v: text.slice(last) });
  return out;
}

/** Text with each entity it names as a link to its page. */
function EntityText({ text, entities }: { text: string; entities?: EntityRef[] }) {
  return (
    <>
      {splitEntities(text, entities).map((seg, i) =>
        seg.t === 'entity' ? (
          <EntityLink
            key={i}
            value={seg.v}
            type={seg.ref?.type}
            hostKey={seg.ref?.host_key}
            stopPropagation
            className="font-[inherit] text-[inherit]"
          />
        ) : (
          <span key={i}>
            <ToolText text={seg.v} />
          </span>
        ),
      )}
    </>
  );
}

/** Prose on this page: the words of `plainText`, and each ISO instant in the
 *  one time form of the page (dogfood 2026-11-17, AA5). */
const pageText = (text: string): string => utcTimesInText(plainText(text));

/** Prose that EntityText renders: a tool id stays, and EntityText shows its
 *  words with the id in a tooltip (F20). */
const linkedText = (text: string): string => utcTimesInText(plainText(text, { tools: false }));

/** Text with each document id rendered as a control that opens the document,
 *  and each entity it names as a link to its page (dogfood 2026-10-06,
 *  hosts F1). */
function CitedText({
  text,
  ids,
  notFound,
  entities,
}: {
  text: string;
  ids: string[];
  /** The ids that the citation check did not find. Each one is dim, with the
   *  title that the list of the cited evidence has (CI-44). */
  notFound?: ReadonlySet<string>;
  entities?: EntityRef[];
}) {
  return (
    <>
      {splitEventIds(text, ids).map((seg, i) =>
        seg.t === 'id' ? (
          <DocumentChip
            key={i}
            id={seg.v}
            title={notFound?.has(seg.v) ? UNRESOLVED_DOCUMENT : undefined}
            // The look of a DataToken that is a link, at the meta size, with
            // no border and no padding above or below: a chip of 0.72 em with
            // a border broke the line height of the headline (review
            // 2026-12-05, shell-f9).
            className={cn(
              'rounded-chip bg-surface-3 px-1.5 py-0 align-baseline font-mono text-meta font-normal tracking-normal transition-colors duration-120 ease-out hover:text-text hover:underline',
              notFound?.has(seg.v) ? 'text-faint' : 'text-accent',
            )}
          />
        ) : (
          <EntityText key={i} text={seg.v} entities={entities} />
        ),
      )}
    </>
  );
}

/** The entity ref the server sent for one value, when it sent one. */
function refFor(inv: Pick<Inv, 'entities'>, value: string | null | undefined): EntityRef | undefined {
  if (!value) return undefined;
  return inv.entities?.find((e) => e.value === value);
}

/** One end of the alert as a link: the server's ref when it sent one, else
 *  the value with its type read from its shape. */
function EndLink({ inv, value, className }: { inv: Pick<Inv, 'entities'>; value: string; className?: string }) {
  const ref = refFor(inv, value);
  const cls = `font-[inherit] ${className ?? ''}`;
  return ref ? (
    <EntityRefLink entity={ref} className={cls} />
  ) : (
    <EntityLink value={value} stopPropagation className={cls} />
  );
}

/** The map of starts on their way, with the start of one investigation ended. */
function withoutId(m: Record<string, true>, id: string): Record<string, true> {
  const next = { ...m };
  delete next[id];
  return next;
}

/** A server time with its zone. The store writes the resolution time as a
 *  naive ISO string in UTC ("2026-12-06T06:49:39.238983"), and new Date()
 *  reads a naive string as local time. The "Set by" line was wrong by the
 *  offset of the browser (review N1). */
export function zonedServerTime(iso: string): string {
  return /(?:[zZ]|[+-]\d{2}:?\d{2})$/.test(iso) ? iso : `${iso}Z`;
}

export function Investigation({
  inv,
  layout = 'drawer',
  onReHunt,
  onVerdictApplied,
  onAcked,
  onAckedPart,
  onShowSibling,
  menuItems,
  menuReplace,
  waitsExtra,
  afterBrief,
  onCancelRun,
  cancelling = false,
}: InvestigationProps) {
  const navigate = useNavigate();
  const v = VERDICT[inv.verdict];
  // Who is clicking — the just-executed action line used to hardcode
  // "· analyst ·" even for an admin session (dogfood 2026-07-15).
  const [me, setMe] = useState<string | null>(null);
  // The Restore of an archived investigation (bulk plan, lane C).
  const [restoring, setRestoring] = useState(false);
  const [restoreError, setRestoreError] = useState<string | null>(null);
  useEffect(() => {
    getMe()
      .then((m) => setMe(m.username))
      .catch(() => {});
  }, []);
  // The detection-bridge "Draft detection" affordance's kill switch, read the
  // same one-mount-GET way the Dashboard assistant gates on general_chat_enabled
  // (Dashboard.tsx `about`). Unlike that flag, sigma_authoring_enabled defaults
  // OFF, so an unsettled or failed probe must fail CLOSED (hidden), not open —
  // no `!!about.error` fallback here.
  const about = useAsync(getAbout, []);
  const sigmaAuthoringEnabled = about.data?.sigma_authoring_enabled === true;
  const demo = useDemo();
  const noCancel = useActionsClosed();
  const copies = useDemoCopy().mode !== 'closed';
  const [actions, setActions] = useState<Record<string, ActionDecision>>({});
  const [actionMsg, setActionMsg] = useState<Record<string, string>>({});
  // The cards whose last press wrote nothing. The card reads it beside the
  // decision `approved`, and each press that ends so sets both (NY-06).
  const [noWrite, setNoWrite] = useState<Record<string, boolean>>({});
  // Dismissals this tab made or undid, over the server's record until the
  // next poll carries it. `null` is an undo.
  const [dismissals, setDismissals] = useState<Record<string, ActionDismissalState | null>>({});
  const [dismissMsg, setDismissMsg] = useState<Record<string, string>>({});
  // Settled-verdict fallback action bar: when a complete run recommended no
  // write actions, the analyst can still ack/escalate the whole group directly.
  const [settledAction, setSettledAction] = useState<'ack' | 'escalate' | null>(null);
  // The answer of the bar. An escalate keeps its cases, and the bar links
  // each case id of the text to its case in Security Onion (M5).
  const [settledMsg, setSettledMsg] = useState<{ tone: 'ok' | 'info' | 'err'; text: string; cases?: CaseLink[] } | null>(null);
  // The cases that the escalates of the bar named, and whether the last one
  // left an alert with no case. They outlive the message: a later press of
  // the bar clears it, and the bar offered the escalate again (M8).
  const [barCases, setBarCases] = useState<{ cases: CaseLink[]; more: boolean } | null>(null);
  // The settled bar writes to the whole detection group. It asks first, the
  // way Override verdict does (dogfood 2026-10-06, investigation S2).
  // Only the escalate asks first. The console Acknowledge never asks first
  // (owner rule, round 2 integration).
  const [settledConfirm, setSettledConfirm] = useState<'escalate' | null>(null);
  const settledFocus = useInlineConfirmFocus(settledConfirm, () => setSettledConfirm(null));
  // The count that the Acknowledge of the bar states, by investigation, and
  // the key that reads it again after a press.
  const [settledScopeOf, setSettledScopeOf] = useState<{ inv: string; scope: ActionScope | null } | null>(null);
  const settledScope = settledScopeOf?.inv === inv.id ? settledScopeOf.scope : null;
  const [settledRead, setSettledRead] = useState(0);
  const [openSteps, setOpenSteps] = useState<Record<string, boolean>>({});
  // The runs of follow-up queries that the analyst unfolded (triage-9).
  const [openRuns, setOpenRuns] = useState<Record<string, boolean>>({});
  const [flashStep, setFlashStep] = useState<string | null>(null);
  const [reasoningOpen, setReasoningOpen] = useState(false);
  // The page reads the stored record of a case write while its card waits on
  // the answer (range walk 2026-11-22, w5). The card of an escalate read
  // "Writing to Security Onion" for more than 20 seconds, and a reload showed
  // the case: the card waited on the answer of its own request, and nothing
  // read the record. Each read starts after the read before it answered, so
  // a slow server gets no pile of requests.
  // One Investigation serves each investigation that the drawer shows, and the
  // server numbers the cards by position: "a0" is a card of each of them. An
  // answer belongs to the press that asked for it, on the investigation of
  // that press (review 2026-11-22, C1). The answer of a write on A arrived
  // after Next and read "Executed" on the card of B, with the case of A.
  // `inv` is the investigation on the page, set at render time: the reset
  // effect below runs after the paint, and an answer can arrive before it.
  // `press` holds the last press of each card of each investigation, by
  // `pressKey`. The page made a new map on each change of the investigation,
  // so an answer of A after A, B, A found no press, and the card of A
  // offered the write again (review 2026-11-22, V2, V3).
  const pageRef = useRef<{ inv: string; press: Record<string, object> }>({ inv: inv.id, press: {} });
  pageRef.current.inv = inv.id;
  // The permalink closes the report of A while it reads the address of C
  // (review of the design refresh, X6). An answer after the close shows
  // nowhere: the start of A moved the page off C to the new investigation.
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const pressKey = (invId: string, card: string) => `${invId} ${card}`;
  // A new press on one card of the page. The answer of the press shows while
  // the page shows the investigation of the press and no later press took the
  // card. A Dismiss and a write are presses of one card: the dismissal ended
  // and cleared the state of the write, and the card dropped the answer of a
  // write that Security Onion did (V3).
  const takePress = (card: string) => {
    const id = inv.id;
    const key = pressKey(id, card);
    const press = {};
    pageRef.current.press[key] = press;
    return () => mounted.current && pageRef.current.inv === id && pageRef.current.press[key] === press;
  };
  const readRecord = useRef(onVerdictApplied);
  readRecord.current = onVerdictApplied;
  const caseWriting = inv.actions.some((a) => a.tag !== 'ack' && actions[a.id] === 'executing');
  useEffect(() => {
    if (!caseWriting) return;
    const t = setTimeout(() => readRecord.current?.(), ACTION_READ_MS);
    return () => clearTimeout(t);
  }, [caseWriting, inv]);
  // The stored record of a case write landed: the card shows the record, with
  // its actor, its time and its case. An acknowledge keeps the answer of its
  // request, because the grid can show its alert acknowledged before the
  // receipt is stored.
  useEffect(() => {
    const landed = inv.actions.filter(
      (a) => a.tag !== 'ack' && a.applied === true && !!a.appliedBy && !!actions[a.id] && actions[a.id] !== 'dismissing',
    );
    if (landed.length === 0) return;
    // A card that shows the stored record takes no late answer (w5).
    for (const a of landed) delete pageRef.current.press[pressKey(inv.id, a.id)];
    const without = <T,>(s: Record<string, T>) => {
      const next = { ...s };
      for (const a of landed) delete next[a.id];
      return next;
    };
    setActions(without);
    setActionMsg(without);
  }, [inv.actions, actions]);
  // A new verdict replaces the actions, and the id of an action is its position.
  // The page kept the dismissal of the old "a0" and showed it on the new one,
  // with an undo of a dismissal that the server did not have (final check of
  // the demo, M2). A card with other content starts from the stored record.
  const contentRef = useRef<{ inv: string; of: Record<string, string> }>({ inv: '', of: {} });
  useLayoutEffect(() => {
    const of = Object.fromEntries(inv.actions.map((a) => [a.id, JSON.stringify([a.tag, a.title, a.rationale])]));
    const before = contentRef.current;
    contentRef.current = { inv: inv.id, of };
    if (before.inv !== inv.id) return;
    const changed = Object.keys(before.of).filter((id) => before.of[id] !== of[id]);
    if (changed.length === 0) return;
    // An answer that is on its way belongs to the old action.
    for (const id of changed) delete pageRef.current.press[pressKey(inv.id, id)];
    const without = <T,>(s: Record<string, T>) =>
      Object.fromEntries(Object.entries(s).filter(([id]) => !changed.includes(id)));
    setActions(without);
    setActionMsg(without);
    setDismissals(without);
    setDismissMsg(without);
  }, [inv.id, inv.actions]);
  // A request from the chat to open the confirm of one action card. The
  // request names its investigation: a card mounts with the request, and the
  // new card "a0" of B read the request of A and opened its confirm (I3).
  const [confirmRequest, setConfirmRequest] = useState<{ inv: string; id: string; n: number } | null>(null);
  // The one chat panel lives in the shell. This page lends it the
  // investigation scope (useChatScope below) and opens it from "Resolve in
  // chat". The thread transport and the proposal cards live in the panel.
  const chatPanel = useChat();
  const [elapsed, setElapsed] = useState(0);
  // Client-side stuck-guard: flips true if the run is still 'investigating'
  // after a generous cap, so the spinner can't hang forever even if the backend
  // reaper hasn't yet marked it 'error'.
  const [stuck, setStuck] = useState(false);
  // Entity graph always starts collapsed — for most investigations the blast
  // radius is noise, and the collapsed bar narrative carries the gist.
  const [graphOpen, setGraphOpen] = useState(false);
  const wideHead = useMediaQuery('(min-width: 640px)');
  const toolbarBelow = layout === 'page' && !wideHead;

  // Derived from the live status, NOT a state — so a 2.5s poll (which hands us a
  // new inv object with the same id) never resets it. The reset effect below is
  // keyed on inv.id so polling the same investigation doesn't jitter the pane or
  // restart the elapsed timer.
  const investigating = inv.status === 'investigating';
  // A terminal run that reached NO verdict — a reaped/errored run, an operator-
  // cancelled run, or one the client-side guard gave up on — renders the terminal
  // state, never an empty verdict pane (the "blank investigation" bug).
  const cancelled = inv.status === 'cancelled';
  const interrupted = inv.status === 'interrupted';
  const failed = inv.status === 'error' || cancelled || interrupted || (investigating && stuck);
  // The verdict an analyst set on this run. The label over the card reads it.
  const analystVerdict = analystVerdictOf(inv);
  // A failed run states no verdict until an analyst sets one. The page then
  // shows that verdict, its receipt and its actions above the failure. The
  // press stored the verdict, and the page still read "did not finish" with
  // no verdict and no name (CI-36).
  const noAnswer = failed && !analystVerdict;
  // The investigation failed after its report, so soc-ai reached a verdict.
  const reportKept = failedAfterReport(inv);
  // A triage that DIED: the run ended in a failure state having reached no
  // verdict. Narrower than `failed` on purpose: a cancel was asked for and a
  // restart orphan is re-huntable by design, so neither is an unattended hole,
  // and neither belongs in the count the Dismiss button clears. This is the
  // client's read of the server's `noVerdict` predicate, on the drawer shape
  // (which carries status and verdict, not the list row's flag).
  const diedWithNoVerdict = inv.status === 'error' && inv.verdict === 'untriaged';
  // Only spin while genuinely in-flight (not once we've decided it's stuck).
  const running = investigating && !stuck;
  // The steps lead while soc-ai works. After the end they are a record, so the
  // timeline is closed at the load (P-14).
  const [timelineOpen, setTimelineOpen] = useVisitFold(`${inv.id}:timeline`, investigating);
  // A newer run replaced this one. The page stays a record: it names the
  // newer run and its verdict, and every write on it is off. A failed run
  // has its own forward link in the failure panel, unless an analyst set a
  // verdict on it: the page then shows that verdict as a record.
  const supersededLock = inv.supersededBy && !noAnswer ? SUPERSEDED_LOCK : null;
  // Why Re-run is off on this record: a newer run replaced it, or the recorded
  // cause is one a re-run cannot change (R2-D4). The failure panel already
  // hides its own Re-run for both. The toolbar and the strip agree with it.
  const rerunLock = inv.supersededBy
    ? SUPERSEDED_LOCK
    : inv.status === 'error' && inv.failure?.permanent
      ? PERMANENT_FAILURE_LOCK
      : null;
  // The finding a Re-run of this run starts a new run of (2026-10-30). A
  // finding run re-runs through the promote route with rerun true. POST /hunt
  // and Request more info refuse it (409 hunt_kind_no_rerun). Null on an
  // alert run, and on a finding run whose hunt is gone: the page then names
  // the finding from the stored subject, and the promote route answers 404.
  const findingRun =
    inv.kind === 'hunt' && inv.promotedFinding && inv.huntObjective != null
      ? inv.promotedFinding
      : null;
  // A run of a hunt finding with no finding to re-run. Its panels point at
  // the hunt page, the way every finding run did before Re-run.
  const huntPointer = inv.kind === 'hunt' && !findingRun;
  // The analyst verdict on ANY run of the alert, and what a new run from
  // this page can replace. Re-run and Request more info ask first (V1-A3).
  const standingAnalyst = standingAnalystOf(inv);
  const newRunStakes: NewRunStakes = {
    analyst: standingAnalyst
      ? {
          verdict: standingAnalyst.verdict,
          by: standingAnalyst.by,
          otherRun: standingAnalyst.investigationId !== inv.id,
        }
      : null,
    replay: isBacktestReplay(inv.meta?.ranBy),
    live: inv.alertLiveRun ?? null,
  };
  const newRunSubject: NewRunSubject = findingRun ? 'finding' : 'alert';
  // The questions that the investigation recorded. With none, no control and
  // no heading names a question (CI-05).
  const recordedQuestions = (inv.openQuestions?.length ?? 0) > 0;
  // A verdict the model did not commit to. It never reads as settled, and it
  // always offers the two ways forward (fleet P2).
  const unsettledVerdict = inv.verdict === 'needs_more_info' || inv.verdict === 'inconclusive';
  // The summary covers a row that lacks the fallback marker.
  const isFallback =
    !!inv.fallback || FALLBACK_SUMMARY_RE.test(inv.rationale ?? '');
  const citedIds = citedEventIds(inv.citations);
  const citedIdSet = new Set(citedIds);
  // The headline is one sentence, and the body never repeats it (review
  // 2026-11-13). A run whose stored headline held the whole summary printed
  // the paragraph twice, once in the headline type. An analyst verdict keeps
  // its whole note as the headline, and the text of the model folds below.
  const summaryIsText = inv.summary.every((seg) => seg.t === 'text');
  const keepWholeHeadline = inv.resolution?.resolved_via === 'manual' || !summaryIsText;
  const split = keepWholeHeadline
    ? null
    : splitHeadline(inv.rationale, inv.summary.map((seg) => ('v' in seg ? seg.v : '')).join(''));
  const bodySegments: SummarySegment[] = split
    ? split.body
      ? [{ t: 'text', v: split.body }]
      : []
    : inv.summary;
  // A quiet line above the headline, when the detail carries one and the
  // run states an impact. The verdict chip and the flow badge above already
  // state the rest of the line, so a line with "Impact: not stated" said
  // nothing new (polish review 2026-11-13). An unknown impact states nothing
  // either. An older server sends no such field, so the page reads it with
  // care.
  const rawFirstLine = (inv as { firstLine?: unknown }).firstLine;
  const rawImpact = (inv as { impact?: unknown }).impact;
  const statesImpact = rawImpact === 'succeeded' || rawImpact === 'attempted' || rawImpact === 'none';
  // The stage of the investigation, as the campaign page reads it. An earlier
  // server sends the stage of the campaign only.
  const impactStage =
    inv.campaign?.investigationStage === undefined ? inv.campaign?.stage : inv.campaign.investigationStage;
  const firstLine =
    statesImpact && typeof rawFirstLine === 'string' && rawFirstLine.trim()
      ? firstLineChipWords(rawFirstLine.trim(), rawImpact, impactStage)
      : null;
  // The headline in plain words: field paths out, tool ids named in words.
  const headline = plainHeadline(split ? split.headline : inv.rationale ?? '', citedIds);
  // Each cited field with the validator's answer (R2-D5). An unresolved
  // citation read like a resolved one. A path the headline names and the
  // report does not cite has no answer: null.
  // A cited field carries the document that holds it and its value (K1).
  const citedPathItems: Array<{
    path: string;
    resolved: boolean | null;
    documentId: string | null;
    value: string | null;
    valueTruncated: boolean;
  }> = [];
  for (const c of inv.citations ?? []) {
    const path = c.kind === 'path' ? c.target || c.text : '';
    if (path && !citedPathItems.some((i) => i.path === path)) {
      citedPathItems.push({
        path,
        resolved: c.resolved ?? null,
        documentId: c.documentId ?? null,
        value: c.value ?? null,
        valueTruncated: c.valueTruncated === true,
      });
    }
  }
  for (const path of headline.paths) {
    if (path && !citedPathItems.some((i) => i.path === path)) {
      citedPathItems.push({ path, resolved: null, documentId: null, value: null, valueTruncated: false });
    }
  }
  const citedPaths = citedPathItems.map((i) => i.path);
  // A tool the report cites. A resolved tool citation did not render (R2-D5).
  const citedTools = Array.from(
    new Set(
      (inv.citations ?? [])
        .filter((c) => c.kind === 'tool' && c.resolved !== false && (c.target || c.text))
        .map((c) => c.target || c.text),
    ),
  );
  // The unresolved citations that no chip above shows: a tool, and a text
  // that names no field, tool or document. Each one has a chip, also
  // beside a resolved citation of the same tool. The count of the citations
  // named more than the chips showed (final review F9).
  const unresolvedOthers = (inv.citations ?? []).filter(
    (c) => c.resolved === false && c.kind !== 'path' && c.kind !== 'id' && (c.text || c.target),
  );
  // The found citations of another type, such as "classtype=trojan-activity".
  // The checks line counted them, and no chip showed them (CI-12).
  const foundOthers = Array.from(
    new Set(
      (inv.citations ?? [])
        .filter((c) => c.resolved === true && c.kind !== 'path' && c.kind !== 'id' && c.kind !== 'tool')
        .map((c) => c.text || c.target || '')
        .filter(Boolean),
    ),
  );
  const unresolvedIds = new Set(
    (inv.citations ?? []).filter((c) => c.kind === 'id' && c.resolved === false).map((c) => (c.target ?? '').trim()),
  );
  // The cited records that the page holds with their facts. A citation can name
  // a Zeek uid, so it joins its entry on `citedAs` (P-10).
  const foundIds = citedIds.filter((id) => !unresolvedIds.has(id));
  const entryIdOf = new Map(
    (inv.eventTimeline?.entries ?? []).flatMap((e) => [e.id, ...(e.citedAs ?? [])].map((id) => [id, e.id] as const)),
  );
  const citedLineIds = Array.from(new Set(foundIds.flatMap((id) => entryIdOf.get(id) ?? [])));
  const unresolvedCount = (inv.citations ?? []).filter((c) => c.resolved === false).length;
  // The fields that the headline names and that did not resolve (B1). The
  // headline then carries a note: it rests on a fact that the validator did
  // not find in the evidence.
  const headlineUnresolved = headline.paths.filter((path) =>
    (inv.citations ?? []).some((c) => c.kind === 'path' && (c.target || c.text) === path && c.resolved === false),
  );
  const gap = gapLine(inv);
  const tools = toolCallCount(inv);

  // elapsed ticker while running
  useEffect(() => {
    if (!running) return;
    const t = setInterval(() => setElapsed((e) => e + 1), 1000);
    return () => clearInterval(t);
  }, [running]);
  // Each poll re-seeds the ticker from the server, so the ticker and the
  // server's label read the same time (two clocks differed by 2 s, P16).
  useEffect(() => {
    if (running && inv.elapsedSec != null) setElapsed(inv.elapsedSec);
  }, [running, inv.elapsedSec]);

  // Stuck-guard timer: flips true only when the run is 'investigating' AND has
  // made NO visible progress (no new timeline step from the poll) for the cap.
  // The old guard was a flat wall-clock timer, so a legitimately long run on a
  // contended gateway (each turn can take minutes) got branded "seems stuck"
  // while it was still streaming steps — which taught analysts to distrust the
  // banner. Keyed on the latest step id: every new step resets the clock and
  // clears a prior stuck verdict; a fresh run id does too.
  const lastStepId = inv.timeline.length > 0 ? inv.timeline[inv.timeline.length - 1].id : '';
  useEffect(() => {
    if (!investigating) return;
    setStuck(false); // progress arrived (or a fresh run) — clear a stale verdict
    const STUCK_AFTER_MS = 5 * 60_000; // 5 min without a single new step
    const t = setTimeout(() => setStuck(true), STUCK_AFTER_MS);
    return () => clearTimeout(t);
  }, [investigating, inv.id, lastStepId]);

  // reset transient state only when the investigation IDENTITY changes (drawer
  // reuse / re-hunt) — never on a poll refresh of the same investigation. The
  // chat panel keys its thread on the same id.
  useEffect(() => {
    setActions({});
    setActionMsg({});
    setDismissals({});
    setDismissMsg({});
    setSettledAction(null);
    setSettledMsg(null);
    setBarCases(null);
    setSettledConfirm(null);
    // A confirm or a dialog of A does not stay open on B, where its press
    // writes for B (I3). The cards and the close controls take the key of
    // the investigation.
    setConfirmRequest(null);
    setNewRunAsk(null);
    setAuthorizeOpen(false);
    setOpenSteps({});
    setStuck(false);
    setErrDismiss('idle');
    setErrLocal(null);
    setErrDismissMsg(null);
    setFailureDetailOpen(false);
    // Seed from the REAL elapsed (backend) so opening the same run in the drawer
    // then the permalink doesn't reset the timer to 0:00.
    setElapsed(inv.elapsedSec ?? 0);
    setGraphOpen(false); // always start collapsed — the bar narrative carries the gist
    setOverrideOpen(false);
    setOverrideVerdictVal('');
    setOverrideRationale('');
    setOverrideError(null);
    setReRunError(null);
    setRequestInfoError(null);
    setDemoStart({});
    // A read-only panel of A does not stay open on B either: the cited
    // document of A showed over B, and the text of the model before the
    // override of B opened with no press (review of the design refresh, Y4).
    setCitedDoc(null);
    setPriorOpen(false);
    setLockedOpen(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [inv.id]);

  // A start of a new investigation that is on its way, by the investigation
  // of the press. One Investigation serves each investigation of the drawer:
  // after Next, the button of B read "Re-running" and took no press while the
  // start of A was on its way (review of the design refresh, M3).
  const [reHuntingOn, setReHuntingOn] = useState<Record<string, true>>({});
  const reHunting = !!reHuntingOn[inv.id];
  const [overrideOpen, setOverrideOpen] = useState(false);
  // The override dialog keeps the contract of a modal (review N8): Escape
  // closes it, focus moves in and comes back, Tab stays inside, and the key
  // layers of the shell disarm while it is open.
  const overrideBoxRef = useRef<HTMLDivElement>(null);
  const overrideSelectRef = useRef<HTMLSelectElement>(null);
  const overrideTitleId = useId();
  useDialogOverDrawer(overrideOpen, () => setOverrideOpen(false), overrideBoxRef, overrideSelectRef);
  // The dialog that records the activity of this run as authorized.
  const [authorizeOpen, setAuthorizeOpen] = useState(false);
  // Nothing preselected: a confirm on the current verdict changed nothing
  // and still read as an override (dogfood 2026-10-06, first hour C5).
  const [overrideVerdictVal, setOverrideVerdictVal] = useState<string>('');
  const [overrideRationale, setOverrideRationale] = useState('');
  // An override on its way, by the investigation of the press, as the Re-run
  // is. After Cancel and Next, the Confirm of B read "Applying" and took no
  // press (review of the design refresh, X3).
  const [overridingOn, setOverridingOn] = useState<Record<string, true>>({});
  const overriding = !!overridingOn[inv.id];
  const [overrideError, setOverrideError] = useState<string | null>(null);
  // The receipt of the last override that this tab made, by investigation
  // (triage-3). A receipt in the brief pushes no toast. The receipt has no
  // Undo (review 2026-12-06, triage-r1). The Undo wrote a second analyst
  // override: it stored a standing analyst verdict at 1.00 and replaced
  // the actions of the model, so it restored nothing. A true restore needs
  // a backend route, and that decision is the owner's.
  const [overrideReceipts, setOverrideReceipts] = useState<
    Record<string, { inv: string; from: string; to: string; by: string; at: string }>
  >({});
  const overrideReceipt = overrideReceipts[inv.id] ?? null;
  const { toast } = useToast();
  // An analyst set the verdict. The model's paragraph folds under a label.
  const overridden = inv.resolution?.resolved_via === 'manual';
  // The override that the brief states: the receipt of this tab, else the
  // stored resolution (triage-x2).
  // A person can also set the verdict in chat, and the line then says so
  // (P-09). A verdict of the chat after the receipt of this tab replaces it.
  const chatSetAt =
    inv.resolution?.resolved_via === 'chat' ? new Date(zonedServerTime(inv.resolution.resolved_at ?? '')).getTime() : null;
  const tabReceipt =
    overrideReceipt?.inv === inv.id && !(chatSetAt && chatSetAt > new Date(overrideReceipt.at).getTime())
      ? overrideReceipt
      : null;
  const setInChat = !tabReceipt && inv.resolution?.resolved_via === 'chat';
  const shownOverride: { by: string; at: string | null; to: string; from: string | null } | null =
    tabReceipt
      ? tabReceipt
      : analystVerdict
        ? {
            by: analystVerdict.by,
            at: inv.resolution!.resolved_at ? zonedServerTime(inv.resolution!.resolved_at) : null,
            to: inv.verdict,
            from: inv.resolution!.original_verdict ?? null,
          }
        : null;
  // An escalate with no answer holds the next one. The step "Escalate to case"
  // of a comment opens the confirm of the escalate card, and that card offers
  // no write during the hold (CI2-02).
  const escalateHeld = useHold(inv.actions.find((x) => x.tag === 'escalate' && x.heldUntil)?.heldUntil) !== null;
  // The one line of a gate that changed the verdict. An analyst verdict and a
  // pipeline error replace the verdict of the gate, so they show no line.
  const gateChange = !isFallback && !overridden ? inv.verdictChange ?? null : null;
  // The text of the model, when a gate changed its verdict (decision D-38). The
  // headline and the summary are then a sentence of soc-ai and the reason of
  // the gate, so the headline never contradicts the verdict. A report with no
  // stored text of the model keeps that text as its headline. The line states the change, and the reason is
  // not printed a third time.
  const modelWrote = gateChange ? inv.modelText ?? null : null;
  const gateLine = gateChange
    ? `soc-ai changed the verdict from ${verdictLabel(gateChange.fromVerdict).toLowerCase()} to ${verdictLabel(gateChange.toVerdict).toLowerCase()}. ${modelWrote ? '' : gateChange.reason}`.trim()
    : null;
  const [priorOpen, setPriorOpen] = useState(false);
  const [lockedOpen, setLockedOpen] = useState(false);
  const [findingOpen, setFindingOpen] = useState(false);
  // The document a cited field opens, with the field to show first (K1).
  const [citedDoc, setCitedDoc] = useState<{ id: string; cited?: CitedField } | null>(null);

  // Dismiss (acknowledge) a pipeline-error run: the Dashboard KPI stops counting
  // it, while the run itself stays a fallback under the Pipeline-error filter.
  // The Dismiss has no confirm, so the dismissed line offers an Undo at every
  // read while the dismissal stands (owner decision, 2026-11-23). `errLocal` is
  // this tab's change, else the server's: the rule of the action card. The
  // line states the actor and the time of the dismissal (owner, 2026-11-24).
  // After a press they are those of the answer of the press.
  const [errDismiss, setErrDismiss] = useState<'idle' | 'dismissing' | 'undoing'>('idle');
  const [errLocal, setErrLocal] = useState<{ dismissed: boolean; at: string | null; by: string | null } | null>(
    null,
  );
  const errLineId = useId();
  // The raw error of a failed run, behind a toggle (K2).
  const [failureDetailOpen, setFailureDetailOpen] = useState(false);
  const [errDismissMsg, setErrDismissMsg] = useState<string | null>(null);
  const errorDismissed = errLocal ? errLocal.dismissed : !!inv.errorDismissed;
  const errDismissedLine = errorDismissedLine(
    errLocal ? errLocal.at : inv.errorDismissedAt,
    errLocal ? errLocal.by : inv.errorDismissedBy,
  );
  const writeErrorDismissal = (dismiss: boolean) => {
    if (errDismiss !== 'idle') return;
    const blocked = actionsClosed(demo);
    if (blocked) {
      setErrDismissMsg(blocked);
      return;
    }
    setErrDismissMsg(null);
    setErrDismiss(dismiss ? 'dismissing' : 'undoing');
    // The answer belongs to the press, on the investigation of the press. A
    // Dismiss of A that answered after Next stated "Dismissed" on B, and put
    // a failure of A on B (review of the design refresh, X5). The Undo is a
    // press of the same card, so a later press takes the card.
    const shown = takePress('error-dismiss');
    (dismiss ? dismissInvestigationError : undoInvestigationErrorDismissal)(inv.id)
      .then((answer) => {
        if (!shown()) return;
        const dismissed = answer?.errorDismissed ?? dismiss;
        setErrLocal({
          dismissed,
          at: dismissed ? answer?.errorDismissedAt ?? null : null,
          by: dismissed ? answer?.errorDismissedBy ?? null : null,
        });
      })
      .catch((e) => {
        if (shown()) setErrDismissMsg(e instanceof Error && e.message ? e.message : 'soc-ai did not store the change. Try again.');
      })
      .finally(() => {
        if (shown()) setErrDismiss('idle');
      });
  };

  // One control, two panels. The E1.2 fallback panel below has always carried
  // it; the terminal-failure panel had no way to clear anything, which is how a
  // deployed instance reached 188 unacknowledged dead runs: the Dashboard could
  // not have counted them down even if it had counted them.
  const dismissControl = errorDismissed ? (
    <span
      role="note"
      data-testid="error-dismissed"
      className="flex flex-wrap items-center gap-x-3 gap-y-1 text-body text-dim"
    >
      <span id={errLineId} className="flex items-center gap-1.5">
        <Check size={13} /> <TimeText text={errDismissedLine} />
      </span>
      <Button
        variant="quiet"
        data-testid="error-dismiss-undo"
        aria-label="Undo the dismissal"
        aria-describedby={errLineId}
        disabled={errDismiss !== 'idle'}
        onClick={() => writeErrorDismissal(false)}
        icon={errDismiss === 'undoing' ? <Spinner size={12} /> : <RotateCcw size={12} />}
      >
        Undo
      </Button>
    </span>
  ) : (
    <Button
      onClick={() => writeErrorDismissal(true)}
      disabled={errDismiss !== 'idle'}
      title="Acknowledge the failed investigation. Status stops counting it. The bell stops showing it. The Investigations list keeps it under Handled. Undo removes the dismissal."
      icon={errDismiss === 'dismissing' ? <Spinner size={13} /> : <X size={13} />}
    >
      {errDismiss === 'dismissing' ? 'Dismissing' : 'Dismiss this investigation'}
    </Button>
  );

  // Why a start that never landed is reported the way it is.
  //
  // Both of this screen's start buttons used to end in an empty catch, so a
  // POST /hunt that 503'd against a down grid changed not one pixel: the status
  // chip still read "complete · 1m 14s" over a re-run that never began (dogfood
  // D6, 2026-08-14). The analyst either trusts a stale verdict they believe is
  // being re-examined, or decides the button is dead and clicks it again.
  //
  // What is claimed depends on whether a server answered. An ApiError carries a
  // status, so the request reached the API and was REFUSED — quote the refusal,
  // because the 503's `detail.hint` is the sentence written for the analyst
  // ("…retry shortly") and api.ts already puts it on the error. Anything else is
  // a transport failure with NO response: api.ts's 20s budget fired, or the
  // network dropped. That cannot support "it did not start" — the backend may
  // have accepted the run and be working on it right now — so report that we got
  // no answer and name the surface that knows. Unknown is not failure.
  //
  // A durable strip, not a toast: this action leaves no other trace, and a
  // notice that fades takes the only evidence of the click with it.
  const [reRunError, setReRunError] = useState<string | null>(null);
  const [requestInfoError, setRequestInfoError] = useState<string | null>(null);
  // The confirm step of a new run that can replace a verdict.
  const [newRunAsk, setNewRunAsk] = useState<{ action: NewRunAction; deep: boolean } | null>(null);
  const newRunBoxRef = useRef<HTMLDivElement>(null);
  const newRunCancelRef = useRef<HTMLButtonElement>(null);
  useDialogOverDrawer(newRunAsk !== null, () => setNewRunAsk(null), newRunBoxRef, newRunCancelRef);

  // Close a sentence somebody else wrote — the wire's `detail.hint`, or api.ts's
  // transport message. How it is punctuated is not ours to decide (api.ts's
  // network failure is a QUESTION), so add the full stop only when the author
  // left the sentence open. Twin of the helper in Alerts.tsx.
  const endSentence = (s: string): string => {
    const text = s.trim();
    return /[.!?…]$/.test(text) ? text : `${text}.`;
  };
  // `action` is the button's own label, so the report names what the analyst
  // just clicked rather than the endpoint behind it.
  // A refusal of the demo is no fault: its sentence stands in the neutral tone.
  const [demoStart, setDemoStart] = useState<Partial<Record<'rerun' | 'request_info', string>>>({});
  const startFailure = (err: unknown, action: string): string => {
    const detail = err instanceof Error ? err.message.trim() : '';
    if (err instanceof ApiError) {
      return `The API refused ${action}. ${endSentence(detail || `The API answered ${err.status}`)}`;
    }
    return (
      `The API gave no answer to ${action}. The investigation may have started anyway. ` +
      `Check the Investigations list for a newer investigation of this ${newRunSubject} before you start another. ${endSentence(
        detail || 'The request did not complete',
      )}`
    );
  };

  // Re-run the investigation: start a fresh hunt on the same alert and hand the
  // new investigation id to the container so it switches to (and polls) it.
  // `deep` forces the full tool-driven loop — offered when THIS run was a
  // zero-tool heuristic, because re-running a heuristic verdict through the
  // same fast path just repeats the heuristic (dogfood 2026-07-15).
  const startReRun = (deep: boolean, confirmed = false) => {
    if (reHunting) return;
    // Defense in depth: every visible Re-run affordance is already hidden for
    // a finding run with no finding to re-run (toolbar, failedEl, the
    // fallback panel), and POST /hunt refuses a finding run (409
    // hunt_kind_no_rerun). A stray caller reaching this function directly
    // should still no-op rather than mint an unlabeled kind='suricata'
    // duplicate.
    if (huntPointer) return;
    // A re-run replaces the verdict on the alert. Over an analyst verdict on
    // any run of the alert, and on a replay, it asks first and names the
    // verdict (R2-D1, R2-I5, V1-A2, V1-A3). A finding run asks the same.
    if (!confirmed && newRunConfirmText('rerun', newRunStakes, newRunSubject)) {
      setNewRunAsk({ action: 'rerun', deep });
      return;
    }
    // A second start while this run is in flight makes a duplicate run (P4).
    if (running) return;
    setReRunError(null);
    setDemoStart({});
    // The answer belongs to the press, on the investigation of the press. A
    // start of A that answered after Next put its failure on B, or moved the
    // drawer off B to the new investigation of A (M3).
    const id = inv.id;
    const shown = takePress('rerun');
    setReHuntingOn((m) => ({ ...m, [id]: true }));
    // A finding run starts a new run of its finding. The promote route has
    // no deep variant, and a run of the finding that still runs answers.
    // A stuck finding run still reads running on the server, so the route
    // returns this same run. A hand-off to the same id changes nothing on
    // the page, so the page says why no new run started.
    const start: Promise<string | null> = findingRun
      ? promoteFinding(findingRun.huntId, findingRun.ordinal, { rerun: true }).then((r) =>
          r.existing && r.investigation_id === inv.id ? null : r.investigation_id,
        )
      : startHunt(inv.groupId, deep ? { deep: true } : undefined);
    start
      .then((newId) => {
        if (!shown()) return;
        if (newId === null) setReRunError(FINDING_RUN_STILL_RUNS);
        else onReHunt?.(newId);
      })
      .catch((err: unknown) => {
        if (!shown()) return;
        const refused = demoRefusal(err);
        if (refused) setDemoStart({ rerun: refused });
        else setReRunError(startFailure(err, `"${INVESTIGATE_AGAIN}"`));
      })
      .finally(() => setReHuntingOn((m) => withoutId(m, id)));
  };
  const reRun = () => startReRun(false);
  const reRunDeep = () => startReRun(true);
  const wasHeuristic = inv.status === 'complete' && inv.meta?.toolCalls === 0;

  const settingsLinks = useSettingsLinks();
  // The verdict consulted the rule-tuning tool (the rationale/summary cites
  // t_suggest_rule_tuning) — offer a direct link to the tuning screen.
  const tuningCited = /suggest_rule_tuning/.test(
    `${inv.rationale ?? ''} ${inv.summary.map((s) => ('v' in s ? s.v : '')).join(' ')}`,
  );

  // "Request more info": launch a FOCUSED re-investigation that targets the
  // open questions behind this needs_more_info verdict. Same navigate/poll
  // handoff as reRun — the container switches to the new investigation id.
  // By the investigation of the press, as the Re-run is (M3).
  const [requestingOn, setRequestingOn] = useState<Record<string, true>>({});
  const requestingInfo = !!requestingOn[inv.id];
  const startRequestInfo = (confirmed: boolean) => {
    if (requestingInfo) return;
    // The new run replaces the verdict of the alert. On a replay it is a live
    // run, and it replaced a live true positive with no word (V1-A2).
    if (!confirmed && newRunConfirmText('request_info', newRunStakes, newRunSubject, recordedQuestions)) {
      setNewRunAsk({ action: 'request_info', deep: false });
      return;
    }
    setRequestInfoError(null);
    setDemoStart({});
    const id = inv.id;
    const shown = takePress('request-info');
    setRequestingOn((m) => ({ ...m, [id]: true }));
    requestMoreInfo(id)
      .then((newId) => {
        if (shown()) onReHunt?.(newId);
      })
      .catch((err: unknown) => {
        if (!shown()) return;
        const refused = demoRefusal(err);
        if (refused) setDemoStart({ request_info: refused });
        else setRequestInfoError(startFailure(err, `"${newRunName('request_info', recordedQuestions)}"`));
      })
      .finally(() => setRequestingOn((m) => withoutId(m, id)));
  };
  const requestInfo = () => startRequestInfo(false);

  // "Resolve in chat" opens the chat and asks the question (dogfood
  // 2026-10-06, C3). The panel sends it once the thread read lands, and a
  // turn already running gets the question in the box.
  const resolveInChat = () => chatPanel?.openChat({ ask: RESOLVE_PROMPT });

  // A citation [n] in the narrative points at the n-th timeline step — its
  // evidence. Clicking jumps there, expands the step, and flashes it.
  const goToCite = (n: number) => {
    const step = inv.timeline[n - 1];
    if (!step) return;
    setTimelineOpen(true); // reveal the timeline if the analyst collapsed it
    setOpenSteps((s) => ({ ...s, [step.id]: true }));
    setFlashStep(step.id);
    requestAnimationFrame(() =>
      document.getElementById(`tl-${step.id}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' })
    );
    window.setTimeout(() => setFlashStep((cur) => (cur === step.id ? null : cur)), 1600);
  };

  // Genuinely-pending = no local decision AND not already carried out by the
  // system (auto-ack). An applied action renders as a terminal "✓ done" card, so
  // counting it as pending contradicted the card (dogfood FP-run finding).
  // A run inside an authorized activity scope requests nothing, so none of
  // its actions waits. The server counts the same way (action_waits).
  // A run that a campaign holds requests nothing either: the analyst decides
  // once, on the campaign (owner, 2026-11-14). The server counts the same way.
  //
  // The server states whether each action waits, by the one rule of Needs you
  // (`waits`). The page counted every open action, and 10 of 19 open
  // detections read "1 action waits for you" for the acknowledge of a false
  // positive that no queue held (macro review 2026-11-17, m14). An older
  // server sends no `waits`, and the page then keeps its own count.
  const ruled = inv.actions.some((a) => a.waits !== undefined);
  const pendingCount = markHolds(inv.authorization) || campaignHolds(inv.campaign)
    ? 0
    : inv.actions.filter(
        (a) =>
          // The server states whether the action waits, by the rule of
          // Needs you, and the page reads that one fact. A write that a rule
          // blocks waits on no one, so the server sends `waits: false` for
          // it. A write that only the read-only demo blocks waits as on the
          // deployment the demo plays, so the server sends `waits: true` and
          // the queue counts it. The page dropped every blocked action, and
          // read "Nothing waits on you." while Needs you listed the wait
          // (outside review 1, F2). An older server sends no `waits`, and a
          // blocked card then offers no write (shell-f1).
          (ruled ? a.waits === true : !a.blockedReason) &&
          actions[a.id] !== 'approved' &&
          a.applied !== true &&
          !(a.id in dismissals ? dismissals[a.id] : a.dismissed),
      ).length;
  const graphInteresting =
    inv.edges.some((e) => e.kind === 'lateral') || inv.nodes.some((n) => n.kind === 'compromised');
  // The direction of the flow, from the server (R2-D10). Every true positive
  // used to read "lateral movement", an external SQL injection source too.
  const scopeLabel = inv.graphScope ? GRAPH_SCOPE_LABEL[inv.graphScope] ?? null : null;

  // What this run investigated.
  //
  // A hunt subject replaces the alert panel rather than joining it: the rail
  // answers "what did this run investigate", and a hunt investigation has an
  // objective and a set of findings where an alert run has a rule and an
  // event. Two panels there would give one run two subjects.
  const huntSubject = inv.subject?.type === 'hunt' ? inv.subject : null;
  // Change E. A new finding run judged the claim of its finding, and the
  // record says so. A row without the key judged the whole hunt, and its page
  // keeps the old labels.
  const judgesFinding = huntSubject?.judges === 'finding';
  const ends = alertEnds(inv);

  // "Mark as handled" and its put back (owner decision 2026-11-23). The
  // answer of a press states the line of the server until the next read of
  // the investigation lands, and the page then states the server fields.
  // The answer belongs to the press, on the investigation of the press: the
  // controls take `takePress`, and the page keeps the answer by the id of
  // the investigation and the read that it answers (C1).
  const [handledAnswer, setHandledAnswer] = useState<
    Record<string, { read: Inv; kind: 'mark' | 'undo'; answer: HandledResult }>
  >({});
  const handledRead = useRef(inv);
  handledRead.current = inv;
  const handledLocal = handledAnswer[inv.id]?.read === inv ? handledAnswer[inv.id] : null;
  const handledLine = handledLocal
    ? handledLocal.kind === 'mark'
      ? handledLocal.answer.needsYouHandled || MARKED_HANDLED_LINE
      : null
    : inv.needsYouHandled ?? null;
  const canUndoHandled = handledLocal ? handledLocal.answer.canUndoHandled === true : inv.canUndoHandled === true;
  // A put back that the route took means the investigation waits again.
  const canMarkHandled = handledLocal ? handledLocal.kind === 'undo' : inv.canMarkHandled === true;
  const onHandled = (kind: 'mark' | 'undo') => (answer: HandledResult) => {
    const read = handledRead.current;
    setHandledAnswer((m) => ({ ...m, [read.id]: { read, kind, answer } }));
    onVerdictApplied?.();
  };

  const alertOnCase = (inv.alertCases?.length ?? 0) > 0;
  // No second case: the alert is on one, the campaign opens the one case, or
  // a press of the bar "No automatic action" opened it (panel 1.6.2, M8). A
  // press that left an alert with no case keeps the escalate, because it can
  // continue.
  const caseSettled =
    campaignHolds(inv.campaign) || (!barCases?.more && (alertOnCase || (barCases?.cases.length ?? 0) > 0));
  // The buttons of that bar that take a press, for the flow strip. The strip
  // named "Escalate to case" beside a bar with no such button.
  const barControls: string[] = [];
  if (!inv.writeBlockedReason) {
    if (recordsOnly(settledScope)) barControls.push(RECORD_AS_DONE);
    else if (settledScope?.count !== 0) barControls.push(ACTION_VERB.ack);
    if (!caseSettled) barControls.push(ACTION_VERB.escalate);
  }

  // ── composable section blocks (arranged differently per layout) ──────────
  // The flow, under the header of the drawer and the page (owner,
  // 2026-10-07): Alert, Investigation, Verdict, Action in Security Onion. The
  // strip reads the run's own state, so a failed run names Re-run and never a
  // verdict.
  const flowEl = (
    <FlowStrip
      steps={investigationFlow(inv, {
        failed,
        actedHere:
          Object.values(actions).some((d) => d === 'approved') || settledMsg?.tone === 'ok',
        noWrites: isBacktestReplay(inv.meta?.ranBy),
        authorized: markHolds(inv.authorization),
        campaignDecided: campaignHolds(inv.campaign) ? campaignDecidedNoWait(inv.campaign) : null,
        ruleDecision: inv.ruleDecision ?? null,
        markHandled: canMarkHandled,
        waitsStep: inv.waitsNoActionStep ?? null,
        barControls,
        // The mark states the step only while it holds the investigation out
        // of Needs you. A later write waits again.
        handled: canUndoHandled ? handledLine : null,
      })}
    />
  );
  // The head of the brief holds a quiet group, Override verdict and Re-run,
  // and the overflow menu. Export and the other writes that do not wait on
  // the analyst sit in the menu, so no row of equal buttons stands before
  // the answer (system-5, triage-7). The next step of a verdict that is not
  // settled, and of a failed investigation, is in the brief itself.
  const canAuthorize =
    !running &&
    inv.verdict === 'true_positive' &&
    !huntSubject &&
    !isBacktestReplay(inv.meta?.ranBy) &&
    !markHolds(inv.authorization);
  const moreItems: MoreItem[] = [];
  // Re-run on a finding run starts a new run of the finding through the
  // promote route with rerun true, and hides while the run runs. startHunt
  // would mint an unlabeled kind='suricata' duplicate on the anchor telemetry
  // doc, and the API refuses that path (Task 6b). A finding run with no
  // finding to re-run shows no Re-run. Deep re-run stays an alert-run
  // control: the promote route has no deep variant.
  // The block of a failed investigation holds the button itself, and the page
  // showed two buttons of one name (AL2-13). That block has no button for a
  // hunt pointer and for a cause that a new investigation cannot change.
  const failure = inv.status === 'error' ? inv.failure ?? null : null;
  const noRerunAdvice = !!inv.supersededBy || !!failure?.permanent;
  const failedCardRerun = failed && !huntPointer && !noRerunAdvice;
  const showRerun = !failedCardRerun && (inv.kind !== 'hunt' || (!!findingRun && !running));
  if (inv.kind !== 'hunt' && wasHeuristic) {
    moreItems.push({
      key: 'deep-rerun',
      label: INVESTIGATE_WITH_TOOLS,
      icon: reHunting ? <Spinner size={13} /> : <Crosshair size={13} />,
      onSelect: reRunDeep,
      disabled: reHunting || running || !!rerunLock,
      title: rerunLock ?? 'The model wrote this verdict with no tool call. The new investigation uses the read tools.',
    });
  }
  // A true positive alert run can start an authorized activity record. The
  // dialog reads what the run allows, and it says why when the run allows
  // nothing. A run that holds the mark shows no item.
  if (canAuthorize) {
    moreItems.push({
      key: 'authorize',
      testId: 'record-authorized',
      label: 'Record authorized activity',
      icon: <Shield size={13} />,
      onSelect: () => setAuthorizeOpen(true),
      disabled: !!supersededLock,
      title: supersededLock ?? undefined,
    });
  }
  // Named for its artifact: a complete TP hunt investigation can show the
  // detection pane's "Download .yml" on the same screen, and a bare "Export"
  // beside it reads as the same download.
  moreItems.push({
    key: 'export',
    label: 'Export decision record',
    icon: <Download size={13} />,
    onSelect: () => {
      downloadInvestigationExport(inv.id).then(
        () =>
          toast({
            tone: 'success',
            // The page cannot know that the browser saved the file.
            message: `soc-ai gave the decision record to the browser. The file name is soc-ai-${inv.id}.json.`,
          }),
        () => toast({ tone: 'danger', message: 'soc-ai could not export the decision record. Try again.' }),
      );
    },
    title:
      'Download the decision record. The JSON file holds the tools, the cited events, the verdict and a sha256 integrity checksum.',
  });
  // The id of the investigation, with a copy control (system-5). The title of
  // the page no longer carries it beside the rule name.
  moreItems.push({
    key: 'copy-id',
    testId: 'investigation-copy-id',
    label: 'Copy the investigation id',
    hint: inv.id,
    icon: <Copy size={13} />,
    onSelect: () => {
      void navigator.clipboard?.writeText(inv.id).catch(() => {});
    },
  });
  if (menuItems) moreItems.push(...menuItems);
  // A failed investigation has no verdict to override (CI-36), unless it failed
  // after its report. After an analyst set one, the name is that of the hint
  // under the receipt.
  const noVerdictYet = (failed || isFallback) && !analystVerdict && !reportKept;
  const verdictActionName = noVerdictYet ? 'Set a verdict' : 'Override verdict';
  const openOverride = () => {
    setOverrideVerdictVal('');
    setOverrideRationale('');
    setOverrideError(null);
    setOverrideOpen(true);
  };
  // On a phone the buttons stood between the title and the verdict, and the
  // verdict sat at 70 percent of the first screen (CI-42).
  const menuLeft = layout === 'drawer' || toolbarBelow;
  const toolbarEl = (
    <div
      data-testid="verdict-toolbar"
      data-tour="investigation-toolbar"
      className={cn(
        'relative flex flex-wrap items-center gap-2',
        // The words of the first quiet button start at the text column. The
        // margin was on the whole bar, and a menu button that wrapped to the
        // second line stood outside the column (CI-42).
        menuLeft ? 'justify-start [&>button:first-child]:-ml-2.5' : 'justify-end',
      )}
    >
      {!running && (
        <Button
          variant="quiet"
          icon={<Scale size={13} />}
          onClick={openOverride}
          disabled={!!supersededLock}
          title={supersededLock ?? undefined}
        >
          {verdictActionName}
        </Button>
      )}
      {showRerun && (
        <Button
          variant="quiet"
          onClick={reRun}
          disabled={reHunting || running || !!rerunLock}
          title={running ? RERUN_BUSY_REASON : rerunLock ?? (findingRun ? FINDING_RERUN_TIP : undefined)}
          icon={reHunting ? <Spinner size={13} color="currentColor" /> : <RotateCw size={13} />}
        >
          {reHunting ? STARTING_INVESTIGATION : INVESTIGATE_AGAIN}
        </Button>
      )}
      {/* The drawer covers the top bar and its Ask soc-ai button, so the
          brief of the drawer carries the same button, quiet as the other
          buttons of the toolbar. */}
      {layout === 'drawer' && <AskSocAiButton quiet />}
      {menuReplace ?? <MoreMenu items={moreItems} resetKey={inv.id} left={menuLeft} />}
    </div>
  );

  // The durable half of a start that never landed. Rendered directly under the
  // toolbar, so it sits with the button that produced it and above every other
  // Re-run on the screen (the terminal-failure banner's and the pipeline-error
  // panel's both call the same handler). Cleared by the next attempt and by a
  // switch to another investigation — a successful re-run navigates to the new
  // run, which resets it on the way through.
  const startFailureStrip = (text: string, onDismiss: () => void, margin: string) => (
    <div
      role="alert"
      className={`${margin} flex items-start gap-2.5 rounded-control bg-danger/[0.08] px-3 py-2 text-body`}
    >
      <span className="mt-0.5 flex flex-shrink-0 text-danger"><AlertTriangle size={14} /></span>
      <div className="min-w-0 max-w-[80ch] flex-1 break-words text-text-2">{text}</div>
      <Button variant="quiet" onClick={onDismiss} aria-label="Dismiss" icon={<X size={13} />} />
    </div>
  );
  const reRunErrorEl = reRunError
    ? startFailureStrip(reRunError, () => setReRunError(null), '')
    : demoStart.rerun
      ? <DemoRefusal text={demoStart.rerun} onDismiss={() => setDemoStart({})} />
      : null;

  // The finding the analyst promoted, first (dogfood 2026-10-06, hunting C4).
  // The page read as a hunt of the whole lead, with the raw model prompt as
  // its objective.
  const pf = inv.promotedFinding;
  const flowSource = pf ? (pf.source !== undefined ? pf.source : pf.attacker) : null;
  const flowTarget = pf ? (pf.target !== undefined ? pf.target : pf.victim) : null;
  // The title of the brief is the name of the investigation, which is the
  // title of the finding. The block names the finding by its number and does
  // not print the title a second time (system-5).
  const pfTitleShown = pf ? pf.title.trim() !== (inv.name ?? '').trim() : false;
  // The Why section of a promoted finding is one line: the finding, the
  // hunt and its lead, with one arrow to the hunt (review N3). The finding
  // paragraph was as long as the answer and pushed it 470 px down, and the
  // lead showed twice. The paragraph and its evidence are one press away.
  const pfLead = huntSubject?.lead_id ?? null;
  const pfHuntId = inv.huntId ?? pf?.huntId ?? null;
  const pfHasMore = pf ? !!pf.detail || !!pf.nameNote || (pf.citations?.length ?? 0) > 0 : false;
  const promotedFindingEl = pf ? (
    <div data-testid="promoted-finding" className="flex flex-col gap-1.5">
      <p data-testid="promoted-line" className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-body text-text">
        <span className="min-w-0">
          {/* The finding by its number and title. "Subject: F1" was a code
              word and a code label (K3). */}
          <span title={judgesFinding ? SUBJECT_FINDING : undefined} className="font-medium">
            {findingName(pf.ordinal, judgesFinding)}
          </span>
          {pfTitleShown ? (
            <>
              {`: ${pf.title}. `}
              {pfLead != null ? `The hunt of lead ${pfLead} found it.` : 'A hunt found it.'}
            </>
          ) : pfLead != null ? (
            ` from the hunt of lead ${pfLead}.`
          ) : (
            ' from a hunt.'
          )}
        </span>
        {pfHuntId && (
          <NavArrow
            to={`/hunts/${pfHuntId}`}
            data-testid="promoted-hunt-link"
            title={inv.huntObjective || undefined}
          >
            Open the hunt
          </NavArrow>
        )}
      </p>
      {/* The direction of the anchor flow, the rule of the Investigations
          list (QU4). The finding made the host it names the victim, and the
          block read the reverse of an outbound flow (B5). An older server
          sends no flow, and its attacker and victim stand. */}
      {flowSource && flowTarget ? (
        <div
          data-testid="promoted-direction"
          title="The direction of the anchor flow: the source, then the target."
          className="font-mono text-meta text-dim"
        >
          {/* Addresses are data and links, in no state colour. The arrow
              states the direction (review 2026-12-05, triage-f8). */}
          <EntityLink value={flowSource} />
          <span className="text-faint"> → </span>
          <EntityLink value={flowTarget} />
        </div>
      ) : (pf.hosts?.length ?? 0) > 0 ? (
        <div data-testid="promoted-hosts" className="flex flex-wrap items-center gap-2 text-meta text-dim">
          <span>Hosts the finding names:</span>
          {pf.hosts!.map((h) => (
            <EntityLink key={h} value={h} />
          ))}
        </div>
      ) : null}
      {pfHasMore && (
        <div data-testid="promoted-finding-fold" className="text-body text-dim">
          <Button
            variant="quiet"
            onClick={() => setFindingOpen((o) => !o)}
            aria-expanded={findingOpen}
            icon={<ChevronDown size={13} style={{ transform: findingOpen ? 'none' : 'rotate(-90deg)' }} />}
            className="-ml-2.5"
          >
            The finding
          </Button>
          {findingOpen && (
            <div className="mt-1 flex flex-col gap-1.5">
              {pf.detail && (
                <p className="max-w-[80ch] text-body text-text-2">
                  <EntityText text={linkedText(pf.detail)} entities={inv.entities} />
                </p>
              )}
              <FindingNameNote note={pf.nameNote} />
              {(pf.citations?.length ?? 0) > 0 && (
                <div data-testid="promoted-evidence" className="flex flex-wrap items-center gap-1.5 text-meta text-faint">
                  <span>Evidence:</span>
                  {pf.citations!.map((raw) => {
                    // A document id opens the document. A tool result or a query
                    // reads in words and opens nothing (K1, K3).
                    const c = findingCitation(raw);
                    return c.kind === 'document' ? (
                      <DocumentChip key={raw} id={c.id} />
                    ) : (
                      <span
                        key={raw}
                        data-testid="finding-citation-text"
                        title={c.title}
                        className="rounded-chip bg-surface-3 px-1.5 py-px text-text-2"
                      >
                        {c.label}
                      </span>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  ) : null;

  const supersededEl =
    supersededLock && inv.supersededBy ? (
      <div
        role="status"
        data-testid="superseded-banner"
        className="flex flex-wrap items-center gap-x-2 gap-y-1 text-body"
      >
        <span className="text-text-2">{supersededSentence(inv.supersededRun, newRunSubject)}</span>
        {/* The heading of the block says that the page is a record. */}
        <span className="text-dim">The actions of this page are off.</span>
        {/* The newer investigation is the one next step of a record, so its
            link is the one primary of the brief. It was a small text link
            under a disabled blue button (review 2026-12-06, triage-x6). */}
        <div className="basis-full pt-1">
          <ButtonLink
            to={`/investigation/${inv.supersededBy}`}
            variant="primary"
            size="md"
            data-testid="superseded-open-newer"
          >
            Open the newer investigation
          </ButtonLink>
        </div>
      </div>
    ) : null;

  // The analyst verdict on another run of the alert (V1-A3). A newer model
  // run showed only its own verdict, and the analyst verdict stood unseen.
  // The superseded banner names the verdict of the newer investigation. When
  // the analyst verdict is on that investigation, the note stated the same
  // verdict a second time (review 2026-12-06, triage-w3).
  const standingAnalystEl =
    standingAnalyst &&
    standingAnalyst.investigationId !== inv.id &&
    !(supersededEl && standingAnalyst.investigationId === inv.supersededBy) ? (
      <div
        role="note"
        data-testid="standing-analyst-verdict"
        className="flex flex-wrap items-center gap-x-2 gap-y-1 text-body"
      >
        <span className="text-text-2">{standingAnalystSentence(standingAnalyst)}</span>
        <NavArrow to={`/investigation/${standingAnalyst.investigationId}`} size="body">
          Open that investigation
        </NavArrow>
      </div>
    ) : null;

  // The authorized activity of the run. A run inside a scope carries the
  // mark, the label, the analyst and the expiry. A run outside a scope
  // carries the one line that names the part that failed.
  const authorizedEl = inv.authorization ? (
    <div
      role="note"
      data-testid="authorized-activity"
      className="flex flex-wrap items-center gap-x-2 gap-y-1 text-body"
    >
      {markHolds(inv.authorization) && <StateChip tone="info">{AUTHORIZED_MARK}</StateChip>}
      <span className="text-text-2"><TimeText text={authorizedSentence(inv.authorization)} /></span>
      <Link
        to={`/investigations?authorization=${inv.authorization.id}&range=all`}
        className={INLINE_LINK}
      >
        Open its investigations.
      </Link>
    </div>
  ) : inv.outsideAuthorizedScope ? (
    <div
      role="note"
      data-testid="outside-authorized-scope"
      className="flex flex-wrap items-center gap-x-2 gap-y-1 text-body"
    >
      <span className="text-text-2">{inv.outsideAuthorizedScope}</span>
      <span className="text-dim">This investigation gets normal handling.</span>
    </div>
  ) : null;

  // The operator cleared this investigation from Needs you. The server
  // writes the line, and the verdict stays the verdict of the run. A close
  // with no verdict offers its undo beside the line (lab round, EX4). The
  // server sends `canPutBack` when the investigation then waits again, by
  // the rule that the route reads.
  const clearedEl = inv.needsYouCleared ? (
    <div
      role="note"
      data-testid="needs-you-cleared"
      className="flex flex-wrap items-start gap-x-3 gap-y-2 text-body text-text-2"
    >
      <span className="min-w-0 flex-[1_1_22rem] break-words">{inv.needsYouCleared}</span>
      {inv.canPutBack && <PutBackInNeedsYou key={inv.id} invId={inv.id} onDone={() => onVerdictApplied?.()} />}
    </div>
  ) : null;

  const authorizeDialogEl = (
    <AuthorizedActivityDialog
      invId={inv.id}
      campaign={inv.campaign}
      open={authorizeOpen}
      onClose={() => setAuthorizeOpen(false)}
      onSaved={(record) => {
        toast({
          tone: 'success',
          message: `soc-ai recorded the authorized activity "${record.label}".`,
        });
        onVerdictApplied?.();
      }}
    />
  );

  // The brief sweeps its top edge while the investigation runs, so this
  // block has no frame of its own.
  const runningEl = (
    <div data-testid="running-block">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <Spinner size={15} />
        <div className="text-lead font-semibold">Investigation in progress</div>
        <div className="flex-1" />
        <div className="text-meta text-dim">
          elapsed <span className="font-mono text-text">{fmt(elapsed)}</span>
        </div>
      </div>
      <div className="mt-3 flex flex-col gap-1.5 text-body text-dim">
        {inv.timeline.slice(-3).map((s) => {
          const failed = failedToolStep(s);
          return failed ? (
            <div key={s.id} data-testid="running-step-failed" className="flex items-center gap-2">
              <AlertTriangle size={12} className="flex-none text-warn" aria-hidden />
              <span>{failed.refused ? `${failed.tool}: soc-ai refused the call` : `${failed.tool} could not run`}</span>
            </div>
          ) : (
            <div key={s.id} className="flex items-center gap-2">
              {/* A step with no answer yet is no finished step. */}
              {s.title.endsWith(': running') ? <Spinner size={11} /> : <span className="text-success">✓</span>} {s.title}
            </div>
          );
        })}
        <div data-testid="running-now" className="flex items-center gap-2 text-text-2">
          <Spinner size={11} />{' '}
          {inv.currentStep ? `Now ${inv.currentStep}.` : 'Working'}
        </div>
      </div>
      {/* How long a run takes here, from the store (dogfood 2026-10-06,
          first hour W11). The display sat on "Working" for minutes. */}
      <div data-testid="running-estimate" className="mt-3 max-w-[80ch] text-meta text-dim">
        {/* The estimate comes from the times of the sample data. */}
        {copies ? (
          <span className="mr-2">
            <DemoOriginChip type="investigation" id={inv.id} alertId={inv.groupId} servedModel={inv.meta?.servedModel} />
          </span>
        ) : inv.gridReadsFailed ? (
          <span className="text-warn">{stallLine(inv.gridReadsFailed, inv.runLimitMinutes)}</span>
        ) : (
          runEstimate(inv.typicalRun)
        )}{' '}
        {`You can close this ${layout}.`} The bell lists the investigation when it ends.
      </div>
      {onCancelRun && !noCancel && (
        <div className="mt-3">
          <Button
            variant="quiet"
            icon={<X size={13} />}
            loading={cancelling}
            onClick={onCancelRun}
            title="Stop this investigation. It ends with no verdict."
          >
            {cancelling ? 'Cancelling' : 'Cancel the investigation'}
          </Button>
        </div>
      )}
    </div>
  );

  // Substitute for a Re-run button on a finding run with no finding to
  // re-run (huntPointer): POST /hunt refuses a re-run of the anchor event
  // once promotion owns its latest investigation (409 hunt_kind_no_rerun),
  // and the promote route needs the finding. Points at the hunt page with
  // the same link idiom as the provenance strip.
  const reRunOrPromoteLine = (className: string) => (
    <div className={className}>
      Open an investigation on this finding again from its hunt.
      {inv.huntId && (
        <>
          {' '}
          <SourceHuntLink huntId={inv.huntId} objective={inv.huntObjective} />
        </>
      )}
    </div>
  );

  // What the failed run recorded (RL11, RD13). The old copy guessed "the run
  // may have stalled, the agent may have crashed" while the timeline held the
  // real cause, and advised a re-run for a cause no re-run can change: an
  // alert that is no longer in the grid. A run a later run already replaced
  // needs no re-run either (D1).
  const tryAgain = huntPointer
    ? 'Open an investigation on it again from its hunt.'
    : INVESTIGATE_FOR_VERDICT;
  // The plain cause leads, then the step the analyst can take (K2). The raw
  // error is behind a toggle: it opened the card with an SSL context dump.
  const failKind = failureKind(failure);
  const failureSentence = failure?.permanent
      ? 'The investigation reached no verdict. The grid no longer holds its alert or its hunt. A new investigation cannot change the recorded cause.'
      : failure
        ? `${failureCause(failKind)} ${huntPointer ? tryAgain : failureAction(failKind)}`
        : `The investigation reached no verdict. soc-ai recorded no cause. ${tryAgain}`;

  // The store writes "cancelled" only for a cancel by a person. A restart gives
  // "interrupted" (CI2-03). The store holds no name for the cancel.
  const cancelledBy = 'A person cancelled this investigation before it finished.';

  // The words of an investigation that failed after its report. The words of
  // each cause say that there is no verdict, so they do not show. The receipt
  // of an analyst names the verdict before, so the card does not.
  const failedAfter = `The investigation ${cancelled || interrupted ? 'stopped' : 'failed'} after its report.`;
  const keptSentence = [
    failedAfter,
    `The verdict of the report is ${verdictLabel(inv.verdict).toLowerCase()}.`,
    cancelled ? cancelledBy : interrupted ? 'The service restarted.' : '',
    inv.status === 'error' && !failure ? 'soc-ai recorded no cause.' : '',
    inv.supersededBy
      ? ''
      : failure?.permanent
        ? 'The grid no longer holds its alert or its hunt. A new investigation cannot change the recorded cause.'
        : huntPointer
          ? tryAgain
          : failKind === 'gateway' || failKind === 'grid'
            ? failureAction(failKind)
            : // A verdict stands, so the step offers a new one.
              `${INVESTIGATE_AGAIN} to get a new verdict.`,
  ]
    .filter(Boolean)
    .join(' ');
  // The hints of these two causes say that there is no verdict, and the first
  // one offers a way to get one.
  const hintDenies =
    (failKind === 'stopped' && (reportKept || !!analystVerdict)) || (failKind === 'time_limit' && reportKept);
  const failureHint = hintDenies ? null : failure?.hint;

  // Terminal failure: a reaped/interrupted run (status 'error') OR one the
  // client-side stuck-guard gave up on. Replaces both the spinner and the
  // (empty) verdict so the analyst never stares at "Investigating…" forever.
  // Grey with a grey icon (K4, review N5). Red is for a confirmed threat
  // and a failed write, and this card had the border of a true positive
  // card. Amber is for a wait on the analyst.
  const failedEl = (
    <div data-testid="failed-run-card">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span data-testid="failed-run-icon" className="flex text-dim"><AlertTriangle size={16} /></span>
        <div className="text-lead font-semibold">
          {stuck && inv.status === 'investigating'
            ? 'This investigation seems stuck'
            : interrupted
              ? 'A restart interrupted this investigation'
              : cancelled
                ? 'This investigation stopped before it finished'
                : 'This investigation did not finish'}
        </div>
        {/* The verdict card carries this badge too, but a failed run renders
            THIS panel instead — the marker must survive every terminal state,
            or an errored synthetic run reads as a real failed investigation. */}
        {inv.isSynthEval && <SyntheticEvalBadge />}
        <RunClassChip runClass={inv.runClass} />
        {/* The meta line states "failed after 3m 12s" on a finished run,
            and the timeline head states it too (review N5). A run that seems
            stuck is still running, and its clock still counts. */}
        {stuck && inv.status === 'investigating' && (
          <>
            <div className="flex-1" />
            <div className="text-meta text-faint">
              elapsed <span className="font-mono">{fmt(elapsed)}</span>
            </div>
          </>
        )}
      </div>
      <div className="mt-2 max-w-[80ch] text-body text-text-2" style={{ textWrap: 'pretty' }}>
        {/* A finding run with no finding to re-run points at the "Open an
            investigation on this finding again from its hunt" line right
            below instead of telling the analyst to "re-run it" here too, so
            the two instructions never mean different things at the same
            spot. A finding run with Re-run reads the alert words. */}
        {analystVerdict
          ? // The verdict stands above this card, so the text offers no way to
            // get one.
            `${reportKept ? failedAfter : 'soc-ai reached no verdict.'}${
              interrupted
                ? ' The service restarted during the investigation.'
                : cancelled
                  ? ` ${cancelledBy}`
                  : ''
            }`
          : reportKept
          ? keptSentence
          : inv.supersededBy
          ? 'The investigation reached no verdict.'
          : interrupted
          ? huntPointer
            ? 'There is no verdict. The service restarted during the investigation. soc-ai investigates this finding again if Auto-Investigate is on. Open an investigation on it again from its hunt.'
            : findingRun
              ? `There is no verdict. The service restarted during the investigation. ${INVESTIGATE_FOR_VERDICT}`
              : `There is no verdict. The service restarted during the investigation. soc-ai investigates this alert again if Auto-Investigate is on. ${INVESTIGATE_FOR_VERDICT}`
          : cancelled
            ? `${cancelledBy} ${tryAgain}`
            : stuck && inv.status === 'investigating'
              ? `The investigation made no progress for 5 minutes. It may have stalled. ${tryAgain}`
              : failureSentence}
      </div>
      {failure && (
        <div data-testid="failure-detail" className="mt-2 text-body leading-[1.5] text-dim">
          <Button
            variant="quiet"
            onClick={() => setFailureDetailOpen((o) => !o)}
            aria-expanded={failureDetailOpen}
            icon={<ChevronDown size={13} style={{ transform: failureDetailOpen ? 'none' : 'rotate(-90deg)' }} />}
            className="-ml-2.5"
          >
            {failureDetailOpen ? 'Hide the technical detail' : 'Show the technical detail'}
          </Button>
          {failureDetailOpen && (
            <div className="mt-1.5">
              <div data-testid="failure-cause">
                Recorded error:{' '}
                <span className="break-words font-mono text-meta text-text-2">{failure.cause}</span>
              </div>
              {failureHint && <div className="mt-1">{asSentence(failureHint)}</div>}
            </div>
          )}
        </div>
      )}
      {inv.supersededBy && !supersededLock && (
        <div data-testid="superseded-by" className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-2 text-body text-text-2">
          A later investigation replaced this one.
          <ButtonLink variant="primary" to={`/investigation/${inv.supersededBy}`}>
            Open the later investigation
          </ButtonLink>
        </div>
      )}
      <div className="mt-4 flex flex-wrap items-center gap-2">
        {huntPointer ? (
          !inv.supersededBy && reRunOrPromoteLine('text-body leading-[1.5] text-dim')
        ) : !failedCardRerun ? null : (
          <Button
            variant={analystVerdict ? 'secondary' : 'primary'}
            onClick={reRun}
            disabled={reHunting}
            icon={reHunting ? <Spinner size={13} color="currentColor" /> : <RotateCw size={13} />}
          >
            {reHunting ? STARTING_INVESTIGATION : INVESTIGATE_AGAIN}
          </Button>
        )}
        {/* Only where there is something to clear. A cancel was asked for and a
            restart orphan is re-huntable, so neither is counted and neither can
            be dismissed. Offering the button there would invite an ack on a run
            that never needed one. */}
        {/* A stuck investigation still has the status investigating, so the
            cancel is its escape. The running block holds the only other
            cancel, and it does not render here (review 2026-12-06,
            triage-r2). */}
        {stuck && inv.status === 'investigating' && onCancelRun && !noCancel && (
          <Button
            variant="quiet"
            icon={<X size={13} />}
            loading={cancelling}
            onClick={onCancelRun}
            title="Stop this investigation. It ends with no verdict."
          >
            {cancelling ? 'Cancelling' : 'Cancel the investigation'}
          </Button>
        )}
        {diedWithNoVerdict && dismissControl}
        {/* A run that failed after its report keeps the verdict and waits in
            Needs you. The verdict block is not on this page, so the close
            is here (lab round, EX4). */}
        {inv.canCloseNoVerdict && !analystVerdict && (
          <CloseNoVerdict key={inv.id} invId={inv.id} onDone={() => onVerdictApplied?.()} />
        )}
      </div>
      {diedWithNoVerdict && errDismissMsg && <PressError text={errDismissMsg} className="mt-2 text-meta text-danger" />}
    </div>
  );

  // The open questions and the control that starts a new investigation. On a
  // verdict that is not settled, "needs more info" or inconclusive, the block
  // is the next step, and it sits in the verdict card with a filled button.
  // On a settled verdict the questions are residual: the block is a secondary
  // block under the action card, with an outline button. On a true positive
  // the primary button in view was "Request more info", and the action card
  // started below the fold (usability study 2026-11-22, B3). The Re-run of a
  // finding and "Investigate again" share the one style of the block: the
  // Re-run kept the filled style in the secondary block (review, R35).
  // The variant of the control that starts a new investigation: the one
  // primary of the brief on a verdict that is not settled, a secondary
  // button on a settled verdict.
  const newRunVariant = unsettledVerdict ? 'primary' : 'secondary';
  // An analyst set the verdict that is not settled, and the investigation
  // states no open question. The block said "The model needs more evidence"
  // and offered "these questions" with no question (walk 2026-11-23, Q13).
  // It then said "anonymous set this verdict" a third time on the page, and
  // offered to resolve a question that does not exist (triage-4). So no
  // block shows. The flow strip names Re-run as the next step, and the close
  // of the item stays in what waits on the analyst.
  const analystNoQuestion = !!analystVerdict && unsettledVerdict && (inv.openQuestions?.length ?? 0) === 0;
  // A newer investigation replaced this record. The block keeps only the
  // questions that the record holds, with no button and no chat link. The
  // page said "Nothing waits on you" and "Its actions are off", then offered
  // a blue Investigate again with no question listed (review 2026-12-06,
  // triage-x6).
  // The questions belong to the newer investigation now, so the record keeps
  // them in a closed fold (CI-29).
  const questionList = recordedQuestions ? (
    <ul className="mb-2.5 max-w-[80ch] list-disc pl-5 text-body text-text-2">
      {inv.openQuestions!.map((q, i) => {
        // What the page knows that answers the question (B2). The
        // question stays: the model asked it with what it saw.
        const note = inv.openQuestionNotes?.[i];
        return (
          <li key={i} className="mb-0.5">
            {q}
            {note && (
              <span data-testid="open-question-note" className="mt-0.5 block text-meta text-dim">
                {note}
              </span>
            )}
          </li>
        );
      })}
    </ul>
  ) : null;
  const openQuestionsEl = supersededLock ? (
    questionList && !isFallback ? (
      <AboutFold key={inv.id} label="Open questions of this record" testId="open-questions">
        {questionList}
      </AboutFold>
    ) : null
  ) :
    !isFallback &&
    !analystNoQuestion &&
    (recordedQuestions || unsettledVerdict) ? (
      <div data-testid="open-questions" data-secondary={!unsettledVerdict}>
        {recordedQuestions && (
          <div className="mb-1 text-body font-semibold text-text">
            {inv.verdict === 'needs_more_info' || inv.verdict === 'inconclusive'
              ? 'Open questions'
              : 'Residual open questions'}
          </div>
        )}
        {recordedQuestions ? (
          questionList
        ) : gap || inv.kind !== 'hunt' ? (
          <div data-testid="open-question-gap" className="mb-2.5 max-w-[80ch] text-body text-text-2">
            {/* The investigation recorded no question. The server reads the
                gap out of the reasoning, so the block names that source
                (dogfood 2026-10-06, W2; pilot item 5). */}
            {gap ??
              (inv.verdict === 'needs_more_info'
                ? 'The model needs more evidence to settle this verdict.'
                : 'The model could not reach a verdict.')}
            {inv.kind !== 'hunt' && (
              <div className="mt-1.5 text-body text-dim">
                Start a new investigation. You can also resolve the verdict in chat.
              </div>
            )}
          </div>
        ) : null}
        {/* Wayfinding for a finding run: Request more info and Deep re-run
            are hidden for kind='hunt' because the API refuses them, so "dig
            deeper with a focused re-investigation" would name a path that
            does not exist on this screen. A finding run has Re-run here
            (the promote route with rerun). A finding run with no finding to
            re-run points at its hunt. */}
        {findingRun ? (
          <div className="mb-2.5 max-w-[80ch] text-body text-text-2">
            Investigate again to refine the verdict of this finding. You can also ask a follow-up
            in Ask soc-ai.
          </div>
        ) : huntPointer ? (
          <div className="mb-2.5 max-w-[80ch] text-body text-text-2">
            Open an investigation on this finding again from its hunt to refine it. You can
            also ask a follow-up in Ask soc-ai. This page cannot start a new investigation of
            the finding.
          </div>
        ) : null}
        <div className="flex flex-wrap items-center gap-2">
          {/* A finding run has no Request more info: the server refuses it
              (409 hunt_kind_no_rerun). Its Re-run takes the place. */}
          {findingRun && (
            <Button
              variant={newRunVariant}
              size="md"
              onClick={reRun}
              disabled={reHunting || !!rerunLock}
              title={rerunLock ?? FINDING_RERUN_TIP}
              icon={reHunting ? <Spinner size={13} color="currentColor" /> : <RotateCw size={13} />}
            >
              {reHunting ? STARTING_INVESTIGATION : INVESTIGATE_AGAIN}
            </Button>
          )}
          {/* The server takes this press for a verdict that is not settled only.
              A settled verdict keeps its questions and Resolve in chat. */}
          {inv.kind !== 'hunt' && unsettledVerdict && (
            <Button
              variant={newRunVariant}
              size="md"
              onClick={requestInfo}
              disabled={requestingInfo}
              title={
                recordedQuestions
                  ? 'This button starts a new investigation. The new investigation targets the open questions above.'
                  : 'This button starts a new investigation of the alert.'
              }
              icon={requestingInfo ? <Spinner size={13} color="currentColor" /> : <Crosshair size={13} />}
            >
              {requestingInfo ? STARTING_INVESTIGATION : newRunName('request_info', recordedQuestions)}
            </Button>
          )}
          <Button
            variant="quiet"
            size="md"
            onClick={resolveInChat}
            title={`Open Ask soc-ai and ask: ${RESOLVE_PROMPT}`}
            icon={<Zap size={13} />}
          >
            Resolve in chat
          </Button>
          {/* An item that waits with no verdict can leave Needs you with a
              reason (lab round, EX4). The server decides by the rule of the
              queue. A closed item states its line above. The card of a failed
              investigation offers the same close. */}
          {inv.canCloseNoVerdict && !noAnswer && (
            <CloseNoVerdict key={inv.id} invId={inv.id} onDone={() => onVerdictApplied?.()} />
          )}
        </div>
        {/* The focused re-investigation that never started, kept beside the
            button that was supposed to start it. */}
        {requestInfoError &&
          startFailureStrip(requestInfoError, () => setRequestInfoError(null), 'mt-2.5')}
        {demoStart.request_info && (
          <DemoRefusal text={demoStart.request_info} className="mt-2.5" onDismiss={() => setDemoStart({})} />
        )}
      </div>
    ) : null;

  // ── The brief (system-5, triage-4, triage-7) ──────────────────────────
  // One frame answers three questions in order: why this investigation
  // exists, what soc-ai found, and what waits on the analyst. The flow strip
  // closes it. The drawer and the page render the same brief.

  // What the alert is: the rule's severity and the two ends. It sits apart
  // from the verdict, so the rule severity never reads as the verdict
  // confidence (dogfood 2026-10-06, C2).
  const alertContextEl =
    !huntSubject && (inv.sev || ends) ? (
      <div data-testid="verdict-context" className="flex flex-wrap items-center gap-2.5">
        {inv.sev && (
          <span data-testid="rule-severity" title={RULE_SEVERITY_TIP} className="inline-flex cursor-help items-center gap-1.5">
            <span className="text-meta text-dim">Alert severity</span>
            <SeverityTag sev={inv.sev} />
          </span>
        )}
        {/* min-w-0 + max-w-full + break-all: the token may use the whole row
            and wraps when it is out of space. The FULL destination is always
            visible, never cut to a fragment. Each address is an inline block,
            so it moves to the next line whole and breaks only when it is wider
            than the row. "162.2" and "43.103.246" stood on two lines at 390 px
            (final review F17). */}
        {ends && (
          <span
            data-testid="verdict-endpoints"
            className="min-w-0 max-w-full rounded-chip bg-surface-3 px-1.5 py-px font-mono text-meta text-dim"
            title={ends.title}
          >
            {ends.src && ends.dst ? (
              <>
                <HostLabel value={ends.src} />
                <span data-testid="endpoint-src" className="inline-block max-w-full break-all text-mono-amber"><EndLink inv={inv} value={ends.src} /></span>
                <HostLabel value={ends.src} after />
                <span className="text-faint"> → </span>
                <HostLabel value={ends.dst} />
                <span data-testid="endpoint-dst" className="inline-block max-w-full break-all text-mono-green"><EndLink inv={inv} value={ends.dst} /></span>
                <HostLabel value={ends.dst} after />
              </>
            ) : ends.src ? (
              <>
                <span className="text-faint">from </span>
                <HostLabel value={ends.src} />
                <span data-testid="endpoint-src" className="inline-block max-w-full break-all text-mono-amber"><EndLink inv={inv} value={ends.src} /></span>
                <HostLabel value={ends.src} after />
              </>
            ) : ends.dst ? (
              <>
                <span className="text-faint">to </span>
                <HostLabel value={ends.dst} />
                <span data-testid="endpoint-dst" className="inline-block max-w-full break-all text-mono-green"><EndLink inv={inv} value={ends.dst} /></span>
                <HostLabel value={ends.dst} after />
              </>
            ) : null}
            {ends.on && (
              <>
                <span className="text-faint">{ends.src || ends.dst ? ' on ' : 'on '}</span>
                <span data-testid="endpoint-on" className="inline-block max-w-full break-all text-text-2"><EndLink inv={inv} value={ends.on} /></span>
              </>
            )}
          </span>
        )}
      </div>
    ) : null;

  // What a hunt run investigated: the finding, or the first sentence of the
  // objective, and the lead. The finding block names the finding.
  // A promoted finding names the hunt and its lead on its own line.
  const huntSubjectEl = huntSubject && !inv.promotedFinding ? (
    <div className="flex flex-wrap items-center gap-2">
      {(
        <span
          data-testid="verdict-subject"
          className="min-w-0 max-w-[80ch] text-body text-text"
          title={judgesFinding ? SUBJECT_OBJECTIVE_CONTEXT : SUBJECT_OBJECTIVE}
        >
          {firstSentence(huntSubject.objective ?? '')}
        </span>
      )}
      {huntSubject.lead_id != null && (
        <Link
          data-testid="verdict-lead"
          to={`/leads/${huntSubject.lead_id}`}
          title={SUBJECT_LEAD}
          className="text-meta font-medium text-accent hover:underline"
        >
          Lead {huntSubject.lead_id}
        </Link>
      )}
    </div>
  ) : null;

  const whyEl = (
    <BriefSection
      // With no finding and no hunt, the block holds the facts of the alert only (AL-31).
      label={promotedFindingEl || huntSubjectEl || inv.kind === 'hunt' || inv.huntId ? 'Why soc-ai investigated' : 'The alert'}
      testId="investigation-why">
      <div className="flex flex-col gap-2">
        {promotedFindingEl}
        {huntSubjectEl}
        {alertContextEl}
        {/* A failed run names the hunt in its own pointer to the hunt. */}
        {inv.kind === 'hunt' && inv.huntId && !failed && !pf && (
          <p data-testid="promoted-from-hunt" className="text-meta text-dim">
            <span className="text-text-2">Promoted from hunt</span>
            {': '}
            <SourceHuntLink huntId={inv.huntId} objective={inv.huntObjective} />
          </p>
        )}
        {!promotedFindingEl && !huntSubjectEl && !alertContextEl && !(inv.kind === 'hunt' && inv.huntId) && (
          <p className="text-body text-text-2">
            {inv.kind === 'hunt'
              ? 'A hunt promoted this activity.'
              : running
                ? 'soc-ai reads the facts of the alert.'
                : 'An alert fired.'}
          </p>
        )}
      </div>
    </BriefSection>
  );

  // The headline of an analyst verdict is the note of the analyst. The
  // server writes "Verdict set by <user>:" in front of it, and the right
  // column states who set the verdict once (triage-4).
  const shownHeadline = overridden ? analystNote(headline.text, inv.resolution?.resolved_by) : headline.text;
  // The drawer is narrow, so the whole summary above the action pushed the
  // action to the bottom edge of the window (panel 1.6.2, U2). In the drawer
  // the summary and the check of the validator stand below the action. The
  // headline and the limits of the verdict stay above it. With no headline
  // the summary is the answer, so it stays. Beside a text of the model the
  // summary is the reason of the gate, and the line "Verdict change" leaves
  // that reason to it, so it stays too (CI2-08).
  const summaryBelow = layout === 'drawer' && !isFallback && !overridden && !!shownHeadline && !modelWrote;

  // The summary with its citations. A fallback's stored summary is the
  // exception text; the pipeline-error block says what an analyst needs.
  const bodyEl =
    !isFallback && !overridden && bodySegments.length > 0 ? (
      <p
        data-testid="verdict-body"
        className={cn('max-w-[80ch] text-body text-text-2', !summaryBelow && 'mt-2.5')}
        style={{ textWrap: 'pretty' }}
      >
        <Summary segments={bodySegments} onCite={goToCite} ids={citedIds} notFound={unresolvedIds} entities={inv.entities} />
      </p>
    ) : null;
  // The gate line under the headline states the change. This line would state
  // it a second time.
  const validatorEl =
    inv.validatorNote && !gateLine && !(overridden && !isFallback) ? (
      <p data-testid="validator-note" className="mt-2 max-w-[80ch] text-meta text-dim">
        <span className="font-semibold text-text-2">Verdict check</span>
        {': '}
        <TimeText text={pageText(inv.validatorNote)} />
      </p>
    ) : null;

  // An override and an apply in chat replace the actions, so no card names the
  // person who opened the case or acknowledged the alert (panel 1.6.2, F6).
  const earlierEl = (inv.earlierReceipts ?? []).map((e, i) => (
    <Receipt key={i} testId="earlier-receipt" className="mt-1" who={e.by?.trim() || 'An analyst'} at={e.at}>
      {earlierReceiptWords(e)}
    </Receipt>
  ));

  const answerEl = (
    <div data-tour="investigation-verdict">
      <BriefSection label={<span data-testid="verdict-source">{analystVerdict ? 'Analyst verdict' : 'soc-ai verdict'}</span>} testId="investigation-answer">
        <div className="mb-2 flex flex-wrap items-center gap-2">
          {/* A newer investigation replaced this record. Its verdict waits on
              nobody, so the chip is grey: an amber needs more info chip read
              as a wait under "Nothing waits on you" (review 2026-12-06,
              triage-w3). */}
          {supersededLock ? (
            <StateChip
              tone="neutral"
              testId="earlier-verdict"
              data-verdict={inv.verdict}
              title="A newer investigation replaced this verdict."
              className="whitespace-nowrap"
            >
              {`Earlier verdict: ${verdictLabel(inv.verdict).toLowerCase()}`}
            </StateChip>
          ) : (
            <VerdictPill verdict={inv.verdict} />
          )}
          {isBacktestReplay(inv.meta?.ranBy) && <BacktestReplayChip />}
          {/* A run against planted synthetic scenarios must never read as a
              real one: badged right beside the verdict. */}
          {inv.isSynthEval && <SyntheticEvalBadge />}
          {/* What the run was allowed to spend, beside what it concluded. */}
          <RunClassChip runClass={inv.runClass} />
          <DemoOriginChip
            type="investigation"
            id={inv.id}
            alertId={inv.groupId}
            servedModel={inv.meta?.servedModel}
          />
          {inv.oracle?.escalated && <OracleBadge oracle={inv.oracle} />}
          {/* The chip limits a verdict of the model. After an override no
              model stands behind the verdict (panel 1.6.2, L4). */}
          {!analystVerdict && inv.status === 'complete' && inv.meta?.toolCalls === 0 &&
            (inv.kind === 'hunt' ? <HuntEvidenceBadge huntId={inv.huntId ?? null} /> : <HeuristicBadge />)}
        </div>
        {firstLine && !isFallback && (
          <p data-testid="first-line" className="mb-1 text-body text-dim" style={{ textWrap: 'pretty' }}>
            {firstLine}
          </p>
        )}
        {/* The headline is the answer sentence. */}
        {isFallback || shownHeadline ? (
          <div
            data-testid="verdict-headline"
            className="max-w-[72ch] text-lead font-semibold text-text"
            style={{ textWrap: 'pretty' }}
          >
            {isFallback ? FALLBACK_HEADLINE : <CitedText text={utcTimesInText(shownHeadline ?? '')} ids={citedIds} notFound={unresolvedIds} entities={inv.entities} />}
          </div>
        ) : overridden ? (
          <div data-testid="verdict-headline" className="text-body text-dim">
            The override states no reason.
          </div>
        ) : null}
        {/* The verdict rests on citations that did not resolve (B1). The count sat under Cited evidence only, far from the
            sentence that leans on it. */}
        {!isFallback && !overridden && unresolvedCount > 0 && (
          // Small grey text under a bold claim hid the limit of the claim
          // (panel 1.6.2, M7).
          <p data-testid="headline-unresolved" className="mt-1.5 flex max-w-[80ch] items-start gap-2 text-body text-text-2" style={{ textWrap: 'pretty' }}>
            <AlertTriangle size={14} className="mt-1 flex-none text-warn" aria-hidden />
            <span className="min-w-0">{headlineUnresolvedNote(unresolvedCount, headlineUnresolved.map(fieldWords), inv.citations?.length ?? 0)}</span>
          </p>
        )}
        {/* The override of this page (triage-3). It has no undo: a second
            override is the way to change the verdict (triage-r1). One place
            states the override, before and after a reload: the receipt of
            this tab, else the resolution of the record. A reload moved it to
            a "Set by" block in the right column with no hint (review
            2026-12-06, triage-x2). */}
        {shownOverride && (
          <div className="mt-2">
            <Receipt testId="override-receipt" who={shownOverride.by} at={shownOverride.at}>
              {`set the verdict to ${verdictLabel(shownOverride.to).toLowerCase()}${setInChat ? ' in chat' : ''}.`}
              {shownOverride.from && shownOverride.from !== 'untriaged' && shownOverride.from !== shownOverride.to
                ? ` The verdict before was ${verdictLabel(shownOverride.from).toLowerCase()}.`
                : ''}
            </Receipt>
            {earlierEl}
            <p data-testid="override-change-hint" className="mt-1 text-meta text-dim">
              {setInChat ? 'To change this verdict, use Override verdict.' : 'To change this verdict, use Override verdict again.'}
            </p>
          </div>
        )}
        {standingAnalystEl && <div className="mt-2">{standingAnalystEl}</div>}
        {/* A gate changed the verdict. This one line states the change (review
            2026-11-12). It adds the reason only when the headline above is
            still the sentence of the model (decision D-38). Open questions lists the missing evidence. */}
        {gateLine && (
          <p data-testid="gate-line" className="mt-2 max-w-[80ch] text-body text-dim" style={{ textWrap: 'pretty' }}>
            <span className="font-semibold text-text-2">Verdict change</span>
            {': '}
            {gateLine}
          </p>
        )}
        {!summaryBelow && bodyEl}
        {/* A gate changed the verdict of the model. The text above is a sentence
            of soc-ai and the reason of the gate. The text of the model stays readable, under a label
            that says whose text it is. */}
        {modelWrote && (
          <p data-testid="model-wrote" className="mt-2.5 max-w-[80ch] text-body text-dim" style={{ textWrap: 'pretty' }}>
            <span className="font-semibold text-dim">The model wrote</span>
            {': '}
            <TimeText text={pageText(modelWrote)} />
          </p>
        )}
        {/* After an analyst override the model's paragraph no longer explains
            the verdict. It stays readable, folded, under a label that says
            whose text it is (dogfood 2026-10-06, first hour S3). */}
        {!isFallback && overridden && (inv.validatorNote || inv.summary.some((seg) => seg.t === 'cite' || seg.v.trim())) && (
          <div data-testid="pre-override-summary" className="mt-2 text-body text-dim">
            <Button
              variant="quiet"
              onClick={() => setPriorOpen((o) => !o)}
              aria-expanded={priorOpen}
              icon={<ChevronDown size={13} style={{ transform: priorOpen ? 'none' : 'rotate(-90deg)' }} />}
              className="-ml-2.5"
            >
              soc-ai said before the override
            </Button>
            {priorOpen && (
              <p className="mt-1.5 max-w-[80ch] text-dim" style={{ textWrap: 'pretty' }}>
                <Summary segments={inv.summary} onCite={goToCite} ids={citedIds} notFound={unresolvedIds} entities={inv.entities} />
              </p>
            )}
            {/* The check of the validator judged the verdict of the model.
                After an override it is text of the model too, so it folds
                with the summary. Open, it filled the first screen and pushed
                the wait block down (review 2026-12-06, triage-w8). */}
            {priorOpen && inv.validatorNote && (
              <p data-testid="validator-note" className="mt-2 max-w-[80ch] text-meta text-dim">
                <span className="font-semibold text-text-2">Verdict check</span>
                {': '}
                <TimeText text={pageText(inv.validatorNote)} />
              </p>
            )}
          </div>
        )}
        {!summaryBelow && validatorEl}
        {/* Close the tuning loop: a verdict that cites the rule-tuning tool
            ("tuning recommends mute") gets a direct path to the Mute button.
            The recommendation used to dead-end in prose (dogfood 2026-07-15). */}
        {tuningCited && !settingsLinks && (
          <p className="mt-2 text-meta text-dim">An admin can review the detection tuning for this rule in Settings.</p>
        )}
        {tuningCited && settingsLinks && (
          <Button
            variant="quiet"
            className="-ml-2.5 mt-2"
            onClick={() => navigate('/config#detection-tuning')}
            icon={<Wrench size={13} />}
          >
            Review the detection-tuning suggestion for this rule
          </Button>
        )}
        {inv.oracle?.escalated && (
          <div className="mt-3">
            <OracleCard oracle={inv.oracle} />
          </div>
        )}
      </BriefSection>
    </div>
  );

  // Text that the sender of the traffic sets proves no origin. A false
  // positive of the model that cites it draws those chips apart (L11).
  const foundPathItems = citedPathItems.filter((item) => item.resolved !== false);
  const senderItems =
    inv.verdict === 'false_positive' && !analystVerdict ? foundPathItems.filter((item) => isSenderText(item.path)) : [];
  const citedPathChip = ({ path, resolved, documentId, value, valueTruncated }: (typeof citedPathItems)[number]) => {
    const label = fieldChipLabel(path, value);
    const title = fieldChipTitle(path, { documentId, value, resolved });
    return documentId ? (
      <button
        key={path}
        type="button"
        data-testid="cited-path"
        data-resolved={resolved === null ? undefined : String(resolved)}
        title={title}
        onClick={() =>
          setCitedDoc({ id: documentId, cited: { label: fieldWords(path), path, value, valueTruncated } })
        }
        className="rounded-chip bg-surface-3 px-1.5 py-px text-meta text-text-2 transition-colors duration-120 ease-out hover:text-accent"
      >
        {label}
      </button>
    ) : (
      <span
        key={path}
        data-testid="cited-path"
        data-resolved={resolved === null ? undefined : String(resolved)}
        title={title}
        // Dim is the look of a citation with no proof (CI-44).
        className={cn('rounded-chip bg-surface-3 px-1.5 py-px text-meta', resolved ? 'text-text-2' : 'text-dim')}
      >
        {label}
      </span>
    );
  };
  // The right column of the answer: the confidence, or who set an analyst
  // verdict, and every document the report cites (P3). The column holds the
  // facts that back the answer, so the frame has no empty half (R3).
  const citedEvidenceEl =
    !isFallback && (citedIds.length > 0 || citedPaths.length > 0 || citedTools.length > 0 || foundOthers.length > 0 || unresolvedOthers.length > 0) ? (
      // The chips belong to the verdict of soc-ai, also after an analyst set
      // another one (CI-49).
      <BriefSection label={analystVerdict ? 'Evidence that soc-ai cited' : 'Cited evidence'}>
        <div data-testid="cited-evidence" data-tour="investigation-evidence" className="flex flex-wrap items-center gap-1.5 text-meta text-faint">
          {/* One readable line for each record, before the chips (P-10). */}
          {citedLineIds.length > 0 && (
            <CitedLines ids={citedLineIds} entries={inv.eventTimeline?.entries ?? []} className="w-full" />
          )}
          {foundIds.filter((id) => !entryIdOf.has(id)).map((id) => (
            <DocumentChip key={id} id={id} />
          ))}
          {/* A field the verdict cites, in words with its value when the
              value is short. The chip opens the document that holds the
              field, at the field (K1). The raw path stays in the tooltip.
              A field no stored document holds is a plain chip. */}
          {foundPathItems.filter((item) => !senderItems.includes(item)).map(citedPathChip)}
          {/* A tool the verdict cites. The chip shows its step in the
              timeline when the page has one. */}
          {citedTools.map((tool) => {
            const at = inv.timeline.findIndex((step) => step.tool === tool);
            // The noun of the one label map, as every tool chip reads it
            // (seam X6).
            const words = toolLabel(tool);
            return at >= 0 ? (
              <button
                key={tool}
                type="button"
                data-testid="cited-tool"
                title={`Tool ${tool}. Show this tool call in the investigation timeline.`}
                onClick={() => goToCite(at + 1)}
                className="rounded-chip bg-surface-3 px-1.5 py-px text-meta text-text-2 transition-colors duration-120 ease-out hover:text-accent"
              >
                {words}
              </button>
            ) : (
              <span
                key={tool}
                data-testid="cited-tool"
                title={`Tool ${tool}. The investigation timeline has no step for this tool call.`}
                className="rounded-chip bg-surface-3 px-1.5 py-px text-meta text-text-2"
              >
                {words}
              </span>
            );
          })}
          {foundOthers.map((text) => (
            <span
              key={text}
              data-testid="cited-other"
              data-resolved="true"
              title="This citation is in the evidence of this investigation."
              className="min-w-0 max-w-full break-words rounded-chip bg-surface-3 px-1.5 py-px text-meta text-text-2"
            >
              {text}
            </span>
          ))}
          {senderItems.length > 0 && (
            <div data-testid="sender-citations" className="flex w-full flex-wrap items-center gap-1.5">
              <span className="text-dim">Set by the sender of the traffic:</span>
              {senderItems.map(citedPathChip)}
            </div>
          )}
          {/* The citations that the validator did not find, in one group with
              its state in words. A strike on a chip said nothing (panel
              1.6.2, U2). The note under the headline holds the count. */}
          {unresolvedCount > 0 && (
            <div data-testid="unresolved-citations" className="flex w-full flex-wrap items-center gap-1.5">
              <span className="text-dim">Not found in the evidence:</span>
              {citedIds.filter((id) => unresolvedIds.has(id)).map((id) => (
                <span key={id} data-resolved="false" title={UNRESOLVED_DOCUMENT} className="inline-flex max-w-full">
                  <DocumentChip
                    id={id}
                    title={UNRESOLVED_DOCUMENT}
                    className="rounded-chip bg-surface-3 px-1.5 font-mono text-meta text-faint transition-colors duration-120 ease-out hover:text-text"
                  />
                </span>
              ))}
              {citedPathItems.filter((item) => item.resolved === false).map(({ path, documentId, value, resolved }) => (
                <span
                  key={path}
                  data-testid="cited-path"
                  data-resolved="false"
                  title={fieldChipTitle(path, { documentId, value, resolved })}
                  className="rounded-chip bg-surface-3 px-1.5 py-px text-meta text-faint"
                >
                  {fieldChipLabel(path, value)}
                </span>
              ))}
              {unresolvedOthers.map((c) => (
                <span
                  key={c.text}
                  data-testid={c.kind === 'tool' ? 'cited-tool' : 'cited-other'}
                  data-resolved="false"
                  title={c.kind === 'tool' ? `Tool ${c.target || c.text}. ${UNRESOLVED_CITATION}` : UNRESOLVED_CITATION}
                  className="min-w-0 max-w-full break-words rounded-chip bg-surface-3 px-1.5 py-px text-meta text-faint"
                >
                  {c.kind === 'tool' ? unresolvedToolWords(c.text, c.target) : c.text}
                </span>
              ))}
            </div>
          )}
        </div>
      </BriefSection>
    ) : null;
  // An analyst verdict has no confidence of the model: the server stores
  // 1.00, and the ring read "1.00 high confidence" over a note (triage-3).
  // The receipt under the headline states who set it and when (triage-x2).
  const confWord = unresolvedCount > 0 && confidenceWord(inv.conf) === 'High' ? null : confidenceWord(inv.conf);
  const confidenceEl = overridden ? null : (
    <BriefSection label="Confidence">
      <div className="flex items-center gap-3" title={CONFIDENCE_TIP}>
        <ConfidenceRing conf={inv.conf} color={v.color} />
        <div>
          <div className="font-mono text-title font-semibold tabular-nums leading-none">{inv.conf.toFixed(2)}</div>
          {/* The word under the number (dogfood 2026-10-06, W1): 0.62 read
              like 0.90. The thresholds are the server's. "High" does not
              stand beside a citation that is not in the evidence (panel
              1.6.2, M7). The number and the lower words stay. */}
          {confWord && (
            <div data-testid="confidence-word" className="mt-1 text-meta text-dim">
              {confWord} confidence
            </div>
          )}
          {/* The reason in the place of the word (CI-19). */}
          {!confWord && unresolvedCount > 0 && (
            <div data-testid="confidence-reason" className="mt-1 text-meta text-dim">
              {unresolvedCount === 1
                ? '1 citation is not in the evidence'
                : `${unresolvedCount} citations are not in the evidence`}
            </div>
          )}
        </div>
      </div>
      {/* The evidence checks in one summary (review 1, D5): the checks that
          the verdict passed with their basis, and the checks that held it.
          The page stated a check only when it changed the verdict. */}
      {!isFallback && inv.gateSummary && (
        <p data-testid="gate-summary" className="mt-2 max-w-[48ch] text-meta text-dim" style={{ textWrap: 'pretty' }}>
          <span className="font-medium text-text-2">Checks</span>
          {': '}
          {inv.gateSummary}
        </p>
      )}
      {/* The reads of the grid that failed or left out a cluster. A Needs more
          info verdict can have no summary, so the line stands on its own. */}
      {!isFallback && inv.gridNote && (
        <p data-testid="grid-note" className="mt-2 max-w-[48ch] text-meta text-warn" style={{ textWrap: 'pretty' }}>
          {inv.gridNote}
        </p>
      )}
    </BriefSection>
  );
  const answerAside = (
    <div data-testid="investigation-aside" className="flex flex-col gap-5">
      {summaryBelow && (bodyEl || validatorEl) && (
        <BriefSection label="Summary" testId="investigation-summary">
          {bodyEl}
          {validatorEl}
        </BriefSection>
      )}
      {/* The receipt of an override states who set the verdict and when, so
          the right column does not state it a second time (triage-4). */}
      {isFallback ? null : confidenceEl}
      {citedEvidenceEl}
      {inv.reputationUnchecked && !isFallback && (
        <BriefSection label="Reputation">
          <p data-testid="reputation-unchecked" className="max-w-[48ch] text-meta text-dim" style={{ textWrap: 'pretty' }}>
            {REPUTATION_UNCHECKED}
          </p>
        </BriefSection>
      )}
    </div>
  );

  // Pipeline-failure block (E1.2). A fallback run is a needs_more_info the
  // pipeline never reasoned to (model truncation, gateway 5xx). It states
  // that the run failed before a verdict, with a Re-run (same startHunt path
  // as the terminal-failure block) INSTEAD of the open-questions block:
  // re-running is the fix, not "dig deeper".
  const pipelineErrorEl = inv.fallback ? (
    <div data-testid="pipeline-error-panel">
      <div className="mb-1 flex items-center gap-2 text-body font-semibold text-text">
        <span className="flex text-warn"><Wrench size={13} /></span> Failed
      </div>
      <p className="mb-2.5 max-w-[80ch] text-body text-text-2" style={{ textWrap: 'pretty' }}>
        This investigation failed before it reached a verdict
        {inv.fallback.hint ? <>: {inv.fallback.hint}</> : '.'}
        {' '}soc-ai recorded the verdict Needs more info as a placeholder.
        {/* Same Re-run/hunt-pointer split as failedEl above: the button (or
            the hunt pointer) right below already says how to get a real
            verdict, so this sentence must agree with it. */}
        {huntPointer
          ? ' Open an investigation on it again from its hunt.'
          : ` ${INVESTIGATE_FOR_VERDICT}`}
      </p>
      <div className="flex flex-wrap items-center gap-2">
        {huntPointer ? (
          reRunOrPromoteLine('text-body text-dim')
        ) : (
          <Button
            variant="primary"
            size="md"
            onClick={reRun}
            disabled={reHunting || !!rerunLock}
            title={rerunLock ?? undefined}
            icon={reHunting ? <Spinner size={13} color="currentColor" /> : <RotateCw size={13} />}
          >
            {reHunting ? STARTING_INVESTIGATION : INVESTIGATE_AGAIN}
          </Button>
        )}
        {dismissControl}
      </div>
      {errDismissMsg && <PressError text={errDismissMsg} className="mt-2 text-meta text-danger" />}
    </div>
  ) : null;

  // entity scope — collapsible (defaults closed; opens itself when lateral
  // movement / a compromised node makes the blast radius worth seeing). The
  // collapsed bar carries a one-line narrative so it's useful without expanding.
  const blastNarrative =
    inv.graphNote ??
    `The graph has ${plural(inv.nodes.length, 'entity', 'entities')} and ${plural(inv.edges.length, 'relationship')}.${scopeLabel && inv.verdict === 'true_positive' ? ` ${GRAPH_SCOPE_SENTENCE[inv.graphScope ?? ''] ?? ''}` : ''}`;
  const graphHeight = layout === 'page' ? 320 : 240;
  // Every entity the run names, as links: the server's refs when it sent
  // them, else the labels of the graph nodes.
  const scopeEntities: EntityRef[] = inv.entities?.length
    ? inv.entities
    : Array.from(new Set(inv.nodes.map((n) => n.label).filter((l) => l && l !== '?'))).map((v) => ({
        value: v,
        type: guessEntityType(v),
        role: '',
        host_key: null,
        href: '',
      }));
  const entityEl = (
    <Panel>
      {/* The count of the links under the head. The head counted the graph
          nodes, another set, and read "1 entities" above two links (review
          2026-12-05, triage-f6). */}
      <SectionHead
        framed
        title="Entity scope"
        open={graphOpen}
        onToggle={() => setGraphOpen((o) => !o)}
        noteTestId="entity-scope-count"
        note={`${plural(scopeEntities.length, 'entity', 'entities')}${
          !graphOpen && scopeLabel && (graphInteresting || inv.verdict === 'true_positive') ? ` · ${scopeLabel}` : ''
        }`}
        summary={blastNarrative}
        // The links and the graph below the head draw their own divider.
        divider={false}
      />
      {scopeEntities.length > 0 && (
        <div data-testid="entity-scope-links" className="flex flex-wrap items-center gap-x-2.5 gap-y-1 border-t border-border-faint px-4 py-2 text-meta">
          {scopeEntities.map((e) => (
            <EntityRefLink key={`${e.type}:${e.value}`} entity={e} />
          ))}
        </div>
      )}
      {graphOpen && (
        <div className="border-t border-border">
          <EntityGraph nodes={inv.nodes} edges={inv.edges} highlight={inv.host} height={graphHeight} showLegend={layout === 'page'} />
        </div>
      )}
    </Panel>
  );

  // Advisory actions (a completed run's recommendations) execute on demand.
  // The card states the write and asks for a confirm first. The confirm IS
  // the human consent. These write to the live Security Onion grid.
  const runAdvisory = (
    a: RecommendedAction,
    index: number,
    scope: 'group' | 'alert',
    retry = false,
    // The count that the rule button of an ack stated. The server writes
    // nothing when its plan holds another count, and the card reads the
    // scope again after the failed press.
    expected?: number,
    // The confirm of an escalate stated the other alerts of the rule on the
    // same machines, so the press puts them on the case too.
    pairAlerts?: number,
  ) => {
    const blocked = actionsClosed(demo);
    if (blocked) { setActionMsg((m) => ({ ...m, [a.id]: blocked })); return; } // demo: no doomed grid write
    setActions((s) => ({ ...s, [a.id]: 'executing' }));
    setActionMsg((m) => ({ ...m, [a.id]: '' }));
    // The card takes the answer of this press only, and only while it waits
    // on it. A card of another investigation, a later press on the same card
    // and a card that shows the stored record already (w5) take none.
    const waits = takePress(a.id);
    const caseId = a.tag === 'comment' ? a.case?.id : undefined;
    (a.tag === 'ack' && scope === 'group' && expected != null
      ? executeAction(inv.id, index, scope, retry, caseId, expected)
      : pairAlerts
        ? executeAction(inv.id, index, undefined, retry, caseId, null, pairAlerts)
        : executeAction(inv.id, index, a.tag === 'ack' ? scope : undefined, retry, caseId)
    )
      .then((res) => {
        // A group ack covers the detection. Let the Alerts list hide the
        // whole detection optimistically while the ES agg catches up. The
        // fact belongs to the list, so it goes there before the guard of the
        // card: the drawer can show another investigation by now (C6). The
        // rule name is the one of the press. A press of the group scope can
        // fall back to the one alert, and the server then states "alert".
        // A group ack with a failed write left alerts of the rule, so the list
        // keeps the rule (walk 2026-12-12, state C). The guard reads the count
        // of the failed writes: a failure of one alert names no shared cause,
        // and a guard on the cause hid the rule (review 2026-12-12, round 3).
        // An older server sends no count, and its cause still keeps the rule.
        const failedWrite = (res.failed ?? 0) > 0 || !!res.failed_cause;
        if (res.status === 'executed' && a.tag === 'ack' && res.covered === 'group' && !failedWrite) {
          onAcked?.(inv.name, inv.kind);
        } else if (res.status === 'executed' && a.tag === 'ack' && pressWrote(a.tag, res)) {
          // A press that left alerts of the rule open changed the count of the
          // row, and older alerts can stay on a longer list. The list reads its
          // rows again. The card keeps its own receipt (review of AL-18).
          onAckedPart?.();
        }
        if (!waits()) return;
        // The reason of the failed writes of a group ack, in words. The error
        // of one write states its own reason.
        const why = failedCauseWords(res.failed_cause, 'acknowledge', res.failed_no_answer ?? false);
        const withWhy = (text: string) => [text, why].filter(Boolean).join(' ');
        if (res.status === 'executed') {
          const wrote = pressWrote(a.tag, res);
          setNoWrite((m) => ({ ...m, [a.id]: !wrote }));
          setActions((s) => ({ ...s, [a.id]: 'approved' }));
          // The stored record names the person who wrote. The read of an
          // escalate and of a comment is below.
          if (!wrote && a.tag === 'ack') readRecord.current?.();
          setActionMsg((m) => ({ ...m, [a.id]: withCaseNote(withWhy(res.detail), a.tag === 'escalate') }));
        } else {
          setActions((s) => ({ ...s, [a.id]: 'failed' }));
          setActionMsg((m) => ({ ...m, [a.id]: withWhy(res.error ?? 'The write failed. The server gave no reason.') }));
        }
      })
      .catch((e) => {
        if (!waits()) return;
        setActions((s) => ({ ...s, [a.id]: 'failed' }));
        setActionMsg((m) => ({ ...m, [a.id]: e instanceof Error ? e.message : 'The request failed.' }));
      })
      // The answer ended the write for this card. One read gives the page the
      // stored record: the case link, and the state of the other cards.
      .finally(() => {
        if (a.tag !== 'ack') readRecord.current?.();
      });
  };
  // Dismiss and its undo go to the server, with the actor and the time
  // (dogfood 2026-10-06, first hour S4). The card changes when the server
  // answers. A failure leaves the card as it was and says why.
  const setDismissal = (a: RecommendedAction, index: number, dismiss: boolean) => {
    const blocked = actionsClosed(demo);
    if (blocked) { setDismissMsg((m) => ({ ...m, [a.id]: blocked })); return; }
    setActions((s) => ({ ...s, [a.id]: 'dismissing' }));
    setDismissMsg((m) => ({ ...m, [a.id]: '' }));
    // The answer of a dismissal on A is no state of the card of B (C1), and a
    // later write on the card takes the card (V3).
    const shown = takePress(a.id);
    (dismiss ? dismissAction(inv.id, index) : restoreAction(inv.id, index))
      .then((r) => {
        if (!shown()) return;
        setDismissals((d) => ({ ...d, [a.id]: r.dismissed ? { by: r.by, at: r.at } : null }));
        // The head counts by the `waits` of the server, and the record of the
        // load said that a dismissed action waits for no one. After an Undo
        // the head read "0 actions wait on you" over a live card until a
        // reload (second walk 2026-11-23, K1). One read gives the head the
        // rule of the server for the restored action.
        if (!r.dismissed) readRecord.current?.();
      })
      .catch((e) => {
        if (!shown()) return;
        setDismissMsg((m) => ({
          ...m,
          [a.id]: e instanceof Error ? e.message : 'soc-ai did not store the change. Try again.',
        }));
      })
      .finally(() => {
        if (!shown()) return;
        setActions((s) => {
          const { [a.id]: _drop, ...rest } = s;
          return rest;
        });
      });
  };
  // The standing dismissal of one action: this tab's change, else the server's.
  const dismissalOf = (a: RecommendedAction): ActionDismissalState | null => {
    if (a.id in dismissals) return dismissals[a.id];
    return a.dismissed ? { by: a.dismissedBy ?? 'an analyst', at: a.dismissedAt ?? null } : null;
  };
  // An open false positive waits on one decision for its rule, and no queue
  // holds its acknowledge alone. The head of the actions names that step in
  // place of "0 actions wait on you" (dogfood 2026-11-19, D8).
  const ruleWaits =
    !supersededLock &&
    !!inv.ruleDecision &&
    inv.ruleDecision.count > 0 &&
    pendingCount === 0 &&
    !Object.values(actions).some((d) => d === 'approved');
  // Whether each write may run is the server's answer (blockedReason), from
  // the one rule the row of the pending-action list, the needs-you count and
  // the execute route read. The card read the kind of the run, and offered a
  // write on a lead run and on an alert a promoted lead anchors (V3-N2).
  // Dismiss stays: it writes nothing to Security Onion.
  // Opens the write confirm of one action card, and brings the card into view.
  const openCardConfirm = (card: RecommendedAction) => {
    setConfirmRequest({ inv: inv.id, id: card.id, n: Date.now() });
    requestAnimationFrame(() =>
      document
        .querySelector(`[data-testid="action-card-${inv.actions.indexOf(card)}"]`)
        ?.scrollIntoView({ behavior: 'smooth', block: 'center' }),
    );
  };
  // The step of a comment that waits on a case: the confirm of the escalate
  // card of this page, when that card can write (walk 2026-11-22, w2). The
  // step opens the card that it tested. It called the escalate of the chat,
  // which picks its card from the stored record. After an Undo of a stored
  // dismissal the two picked differently, and the link did nothing (C7).
  const escalateFirstCard = supersededLock || escalateHeld
    ? undefined
    : inv.actions.find((x) => x.tag === 'escalate' && !x.applied && !x.blockedReason && !dismissalOf(x) && !actions[x.id]);
  const escalateFirst = escalateFirstCard ? () => openCardConfirm(escalateFirstCard) : undefined;
  // The head line and the buttons of the block read one state (review
  // 2026-12-05, triage-f2, shell-f1). A card is open when nobody wrote,
  // dismissed or closed it and no newer investigation replaced the page. An
  // open card keeps a control, so the head names it: "Nothing waits on you."
  // stood above an enabled Acknowledge.
  const offers = supersededLock
    ? []
    : inv.actions.filter(
        (a) =>
          a.applied !== true &&
          actions[a.id] !== 'approved' &&
          actions[a.id] !== 'executing' &&
          !dismissalOf(a),
      );
  // The alert is on a case, so its escalate offers no write. One step stays
  // while a comment needs the receipt of it: "Record as done" (M8).
  const recordCase =
    alertOnCase && inv.actions.some(
      (a) => a.tag === 'comment' && !a.applied && !dismissalOf(a) && a.blockedCode === 'no_case_for_comment',
    );
  const writable = offers.filter((a) => !a.blockedReason && !escalateSpent(a, inv.alertCases, recordCase));
  // The server states that Needs you holds the investigation with no waiting
  // action and no mark. An open card that a rule blocks then holds the step
  // of the row, its Dismiss. The page read "Nothing waits on you." with that
  // card in the shut fold while Needs you listed the investigation (R2C-02).
  const waitsOnBlocked = !!inv.waitsNoActionStep && offers.some((a) => !!a.blockedReason);
  // A mark of the work by hand stands. The head states the mark, and the
  // cards that a rule blocks fold shut under one closed toggle: the blocked
  // Escalate and its Dismiss stood under "No action waits on you." beside
  // the receipt of the mark (review 2026-12-06, decide-w7).
  const handledStands = !!handledLine && canUndoHandled && !canMarkHandled;
  const headCount = supersededLock ? 0 : pendingCount;
  // No card can write and no mark is possible. A card that a rule blocks
  // folds shut the same way, and the head states "Nothing waits on you.":
  // "No action waits on you." stood over an Escalate that a campaign
  // blocked, with its Dismiss (review 2026-12-06, triage-x7).
  const onlyBlocked =
    headCount === 0 && !canMarkHandled && !waitsOnBlocked && writable.length === 0 && offers.length > 0;
  const foldedCards = handledStands || onlyBlocked ? offers.filter((a) => !!a.blockedReason) : [];
  // The campaign that holds the investigation has no decision, so the decision
  // waits there. The block names it one time, in the place of "Nothing waits on
  // you.": a true positive read that sentence while its campaign waited, and
  // the drawer named no campaign (WK-05). The analyst still decides one time,
  // on the campaign, so no action of this page counts.
  const campaignDecision =
    !supersededLock && !failed && !running && headCount === 0 && inv.campaign &&
    campaignHolds(inv.campaign) && stateWaits(inv.campaign)
      ? inv.campaign
      : null;
  // One primary at most in the block: the write of the first card that
  // waits. A Work by hand card holds the primary "Mark as handled", and an
  // open verdict holds the primary "Investigate again".
  const primaryCard =
    headCount > 0 && !canMarkHandled && !unsettledVerdict
      ? writable.find((a) => !ruled || a.waits === true)
      : undefined;
  // An open comment that waits on the case is a card of the block, and the
  // count does not hold it. The head states it in a second sentence: "1 action
  // waits on you" stood above two cards (CI-30).
  const followers = offers.filter(
    (a) => a.tag === 'comment' && a.blockedCode === 'no_case_for_comment' && a.waits !== true,
  ).length;
  const waitsWords = headCount === 1 ? '1 action waits on you' : `${headCount} actions wait on you`;
  const actionsHead =
    headCount > 0
      ? followers === 0
        ? waitsWords
        : `${waitsWords}. ${followers} more ${followers === 1 ? 'action follows' : 'actions follow'} the case.`
      : canMarkHandled || waitsOnBlocked
        ? // The sentence of Needs you for the same investigation.
          'This true positive waits for a decision.'
        : handledStands && writable.length === 0
          ? HANDLED_HEAD
        : writable.length === 1
          ? alertOnCase && writable[0].tag === 'escalate'
            ? OPTIONAL_RECORD_HEAD
            : OPTIONAL_HEAD[writable[0].tag]
          : writable.length > 1
            ? `${writable.length} optional steps in Security Onion. No step waits on you.`
            : supersededLock || campaignDecision
              ? // The heading says that the page is a record (CI-29), or
                // the block names the campaign that holds the decision.
                null
              : NOTHING_WAITS;
  // The recommended actions, in the brief under "What waits on you". The
  // head line states the count by the rule of Needs you, or the decision on
  // the rule that waits. A divider parts two cards: the brief is the frame.
  const cardEl = (a: RecommendedAction, i: number) => (
    // The server numbers the cards by position, so "a0" is a card of
    // each investigation. The key of the investigation makes the card
    // of B a new card: a confirm that the analyst opened on A does not
    // show the facts of B, and its press does not write for B (I3).
    <div key={`${inv.id}:${a.id}`} className="py-2 first:pt-0 last:pb-0">
      <ActionCard
        framed={false}
        action={a}
        index={i}
        invId={inv.id}
        decision={actions[a.id]}
        message={actionMsg[a.id]}
        wroteNothing={noWrite[a.id]}
        executedBy={me ?? 'you'}
        dismissal={dismissalOf(a)}
        dismissError={dismissMsg[a.id]}
        onExecute={(scope, opts) => runAdvisory(a, i, scope, opts?.retry, opts?.expected, opts?.pairAlerts)}
        onDismiss={() => setDismissal(a, i, true)}
        onUndoDismiss={() => setDismissal(a, i, false)}
        lockedReason={supersededLock ?? undefined}
        cases={inv.alertCases}
        casesComplete={inv.alertCasesComplete ?? false}
        pairCases={inv.pairCases}
        recordCase={recordCase}
        findingCase={inv.promotedKind === 'finding'}
        campaign={inv.campaign}
        confirmRequest={confirmRequest?.inv === inv.id && confirmRequest.id === a.id ? confirmRequest.n : undefined}
        ruleDecision={inv.ruleDecision ?? null}
        ruleInHead={ruleWaits}
        onEscalateFirst={a.tag === 'comment' ? escalateFirst : undefined}
        headline={[split?.headline, inv.rationale, headline.text]}
        primary={primaryCard?.id === a.id}
        verdict={inv.verdict}
        waitsBlocked={!!a.blockedReason && (a.waits === true || waitsOnBlocked)}
        overriddenBy={overridden ? inv.resolution?.resolved_by || null : null}
      />
    </div>
  );
  // With no head and each card in the fold, the block has nothing to draw, and
  // an empty block left a gap. The fold is then the block of the tour.
  const actionsInFold =
    foldedCards.length > 0 && foldedCards.length === inv.actions.length && !ruleWaits && !actionsHead;
  const actionsEl = actionsInFold ? null : (
    <div data-tour="investigation-actions" data-testid="recommended-actions">
      {(ruleWaits || actionsHead) && (
        <p data-testid="actions-head" className="mb-1 text-meta text-dim">
          {ruleWaits && inv.ruleDecision ? (
            <span data-testid="actions-rule-decision">
              {ruleDecisionHeadWords(inv.ruleDecision.count)}{' '}
              <Link to={inv.ruleDecision.href} className="font-medium text-accent hover:underline">
                {DECIDE_ON_RULE}
              </Link>
            </span>
          ) : (
            actionsHead
          )}
        </p>
      )}
      <div className="flex flex-col divide-y divide-border-2">
        {inv.actions.map((a, i) => (foldedCards.includes(a) ? null : cardEl(a, i)))}
      </div>
    </div>
  );
  // The cards that a rule blocks, after a mark of the work by hand. The fold
  // is closed, and it opens on a press.
  const lockedFoldEl =
    foldedCards.length > 0 ? (
      <div
        data-tour={actionsInFold ? 'investigation-actions' : undefined}
        data-testid="locked-actions-fold"
        className="text-body text-dim"
      >
        <Button
          variant="quiet"
          onClick={() => setLockedOpen((o) => !o)}
          aria-expanded={lockedOpen}
          icon={<ChevronDown size={13} style={{ transform: lockedOpen ? 'none' : 'rotate(-90deg)' }} />}
          className="-ml-2.5"
        >
          {lockedFoldLabel(
            foldedCards.length,
            lockedOpen,
            foldedCards.every((a) => CAMPAIGN_LOCKS.has(a.blockedCode ?? '')),
          )}
        </Button>
        {lockedOpen && (
          <div className="mt-1.5 flex flex-col divide-y divide-border-2">
            {inv.actions.map((a, i) => (foldedCards.includes(a) ? cardEl(a, i) : null))}
          </div>
        )}
      </div>
    ) : null;

  // A complete run that recommended NO write actions still leaves the analyst
  // with a decision to make. This fallback bar routes an ack (close it out) or
  // an escalate (open a case) through the same group write path the Alerts
  // console uses — writing to the live Security Onion grid. The labeled button
  // click is the consent; no extra popup.
  //
  // The message is the Alerts console's, not a second one written here. These
  // buttons call the same two endpoints, and those endpoints learned to
  // distinguish their outcomes — a case withheld from a duplicate, an alert
  // Security Onion had only acknowledged, a claim from an earlier escalate
  // whose outcome is unknown, a case created with nothing attached — while
  // this bar went on reading `escalated` and `total` and discarding the rest.
  //
  // So the drawer called an empty case a successful escalate ("Escalated 1 of
  // 1 event to a case") and never named the case id somebody has to close, and
  // an ack that changed nothing visible because Security Onion had already
  // recorded it read as a button that did not work.
  const runSettled = (kind: 'ack' | 'escalate', expected?: number) => {
    setSettledAction(kind);
    setSettledMsg(null);
    // The bar is one card of the page. The escalate of A answered after Next,
    // and the bar of B read the case of A (V3).
    const shown = takePress('settled-bar');
    const group = { name: inv.name, kind: inv.kind };
    // A press that wrote nothing reads in the info tone and is no action
    // taken: a green line over "0 written" read as a write (R2-D15). A press
    // with a failed write is a fault, in red, with the reason: a press where
    // every write failed read in the ok tone (walk 2026-12-12, state C).
    const call: Promise<{ text: string; wrote: boolean; failed: boolean; done?: boolean; whole?: boolean; cases?: CaseLink[]; more?: boolean }> =
      kind === 'ack'
        ? ackGroup(group, {}, inv.id, expected).then((r) => {
            // The press had nothing to write and recorded the decision.
            const done = r.recorded === true && r.acked === 0 && r.failed === 0;
            return {
              text: !done ? ackMessage(r, inv.name) : r.read_incomplete ? `${SETTLED_RECORDED} ${READ_INCOMPLETE}` : SETTLED_RECORDED,
              wrote: r.acked > 0,
              failed: r.failed > 0,
              done,
              // The mark of the row on Alerts has the same rule. A press that
              // stopped at its limit left alerts of the rule open.
              whole: ackMarkState(r) === 'done' && !r.capped,
            };
          })
        : escalateGroup(group, {}, inv.id).then((r) => ({
            text: escalateMessage(r, inv.name),
            wrote: r.escalated > 0,
            failed: r.failed > 0,
            // The message names the cases that the press opened and the cases
            // that the skipped alerts are on.
            cases: [...(r.cases ?? []), ...(r.joined_cases ?? []), ...(r.existing_cases ?? [])],
            // The press left an alert that a new press can put on a case, and
            // the message asks for that press, so the button stays.
            more: r.failed > 0 || (r.remaining ?? 0) > 0 || !!r.read_incomplete || (r.retry_now ?? 0) > 0 || (r.case_unread ?? 0) + (r.case_waits ?? 0) + (r.case_unsure ?? 0) > 0 || (r.found_cases?.length ?? 0) > 0,
          }));
    call
      .then(({ text, wrote, failed, done, whole, cases, more }) => {
        // The fact belongs to the Alerts list, so it goes there before the
        // bind (C6). A press that left alerts of the rule, by a failed write or
        // at its limit, keeps the rule on the list. The list then reads its
        // rows again, because their counts changed.
        if (kind === 'ack' && whole) onAcked?.(inv.name, inv.kind);
        else if (kind === 'ack' && wrote) readRecord.current?.();
        // The record and the row behind the drawer name the cases of the alerts.
        if (kind === 'escalate' && cases?.length) readRecord.current?.();
        if (!shown()) return;
        setSettledMsg({ tone: failed ? 'err' : wrote || done ? 'ok' : 'info', text, cases });
        if (cases) {
          setBarCases((was) => {
            const named = [...(was?.cases ?? []), ...cases];
            return { cases: named.filter((c, i) => named.findIndex((x) => x.id === c.id) === i), more: more ?? false };
          });
        }
      })
      .catch((e) => {
        if (!shown()) return;
        setSettledMsg({ tone: demoRefusal(e) ? 'info' : 'err', text: e instanceof Error ? e.message : 'request failed' });
      })
      .finally(() => {
        if (!shown()) return;
        setSettledAction(null);
        // The press or a refused count changed the number on the button. An
        // escalate changes it too: Security Onion holds an alert on a case as
        // acknowledged, and the escalate records the decision.
        setSettledRead((n) => n + 1);
      });
  };
  // Suppressed for a pipeline fallback: the run FAILED before reaching a
  // verdict — offering "verdict settled, acknowledge it" directly under the
  // "re-run to get a real verdict" panel contradicts the only sane next step.
  // Also suppressed for kind='hunt': there is nothing in Security Onion to
  // ack — the promoted finding's anchor is telemetry, not an alert, and the
  // server refuses the write too (Task 6). This is the honest-UI half.
  const settledHold = inv.ackHold;
  // The message of the escalate names its cases. After it goes, the bar does.
  const pressedCases = settledMsg?.cases?.length
    ? []
    : (barCases?.cases ?? []).filter((c) => !inv.alertCases?.some((x) => x.id === c.id));
  const settledActionEl =
    inv.status === 'complete' &&
    inv.actions.length === 0 &&
    !isFallback &&
    !unsettledVerdict &&
    inv.kind !== 'hunt' &&
    // The server says no write from this page can reach Security Onion: a
    // promotion landed the run, or a promotion anchors its alert (V3-N2).
    !inv.writeBlockedReason &&
    // A backtest replay measures the model on an alert an analyst already
    // closed. Its page offers no write, so no group ack and no escalate.
    !isBacktestReplay(inv.meta?.ranBy) ? (
      <div
        ref={settledFocus.rootRef}
        tabIndex={-1}
        role="group"
        aria-label="No automatic action"
        data-tour="investigation-actions"
        data-testid="settled-bar"
      >
        <div className="mb-1 text-body font-semibold text-text">No automatic action</div>
        <p className="mb-2.5 max-w-[80ch] text-body text-text-2">
          The investigation recommended no automatic actions.{' '}
          {recordsOnly(settledScope)
            ? `${
                settledScope?.read_incomplete
                  ? 'Each alert of this rule that soc-ai read is already acknowledged or on a case.'
                  : 'Security Onion already holds the alerts of this rule as acknowledged or on a case.'
              } Press ${RECORD_AS_DONE} to record your decision. `
            : settledHold || settledScope?.count === 0
              ? null
              : 'Acknowledge this alert group to close it. '}
          {!caseSettled && 'Escalate this alert group to open a Security Onion case.'}
        </p>
        {/* The count of the button can be too low, also at 0. The hover of the
            button said it, and a phone has no hover (X-05). The answer of a
            press says it too, and the bar says it one time. */}
        {settledScope?.read_incomplete && !settledMsg?.text.includes(READ_INCOMPLETE) && (
          <p data-testid="settled-read-incomplete" className="mb-2.5 max-w-[80ch] text-body text-warn">
            {READ_INCOMPLETE}
          </p>
        )}
        <SettledCase
          cases={inv.alertCases ?? []}
          complete={inv.alertCasesComplete ?? false}
          pressed={pressedCases}
          campaign={inv.campaign}
        />
        {/* A guard held the acknowledge, so the bar states the reason and
            does not ask for the acknowledge. It said "Acknowledge this
            detection to close it" on an alert with a blocklist hit. */}
        {settledHold && (
          <p data-testid="settled-hold" className="mb-2.5 flex max-w-[80ch] items-start gap-2 text-body text-text">
            <AlertTriangle size={13} className="mt-1 flex-none text-warn" aria-hidden />
            <span className="min-w-0 break-words">{settledHold}</span>
          </p>
        )}
        {inv.alertAcked && (
          <p className="mb-2.5 max-w-[80ch] text-meta text-dim">
            <span className="text-success">✓ Security Onion records this alert as acknowledged.</span>
          </p>
        )}
        <div className="flex flex-wrap items-center gap-2">
          {settledConfirm && !caseSettled ? (
            <div data-testid="settled-confirm" className="w-full">
              <p className="mb-2.5 flex max-w-[80ch] items-start gap-2 text-body text-text-2">
                <span className="mt-0.5 flex flex-none text-warn"><AlertTriangle size={13} /></span>
                <span>
                  This writes to Security Onion. {SETTLED_ESCALATE_SCOPE} {NO_UNDO}
                  {(inv.pairCases?.length ?? 0) > 0 && <PairCasesLine cases={inv.pairCases ?? []} className="mt-1" />}
                </span>
              </p>
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="primary"
                  size="md"
                  icon={<Check size={13} />}
                  onClick={() => {
                    const kind = settledConfirm;
                    settledFocus.holdFocus();
                    setSettledConfirm(null);
                    runSettled(kind);
                  }}
                >
                  Confirm escalate
                </Button>
                <Button ref={settledFocus.cancelRef} variant="quiet" size="md" onClick={settledFocus.cancel}>
                  Cancel
                </Button>
              </div>
            </div>
          ) : (
          <>
          {/* One primary: Escalate on a true positive, Acknowledge on any
              other verdict, and none while a guard holds the acknowledge. The
              Acknowledge states its count and writes on one press
              (components/SettledAck). */}
          <SettledAck
            key={inv.id}
            invId={inv.id}
            name={inv.name}
            kind={inv.kind}
            primary={inv.verdict !== 'true_positive' && !settledHold}
            busy={settledAction === 'ack'}
            disabled={settledAction !== null}
            lockedReason={supersededLock ?? undefined}
            readKey={settledRead}
            known={settledScope}
            onScope={(scope) => setSettledScopeOf({ inv: inv.id, scope })}
            onPress={(expected) => {
              settledFocus.holdFocus();
              runSettled('ack', expected);
            }}
          />
          {!caseSettled && (
          <Button
            variant={inv.verdict === 'true_positive' ? 'primary' : 'secondary'}
            size="md"
            data-confirm-opener="escalate"
            onClick={() => setSettledConfirm('escalate')}
            disabled={settledAction !== null || !!supersededLock}
            title={supersededLock ?? undefined}
            icon={settledAction === 'escalate' ? <Spinner size={13} color="currentColor" /> : <Briefcase size={13} />}
          >
            {settledAction === 'escalate' ? 'Escalating' : 'Escalate to case'}
          </Button>
          )}
          </>
          )}
          {settledMsg && (
            <span
              data-testid="settled-msg"
              data-tone={settledMsg.tone}
              className={cn(
                'text-meta font-medium',
                settledMsg.tone === 'ok' ? 'text-success' : settledMsg.tone === 'info' ? 'text-dim' : 'text-danger',
              )}
            >
              {settledMsg.cases?.length ? <CasesText text={settledMsg.text} cases={settledMsg.cases} /> : settledMsg.text}
            </span>
          )}
        </div>
      </div>
    ) : null;
  // The card "Work by hand" (owner decision 2026-11-23): a true positive that
  // waits with no step that the console can write. The analyst does the work
  // by hand and marks the investigation. After the mark the card states the
  // line of the server and offers the put back. The controls take the key
  // of the investigation, as the close does.
  const handledEl =
    canMarkHandled || handledLine ? (
      <div data-testid="work-by-hand">
        <div className="mb-1 text-body font-semibold text-text">{WORK_BY_HAND}</div>
        {handledLine && !canMarkHandled ? (
          // The one receipt of a decision: the line of the server names who
          // and when in UTC, and the put back is its quiet undo (seam X7).
          <HandledReceipt
            key={inv.id}
            invId={inv.id}
            line={handledLine}
            canUndo={canUndoHandled}
            guard={() => takePress('handled')}
            onDone={onHandled('undo')}
          />
        ) : (
          <>
            <p className="mb-1 max-w-[80ch] text-body text-text-2">
              {workByHandBody(inv.actions)}
            </p>
            <p className="mb-2.5 max-w-[80ch] text-meta text-dim">{WORK_BY_HAND_KEEP}</p>
            <MarkHandled key={inv.id} invId={inv.id} guard={() => takePress('handled')} onDone={onHandled('mark')} />
          </>
        )}
      </div>
    ) : null;

  // The decision comes before the block of the other verdicts. A decision
  // with a write button states the disagreement of that block first: the
  // group acknowledge of a false positive also writes for the alerts of a
  // true positive of the same rule (review of the design refresh, R15).
  const decisionWarn = (className?: string) =>
    inv.actions.length > 0 || settledActionEl ? (
      <RelatedVerdictsWarning related={inv.related} className={className} />
    ) : null;

  // Draft-detection affordance (1.3 slice 3): a promoted hunt finding that
  // landed a CONFIRMED true_positive verdict can be turned into a Sigma rule
  // for export (never deployed by soc-ai — see DraftDetectionPane). Gated on
  // the SAME kind==='hunt' shape settledActionEl suppresses itself for (there
  // is no Security Onion alert here to draft "from" other than the finding's
  // own evidence) plus a settled TP verdict and the sigma_authoring_enabled
  // flag — a running/needs-more-info/FP run has nothing confirmed to codify
  // into a detection yet.
  const confirmedTpHunt =
    inv.kind === 'hunt' && inv.status === 'complete' && inv.verdict === 'true_positive';
  const canDraftDetection = confirmedTpHunt && sigmaAuthoringEnabled;
  // Explicitly off (the probe answered, flag false) — NOT `!sigmaAuthoringEnabled`,
  // which is also true while the probe is unsettled and must render nothing.
  const sigmaKnownOff = about.data?.sigma_authoring_enabled === false;
  const draftDetectionEl = canDraftDetection ? (
    // The pane holds the drafted rule of its investigation. Without the key,
    // the rule of A and a late draft of A showed on B (Y4).
    <DraftDetectionPane
      key={inv.id}
      onDraft={() => draftInvestigationDetection(inv.id)}
      provenance={
        inv.huntId ? (
          <div className="text-meta text-dim">
            This detection comes from a promoted finding. The hunt is{' '}
            <SourceHuntLink huntId={inv.huntId} objective={inv.huntObjective} />
          </div>
        ) : undefined
      }
    />
  ) : confirmedTpHunt && sigmaKnownOff ? (
    // The one investigation shape that COULD draft a detection, with the flag
    // off: a quiet pointer at the switch instead of rendering nothing — the
    // flag is hot-editable, so this is a live path, not a dead end.
    <div className="text-meta text-faint">
      Sigma export is off.{' '}
      {settingsLinks ? (
        <Link
          to="/config#triage-automation"
          state={{ highlightKey: 'sigma_authoring_enabled' }}
          data-testid="sigma-settings-link"
          className={INLINE_LINK}
        >
          Turn it on in Settings
        </Link>
      ) : (
        'An admin can turn it on in Settings.'
      )}
    </div>
  ) : null;

  const timelineEl = (
    <CollapsibleSection
      title="Investigation timeline"
      tour="investigation-timeline"
      meta={`${plural(inv.timeline.length, 'step')}${running ? '' : ` · ${inv.elapsedLabel}`}`}
      open={timelineOpen}
      onToggle={() => setTimelineOpen(!timelineOpen)}
    >
      <Panel>
        {foldTimeline(inv.timeline).map((item) => {
          const row = (step: TimelineStep) => (
            <TimelineRow
              key={step.id}
              step={step}
              last={step.id === inv.timeline[inv.timeline.length - 1]?.id}
              open={!!openSteps[step.id]}
              flash={flashStep === step.id}
              onToggle={() => setOpenSteps((s) => ({ ...s, [step.id]: !s[step.id] }))}
              citedIds={citedIdSet}
              onOpenDocument={(docId) => setCitedDoc({ id: docId })}
            />
          );
          if (item.kind === 'step') return row(item.step);
          // A run of queries shows whole when the analyst opened it, or when a
          // citation jumped to one of its steps.
          const notRun = item.steps.filter((st) => failedToolStep(st)).length;
          const shown =
            !!openRuns[item.key] || item.steps.some((st) => openSteps[st.id] || flashStep === st.id);
          return shown ? (
            <Fragment key={item.key}>
              {item.steps.map(row)}
              <button
                type="button"
                data-testid="timeline-queries-fold"
                onClick={() => {
                  setOpenRuns((m) => ({ ...m, [item.key]: false }));
                  setOpenSteps((m) => {
                    const next = { ...m };
                    for (const st of item.steps) delete next[st.id];
                    return next;
                  });
                }}
                className="flex w-full items-center gap-3 border-b border-border-faint px-4 py-1.5 text-left text-meta text-faint transition-colors duration-120 ease-out last:border-b-0 hover:bg-surface-hover hover:text-text-2 focus-visible:-outline-offset-2"
              >
                <span data-testid="timeline-fold-mark" className="flex flex-none self-center text-ghost">
                  <ChevronRight size={14} aria-hidden className="rotate-90" />
                </span>
                <span className="w-3.5 flex-none" />
                Fold the {item.steps.length} follow-up queries
              </button>
            </Fragment>
          ) : (
            <button
              key={item.key}
              type="button"
              data-testid="timeline-queries"
              aria-expanded={false}
              onClick={() => setOpenRuns((m) => ({ ...m, [item.key]: true }))}
              className="flex w-full cursor-pointer items-baseline gap-3 border-b border-border-faint px-4 py-2 text-left transition-colors duration-120 ease-out last:border-b-0 hover:bg-surface-hover focus-visible:-outline-offset-2"
            >
              <span data-testid="timeline-fold-mark" className="flex flex-none self-center text-ghost">
                <ChevronRight size={14} aria-hidden />
              </span>
              <span className="flex flex-none self-center text-faint">
                <Terminal size={14} />
              </span>
              <span data-testid="timeline-group" className="w-32 flex-none text-meta text-dim">
                {TIMELINE_GROUP_LABEL['Tool calls']}
              </span>
              <span className="min-w-0 flex-1 text-body font-medium">
                {item.steps.length} follow-up queries
                {notRun > 0 && (
                  <span data-testid="timeline-queries-failed" className="text-warn">
                    {` · ${notRun} could not run`}
                  </span>
                )}
              </span>
              <span className="flex-none font-mono text-meta text-faint">{stepTimeUtc(item.steps[0].time)}</span>
            </button>
          );
        })}
      </Panel>
    </CollapsibleSection>
  );

  // The documents of the run in event time, in UTC, with the waves (change D).
  // It sits above the step timeline. The server sends none while the run
  // runs, and none when no cited document has a stored time.
  // The cited line states the one event of a list of one: its time, type, ends
  // and words. The section then stands only for a fact that the line does not
  // state: how long the event lasted, or a cited event with no time (P-10).
  const eventTimeline = inv.eventTimeline;
  const only = eventTimeline?.entries.length === 1 ? eventTimeline.entries[0] : null;
  const onlyRepeats =
    !!only &&
    !isFallback &&
    citedLineIds.includes(only.id) &&
    !(only.end && new Date(only.end).getTime() > new Date(only.at).getTime()) &&
    !eventTimeline?.untimed &&
    !eventTimeline?.omitted;
  const eventTimelineEl = eventTimeline?.entries.length && !onlyRepeats ? (
    <CollapsibleSection title="Event timeline" meta={eventTimelineMeta(eventTimeline)}>
      <EventTimelinePanel timeline={eventTimeline} />
    </CollapsibleSection>
  ) : null;

  const reasoning = inv.reasoning ?? [];
  const reasoningEl =
    reasoning.length > 0 ? (
      <CollapsibleSection
        title="Model notes"
        meta={`${reasoning.length} turn${reasoning.length === 1 ? '' : 's'} · not evidence`}
        open={reasoningOpen}
        onToggle={() => setReasoningOpen((o) => !o)}
      >
        <Panel>
          {/* The raw monologue carried the weight of the narrative (dogfood
              2026-10-06). It is marked as the model's notes and stays folded. */}
          <div data-testid="scratch-note" className="border-b border-border-faint px-3 py-2 text-meta text-dim">
            The model wrote these notes while it worked. The notes are not evidence. The
            verdict and the cited evidence are above.
          </div>
          {/* Dividers between the turns, and no box around each: one border
              depth (system-13). */}
          <div className="flex flex-col divide-y divide-border-2">
            {reasoning.map((r, i) => (
              <div key={i} className="px-3 py-2.5">
                <div className="mb-1 text-meta text-faint">
                  Turn <span className="font-mono">{i + 1}</span>
                </div>
                {/* The model writes its reasoning in markdown — render it,
                    don't dump the raw syntax (dogfood follow-up 2026-07-16). */}
                <div className="text-meta leading-relaxed text-dim">
                  <Markdown>{r}</Markdown>
                </div>
              </div>
            ))}
          </div>
        </Panel>
      </CollapsibleSection>
    ) : null;

  // The escalate a chat answer points at, inline in the chat (C4). It opens
  // the confirm of the escalate card, or of the settled bar. An answer of this
  // tab counts too: a card that the analyst dismissed or executed opens none.
  const escalateCard = offers.find((a) => a.tag === 'escalate');
  const canSettledEscalate =
    inv.status === 'complete' &&
    inv.actions.length === 0 &&
    !isFallback &&
    inv.kind !== 'hunt' &&
    !caseSettled &&
    !inv.writeBlockedReason;
  // An escalate card the server turned off is no target for the chat either.
  // An alert on a case takes no second one, so the chat offers none (M8).
  const escalateBlocked = !!escalateCard?.blockedReason || !!inv.writeBlockedReason || (!!escalateCard && alertOnCase);
  const escalateFromChat =
    supersededLock || inv.kind === 'hunt' || escalateBlocked || (!escalateCard && !canSettledEscalate)
      ? undefined
      : () => {
          if (escalateCard) {
            openCardConfirm(escalateCard);
          } else {
            settledFocus.noteOpener();
            setSettledConfirm('escalate');
          }
        };
  // The panel's investigation scope: the verdict a proposal compares with,
  // the ids an answer may cite, and the two page actions it can call.
  useChatScope({
    scope: { kind: 'investigation', id: inv.id, name: inv.name },
    investigation: {
      verdict: inv.verdict,
      linkIds: citedIds,
      seed: inv.seedChat,
      onVerdictApplied,
      onEscalate: escalateFromChat,
    },
  });

  // ── New-run confirm (R2-D1, R2-I5, V1-A2, V1-A3) ────────────────────────
  const newRunLines = newRunAsk
    ? newRunConfirmText(newRunAsk.action, newRunStakes, newRunSubject, recordedQuestions)
    : null;
  const newRunTitle = newRunName(newRunAsk?.action ?? 'rerun', recordedQuestions);
  const confirmNewRun = () => {
    const ask = newRunAsk;
    setNewRunAsk(null);
    if (ask?.action === 'rerun') startReRun(ask.deep, true);
    else if (ask?.action === 'request_info') startRequestInfo(true);
  };
  const newRunConfirmEl =
    newRunAsk && newRunLines ? (
      <div
        className="fixed inset-0 z-50 flex items-center justify-center"
        style={{ background: 'rgba(0,0,0,.65)' }}
        onClick={(e) => { if (e.target === e.currentTarget) setNewRunAsk(null); }}
      >
        <div
          ref={newRunBoxRef}
          role="dialog"
          aria-modal="true"
          aria-labelledby="new-run-confirm-title"
          className="relative w-[440px] max-w-[calc(100vw-32px)] rounded-panel border p-6"
          style={{ background: 'rgb(var(--surface-card))', borderColor: 'rgb(var(--border-2))' }}
        >
          <div id="new-run-confirm-title" className="mb-3 text-lead font-semibold">
            {newRunTitle}
          </div>
          <div className="mb-5 flex flex-col gap-1.5 text-body leading-[1.55] text-text-2">
            {newRunLines.map((line) => (
              <p key={line}>{line}</p>
            ))}
          </div>
          <div className="flex flex-wrap justify-end gap-2.5">
            <Button ref={newRunCancelRef} size="md" onClick={() => setNewRunAsk(null)}>
              {newRunStakes.analyst ? 'Keep the analyst verdict' : 'Cancel'}
            </Button>
            <Button
              size="md"
              variant="primary"
              onClick={confirmNewRun}
              icon={newRunAsk.action === 'rerun' ? <RotateCw size={13} /> : <Crosshair size={13} />}
            >
              {newRunStakes.analyst ? 'Replace the analyst verdict' : 'Start a live investigation'}
            </Button>
          </div>
        </div>
      </div>
    ) : null;

  // ── Override verdict modal ────────────────────────────────────────────────
  // A true positive that turns into a false positive needs a reason on
  // record. The server answers 422 rationale_required without one (review 2,
  // B5), so the field is required for that change and the save waits on it.
  const rationaleRequired = rationaleRequiredFor(inv.verdict, overrideVerdictVal);
  // The cases that only the escalate of this investigation names. `alertCases`
  // holds the cases that the server knows, and the ledger of soc-ai gives them
  // on a page with no escalate. The server sends none for a hunt finding. A
  // done escalate names its case on its card, and an override moves that
  // escalate to the earlier receipts (CI-10).
  const recordedCases: CaseLink[] = [];
  for (const c of [
    ...inv.actions.map((a) => (a.tag === 'escalate' && a.applied ? a.case : null)),
    ...(inv.earlierReceipts ?? []).map((e) => (e.action === 'escalated' && e.caseId ? { id: e.caseId, url: null } : null)),
  ]) {
    if (c?.id && ![...(inv.alertCases ?? []), ...recordedCases].some((x) => x.id === c.id)) recordedCases.push(c);
  }
  const caseUnchanged = noVerdictYet
    ? '. The new verdict does not change the case.'
    : '. The override does not change the case.';
  const caseLine = (c: CaseLink, before: string) => (
    <p key={c.id} data-testid="override-case" className="mb-4 max-w-[80ch] break-words text-body leading-[1.5] text-dim">
      {before}
      <CaseId c={c} />
      {caseUnchanged}
    </p>
  );
  const overrideModalEl = overrideOpen ? (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center"
      style={{ background: 'rgba(0,0,0,.65)' }}
      onClick={(e) => { if (e.target === e.currentTarget) setOverrideOpen(false); }}
    >
      <div
        ref={overrideBoxRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={overrideTitleId}
        data-testid="override-dialog"
        className="relative w-[440px] max-w-[calc(100vw-32px)] rounded-panel border p-6"
        style={{ background: 'rgb(var(--surface-card))', borderColor: 'rgb(var(--border-2))' }}
      >
        <div className="absolute right-3 top-3">
          <Button variant="quiet" onClick={() => setOverrideOpen(false)} aria-label="Close" icon={<X size={16} />} />
        </div>
        <h2 id={overrideTitleId} className="mb-4 text-lead font-semibold">{verdictActionName}</h2>
        {/* A neutral note: the override has an undo, so it is no threat and
            no red box (triage-11). */}
        <p data-testid="override-note" className="mb-4 max-w-[80ch] text-body leading-[1.5] text-dim">
          {noVerdictYet
            ? 'soc-ai reached no verdict. This change sets a verdict and replaces the recommended actions. soc-ai records the change with your name. You can change it later.'
            : 'This override replaces the current verdict and its recommended actions. soc-ai records the override with your name. You can change it later.'}
        </p>
        {/* The cases that hold the alert. The console does not read the state
            of a case, so the line does not say that the case is open (CI-10). */}
        {(inv.alertCases ?? []).map((c) =>
          caseLine(c, inv.alertCasesComplete ? 'The alert is on the case ' : 'soc-ai found the alert on the case '),
        )}
        {recordedCases.map((c) =>
          caseLine(c, `soc-ai recorded the ${inv.promotedKind === 'finding' ? 'finding' : 'alert'} on the case `),
        )}
        <div className="mb-3">
          <label htmlFor={`${overrideTitleId}-verdict`} className="mb-1.5 block text-meta font-semibold text-dim">
            New verdict
          </label>
          <select
            id={`${overrideTitleId}-verdict`}
            ref={overrideSelectRef}
            value={overrideVerdictVal}
            onChange={(e) => setOverrideVerdictVal(e.target.value)}
            className="w-full rounded-control border border-border-input bg-bg px-3 py-2 text-body text-text outline-none focus:border-accent"
          >
            <option value="" disabled>
              Choose a verdict
            </option>
            {VERDICT_OPTIONS.map((o) => (
              <option key={o.value} value={o.value} disabled={!noVerdictYet && o.value === inv.verdict}>
                {!noVerdictYet && o.value === inv.verdict ? `${o.label} (the current verdict)` : o.label}
              </option>
            ))}
          </select>
        </div>
        <div className="mb-5">
          <label htmlFor={`${overrideTitleId}-rationale`} className="mb-1.5 block text-meta font-semibold text-dim">
            Reason{' '}
            <span data-testid="override-rationale-mark" className="text-faint font-normal">
              {rationaleRequired ? 'required · recorded' : 'optional · recorded'}
            </span>
          </label>
          <textarea
            id={`${overrideTitleId}-rationale`}
            value={overrideRationale}
            onChange={(e) => setOverrideRationale(e.target.value)}
            required={rationaleRequired}
            aria-required={rationaleRequired}
            aria-describedby={rationaleRequired ? `${overrideTitleId}-rationale-hint` : undefined}
            rows={3}
            placeholder="Give your reason. Example: analyst confirmed the activity in a manual PCAP review."
            className="w-full rounded-control border border-border-input bg-bg px-3 py-2 text-body text-text outline-none focus:border-accent"
          />
          {rationaleRequired && (
            <p id={`${overrideTitleId}-rationale-hint`} data-testid="override-rationale-hint" className="mt-1 text-meta text-dim">
              {RATIONALE_REQUIRED_HINT}
            </p>
          )}
        </div>
        {overrideError && (
          <PressError alert text={overrideError} className="mb-3 text-meta text-danger" />
        )}
        <div className="flex justify-end gap-2.5">
          <Button size="md" onClick={() => setOverrideOpen(false)}>
            Cancel
          </Button>
          <Button
            size="md"
            variant="primary"
            loading={overriding}
            icon={<Check size={13} />}
            disabled={overriding || !overrideVerdictVal || (rationaleRequired && !overrideRationale.trim())}
            onClick={() => {
              const blocked = actionsClosed(demo);
              if (blocked) { setOverrideError(blocked); return; } // demo: no doomed write
              // The answer belongs to the press, on the investigation of the
              // press. A failure of A showed in the dialog of B, and a success
              // of A closed the dialog of B under the toast of A (X3).
              const id = inv.id;
              const shown = takePress('override');
              setOverridingOn((m) => ({ ...m, [id]: true }));
              setOverrideError(null);
              const chosen = overrideVerdictVal;
              const from = inv.verdict;
              submitOverride(id, chosen, overrideRationale || undefined)
                .then((r) => {
                  if (!shown()) return;
                  const at = new Date().toISOString();
                  // The dialog holds its spinner until the brief shows the
                  // new verdict. The receipt read "set the verdict to true
                  // positive" for a second over the old chip (review N6).
                  return Promise.resolve(onVerdictApplied?.())
                    .catch(() => undefined)
                    .then(() => {
                      if (!shown()) return;
                      setOverrideOpen(false);
                      // The record that the page read holds each dismissal that
                      // stands. Two escalates with other case texts look the
                      // same here, and the server keeps them apart (M2).
                      setDismissals({});
                      setDismissMsg({});
                      // The save is confirmed where the analyst looks (first
                      // hour S3): a receipt in the brief (triage-3).
                      setOverrideReceipts((m) => ({
                        ...m,
                        [id]: { inv: id, from, to: chosen, by: r.resolvedBy ?? me ?? 'you', at },
                      }));
                    });
                })
                .catch((err: unknown) => {
                  if (!shown()) return;
                  const msg = err instanceof Error ? err.message : 'The override failed. Try again.';
                  setOverrideError(msg);
                })
                .finally(() => setOverridingOn((m) => withoutId(m, id)));
            }}
          >
            {overriding ? 'Applying' : noVerdictYet ? 'Set the verdict' : 'Confirm override'}
          </Button>
        </div>
      </div>
    </div>
  ) : null;

  // analyst-context rail panels (only render when the data is present).
  const alertEl = huntSubject ? (
    <HuntSubjectPanel
      subject={huntSubject}
      promotedOrdinal={inv.promotedFinding?.ordinal}
      judgesFinding={judgesFinding}
    />
  ) : inv.alert ? (
    <AlertDetailsPanel invId={inv.id} alert={inv.alert} sev={inv.sev} kind={inv.kind} entities={inv.entities} windowHours={inv.hostContextWindowHours} />
  ) : null;
  const drawerAlertEl =
    !huntSubject && inv.alert ? (
      <div data-testid="drawer-alert-details">
        <AlertDetailsPanel invId={inv.id} alert={inv.alert} sev={inv.sev} kind={inv.kind} entities={inv.entities} windowHours={inv.hostContextWindowHours} brief />
      </div>
    ) : null;
  const failedAlert = !huntSubject && !!inv.alert;
  // One panel per end of the alert, each named. A run stored before the per-end
  // split has only the pooled list, so its panel says it covers both ends.
  // The counts have a window. The panel stated none (R2-D21).
  const hostWindow =
    inv.hostContextWindowHours != null
      ? ` within ${inv.hostContextWindowHours} hours of the alert`
      : '';
  const hostEl = inv.hostContexts?.length ? (
    <>
      {inv.hostContexts.map((h) => (
        <HostContextPanel
          key={`${h.end}-${h.ip}`}
          host={h.ip}
          role={h.end === 'destination' ? 'destination' : 'source'}
          summary={h.end === 'destination' ? 'Destination of this alert' : 'Source of this alert'}
          gap={inv.hostContextGap ? 'soc-ai could not read all alerts on this host.' : undefined}
          sections={[
            { label: `Alerts with this host as source${hostWindow}`, signals: h.asSource, total: h.hostSignalsTotal?.asSource },
            { label: `Alerts with this host as destination${hostWindow}`, signals: h.asDestination, total: h.hostSignalsTotal?.asDestination },
          ]}
        />
      ))}
    </>
  ) : inv.hostContext?.length ? (
    <HostContextPanel
      host="Both ends"
      summary={`${plural(Math.max(inv.hostContext.length, inv.hostSignalsTotal ?? 0), 'rule')} on either end of this alert${hostWindow}`}
      sections={[{ label: `Alerts on either end of this alert${hostWindow}`, signals: inv.hostContext, total: inv.hostSignalsTotal }]}
      gap={inv.hostContextGap ? 'soc-ai could not read all alerts on these hosts.' : undefined}
    />
  ) : inv.hostContextGap ? (
    // The read failed and gave no list. The panel left the page with no word.
    <HostContextPanel
      host="Both ends"
      summary="soc-ai could not read the alerts"
      sections={[]}
      gap="soc-ai could not read the alerts on the hosts of this alert."
    />
  ) : null;
  // The server sends an empty event time while it holds no alert (panel L1).
  // The page then states no event time. The type is still the default
  // "suricata" of the store, so the head names no detector.
  const noEventTime = inv.meta?.eventAt === '';
  const metaEl_ = inv.meta ? (
    <InvMetaPanel meta={inv.meta} id={inv.id} toolCalls={tools} noEventTime={noEventTime} />
  ) : null;
  // The other detections on the flow of this alert, with their verdicts
  // (R2-D9). A hunt has no alert, so no flow.
  const sameFlow = !huntSubject && inv.alert;
  // One read of the flow serves the page and the drawer. In the drawer, a
  // true positive on the flow of a false positive comes before the decision:
  // the group acknowledge stood above the line that states it (review of the
  // design refresh, N2). The decision does not wait for the read. A failed
  // investigation shows no block, so it reads no flow: each open sent a
  // search of the grid that nothing drew (X9).
  const sameFlowRead = useSameFlowRead(sameFlow && !failed ? inv.id : null);
  const flowFirst = flowHoldsTruePositive(inv.verdict, sameFlowRead);
  const sameFlowEl = (className?: string) =>
    sameFlow ? (
      <SameFlowBlock read={sameFlowRead} verdict={inv.verdict} className={className} onShow={onShowSibling} />
    ) : null;
  // A run in flight has no verdict yet. The verdict card would read
  // an untriaged placeholder with no endpoints and 0.00 confidence (P16).
  const showVerdict = !(running && inv.verdict === 'untriaged');

  // ── What waits on the analyst ───────────────────────────────────────────
  const decisionBody = inv.actions.length > 0 ? actionsEl : settledActionEl;
  const primaryQuestions = showVerdict && unsettledVerdict ? openQuestionsEl : null;
  const secondaryQuestions = showVerdict && !unsettledVerdict ? openQuestionsEl : null;
  // An analyst verdict that is not settled shows no open-questions block
  // (triage-4). The close of the item from Needs you stays here.
  // The block states the wait and the effect of the button. A lone button in
  // the amber frame said neither (review 2026-12-06, triage-w13).
  const analystClose =
    analystNoQuestion && inv.canCloseNoVerdict ? (
      <div data-testid="analyst-close" className="flex flex-col gap-2">
        <p className="max-w-[80ch] text-body text-text-2">{analystWaitLine(inv.verdict)}</p>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
          <CloseNoVerdict key={inv.id} invId={inv.id} onDone={() => onVerdictApplied?.()} />
          <span className="min-w-0 max-w-[80ch] flex-[1_1_16rem] text-meta text-dim">{ANALYST_CLOSE_EFFECT}</span>
        </div>
      </div>
    ) : null;
  // A decision of the analyst waits on this investigation. The brief then
  // wears the one amber wash of the page around this block.
  const briefWaits =
    !supersededLock &&
    !noAnswer &&
    !running &&
    (pendingCount > 0 ||
      canMarkHandled ||
      waitsOnBlocked ||
      ruleWaits ||
      !!inv.canCloseNoVerdict ||
      (unsettledVerdict && !analystNoQuestion && !isFallback) ||
      (isFallback && !errorDismissed));
  const decisionEl =
    decisionBody || actionsInFold || handledEl || secondaryQuestions ? (
      <div data-testid="investigation-decision" className="flex flex-col gap-4">
        {decisionWarn()}
        {decisionBody}
        {handledEl}
        {lockedFoldEl}
        {secondaryQuestions}
      </div>
    ) : null;
  // The archive state: who archived the investigation, when and why, and
  // Restore. The archive changes no verdict, so the rest of the page stays.
  const archived = archiveStateOf(inv);
  const restore = () => {
    const blocked = actionsClosed(demo);
    if (blocked) {
      setRestoreError(blocked);
      return;
    }
    setRestoring(true);
    setRestoreError(null);
    restoreRecord('investigations', 'investigation', inv.id)
      .then(() => onVerdictApplied?.())
      .catch((e: unknown) =>
        setRestoreError(e instanceof Error && e.message ? e.message : 'The restore failed. Try again.'),
      )
      .finally(() => setRestoring(false));
  };
  const archivedEl = archived ? (
    <div role="status" data-testid="archived-banner" className="flex flex-wrap items-center gap-x-2 gap-y-1 text-body">
      <span className="text-text-2">{archivedSentence(archived, 'investigation')}</span>
      <span className="text-dim">{ARCHIVED_EFFECT}</span>
      <div className="basis-full pt-1">
        <Button size="md" variant="secondary" data-testid="archived-restore" loading={restoring} onClick={restore}>
          {RESTORE_LABEL}
        </Button>
      </div>
      {restoreError && (
        <PressError alert text={restoreError} className="basis-full text-danger" />
      )}
    </div>
  ) : null;
  const waitParts = [
    archivedEl,
    supersededEl,
    clearedEl,
    authorizedEl,
    layout === 'drawer' && flowFirst && !failed ? sameFlowEl() : null,
    failed ? null : pipelineErrorEl,
    primaryQuestions,
    analystClose,
    noAnswer || running ? null : decisionEl,
  ].filter(Boolean);
  // The line when no block of the section says it: no action card and no
  // other step.
  const nothingWaits = !supersededLock && !campaignDecision && !briefWaits && !decisionBody && !noAnswer && !running;
  // A write of the screen around the report sits after the block of what
  // waits, under its own label. Under "Nothing waits on you." it read as a
  // wait (review N4).
  const otherActionsEl = waitsExtra ? (
    <div data-testid="other-actions" className="flex flex-col gap-2">
      <h2 className="label-caps">Other actions</h2>
      {waitsExtra}
    </div>
  ) : null;
  const waitsBlock =
    waitParts.length > 0 || nothingWaits || campaignDecision ? (
      <div
        data-waits={briefWaits}
        // The focus goes here when a close or a write removes its control.
        tabIndex={-1}
        className={cn('flex flex-col gap-4', briefWaits && 'rounded-control bg-warn/[0.06] px-4 py-3')}
      >
        <h2 className="label-caps -mb-2.5">{supersededLock ? RECORD_HEADING : 'What waits on you'}</h2>
        {nothingWaits && (
          <p data-testid="nothing-waits" className="text-body text-text-2">
            {NOTHING_WAITS}
          </p>
        )}
        {campaignDecision && (
          <p
            data-testid="decision-on-campaign"
            className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-body text-text"
          >
            <span>{`The decision is on campaign ${campaignDecision.id}.`}</span>
            <NavArrow to={`/campaigns/${campaignDecision.id}`} size="body">
              {OPEN_CAMPAIGN}
            </NavArrow>
          </p>
        )}
        {waitParts.map((el, i) => (
          <div key={i}>{el}</div>
        ))}
      </div>
    ) : null;
  const waitsEl =
    waitsBlock && otherActionsEl ? (
      <div className="flex flex-col gap-5">
        {waitsBlock}
        {otherActionsEl}
      </div>
    ) : (
      waitsBlock ?? otherActionsEl
    );

  // ── The head of the brief ─────────────────────────────────────────────────
  // The running block states the time of an investigation in progress. The line
  // said it a second time, in another form (CI-50).
  const statusWords = running
    ? null
    : inv.status === 'complete'
      ? `complete in ${inv.elapsedLabel}`
      : inv.status === 'error'
        ? `failed after ${inv.elapsedLabel}`
        : `${inv.status} after ${inv.elapsedLabel}`;
  const eventAt = noEventTime ? null : inv.meta?.eventAt || inv.meta?.ranAt || null;
  const metaParts: ReactNode[] = [
    investigationTypeWords(noEventTime && inv.kind === 'suricata' ? 'alert' : inv.kind, !!inv.promotedFinding),
    eventAt && (
      <>
        {'event '}
        <span className="font-mono"><UtcTime iso={eventAt} seconds={false} /></span>
      </>
    ),
    statusWords,
    inv.meta?.ranBy && `started by ${actorWords(inv.meta.ranBy)}`,
  ].filter(Boolean);
  // A dot and the words after it are one block, so a wrap moves both. At
  // 390 px a line ended with the dot of the next part (CI-43). The dot stands
  // in a gutter of 8 px at the left of each part. The box cuts that gutter at
  // the start of a line, so no line starts with a dot (AL2-08).
  const metaEl = (
    <span className="block overflow-x-clip">
      <span className="-ml-2 block">
        {metaParts.map((part, i) => (
          <Fragment key={i}>
            {i > 0 && ' '}
            <span data-meta-part className="inline-block pl-2">
              {i > 0 && <span className="-ml-2 inline-block w-2">{'· '}</span>}
              {part}
            </span>
          </Fragment>
        ))}
      </span>
    </span>
  );
  // A run in progress states itself in the running block, under a sweep of
  // the top edge of the brief. A failed run states its end here.
  const statusChip = failed ? (
    <StateChip tone="neutral" testId="investigation-status">
      {inv.status === 'cancelled' ? 'Cancelled' : inv.status === 'interrupted' ? 'Interrupted' : 'Failed'}
    </StateChip>
  ) : null;
  const briefTone: BriefTone =
    !noAnswer && !running && inv.verdict === 'true_positive' ? 'threat' : briefWaits ? 'waits' : 'neutral';

  const briefEl = (
    <Brief
      tone={briefTone}
      title={inv.name || 'Investigation'}
      titleTestId={layout === 'page' ? 'investigation-page-title' : 'investigation-title'}
      meta={metaEl}
      metaTestId="investigation-meta"
      chips={statusChip}
      // The head of the brief does not let its toolbar shrink. The drawer is
      // narrow, and its toolbar holds the wide Ask soc-ai button, so there
      // the toolbar is the first line of the body, where it wraps.
      // Under 640 px the page draws it after the answer (CI-42).
      toolbar={layout === 'page' && !toolbarBelow ? toolbarEl : undefined}
      stack={layout === 'drawer'}
      // The column of a failed investigation can hold nothing: an override has
      // no confidence, and the run cited no record.
      aside={
        !noAnswer && !running && showVerdict && !(failed && overridden && !citedEvidenceEl) ? answerAside : undefined
      }
      below={waitsEl}
      belowTestId="investigation-waits"
      footer={flowEl}
      busy={running}
      testId="investigation-brief"
      ariaLabel="Investigation brief"
    >
      {layout === 'drawer' && toolbarEl}
      {!toolbarBelow && reRunErrorEl}
      {whyEl}
      {/* The analyst verdict that stands on the alert shows in every state.
          It sat inside the answer only, so a failed or running investigation
          said nothing of it (review 2026-12-06, triage-r3). The answer holds
          it under the headline. */}
      {failed ? (
        <>
          {analystVerdict && answerEl}
          {/* The block states no verdict, so its label promises none (AL2-13). */}
          <BriefSection label="Result" testId={analystVerdict ? 'investigation-failure' : 'investigation-answer'}>
            {!analystVerdict && standingAnalystEl && <div className="mb-3">{standingAnalystEl}</div>}
            {failedEl}
          </BriefSection>
        </>
      ) : (
        <>
          {running && runningEl}
          {showVerdict ? answerEl : standingAnalystEl}
        </>
      )}
      {toolbarBelow && toolbarEl}
      {toolbarBelow && reRunErrorEl}
    </Brief>
  );

  const overlays = (
    <>
      {citedDoc && <DocumentDrawer documentId={citedDoc.id} cited={citedDoc.cited} onClose={() => setCitedDoc(null)} />}
      {overrideModalEl}
      {authorizeDialogEl}
      {newRunConfirmEl}
    </>
  );

  // ── PAGE (permalink): the brief, then two columns ───────────────────────
  // The brief holds the bottom line, the evidence and the decision. Under it
  // the picture leads: the events in order, the other verdicts, the
  // machines, then the mechanics. The right rail holds the reference panels
  // (alert, host, metadata). The chat is the shell's Ask soc-ai panel.
  if (layout === 'page') {
    return (
      <div className="mx-auto max-w-workstation font-sans text-text">
        {briefEl}
        {afterBrief}
        {failed ? (
          // Whatever partial steps ran before the failure are still useful. The
          // analyst decides by hand, so the facts of the alert show too (CI-36).
          <div
            className={cn(
              'mt-6 grid grid-cols-1 items-start gap-6',
              inv.timeline.length > 0 && failedAlert && 'lg:grid-cols-[minmax(0,1fr)_360px]',
            )}
          >
            {inv.timeline.length > 0 && <div className="min-w-0">{timelineEl}</div>}
            {failedAlert && alertEl}
          </div>
        ) : (
          <div className="mt-6 grid grid-cols-1 items-start gap-6 lg:grid-cols-[minmax(0,1fr)_360px]">
            <div data-testid="investigation-column" className="flex min-w-0 flex-col gap-6">
              {eventTimelineEl}
              <RelatedVerdicts related={inv.related} />
              {inv.nodes.length > 0 && entityEl}
              {draftDetectionEl}
              {timelineEl}
              {reasoningEl}
            </div>
            {/* The tour step names the alert panels, so a hunt run, whose
                column holds the hunt subject, has no anchor here. */}
            {/* One gap between the panels of the page, 24 px, in both
                columns. The rail had 16 px (review 2026-12-06, shell-x10). */}
            <div
              data-tour={huntSubject ? undefined : 'investigation-context'}
              data-testid="investigation-rail"
              className="flex flex-col gap-6"
            >
              {alertEl}
              {sameFlowEl()}
              {hostEl}
              {metaEl_}
            </div>
          </div>
        )}
        {overlays}
      </div>
    );
  }

  // ── DRAWER: one column ───────────────────────────────────────────────────
  return (
    <div className="px-4 pb-8 pt-4 font-sans text-text">
      {briefEl}
      {failed ? (
        <div className="mt-6 flex flex-col gap-5">
          {failedAlert && drawerAlertEl}
          {inv.timeline.length > 0 && timelineEl}
        </div>
      ) : (
        <div className="mt-6 flex flex-col gap-5">
          {eventTimelineEl}
          <RelatedVerdicts related={inv.related} />
          {drawerAlertEl}
          {!flowFirst && sameFlowEl()}
          {inv.nodes.length > 0 && entityEl}
          {draftDetectionEl}
          {timelineEl}
          {reasoningEl}
        </div>
      )}
      {overlays}
    </div>
  );
}

/** Starter questions that fit the verdict. The Ask soc-ai panel owns them. */
export const starterQuestions = investigationStarters;

// ── analyst-context rail panels (page layout) ──────────────────────────────

/**
 * What a hunt investigation investigated.
 *
 * The alert panel below answers the same question for an alert run: which rule
 * fired, on which event. A hunt has neither. It has an objective, the findings
 * the investigation read, the documents those findings cite, and the lead the
 * hunt started from. The panel states all four, and every one of them is a
 * link or a count the analyst can check.
 */
function HuntSubjectPanel({
  subject,
  promotedOrdinal,
  judgesFinding = false,
}: {
  subject: InvestigationSubject;
  /** The finding the analyst promoted. Its objective is the raw prompt of the
   *  hunt, so it folds behind "Show objective". */
  promotedOrdinal?: number;
  /** The run judged that one finding (change E). The panel then shows the
   *  hunt as context. A legacy row judged the whole hunt. */
  judgesFinding?: boolean;
}) {
  // The objective folds behind its first paragraph, as on the hunt page. The
  // panel printed the raw prompt of a lead hunt, with its lead list and its
  // tool rules, as a paragraph of 17 lines (review 2026-12-05, shell-f13).
  const [objectiveOpen, setObjectiveOpen] = useState(false);
  // A legacy row whose hunt was deleted has no objective (outside review 3,
  // R-13). The page then reads an empty objective, not an error card.
  const objective = subject.objective ?? '';
  const objectiveLead = objectiveParagraph(objective);
  const objectiveMore = objective.trim() !== objectiveLead.trim() || promotedOrdinal != null;
  // The server sends the stored subject as it is. A row with no list must
  // not crash the page (outside review 2, A1).
  const findings = (subject.finding_ordinals ?? []).map((ordinal, i) => {
    // The title is what an analyst reads. A backend that sends the ordinals
    // alone still says which findings were read, and a made-up title would be
    // worse than the number.
    //
    // The ordinal is an identifier and it counts from zero. A person counts
    // from one, so the first finding of the hunt reads "Finding 1" and the
    // stored ordinal stays as it is.
    const title = subject.finding_titles?.[i];
    const number = ordinal + 1;
    return { ordinal, label: title ? `Finding ${number} · ${title}` : `Finding ${number}` };
  });
  return (
    <CollapsiblePanel
      title={
        judgesFinding ? (
          <span title={SUBJECT_HUNT_CONTEXT}>Context: hunt</span>
        ) : (
          <span title={CHIP_SUBJECT_HUNT}>Subject: hunt</span>
        )
      }
      summary={objectiveLead}
    >
      <div data-testid="investigation-subject" className="flex flex-col">
        <div className="border-b border-border-faint px-4 py-2">
          <div className="flex items-center gap-2 text-meta text-faint">
            Objective
            {objectiveMore && (
              <button
                data-testid="show-objective"
                onClick={() => setObjectiveOpen((o) => !o)}
                aria-expanded={objectiveOpen}
                className="text-accent hover:underline"
              >
                {objectiveOpen ? 'Hide objective' : 'Show objective'}
              </button>
            )}
          </div>
          {objectiveOpen ? (
            <div
              data-testid="subject-objective"
              className="mt-1 break-words text-body leading-[1.5] text-text-2"
              title={judgesFinding ? SUBJECT_OBJECTIVE_CONTEXT : SUBJECT_OBJECTIVE}
            >
              {objective}
            </div>
          ) : (
            // A promoted finding states its own text above, so its hunt
            // prompt folds whole.
            objectiveLead &&
            promotedOrdinal == null && (
              <div
                data-testid="subject-objective-lead"
                className="mt-1 max-w-[80ch] break-words text-body leading-[1.5] text-text-2"
                title={judgesFinding ? SUBJECT_OBJECTIVE_CONTEXT : SUBJECT_OBJECTIVE}
              >
                {objectiveLead}
              </div>
            )
          )}
        </div>
        {findings.length > 0 && (
        <div className="border-b border-border-faint px-4 py-2">
          <div className="text-meta text-faint">
            Findings
          </div>
          <ul
            data-testid="subject-findings"
            title={SUBJECT_FINDINGS}
            className="mt-1 flex flex-col gap-1 text-body leading-[1.5] text-text-2"
          >
            {findings.map((f) => (
              <li key={f.ordinal}>
                {f.label}
                {f.ordinal === promotedOrdinal && (
                  <span
                    data-testid="subject-promoted"
                    className="ml-1.5 rounded-chip border border-border-input px-1.5 py-px text-micro font-semibold text-accent"
                  >
                    {judgesFinding ? 'subject' : 'promoted'}
                  </span>
                )}
              </li>
            ))}
          </ul>
        </div>
        )}
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2 text-meta">
          <Link
            to={`/hunts/${subject.hunt_id}`}
            title={`${SUBJECT_HUNT_LINK} The id of the hunt is ${subject.hunt_id}.`}
            className={cn('min-w-0 break-words', INLINE_LINK)}
          >
            {/* The headline of the objective, as SourceHuntLink prints it. A
                deleted hunt with no objective reads as its id (HHC-14). */}
            {objectiveLead || subject.hunt_id}
          </Link>
          {subject.lead_id != null && (
            <Link
              to={`/leads/${subject.lead_id}`}
              title={SUBJECT_LEAD}
              className={INLINE_LINK}
            >
              Lead {subject.lead_id}
            </Link>
          )}
          {subject.document_ids && (
            <span data-testid="subject-documents" className="text-dim" title={SUBJECT_DOCUMENTS}>
              {plural(subject.document_ids.length, 'event')}
            </span>
          )}
        </div>
      </div>
    </CollapsiblePanel>
  );
}

/** "192.0.2.1:443" splits into the address and the port. The address is the
 *  entity. Any other shape stays whole. */
export function splitEndpoint(value: string): { addr: string; port: string | null } {
  const m = value.match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$/);
  return m ? { addr: m[1], port: m[2] } : { addr: value, port: null };
}

/** True for a value that the server wrote as empty: no text, or a dash. */
function isEmptyValue(v: string | null | undefined): boolean {
  return !v || /^[-\u2013\u2014\s]*$/.test(v);
}

/** An empty value of Alert details, in the form of the empty user row: one
 *  dim sentence in sans. The panel printed the dash of the server, a
 *  character that the console does not print (range walk 2026-12-12). */
function EmptyValue({ words, testId }: { words: string; testId?: string }) {
  return (
    <span data-testid={testId} className="font-sans text-faint">
      {words}
    </span>
  );
}

/** One end of the alert in Alert details: the address as a link, the port as text. */
function EndpointValue({ value, entities, empty }: { value: string; entities?: EntityRef[]; empty: string }) {
  const { addr, port } = splitEndpoint(value);
  // The server writes a dash for an empty source or destination. It is no
  // address, so it is no link: it read as an underlined accent dash
  // (review 2026-12-06, triage-w12).
  if (isEmptyValue(addr)) return <EmptyValue words={empty} testId="endpoint-empty" />;
  return (
    <>
      <EndLink inv={{ entities }} value={addr} />
      {port && <span className="text-faint">:{port}</span>}
    </>
  );
}

/** The rows of the alert details that hold data: an id, an address, a time.
 *  The other rows hold words, such as the rule name and the rule class, in
 *  sans. Mono is for data only (B4). */
const DATA_ROWS = new Set(['sid', 'source', 'dest', 'user', 'host', 'alert time']);

function AlertDetailsPanel({
  invId,
  alert,
  sev,
  kind,
  entities,
  brief = false,
  windowHours = null,
}: {
  /** The investigation that holds the fold of the panel. */
  invId: string;
  alert: AlertMeta;
  sev?: Severity;
  kind: DetectionKind;
  entities?: EntityRef[];
  /** The drawer form: four lines, rule, source, destination and user, with
   *  the other fields behind a toggle (dogfood 2026-10-06, first hour W4). */
  brief?: boolean;
  /** The hours each side of the alert the fire count covers. */
  windowHours?: number | null;
}) {
  const [copied, setCopied] = useState(false);
  const [allFields, setAllFields] = useState(!brief);
  // Closed at the load: the brief states the rule and both ends (P-14).
  const [open, setOpen] = useVisitFold(`${invId}:alert`, false);

  const copyId = () => {
    if (!alert.id) return;
    navigator.clipboard.writeText(alert.id).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    }).catch(() => {});
  };

  const rows: [string, ReactNode][] = [
    ['rule', <span className="text-text-2">{alert.rule}</span>],
    ['sid', alert.sid],
    ['classtype', alert.classtype],
    ['category', alert.category],
    [
      'source',
      <span className={FLOW_SRC_TONE}>
        <EndpointValue value={alert.src} entities={entities} empty="The alert names no source." />
      </span>,
    ],
    [
      'dest',
      <span className={FLOW_DST_TONE}>
        <EndpointValue value={alert.dst} entities={entities} empty="The alert names no destination." />
      </span>,
    ],
    ['user', alert.user ? <EntityLink value={alert.user} type="user" /> : null],
    ['host', alert.host ? <EndLink inv={{ entities }} value={alert.host} /> : null],
    ['proto', isEmptyValue(alert.proto) ? <EmptyValue words="The alert names no protocol." /> : alert.proto],
    ['action', alert.action],
    // With the zone: a bare local time read as UTC (R2-D17).
    ['alert time', alert.time ? <UtcTime iso={alert.time} /> : <EmptyValue words="The alert names no time." />],
    // The count is the alerts of this rule on either machine in the
    // host-context window. It read "events 6" on a 13-event group (R2-D21),
    // and then "rule fires 3" beside an alert group of 4 (P-16).
    [
      'alerts of this rule',
      `${alert.count} on either machine${windowHours != null ? ` within ${windowHours} hours of this alert` : ''}`,
    ],
  ];
  return (
    <CollapsiblePanel
      title="Alert details"
      open={open}
      onToggle={() => setOpen(!open)}
      right={
        <div className="flex items-center gap-1.5">
          {sev && <SeverityTag sev={sev} />}
          <KindBadge kind={kind} />
        </div>
      }
      summary={alert.rule}
    >
      <div className="flex flex-col">
        {alert.id && allFields && (
          <div className="flex gap-3 border-b border-border-faint px-4 py-2 text-meta">
            <div className="w-[72px] flex-none text-faint">alert id</div>
            <div className="flex min-w-0 flex-1 items-center gap-1.5">
              <span className="min-w-0 flex-1 break-all font-mono text-meta text-text-2 select-all">
                {alert.id}
              </span>
              <button
                onClick={copyId}
                title="Copy alert id"
                aria-label="Copy alert id"
                className="flex-none rounded-chip p-1 text-ghost hover:bg-surface-3 hover:text-dim"
              >
                {copied ? <Check size={12} className="text-success" /> : <Copy size={12} />}
              </button>
            </div>
          </div>
        )}
        {rows
          .filter(([k]) => allFields || BRIEF_ROWS.has(k))
          .map(([k, val]) =>
            val == null ? (
              brief && !allFields && k === 'user' ? (
                <div key={k} className="flex gap-3 border-b border-border-faint px-4 py-2 text-meta">
                  <div className="w-[72px] flex-none text-faint">{k}</div>
                  <div className="min-w-0 flex-1 text-faint">The alert names no user.</div>
                </div>
              ) : null
            ) : (
              <div key={k} className="flex gap-3 border-b border-border-faint px-4 py-2 text-meta last:border-0">
                <div className="w-[72px] flex-none text-faint">{k}</div>
                <div className={cn('min-w-0 flex-1 break-words text-text-2', DATA_ROWS.has(k) && 'font-mono')}>{val}</div>
              </div>
            )
          )}
        {brief && (
          <button
            onClick={() => setAllFields((o) => !o)}
            className="px-4 py-2 text-left text-meta font-semibold text-accent hover:underline"
          >
            {allFields ? 'Show four fields' : 'Show all fields'}
          </button>
        )}
      </div>
    </CollapsiblePanel>
  );
}

function HostContextPanel({
  host,
  role,
  summary,
  sections,
  gap,
}: {
  host: string;
  /** Which end of the alert this host is. Absent on a pooled list. */
  role?: string;
  summary: string;
  /** `total`: all alert types of the list, before the server cut it. */
  sections: { label?: string; signals: HostSignal[]; total?: number | null }[];
  /** Why the lists can miss an alert. No panel then claims an absence. */
  gap?: string;
}) {
  const shown = sections.filter((sec) => sec.signals.length > 0);
  return (
    <CollapsiblePanel
      title="Host context"
      // A page can hold two of these panels, and the host stands outside the
      // button, so the name of the button holds it (panel 1.6.2, L15).
      toggleLabel={`Host context: ${role ? `${role} ` : ''}${host}`}
      right={
        <div className="flex items-center gap-1.5 text-micro">
          {role ? <span className="text-faint">{role}</span> : null}
          {host === 'Both ends' ? (
            <span className="font-mono text-text-2">{host}</span>
          ) : (
            <span className="font-mono text-text-2"><EntityLink value={host} stopPropagation className="font-[inherit] text-[inherit]" /></span>
          )}
        </div>
      }
      summary={summary}
    >
      <div className="flex flex-col gap-2.5 p-4">
        {gap ? (
          <div className="text-meta text-warn">{gap}</div>
        ) : shown.length === 0 ? (
          <div className="text-meta text-faint">No other alerts on this host in the window.</div>
        ) : null}
        {shown.map((sec, si) => (
          <div key={si} className="flex flex-col gap-2.5">
            {sec.label ? <div className="text-micro font-semibold text-faint">{sec.label}</div> : null}
            {sec.signals.map((s, i) => (
              <div key={i}>
                {/* One neutral color (K4). The bar shows the volume of the
                    rule on the host, and the most frequent rule was red,
                    so a benign rule was the reddest line of the page. */}
                <div className="flex items-center gap-2 text-meta">
                  <span className="font-mono text-faint">{s.time}</span>
                  <span className="min-w-0 flex-1 break-words text-text-2" title={s.label}>{s.label}</span>
                  <span className="flex-none font-mono text-micro text-dim">{s.sev}</span>
                </div>
                <div className="mt-1 h-1 overflow-hidden rounded-full bg-surface-3">
                  <div data-testid="host-context-bar" className="h-full origin-left animate-barGrow rounded-full bg-sev-low" style={{ width: `${s.w}%` }} />
                </div>
              </div>
            ))}
            {sec.total != null && sec.total > sec.signals.length && (
              <div data-testid="host-context-cut" className="text-meta text-dim">
                {`The list shows ${sec.signals.length} of ${sec.total} rules.`}
              </div>
            )}
          </div>
        ))}
      </div>
    </CollapsiblePanel>
  );
}

/** The chip of a hunt finding whose investigation called no tool of its own.
 *  Its verdict rests on the evidence that the hunt gathered. The chip read
 *  "heuristic · no tools" with a hover about Fast verdict, which does not
 *  apply to a hunt finding (final review F18). */
const HUNT_EVIDENCE_TITLE =
  'The model wrote this verdict from the evidence that the hunt gathered. It called no tool of its own.';
function HuntEvidenceBadge({ huntId }: { huntId: string | null }) {
  const className = 'flex items-center gap-1.5 rounded-chip bg-surface-3 px-1.5 text-meta font-medium text-dim';
  const words = (
    <>
      <Crosshair size={11} />
      verdict from the evidence of the hunt
    </>
  );
  return huntId ? (
    <Link
      to={`/hunts/${huntId}`}
      data-testid="hunt-evidence-chip"
      title={`${HUNT_EVIDENCE_TITLE} Open the hunt.`}
      className={`${className} hover:text-accent`}
    >
      {words}
    </Link>
  ) : (
    <span data-testid="hunt-evidence-chip" title={HUNT_EVIDENCE_TITLE} className={`${className} cursor-help`}>
      {words}
    </span>
  );
}

// ── Oracle adjudication components ───────────────────────────────────────────

/** Compact pill shown in the verdict header row when Oracle was consulted. */
/** Muted chip flagging a verdict reached from prefetched context, no tool calls. */
function HeuristicBadge() {
  return (
    <span
      title="The model wrote this verdict from the context that soc-ai gathered. It called no tool. Turn off 'Fast verdict' in Settings to investigate every alert with the tools."
      className="flex cursor-help items-center gap-1.5 rounded-chip bg-surface-3 px-1.5 text-meta font-medium text-dim"
    >
      <Wrench size={11} />
      No tool call
    </span>
  );
}

/** A stored verdict key as the console words it, in lower case. */
function verdictWord(v: string | null | undefined): string {
  return v ? verdictLabel(v).toLowerCase() : 'no verdict';
}

/** A finding by the number the hunt page prints. A person counts from one,
 *  and the stored ordinal counts from zero. */
export function findingName(ordinal: number, judgesFinding: boolean): string {
  return `${judgesFinding ? 'Finding' : 'Promoted finding'} ${ordinal + 1}`;
}

function OracleBadge({ oracle }: { oracle: OracleAdjudication }) {
  // A withheld disagreement changed nothing: the local verdict stands.
  const overrode = oracle.changed && !oracle.withheld;
  const hasVerdict = !!oracle.oracleVerdict;
  // Verdict words, never the stored keys, and a badge that says what the
  // Oracle answered (K3). "Oracle consulted" sat beside "Oracle did not
  // return a verdict".
  const said = verdictWord(oracle.oracleVerdict);
  const label = oracle.withheld
    ? `Oracle opinion: ${said}. The soc-ai verdict stands`
    : overrode
      ? `Oracle changed the verdict: ${verdictWord(oracle.localVerdict)} → ${said}`
      : hasVerdict
        ? `Oracle upheld ${said}`
        : 'Oracle gave no answer';
  // A neutral chip: the Oracle is a second reader, not a state (B6). Violet
  // was a colour outside the roles.
  return (
    <span
      data-overrode={overrode || undefined}
      className={`flex items-center gap-1.5 rounded-chip bg-surface-3 px-1.5 text-meta font-medium ${
        overrode ? 'text-text' : 'text-text-2'
      }`}
    >
      <Scale size={11} />
      {label}
    </span>
  );
}

/** Broken-out Oracle adjudication card rendered below the verdict hero block. */
function OracleCard({ oracle }: { oracle: OracleAdjudication }) {
  // A withheld disagreement changed nothing: the local verdict stands.
  const overrode = oracle.changed && !oracle.withheld;
  return (
    // A section behind a divider, with no box and no colour: one border depth
    // and colour for a condition only (B6, system-13).
    <div className="border-t border-border-2 pt-3">
      {/* header */}
      <div className="mb-2.5 flex items-center gap-2">
        <span className="text-dim"><Scale size={14} /></span>
        <span className="label-caps">
          Oracle adjudication
        </span>
        {oracle.model && (
          <span className="ml-auto font-mono text-micro text-faint">{oracle.model}</span>
        )}
      </div>

      {/* escalation reason */}
      {oracle.reason && (
        <div className="mb-2 text-meta text-dim">
          <span className="text-faint">Escalated because: </span>
          {ORACLE_REASON[oracle.reason] ?? oracle.reason}
        </div>
      )}

      {/* local → oracle verdict flow */}
      {(oracle.localVerdict || oracle.oracleVerdict) && (
        <div className="mb-2 flex flex-wrap items-center gap-2 text-body">
          {oracle.localVerdict && (
            <span className="flex items-center gap-1.5">
              <span className="text-faint">soc-ai verdict:</span>
              <span className="rounded-chip bg-surface-3 px-2 py-0.5 text-meta text-text-2">
                {verdictLabel(oracle.localVerdict)}
              </span>
              {oracle.localConfidence != null && (
                <span className="font-mono text-micro text-faint">
                  ({oracle.localConfidence.toFixed(2)})
                </span>
              )}
            </span>
          )}
          {oracle.localVerdict && oracle.oracleVerdict && (
            <span className="text-faint">→</span>
          )}
          {oracle.oracleVerdict && (
            <span className="flex items-center gap-1.5">
              <span className="text-faint">Oracle verdict:</span>
              <span
                className={`rounded-chip bg-surface-3 px-1.5 text-meta font-medium ${overrode ? 'text-text' : 'text-text-2'}`}
              >
                {verdictLabel(oracle.oracleVerdict)}
              </span>
              {oracle.oracleConfidence != null && (
                <span className="font-mono text-micro text-faint">
                  ({oracle.oracleConfidence.toFixed(2)})
                </span>
              )}
              <span className="text-meta text-dim">
                {oracle.withheld ? 'opinion only' : overrode ? 'overrode' : 'upheld'}
              </span>
            </span>
          )}
          {!oracle.oracleVerdict && (
            <span data-testid="oracle-no-answer" className="text-meta text-dim">
              The Oracle gave no answer. {oracle.noAnswer ?? 'soc-ai recorded no reason.'} The soc-ai
              verdict stands.
            </span>
          )}
        </div>
      )}

      {/* a disagreement with no evidence that resolves: an opinion, never an override */}
      {oracle.withheld && (
        <div data-testid="oracle-opinion-note" className="mb-1 text-meta text-dim">
          The Oracle cited no evidence that resolves. Its answer is an opinion. The soc-ai
          verdict stands, and soc-ai does not acknowledge the alert on it.
        </div>
      )}

      {/* redaction notice */}
      {oracle.redacted && (
        <div className="mt-1 text-meta text-faint">
          🔒 {oracle.redactionNote || 'soc-ai redacted the credentials before cloud egress.'}
        </div>
      )}
    </div>
  );
}

function InvMetaPanel({
  meta,
  id,
  toolCalls,
  noEventTime,
}: {
  meta: InvMeta;
  id: string;
  toolCalls: number;
  noEventTime: boolean;
}) {
  // Closed at the load: the head keeps the model and the fallback route (P-14).
  const [open, setOpen] = useVisitFold(`${id}:record`, false);
  // The model that served the run, and the model that the run asked for. A
  // gateway can serve a run from a fallback route, and the page named the
  // configured model only (review 2026-11-12). Only the gateway says what a
  // fallback is, so a run with no attribution reads "not recorded".
  const served = meta.servedModel ?? null;
  const asked = meta.requestedModel ?? null;
  const fallback = !!served && !!meta.servedFallback;
  const rows: [string, ReactNode][] = [
    ['id', id],
    [
      'model',
      // A call that hits the output token limit runs one more time with low
      // reasoning. The verdict of such a run had no mark (review 2026-11-13).
      <span key="model" data-testid="model-line">
        {meta.model}
        {meta.lowReasoning && (
          <span data-testid="low-reasoning-mark" className="font-sans" style={{ color: 'rgb(var(--warn))' }}>
            . A model call ran again with low reasoning
          </span>
        )}
      </span>,
    ],
    [
      'served by',
      <span key="served" data-testid="served-model-line">
        {served ?? 'not recorded'}
        {fallback && (
          <span data-testid="served-fallback-mark" className="font-sans" style={{ color: 'rgb(var(--warn))' }}>
            . A fallback route served this investigation
          </span>
        )}
        {served && asked && <span className="font-sans">{`. The investigation asked for ${asked}.`}</span>}
        {served && !asked && fallback && <span className="font-sans">.</span>}
      </span>,
    ],
    ['oracle', meta.oracle ?? '—'],
    ['tool calls', `${toolCalls}`],
    ['pivots', `${meta.pivots}`],
    ['started by', meta.ranBy && actorWords(meta.ranBy)],
    // The time of the event first, then the time of the investigation.
    ['event time', <UtcTime key="event-time" iso={meta.eventAt || meta.ranAt} />],
    ['started at', <UtcTime key="started-at" iso={meta.ranAt} />],
  ];
  if (noEventTime) rows.splice(rows.findIndex(([name]) => name === 'event time'), 1);
  return (
    <CollapsiblePanel
      title="Investigation"
      open={open}
      onToggle={() => setOpen(!open)}
      summary={`${meta.model}${meta.lowReasoning ? ' · low reasoning' : ''}${fallback ? ' · fallback route' : ''} · ${plural(toolCalls, 'tool call')}`}
    >
      <div className="flex flex-col">
        {rows.map(([k, val]) => (
          <div key={k} className="flex gap-3 border-b border-border-faint px-4 py-2 text-meta last:border-0">
            {k === 'oracle' ? (
              <div
                data-testid="oracle-term"
                title={ORACLE_TIP}
                className="w-[72px] flex-none cursor-help text-faint underline decoration-dotted"
              >
                {k}
              </div>
            ) : (
              <div className="w-[72px] flex-none text-faint">{k}</div>
            )}
            <div
              data-testid={k === 'oracle' ? 'oracle-line' : undefined}
              className={`min-w-0 flex-1 break-words text-text-2 ${k === 'oracle' ? '' : 'font-mono'}`}
            >
              {val}
            </div>
          </div>
        ))}
      </div>
    </CollapsiblePanel>
  );
}

// ── reusable collapsibles ──────────────────────────────────────────────────

// Panel with a toggleable body: a Panel under the framed SectionHead with a
// fold. When collapsed, an optional one-line `summary` keeps it informative.
// `right` (badges/labels) shows in both states. The head carries no icon:
// one section recipe on the page (review 2026-12-06, round 4, fC).
function CollapsiblePanel({
  title,
  toggleLabel,
  right,
  summary,
  defaultOpen = true,
  open: openProp,
  onToggle,
  children,
}: {
  title: ReactNode;
  /** The name of the fold button, when the title alone repeats on the page. */
  toggleLabel?: string;
  right?: ReactNode;
  summary?: ReactNode;
  defaultOpen?: boolean;
  /** The state and the press of a fold that its holder keeps. */
  open?: boolean;
  onToggle?: () => void;
  children: ReactNode;
}) {
  const [openState, setOpenState] = useState(defaultOpen);
  const open = openProp ?? openState;
  return (
    <Panel>
      <SectionHead
        framed
        title={title}
        toggleLabel={toggleLabel}
        open={open}
        onToggle={onToggle ?? (() => setOpenState((o) => !o))}
        actions={right}
        summary={summary}
      />
      {open && children}
    </Panel>
  );
}

// A section under the brief, with a collapse toggle: the SectionHead with a
// fold over its block. Supports controlled (open/onToggle) or uncontrolled
// (defaultOpen) use.
function CollapsibleSection({
  title,
  meta,
  defaultOpen = true,
  open: openProp,
  onToggle,
  tour,
  children,
}: {
  title: string;
  /** The window or the scope of the section, a short phrase in sans (B4). */
  meta?: ReactNode;
  defaultOpen?: boolean;
  open?: boolean;
  onToggle?: () => void;
  /** The `data-tour` anchor of the section, for the page tour. */
  tour?: string;
  children: ReactNode;
}) {
  const [openState, setOpenState] = useState(defaultOpen);
  const open = openProp ?? openState;
  const toggle = onToggle ?? (() => setOpenState((o) => !o));
  return (
    <div data-tour={tour}>
      <SectionHead title={title} note={meta} open={open} onToggle={toggle} />
      {open && children}
    </div>
  );
}

function Summary({
  segments,
  onCite,
  ids = [],
  notFound,
  entities,
}: {
  segments: SummarySegment[];
  onCite: (n: number) => void;
  ids?: string[];
  notFound?: ReadonlySet<string>;
  entities?: EntityRef[];
}) {
  return (
    <>
      {segments.map((seg, i) => {
        if (seg.t === 'text')
          return (
            <span key={i}>
              <CitedText text={linkedText(seg.v)} ids={ids} notFound={notFound} entities={entities} />
            </span>
          );
        if (seg.t === 'mono')
          return (
            // A datum of the summary is mono in a neutral colour. Amber marks
            // a wait and green a healthy state (review 2026-12-05, triage-f8).
            <span key={i} className="font-mono text-text">
              {seg.v}
            </span>
          );
        return (
          <sup
            key={i}
            role="button"
            tabIndex={0}
            title={`Jump to timeline step ${seg.n}`}
            onClick={() => onCite(seg.n)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                onCite(seg.n);
              }
            }}
            className="cursor-pointer rounded-chip px-px font-mono text-micro text-accent underline decoration-dotted underline-offset-2 outline-none hover:text-text hover:decoration-solid focus-visible:ring-1 focus-visible:ring-accent"
          >
            {' '}
            [{seg.n}]
          </sup>
        );
      })}
    </>
  );
}

/** A tool call that failed, or that soc-ai refused: "Event search: failed:
 *  unknown or forbidden field ...". Returns the tool noun, or null for any
 *  other step. The server marks the step, because the title of a follow-up
 *  check does not say it. A server from before the marks gives the title. */
export function failedToolStep(
  step: Pick<TimelineStep, 'group' | 'title' | 'failed' | 'refused'>,
): { tool: string; refused: boolean } | null {
  if (step.group !== 'Tool calls') return null;
  const m = step.title.match(/^(.+?): (?:failed(?::|$)|(refused)$)/);
  if (m) return { tool: m[1], refused: !!m[2] };
  if (!step.failed && !step.refused) return null;
  return { tool: step.title.split(':')[0], refused: !!step.refused };
}

/** The overflow menu of the brief: the writes that do not wait on the
 *  analyst, and the id of the investigation. Escape and a press outside
 *  close it. A change of the investigation closes it too. */
// The list hangs from the toolbar, on its left or its right edge. It hung from
// the button, and on a phone it opened outside the window.
function MoreMenu({ items, resetKey, left }: { items: MoreItem[]; resetKey: string; left: boolean }) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => setOpen(false), [resetKey]);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (box.current && !box.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey, true);
    return () => {
      document.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey, true);
    };
  }, [open]);
  return (
    <div ref={box}>
      <Button
        variant="secondary"
        data-testid="investigation-more"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        aria-haspopup="menu"
        aria-label="More actions"
        title="More actions"
        icon={<MoreHorizontal size={14} />}
      />
      {open && (
        <div
          role="menu"
          aria-label="More actions"
          className={cn(
            'absolute top-full z-20 mt-1 w-[260px] animate-fadeUp rounded-panel border border-border-2 bg-surface-1 p-1 shadow-palette',
            left ? 'left-0' : 'right-0',
          )}
        >
          {items.map((item) => (
            <button
              key={item.key}
              type="button"
              role="menuitem"
              data-testid={item.testId}
              disabled={item.disabled}
              title={item.title}
              onClick={() => {
                setOpen(false);
                item.onSelect();
              }}
              className={cn(
                'flex w-full items-start gap-2 rounded-control px-2.5 py-1.5 text-left text-body font-medium text-text-2',
                'transition-colors duration-120 ease-out hover:bg-surface-3 hover:text-text disabled:cursor-not-allowed disabled:opacity-50',
                item.danger && 'hover:text-danger',
              )}
            >
              {item.icon && <span aria-hidden className="mt-0.5 flex flex-none text-faint">{item.icon}</span>}
              <span className="min-w-0">
                <span className="block">{item.label}</span>
                {item.hint && <span className="block break-all font-mono text-meta font-normal text-faint">{item.hint}</span>}
              </span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

function TimelineRow({
  step,
  last,
  open,
  flash,
  onToggle,
  citedIds,
  onOpenDocument,
}: {
  step: TimelineStep;
  last: boolean;
  open: boolean;
  flash?: boolean;
  onToggle: () => void;
  citedIds?: ReadonlySet<string>;
  onOpenDocument?: (id: string) => void;
}) {
  // A calm step (triage-9): a neutral icon and the category in sentence
  // case. Colour states a condition only, and the category is no condition.
  const group = stepGroup(step);
  const Icon = STEP_ICON[group] ?? GitBranch;
  const failedCheck = failedToolStep(step);
  // The rows that the tool returned sit under the open step, outside its
  // button: a table holds controls of its own (review 1, F1).
  const evidence = open && ((step.rows?.length ?? 0) > 0 || !!step.huntUrl);
  return (
    <>
      <button
        id={`tl-${step.id}`}
        onClick={onToggle}
        aria-expanded={open}
        data-last={last || undefined}
        className={cn(
          'flex w-full scroll-mt-24 cursor-pointer gap-3 border-b border-border-faint px-4 py-2 text-left transition-colors duration-120 ease-out last:border-b-0 hover:bg-surface-hover focus-visible:-outline-offset-2',
          flash && 'bg-accent/[0.12] shadow-[inset_2px_0_0_rgb(var(--accent))]',
          evidence && 'border-b-0',
        )}
      >
        {/* One fold mark: a right chevron before the words that turns down
            when the step is open (review 2026-12-06, shell-product-z1). */}
        <span data-testid="timeline-fold-mark" className="mt-0.5 flex flex-none text-ghost">
          <ChevronRight size={14} aria-hidden className={cn('transition-transform', open && 'rotate-90')} />
        </span>
        <span className={cn('mt-0.5 flex flex-none', failedCheck ? 'text-warn' : 'text-faint')}>
          {failedCheck ? <AlertTriangle size={14} aria-hidden /> : <Icon size={14} />}
        </span>
        {/* One line for each step: the category in a fixed column, then the
            title, then the time (triage-9). Two lines made a step 55 px tall. */}
        <span data-testid="timeline-group" className="mt-px w-32 flex-none text-meta text-dim">
          {TIMELINE_GROUP_LABEL[group] ?? group}
        </span>
        <div className="min-w-0 flex-1">
          {failedCheck ? (
            // A failed query folds (dogfood 2026-10-06, W4). The raw tool
            // error read as a fault of the run. soc-ai went on without it.
            <>
              <div data-testid="failed-check" className="text-body font-medium text-warn">
                {failedCheck.refused ? 'soc-ai refused a follow-up check' : 'A follow-up check could not run'}
              </div>
              <div className="mt-0.5 text-meta text-dim">
                {failedCheck.tool}. soc-ai went on with the other checks.{' '}
                <span className="text-faint underline decoration-dotted">
                  {open ? 'Hide' : 'Show'} the {failedCheck.refused ? 'reason' : 'error'}
                </span>
              </div>
            </>
          ) : (
            <div className="text-body font-medium" style={{ textWrap: 'pretty' }} title={stepTitle(step) !== step.title ? step.title : undefined}>
              {stepTitle(step)}
            </div>
          )}

          {/* Mono is for data only. The error of a check and a JSON detail
              are data. The prose of the model reads in sans (review
              2026-12-06, triage-x15). */}
          {open &&
            (failedCheck || /^\s*[[{]/.test(step.detail ?? '') ? (
              <pre
                data-testid="timeline-detail"
                data-form="data"
                className="mt-2 animate-fadeUp-slow whitespace-pre-wrap rounded-control border border-border bg-bg px-3 py-2.5 font-mono text-meta leading-[1.6] text-dim"
              >
                {failedCheck ? `${step.title}\n${step.detail}` : step.detail}
              </pre>
            ) : (
              <p
                data-testid="timeline-detail"
                data-form="prose"
                className="mt-2 max-w-[80ch] animate-fadeUp-slow whitespace-pre-wrap rounded-control border border-border bg-bg px-3 py-2.5 text-body leading-[1.6] text-text-2"
              >
                {step.detail}
              </p>
            ))}
        </div>
        <span className="mt-px flex-none font-mono text-meta text-faint">{stepTimeUtc(step.time)}</span>
      </button>
      {evidence && (
        <div
          data-testid="timeline-step-rows"
          className="animate-fadeUp-slow border-b border-border-faint px-4 pb-3 last:border-b-0 sm:pl-52"
        >
          <StepRows step={step} citedIds={citedIds} onOpenDocument={onOpenDocument} />
        </div>
      )}
    </>
  );
}
