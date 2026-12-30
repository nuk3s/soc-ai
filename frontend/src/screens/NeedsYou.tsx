import { Fragment, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type MouseEvent as ReactMouseEvent, type ReactNode } from 'react';
import { AlertTriangle, ArrowRight, ChevronRight } from 'lucide-react';
import { Link, useLocation, useNavigate, useNavigationType, useSearchParams } from 'react-router-dom';
import { KindBadge, SeverityTag, VerdictPill } from '../components/Badges';
import { RELATED_ANCHOR, differingLine } from '../components/RelatedVerdicts';
import { ImpactChip } from '../components/ConfirmedThreats';
import { CampaignStageChip, CampaignStateChip } from '../components/campaign/shared';
import { CloseNoVerdict, PUT_BACK_ACTION, PUT_BACK_FAILED, PUT_BACK_TITLE } from '../components/CloseNoVerdict';
import { detailWithoutStage } from '../lib/campaignWords';
import { MARKED_HANDLED_LINE, MarkHandled } from '../components/MarkHandled';
import { GridGapStrip, useGridGaps } from '../components/GridGapStrip';
import { LateNotice } from '../components/LateNotice';
import { FlowLink } from '../components/HowThisFlows';
import { focusContainer, hasFocus } from '../lib/useInlineConfirmFocus';
import { GlossaryButton, Term } from '../components/Term';
import { Checkbox } from '../components/Controls';
import { Panel } from '../components/Panel';
import { filterChipClass, filterChipCountClass } from '../components/ListToolbar';
import { BulkBar, pressClearsSelection } from '../components/BulkBar';
import { TimeRangeFilter } from '../components/TimeRangeFilter';
import { NeedsYouCounts, readWork, type WorkRead } from '../components/queue/NeedsYouCounts';
import { ButtonsFold } from '../components/queue/ButtonsFold';
import { BulkPressFold } from '../components/queue/BulkPressFold';
import { RuleAckButton, RuleBanner, RuleStrip } from '../components/queue/NeedsYouRules';
import type { BulkFilter, BulkPress, BulkTarget } from '../lib/bulkApi';
import { usePageWindow } from '../lib/usePageWindow';
import { useListSelection } from '../lib/useListSelection';
import { EmptyState, ErrorState, LoadingInline, PendingCount, SkeletonRows } from '../components/States';
import {
  KEY_DISMISS_EVENT,
  RESULT_OPEN_INVESTIGATION,
  WaitingActionLine,
  actionNoun,
  dismissedByWords,
  waitingKey,
} from '../components/WaitingActions';
import { DataToken, StateChip } from '../components/ui/Chip';
// The lead state and the pill come from their own files, so the Needs you
// chunk does not pull the whole leads list (seams Y11).
import { LeadStatePill } from '../components/LeadStatePill';
import { REOPENED_LABEL, REOPEN_UNDO_LABEL, huntQueued, leadState } from '../lib/leadState';
import { LeadQueueDecision, leadQueueFacts } from '../components/queue/LeadQueueDecision';
import { NavArrow } from '../components/ui/NavArrow';
import { ToolText } from '../components/ToolText';
import { HUNT_STOPPED_ONLY, leadClosedWords, leadDecisionFacts, leadDismissedWords, leadHuntResult, leadRowSentence, withStop } from '../lib/leadWords';
import { pageFrame } from '../components/ui/PageFrame';
import { PageHeader } from '../components/ui/PageHeader';
import { useNoticeLanded } from '../lib/noticeWait';
import { usePageScroll } from '../lib/pageScroll';
import { downDeps, type DownDep, systemStateSentence, type SystemState, useSystemState } from '../lib/systemState';
import { Button, ButtonLink } from '../components/ui/Button';
import { Receipt } from '../components/ui/Receipt';
import { FORM_WIDE, Row } from '../components/ui/Row';
import { cn } from '../lib/cn';
import { useSession } from '../shell/Session';
import { useOptionalShell } from '../shell/ShellContext';
import { useRowKeyHelp } from '../shell/pageKeys';
import { isEditableTarget, NEEDS_YOU_ROW_KEY_HELP, nextFocusIndex, queueKeyMiss, resolveQueueKey } from '../lib/triageKeys';
import {
  getInvestigation,
  getLeads,
  onNeedsYouChanged,
  putBackInNeedsYou,
  reopenLead,
  restoreAction,
  undoHandled,
  type ExecuteActionResult,
  type HandledResult,
  type Lead,
  type NeedsYouItem,
  type NeedsYouMachine,
  type NeedsYouItems,
  type NeedsYouItemType,
  type NeedsYouRowAction,
} from '../lib/api';
import { fieldChipTitle, fieldWords } from '../lib/citations';
import { confidenceText, verdictMeta } from '../lib/labels';
import { DEMO_ACTION_NOTE, DemoListNote, actionsClosed, useDemo } from '../lib/demo';
import { useDemoCopy } from '../lib/demoCopy';
import { gapLine } from '../lib/openQuestions';
import { plainHeadline, plainText, splitHeadline } from '../lib/headline';
import { resultPairWords, toolLabel } from '../lib/toolLabels';
import { citedEventIds } from '../lib/eventIds';
import { CitedLines } from '../components/CitedLines';
import { DocumentChip } from '../components/DocumentDrawer';
import { initials } from '../shell/AccountMenu';
import {
  campaignsWaiting,
  investigationsFloor,
  investigationsWaiting,
  needsYouPart,
  useNeedsYouCount,
  type MarkPart,
  type NeedsYouFilter,
  rulesWaiting,
} from '../lib/needsYou';
import {
  NEEDS_YOU_AGE_LABEL,
  NEEDS_YOU_EMPTY,
  NEEDS_YOU_FILTER_CLEAR,
  NEEDS_YOU_FILTER_EMPTY,
  NEEDS_YOU_GROUP_LABEL,
  NEEDS_YOU_PART_LABEL,
  NO_MACHINE,
  needsYouAgeHeading,
  needsYouSingleAgeWords,
  needsYouAgeOf,
  needsYouRowName,
  needsYouRowWhich,
  needsYouTimeLabel,
  needsYouTimeWords,
  leadFormedWords,
  needsYouGroupOf,
  needsYouGroupHeading,
  needsYouGroups,
  evidenceText,
  needsYouHeadline,
  repeatsRowLine,
  foldEqualLines,
  foldHeadline,
  foldRuleWords,
  LOWERED_LINE,
  longestWait,
  rulesSelectWords,
  needsYouPartHeading,
  needsYouSections,
  needsYouShowsImpact,
  verdictSetBy,
  type NeedsYouAge,
  type NeedsYouGroup,
  type NeedsYouPart,
  machineTitle,
  NEEDS_YOU_EMPTY_FLOOR,
  NEEDS_YOU_FILTERS,
  NEEDS_YOU_LIMIT,
  needsYouFilterEmpty,
  needsYouFilterOf,
  NEEDS_YOU_ORDER,
  NEEDS_YOU_SCOPE_STEPS,
  needsYouPartOf,
  needsYouHeaderWords,
  needsYouHousekeepingWords,
  needsYouTotalWords,
  needsYouUnreadWords,
  waitAge,
  getNeedsYouList,
  NEEDS_YOU_BULK_VERBS,
  needsYouCountKey,
  needsYouFilterSentence,
  needsYouTarget,
  needsYouTypeWords,
  BEYOND_AUTHORIZATION_TAG,
  beyondAuthorizationTitle,
  AUTHORIZED_TAG,
  authorizedTitle,
  needsYouWindowWords,
  countsRangeLabel,
  campaignAlertWords,
  personLines,
  rowReason,
  rowTime,
  olderLineWords,
  olderShowWords,
  ruleReasonLabel,
  ruleAckCount,
  ruleSeen,
  RULE_ALERTS_STAY_OPEN,
  SHOW_RULES,
  type NeedsYouList,
} from '../lib/needsYouItems';
import {
  endedReceipts,
  claimReceipts,
  foldRows,
  readReceipts,
  signedInElsewhere,
  undoRefused,
  withReceipt,
  writeReceipts,
  type StoredReceipt,
  type StoredUndo,
} from '../lib/sessionReceipts';
import { HANDLED_WRITES, UNDO_DISMISSAL, needsYouButtons, needsYouPageButtons } from '../lib/needsYouButtons';
import { entityHref } from '../lib/entityPath';
import { rowName } from '../lib/rowName';
import { localTitle, timeTitle, utcStamp, withLocalTime } from '../lib/timeRange';
import { SEVERITY } from '../lib/tokens';
import type { GridGaps, Investigation, Severity, Verdict, WaitingAction } from '../lib/types';
import { EVIDENCE_GROUPS, HOLDS_ACKNOWLEDGE } from '../lib/tooltips';
import { useAsync, type UseAsyncResult } from '../lib/useAsync';
import { useTabTitle } from '../lib/useTabTitle';
import { RuleRowFacts } from '../components/rule/RuleRowFacts';
import { StandingRuleDecisions } from '../components/rule/StandingRuleDecisions';
import { TimeText } from '../components/TimeText';
import { UtcTime } from '../components/UtcTime';
import { useConsoleTimeZone } from '../lib/clock';
import { isRepeat, pressWrote } from '../lib/repeatedWrite';

// ---------------------------------------------------------------------------
// Needs you: the home page of the console, and the place of decision.
//
// The console opened on a Dashboard that said no threat waited while 18 true
// positives waited here, and one decision took about 5 clicks on 2 to 4 pages
// (usability study 2026-11-22, causes 1 and 2). The owner accepted the queue
// as the home page. The page is a work list, so it holds no picture and no
// count of another page. A strip of the last 24 hours stood above the list and
// a chart of the items by event time under it, until the panel of 1.6.2 (O2,
// O3). The page order:
//
//   1. The bottom line: one sentence with the threat decisions and the
//      housekeeping decisions.
//   2. A line for a fault, only when a dependency is down or when soc-ai does
//      not answer, and a line for each gap in the grid data.
//   3. The list: two parts, and in each part "This week" and "Older".
//
// A row holds the verdict, the bottom line of the verdict, the machines with
// the direction, the age and the write buttons of each action that the server
// lists. A row of an investigation expands in place: the rest of the verdict
// text, the cited evidence and the other verdicts on the activity. The server
// sends the order, and the page keeps it (lib/needsYouItems.ts).
//
// The write buttons of a row are the waiting-action lines of the
// Investigations list, with their confirm, their scope reads and their undo.
// An investigation that waits with a verdict that is not settled also offers
// "Close with no verdict" by the server field `canCloseNoVerdict` (lab round
// 2026-11-22, EX4). A true positive with no step that the console can write
// offers "Mark as handled" by the field `canMarkHandled` (owner decision
// 2026-11-23).
//
// The page reads the list once a minute, and again after any write in the
// console that moves the needs-you count.
// ---------------------------------------------------------------------------

const REFETCH_MS = 60_000;
/** How long the list and the shell count can differ before the page reads the
 *  older one again. A write starts both reads, and they land seconds apart. */
export const COUNT_SETTLE_MS = 5_000;

/** The time filter of Needs you (bulk plan, decision 46): all time by
 *  default, so no threat decision hides behind a window, and the preset
 *  "older than 30 days" for the old items. */
const NEEDS_YOU_WINDOW = { allTime: true, olderThan: ['30d'] };

/** The noun of "All N … that match the filter are selected." when the
 *  header counts alert groups that the press does not take. */
export const MATCHING_NOUN_CHECKED = 'items with a check box';

/** Where the page keeps the place of the list for the Back button. */
const SCROLL_KEY = 'soc-ai.needsYou.scroll';

/** The key of the place of one list: each type filter has a place of its own. */
export const queueScrollKey = (search: string) => `${SCROLL_KEY}${search}`;

/** The Back button moved the queue to the top (usability study 2026-11-22,
 *  B26). The page stores the place of its scroll box in the session and puts
 *  it back once the list is on screen.
 *
 *  The listener starts with the list. The short loading state clamped the
 *  box to 0, and that scroll event wrote 0 over the place. Only a Back or a
 *  Forward puts a place back: a fresh open from the sidebar opened at an old
 *  place, below the header (review 2026-11-23, R24). */
function useScrollMemory(ready: boolean) {
  const { search } = useLocation();
  return usePageScroll(ready, queueScrollKey(search));
}

/** The id of the row of an item, the target of a link to the row. */
function queueRowId(item: Pick<NeedsYouItem, 'type' | 'id'>): string {
  return `queue-${item.type}-${item.id}`.replace(/[^A-Za-z0-9_-]/g, '_');
}

/** Scroll to a row of the list. The row takes the focus. */
function reveal(target: HTMLElement) {
  target.scrollIntoView({ block: 'center', behavior: 'smooth' });
  target.focus({ preventScroll: true });
}

/** A press on a link to a row of this page. The page scrolls inside the
 *  shell, so a hash link alone moves the router and no row. A type
 *  filter or a reason can hide the target: the press then shows every type at
 *  the same time filter (`widened`) and goes to the target. The press did
 *  nothing and wrote a hash to the address (review 2026-11-23, R26). The press
 *  dropped the time filter too (lane B review 2026-12-15).
 *
 *  A row in a closed fold has no box, so no scroll and no focus reach it.
 *  `openFor` opens the fold of a row and says whether it was closed. The jump
 *  then waits for the render that shows the row (panel of 1.6.2, O5). */
function useQueueJump(
  filtered: boolean,
  widened: string,
  ready: boolean,
  openFor: (id: string) => boolean,
): (id: string) => void {
  const navigate = useNavigate();
  const [pending, setPending] = useState<string | null>(null);
  const openRef = useRef(openFor);
  openRef.current = openFor;
  // Each render: the row shows one render after its fold opens.
  useEffect(() => {
    if (!pending) return;
    const target = document.getElementById(pending);
    if (!target) {
      if (!filtered && ready) setPending(null);
      return;
    }
    if (openRef.current(pending)) return;
    setPending(null);
    reveal(target);
  });
  return useCallback(
    (id: string) => {
      const target = document.getElementById(id);
      if (target) {
        if (openRef.current(id)) setPending(id);
        else reveal(target);
      } else if (filtered) {
        setPending(id);
        navigate(widened);
      }
    },
    [filtered, navigate, widened],
  );
}

/** The one sentence of an outage that takes Elasticsearch and Security Onion.
 *  Two sentences read as one fact twice (visual dogfood, NY-25). */
const BOTH_DOWN =
  'Elasticsearch and Security Onion are not reachable. soc-ai cannot read alerts or write to Security Onion.';

function faultWords(deps: readonly DownDep[]): string {
  const unreachable = (d: DownDep) => (d.key === 'es' || d.key === 'so') && d.headline === `${d.label} is not reachable.`;
  const both = deps.filter(unreachable).length === 2;
  const rest = both ? deps.filter((d) => !unreachable(d)) : deps;
  return [...(both ? [BOTH_DOWN] : []), ...rest.map((d) => d.headline)].join(' ');
}

/** The one line of the system state on this page: a dependency that is down, or
 *  a soc-ai that does not answer. A healthy system shows nothing. A degraded
 *  dependency and the setup checks stay on the health pill, on the Operator
 *  mark and on Status. While the read fails, the state keeps the last good
 *  answer, so the failure of the read itself shows the line too (panel of
 *  1.6.2, O3). */
function SystemFaultLine({ system }: { system: SystemState }) {
  const deps = downDeps(system.health).filter((d) => d.tone === 'danger');
  if (!system.healthFailed && deps.length === 0) return null;
  return (
    <div
      role="status"
      data-testid="needs-you-fault"
      className="flex items-start gap-2 rounded-panel border border-border-2 bg-surface-1 px-3.5 py-2.5 text-body leading-[1.5] text-text-2"
    >
      <AlertTriangle
        data-testid="needs-you-fault-mark"
        size={14}
        aria-hidden
        className="mt-1 flex-none text-danger"
      />
      {/* One block at the right of the mark: under a long text the link stands
          in the column of the text (SS2-16). */}
      <span className="flex min-w-0 flex-wrap items-start gap-x-3 gap-y-1">
        <span data-testid="needs-you-fault-sentence">
          {system.healthFailed ? systemStateSentence(system) : faultWords(deps)}
        </span>
        <NavArrow to="/operate">Open Status</NavArrow>
      </span>
    </div>
  );
}

/** The gaps of the last 24 hours. The fault line states a grid that is down now. */
function NeedsYouGridGaps({ system, read }: { system: SystemState; read: UseAsyncResult<GridGaps> }) {
  const gridDown = !system.healthFailed && downDeps(system.health).some((d) => d.key === 'es' && d.tone === 'danger');
  return (
    <GridGapStrip
      range="24h"
      custom={null}
      read={read}
      className="mt-3"
      tail="The alert counts of that time can be incomplete."
      gridFaultShown={gridDown}
    />
  );
}

export function NeedsYou() {
  useTabTitle('Needs you');
  // The number of list reads that started. Each answer carries the number of
  // its read.
  const reads = useRef(0);
  // The time filter of the page keeps its window in the URL (lib/
  // usePageWindow), and the reason chip of the rule section is `reason`.
  // Each count and each list of the page reads the filtered answer.
  const page = usePageWindow('all', NEEDS_YOU_WINDOW);
  const [params, setParams] = useSearchParams();
  const reason = params.get('reason') || null;
  const reasons = useMemo(() => (reason ? [reason] : []), [reason]);
  const { query: pageQuery } = page;
  // The key of the filter of a read. An answer of another key is the list of
  // an earlier filter: the page shows no row of it and no count, so a row
  // button never acts on a window that its count does not state (lane B
  // review 2026-12-15).
  const listKey = `${page.window.key}|${reason ?? ''}`;
  // The two notices above the list. The rows wait for both reads, so no
  // notice moves a row or a button (lib/noticeWait).
  const system = useSystemState();
  const healthLanded = useNoticeLanded(
    system.health !== null || system.healthFailed || system.healthMissed === true,
  );
  const gaps = useGridGaps('24h', null);
  const list = useAsync<NeedsYouList & { read: number; key: string; query: { since?: string; until?: string }; work: WorkRead | null }>(
    async () => {
      const read = ++reads.current;
      const query = pageQuery();
      const answer = await getNeedsYouList({ ...query, reason: reasons });
      const [work] = await Promise.all([readWork(answer.alerts, query), healthLanded, gaps.landed()]);
      return { ...answer, read, key: listKey, query, work };
    },
    [page.window.key, reason],
    { refetchInterval: REFETCH_MS },
  );
  const { refetch } = list;
  useEffect(() => onNeedsYouChanged(() => refetch()), [refetch]);
  const leads = useLeadRecords(list.data);
  // The receipts of the browser session: a reload keeps them (decide-f1).
  const who = useSession().me?.username;
  const receipts = useSessionReceipts(who);
  // The waiting actions that this tab executed or dismissed, as `run:index`,
  // each with the number of the last list read that started before its
  // write. The line leaves its row at once, and the list reads again. The
  // line kept its live buttons until the read landed, and a press wrote a
  // dismissed action (review 2026-11-23, R23). A failed read keeps the key
  // (M1). The first answer of a read that started after the write drops the
  // key, and the server then decides whether the action waits. An ack that
  // found no alert writes nothing, and the server lists its action again.
  // The key stayed while the server listed the action, and the row showed
  // no decision control for the life of the page (X2).
  const [done, setDone] = useState<ReadonlyMap<string, number>>(() => new Map());
  const actionDone = useCallback(
    (key: string) => {
      const before = reads.current;
      setDone((cur) => new Map(cur).set(key, before));
      refetch();
    },
    [refetch],
  );
  // The actions that this tab dismissed, as `run:index`. The line of each
  // states the Dismiss with Undo, and a row that the list read leaves out
  // stays at its place, until the analyst leaves the page. The row left the
  // list in about 1 s, and the only Undo was a toast of 6 s (second walk
  // 2026-11-23, K2). The line holds no write button of the action. After an
  // Undo, and when a read that started after the Dismiss lists the action
  // again, the first answer of a read that started after it decides.
  const [dismissed, setDismissed] = useState<ReadonlyMap<string, DismissedLine>>(() => new Map());
  const shownRef = useRef<readonly NeedsYouItem[]>([]);
  const { put: putReceipt } = receipts;
  const actionDismissed = useCallback(
    (item: NeedsYouItem, action: NeedsYouRowAction) => {
      const before = reads.current;
      const when = new Date().toISOString();
      const key = waitingKey(action.investigationId, action.index);
      // The place of the row at the press. React can run the updater after a
      // read that leaves the row out, and the receipt then moved to the top.
      const place = Math.max(shownRef.current.findIndex((other) => closedKey(other) === closedKey(item)), 0);
      setDismissed((cur) => new Map(cur).set(key, { item, index: place, action, before, restored: null, at: when }));
      putReceipt(
        storedReceipt(item, key, `${atWords(dismissedByWords(waitingActionOf(action), item.title, who), when)} ${item.verdict === 'true_positive' ? `${TP_DISMISS_STAYS} ` : ''}${DISMISS_LEFT_NEEDS_YOU}`, when, {
          kind: 'restore',
          investigationId: action.investigationId,
          index: action.index,
        }, key, dismissalName(item, action)),
      );
    },
    [putReceipt, who],
  );
  // The actions that this tab wrote to Security Onion: an escalate, a
  // comment, an ack. The row stays at its place with the receipt of the
  // write, as a Dismiss and a mark do. The escalated row left the list with
  // no trace, and only a toast held the case id (finding queue-3). A read
  // that started after the write and lists the action again ends the
  // receipt: the server then says that the action waits.
  const [written, setWritten] = useState<ReadonlyMap<string, WrittenLine>>(() => new Map());
  const actionWritten = useCallback(
    (item: NeedsYouItem, action: NeedsYouRowAction, res: ExecuteActionResult) => {
      const before = reads.current;
      const line = res.detail || `soc-ai executed ${actionNoun(waitingActionOf(action), item.title)}.`;
      const wrote = pressWrote(action.type, res);
      const wroteAt = new Date().toISOString();
      const key = waitingKey(action.investigationId, action.index);
      // The place of the row at the write, as for a Dismiss.
      const place = Math.max(shownRef.current.findIndex((other) => closedKey(other) === closedKey(item)), 0);
      setWritten((cur) => new Map(cur).set(key, { item, index: place, action, before, line, by: wrote ? who : null, at: wrote ? wroteAt : null }));
      if (!wrote) {
        // This analyst decided nothing, so the fold keeps no receipt, as for
        // a close of a colleague (NY-05). The record of a repeat names the
        // person who decided. The record of an alert that was on a case
        // already names this press, so the receipt states no person.
        if (!isRepeat(res)) return;
        getInvestigation(action.investigationId)
          .then((inv) => {
            const record = inv.actions?.find((a) => a.id === action.actionId);
            if (!record?.applied || !record.appliedBy || !record.appliedAt) return;
            const { appliedBy: by, appliedAt: at } = record;
            setWritten((cur) => {
              const shown = cur.get(key);
              return shown ? new Map(cur).set(key, { ...shown, by, at }) : cur;
            });
          })
          // The receipt stays with no person.
          .catch(() => {});
        return;
      }
      // A write to Security Onion has no undo. The receipt keeps the record.
      // It names the person, as the receipt of the row does (NY-06).
      const said = who ? `${line} ${decidedLabel(who)} ${utcStamp(wroteAt)}` : line;
      putReceipt(storedReceipt(item, key, said, wroteAt, null, key));
    },
    [putReceipt, who],
  );
  // The Undo of a Dismiss on a row that the read left out keeps its receipt,
  // with the spinner on the Undo, until a read that started after the Undo
  // lands. The row showed a blank dimmed line for about 1 s and then grew
  // to its buttons (finding rq-5). Each waiter ends at that read, at a failed
  // read, or after 15 s.
  const readWaiters = useRef<{ after: number; resolve: () => void }[]>([]);
  const { drop: dropReceipt } = receipts;
  const actionRestored = useCallback(
    (key: string): Promise<void> => {
      const before = reads.current;
      // The undo is stored: the receipt of the session ends.
      dropReceipt(key);
      setDone((cur) => {
        const next = new Map(cur);
        next.delete(key);
        return next;
      });
      setDismissed((cur) => {
        const line = cur.get(key);
        return line && line.restored === null ? new Map(cur).set(key, { ...line, restored: before }) : cur;
      });
      refetch();
      return new Promise<void>((resolve) => {
        readWaiters.current.push({ after: before, resolve });
        window.setTimeout(resolve, 15_000);
      });
    },
    [refetch, dropReceipt],
  );
  useEffect(() => {
    if (!list.data) return;
    const { read } = list.data;
    const landed = readWaiters.current.filter((w) => read > w.after);
    readWaiters.current = readWaiters.current.filter((w) => read <= w.after);
    for (const w of landed) w.resolve();
    const listed = new Set(
      list.data.items.flatMap((item) => (item.actions ?? []).map((a) => waitingKey(a.investigationId, a.index))),
    );
    setDone((cur) => {
      const kept = [...cur].filter(([k, before]) => listed.has(k) && read <= before);
      return kept.length === cur.size ? cur : new Map(kept);
    });
    setDismissed((cur) => {
      const kept = [...cur].filter(
        ([k, line]) => read <= (line.restored ?? line.before) || (line.restored === null && !listed.has(k)),
      );
      return kept.length === cur.size ? cur : new Map(kept);
    });
    setWritten((cur) => {
      const kept = [...cur].filter(([k, line]) => read <= line.before || !listed.has(k));
      return kept.length === cur.size ? cur : new Map(kept);
    });
  }, [list.data]);
  useEffect(() => {
    if (!list.error) return;
    const all = readWaiters.current;
    readWaiters.current = [];
    for (const w of all) w.resolve();
  }, [list.error]);
  // The heights of the rows before a decision, by row key. A decided row
  // keeps its height, so nothing moves under the pointer (finding rq-3).
  const rowHeights = useRef(new Map<string, number>()).current;
  // The rows that this tab closed with no verdict. The list read after the
  // close dropped the row in about 0.5 s, and the view moved (walk
  // 2026-11-23, Q7). Each row now keeps its place and its result until the
  // analyst leaves the page. After a put back the row stays until the first
  // answer of a read that started after it, and the server then decides.
  const [closedRows, setClosedRows] = useState<ReadonlyMap<string, ClosedRow>>(() => new Map());
  const { patch: patchReceipt } = receipts;
  const closeOps = useMemo<CloseOps>(
    () => ({
      closed: (item, line, undo, canPutBack = false, at, colleague = false) => {
        // The place of the row at the close, as for a Dismiss.
        const key = closedKey(item);
        const place = Math.max(shownRef.current.findIndex((other) => closedKey(other) === key), 0);
        setClosedRows((cur) => new Map(cur).set(key, { item, index: place, line, canPutBack, putBack: null, undo, at }));
        if (colleague) return;
        putReceipt(storedReceipt(item, closedKey(item), line, at ?? new Date().toISOString(), closedUndo(item, undo, canPutBack)));
      },
      canPutBack: (item, canPutBack) => {
        setClosedRows((cur) => {
          const row = cur.get(closedKey(item));
          return row && row.putBack === null ? new Map(cur).set(closedKey(item), { ...row, canPutBack }) : cur;
        });
        // A close reads its put back from the server. The stored receipt of
        // the close takes the same undo; a put back already dropped it.
        patchReceipt(closedKey(item), closedUndo(item, 'close', canPutBack));
      },
      putBack: (item) => {
        const before = reads.current;
        dropReceipt(closedKey(item));
        setClosedRows((cur) => {
          const row = cur.get(closedKey(item));
          return row ? new Map(cur).set(closedKey(item), { ...row, putBack: before }) : cur;
        });
        refetch();
      },
    }),
    [refetch, putReceipt, patchReceipt, dropReceipt],
  );
  useEffect(() => {
    if (!list.data) return;
    const { read } = list.data;
    setClosedRows((cur) => {
      const kept = [...cur].filter(([, row]) => row.putBack === null || read <= row.putBack);
      return kept.length === cur.size ? cur : new Map(kept);
    });
  }, [list.data]);
  // A stored receipt that no row of this page holds ends when the read lists
  // its action or its item again: the decision no longer stands. The read
  // numbers of the page decide each receipt that a row holds.
  const { end: endReceipts } = receipts;
  useEffect(() => {
    if (!list.data) return;
    const rows = new Set(list.data.items.map(closedKey));
    const actions = new Set(
      list.data.items.flatMap((item) => (item.actions ?? []).map((a) => waitingKey(a.investigationId, a.index))),
    );
    const live = new Set<string>([
      ...[...dismissed].filter(([, d]) => d.restored === null).map(([k]) => k),
      ...written.keys(),
      ...[...closedRows].filter(([, r]) => r.putBack === null).map(([k]) => k),
    ]);
    endReceipts((cur) => endedReceipts(cur, rows, actions, live));
  }, [list.data]); // eslint-disable-line react-hooks/exhaustive-deps
  // The type filter of a badge of the sidebar or of a line of the bell. An
  // unknown value shows every item.
  const filter = needsYouFilterOf(params.get('type'));
  // The rule section is closed by default (bulk plan, decision 44): its
  // summary row states the rules, and one press shows them. The filter
  // Rules and a reason chip show them at once.
  const [rulesOpen, setRulesOpen] = useState(false);
  const rulesShown = rulesOpen || filter === 'rule' || reason !== null;
  const setReason = useCallback(
    (value: string | null) =>
      setParams(
        (prev) => {
          const out = new URLSearchParams(prev);
          if (value) out.set('reason', value);
          else out.delete('reason');
          return out;
        },
        { replace: true },
      ),
    [setParams],
  );
  // The counts of the header and of the chips are the parts of the one
  // count that the top bar states.
  const count = useNeedsYouCount();
  // The rows that an undo in the fold "Decided from this list" sent back to
  // the list, by row key, each with the number of the last list read that
  // started before the undo. The fold row vanished at once, and the row came
  // back about 3 s later at the top, out of view: nothing confirmed the
  // undo (round 3, Q2). The fold keeps one status line in its place until a
  // read that started after the undo lands. Every count takes the item back
  // at the press, as the sidebar and the bell do (Q1).
  const [foldBack, setFoldBack] = useState<ReadonlyMap<string, { before: number; receipt: StoredReceipt }>>(
    () => new Map(),
  );
  const { mark: markCount } = count;
  const putBackFromFold = useCallback(
    (r: StoredReceipt) => {
      const before = reads.current;
      dropReceipt(r.key);
      setFoldBack((cur) => (cur.has(r.row) ? cur : new Map(cur).set(r.row, { before, receipt: r })));
      // The write announced its change already: the count read of that
      // change ends this mark when it lands.
      const part = MARK_PART[r.place?.type ?? (r.row.split(':')[0] as NeedsYouItem['type'])];
      if (part && !foldBackRef.current.has(r.row)) markCount?.(part, 1);
      refetch();
    },
    [dropReceipt, markCount, refetch],
  );
  const foldBackRef = useRef(foldBack);
  foldBackRef.current = foldBack;
  // The fold rows whose undo the server refused, by receipt key. Each row
  // states the refusal with no undo until the analyst leaves the page. The
  // page holds them, so the link above the list and the fold count the same
  // rows (pre-deploy review 2).
  const [foldRefused, setFoldRefused] = useState<ReadonlyMap<string, StoredReceipt>>(() => new Map());
  const refusedInFold = useCallback(
    (r: StoredReceipt) => {
      setFoldRefused((cur) => new Map(cur).set(r.key, { ...r, undo: null }));
      dropReceipt(r.key);
    },
    [dropReceipt],
  );
  useEffect(() => {
    if (!list.data) return;
    const { read } = list.data;
    setFoldBack((cur) => {
      const kept = [...cur].filter(([, b]) => read <= b.before);
      return kept.length === cur.size ? cur : new Map(kept);
    });
  }, [list.data]);
  const rootRef = useScrollMemory(!!list.data);
  // "Show the rules" opens the rule section, then goes to its first row. A
  // hidden row has no box, so the scroll waits for the render that shows it.
  const [firstRule, setFirstRule] = useState<string | null>(null);
  useEffect(() => {
    if (!firstRule || !rulesShown) return;
    setFirstRule(null);
    const target = document.getElementById(firstRule);
    if (target) reveal(target);
  }, [firstRule, rulesShown]);
  // One clock for a render pass of the list: the ages agree.
  const now = useMemo(() => Date.now(), [list.data]); // eslint-disable-line react-hooks/exhaustive-deps

  const data = list.data && list.data.key === listKey ? list.data : null;
  // The items of the read, with the row of each close and of each Dismiss at
  // its place.
  const heldRows = new Map<string, Pick<ClosedRow, 'item' | 'index'>>(closedRows);
  for (const line of dismissed.values()) if (!heldRows.has(closedKey(line.item))) heldRows.set(closedKey(line.item), line);
  for (const line of written.values()) if (!heldRows.has(closedKey(line.item))) heldRows.set(closedKey(line.item), line);
  const { rows: listRows, held } = withClosedRows(data?.items ?? [], heldRows);
  shownRef.current = listRows;
  const items = data ? (filter ? listRows.filter((item) => item.type === filter) : listRows) : [];
  // A count of the list states the items that wait. A row that this tab
  // decided is no such item, also while the read still lists it, so the
  // headings change with the press. The headings changed only when the read
  // dropped the row, about 1.5 s after the sidebar (finding queue-20).
  const decidedKeys = decidedRowKeys(listRows, held, closedRows, done, dismissed, written);
  const waiting = (rows: readonly NeedsYouItem[]) => rows.filter((item) => !decidedKeys.has(closedKey(item)));
  // The items that a put back from the fold sent back, before the read lists
  // them: each count of the page holds them at the press (round 3, Q1).
  const listedKeys = new Set(listRows.map(closedKey));
  const back = [...foldBack.values()]
    .map(({ receipt }) => receipt)
    .filter((r) => !listedKeys.has(r.row) && (r.place?.type ?? r.row.split(':')[0]) !== 'alerts');
  const backIn = (part: NeedsYouPart, age: NeedsYouAge, group?: NeedsYouGroup) =>
    back.filter(
      ({ place }) =>
        place &&
        (!filter || place.type === filter) &&
        needsYouPartOf(place) === part &&
        needsYouAgeOf(place, now) === age &&
        (!group || needsYouGroupOf(place) === group),
    ).length;
  useCountMarks(listRows, decidedKeys, count.mark);
  const filtering = page.range !== 'all' || reason !== null;
  // The changes of this tab that the read does not hold: a row that this tab
  // decided leaves its count at the press, and a row that an undo opened again
  // comes back. A put back from the fold can sit outside a page window, so it
  // counts at all time only.
  const changeOf = (type: NeedsYouItemType): number =>
    type === 'alerts' || !data
      ? 0
      : (filtering ? 0 : back.filter((r) => (r.place?.type ?? r.row.split(':')[0]) === type).length) -
        data.items.filter((item) => item.type === type && decidedKeys.has(closedKey(item))).length +
        listRows.filter((item) => held.has(item) && item.type === type && !decidedKeys.has(closedKey(item))).length;
  const change = NEEDS_YOU_FILTERS.reduce((sum, { type }) => sum + changeOf(type), 0);
  // The one source of the counts of the page: the counts of the list with the
  // changes of this tab. The sentence read the list and the chips read the
  // shell count, and the two reads can be 60 s apart: the page stated 1
  // threat decision beside a count of 13 (panel of 1.6.2, M13). Null on an
  // older server and before the read: the shell count then stands in.
  const shown = data?.counts_by_type ? shownCounts(data.counts_by_type, data.unknown ?? [], changeOf) : null;
  const threats = shown ? (shown.campaign ?? 0) + (shown.investigation ?? 0) + (shown.lead ?? 0) : 0;
  const housekeeping = shown ? (shown.rule ?? 0) + (shown.alerts ?? 0) : 0;
  // The alert groups of a heading. Under a page window the item of the alert
  // groups states its own count.
  const alertGroups = shown && !filtering ? shown.alerts : needsYouPart(count.data, 'untriaged_groups');
  useCountsInStep(
    !!shown &&
      !filtering &&
      (data?.unknown ?? []).length === 0 &&
      countsDiffer(count.data, threats, housekeeping),
    list,
    count,
  );
  // The header sentence of both parts, at all time with no reason: "36
  // threat decisions and at least 106 housekeeping decisions wait on you."
  // Housekeeping alone names its part (decision D-28). Null when no
  // housekeeping waits, when a part is not read at all, or on an older
  // server: the sentence of the total then stays (dogfood 2026-12-16).
  const headerParts = (read: NeedsYouItems): string | null => {
    if (!shown || housekeeping === 0) return null;
    const unknown = read.unknown ?? [];
    const unreadOf = (part: NeedsYouPart) => unknown.filter((type) => needsYouPartOf({ type }) === part).length;
    // A part with no type read states no count: the sentence of the total
    // and its line of the types that soc-ai could not read stay.
    if (unreadOf('threat') === 3 || unreadOf('housekeeping') === 2) return null;
    const threatsRead = unreadOf('threat') === 0;
    const threatFloor = !threatsRead || read.matching_floor === true;
    const housekeepingFloor = unreadOf('housekeeping') > 0 || floorOf(read.items);
    if (threats === 0) return needsYouHousekeepingWords(housekeeping, housekeepingFloor, threatsRead);
    return needsYouHeaderWords(threats, housekeeping, { threat: threatFloor, housekeeping: housekeepingFloor });
  };
  // The list in the order of the screen: parts, age groups and groups. Rows
  // with one sentence stand in one fold (panel of 1.6.2, O5).
  const folds = useFolds(`${listKey}|${filter ?? ''}`);
  const sections = (data && items.length > 0 ? needsYouSections(items, now) : []).map(({ part, ages }) => ({
    part,
    ages: ages.map(({ age, items: aged }) => ({
      age,
      items: aged,
      groups: needsYouGroups(aged).map((g) => ({
        ...g,
        // A row that states a differing verdict stays out of each fold: a
        // closed line would hide its amber line.
        entries: foldEqualLines(g.items, (item) => (differingLine(item) ? '' : rowBottomLine(item).line)).map((entry) => {
          if (!entry.fold) return entry;
          const key = `${part}|${age}|${entry.key}`;
          const visible = new Set(entry.items.filter((item) => folds.isVisible(key, item)));
          return { ...entry, key, visible, open: visible.size === entry.items.length };
        }),
      })),
    })),
  }));
  // A list at the limit of the server lost its last items, so the count of its
  // last group is a minimum.
  const lastListed = data && data.items.length >= NEEDS_YOU_LIMIT ? data.items[data.items.length - 1] : null;
  // More true positives can wait than soc-ai read, and the list cannot tell
  // which group they belong to. So each group of true positives is a minimum.
  const cutIn = (rows: readonly NeedsYouItem[]) =>
    (lastListed !== null && rows.includes(lastListed)) ||
    (data?.matching_floor === true && rows.some((i) => i.type === 'investigation' && i.verdict === 'true_positive'));
  const entries = sections
    .flatMap(({ ages }) => ages.flatMap(({ groups }) => groups.flatMap((g) => g.entries)))
    .filter((entry) => entry.fold || rulesShown || entry.item.type !== 'rule');
  const listedRows = entries.flatMap((entry) => (entry.fold ? entry.items : [entry.item]));
  // The rows on screen: the keys j and k skip the hidden rows of a fold.
  const ordered = entries.flatMap((entry) => (entry.fold ? entry.items.filter((item) => entry.visible.has(item)) : [entry.item]));
  folds.useShown(
    ordered,
    // An investigation outside a fold has no key. A sweep can make a fold of it
    // while the page is closed, and a Back must still show it.
    data
      ? entries.flatMap((entry): { key: string | null; rows: string[] }[] =>
          entry.fold
            ? [{ key: entry.key, rows: [...entry.visible].map(closedKey) }]
            : entry.item.type === 'investigation'
              ? [{ key: null, rows: [closedKey(entry.item)] }]
              : [],
        )
      : null,
  );
  const jump = useQueueJump(filter !== null || reason !== null, jumpLink(params), data !== null, (id) => {
    const closed = entries.find((e) => e.fold && e.items.some((item) => queueRowId(item) === id && !e.visible.has(item)));
    if (closed?.fold) folds.open(closed.key);
    return closed !== undefined;
  });
  const { active, keyNote } = useQueueKeys(ordered);
  // The selection of the page and the bulk bar (bulk plan, decision 19).
  // Each row of a campaign, an investigation, a lead and a rule takes a
  // checkbox. The one item of the alert groups names no group, so it takes
  // none: "Select all that match the filter" takes the groups. A rule row
  // sends the window of the page in `seen`, so a press acts on the false
  // positives that the row states.
  // The header sentence counts the list under each filter, the type filter
  // too. It read "11 threat decisions and 9 housekeeping decisions" over a
  // list of 8 investigations, and "15 of 20 items" over 5 rows (review 2
  // E4).
  const headerFiltered = filtering || filter !== null;
  // The window of a rule row is the window of the read that listed it: the
  // row states the false positives of that read (lane B review 2026-12-15).
  const readQuery = data?.query;
  const seen = useMemo(() => ruleSeen(readQuery ?? {}, reasons), [readQuery, reasons]);
  // The rows of a closed fold take a selection: the box of the fold and the
  // box of the group select them, and the line of the fold names them.
  const selectable = listedRows.filter((item) => item.type !== 'alerts' && !decidedKeys.has(closedKey(item)));
  const selection = useListSelection(
    selectable.map(closedKey),
    `${page.window.key}|${filter ?? ''}|${reason ?? ''}`,
  );
  const rowByKey = new Map(listRows.map((item) => [closedKey(item), item]));
  const targets = selection.ids.flatMap((key) => {
    const item = rowByKey.get(key);
    const target = item ? needsYouTarget(item, seen) : null;
    return target ? [target] : [];
  });
  // The filter of "Select all that match". A reason keeps the rules only:
  // the other handlers read no reason. The filter never names the type
  // `alert_group`: the handler of the groups then takes every group of the
  // Alerts page, and the item of Needs you counts other groups (lane C,
  // review 2026-12-15). With no type, the press takes no group.
  const matchFilter = useMemo<BulkFilter>(
    () => ({
      ...page.bulkWindow,
      ...(reason
        ? { types: ['rule'], reasons: [reason] }
        : filter && filter !== 'alerts'
          ? { types: [needsYouCountKey(filter)] }
          : {}),
    }),
    [page.bulkWindow, reason, filter],
  );
  // The count that the strip states: the items that the filter press takes.
  // The alert groups are no part of it. A row that this tab decided leaves it
  // at the press, as it leaves the sentence.
  const matchingTotal = shown
    ? filter
      ? (shown[filter] ?? 0)
      : threats + (shown.rule ?? 0)
    : Math.max(0, (data?.matching ?? data?.total ?? 0) + (data ? change : 0));
  // The alert groups have no checkbox and no filter press.
  const offerMatching = filter !== 'alerts';
  // Under a page window the header counts the alert groups of the window
  // (lane H), and the press takes none. The strip then names its scope, so
  // "All 4" beside "5 of 137 items" states why the counts differ.
  const matchingNoun =
    !filter && (data?.counts_by_type?.alert_group ?? 0) > 0 ? MATCHING_NOUN_CHECKED : undefined;
  // With no filter the offer names what it takes. "Select all 31 that match
  // the filter" stood beside a menu number of 29, and 2 of the 31 were rules.
  // The press sends no type, so the server also takes a type that the list
  // could not read: the offer then names no scope. The press takes no alert
  // group, so an unread alert part changes nothing here.
  const scopeUnread = (data?.unknown ?? []).some((type) => type !== 'alerts');
  // The press reads the investigations with the limit of the list, so its
  // number is exact when that limit cut the list. More can then wait, and the
  // line after the press says so. The number is a minimum only when the press
  // takes a type that the list could not read.
  const matchingUnread = scopeUnread && filter === null && !reason;
  const matchingCut = data?.matching_floor === true && (filter === null || filter === 'investigation') && !reason;
  const matchingWhole = matchingUnread
    ? undefined
    : shown && !headerFiltered
      ? wholeOfferWords(threats, shown.rule ?? 0, matchingCut)
      : matchingCut
        ? cutOfferWords(matchingTotal, matchingNoun)
        : undefined;
  const ruleSelected = selection.matching
    ? reason !== null || filter === null || filter === 'rule'
    : targets.some((t: BulkTarget) => t.type === 'rule');
  // The rows that a done press took, until a list read that started after the
  // press lands. The message showed, and the rows kept live buttons for 3 to
  // 5 s: a second press then took the same rule (NY2-08). A failed or a lost
  // read frees the rows, because soc-ai can leave a rule of the press.
  const [pressedRows, setPressedRows] = useState<readonly { keys: readonly string[] }[]>([]);
  const holdRows = useCallback((keys: readonly string[]) => {
    const hold = { keys };
    const free = () => setPressedRows((cur) => cur.filter((h) => h !== hold));
    setPressedRows((cur) => [...cur, hold]);
    readWaiters.current.push({ after: reads.current, resolve: free });
    window.setTimeout(free, 15_000);
  }, []);
  const pressedKeys = new Set(pressedRows.flatMap((h) => h.keys));
  const { clear: clearSelection } = selection;
  // The fold of the presses holds a line with Undo.
  const [pressUndo, setPressUndo] = useState(false);
  const { mode: demoMode } = useDemoCopy();
  // The rows of the list at the end of a press. The bar can call an older
  // callback after its poll.
  const selectableRows = useRef<readonly NeedsYouItem[]>([]);
  selectableRows.current = selectable;
  // The bulk bar announces the change of Needs you after each press, so
  // every list and count of the page reads again.
  const onBulkDone = useCallback(
    (press: BulkPress, pressed?: readonly BulkTarget[] | null) => {
      if (!pressClearsSelection(press)) return;
      // The bar names the records of its press. The selection can hold other
      // rows by then (NY2-08).
      // A press on the whole filter names none, and it takes each row.
      const took = pressed && new Set(pressed.map((t) => `${t.type}:${t.id}`));
      const rows = selectableRows.current.filter((item) => {
        const target = needsYouTarget(item, '');
        return !took || (target !== null && took.has(`${target.type}:${target.id}`));
      });
      holdRows(rows.map(closedKey));
      clearSelection();
    },
    [clearSelection, holdRows],
  );
  const groupSelect = (rows: readonly NeedsYouItem[], name: string) => {
    const keys = rows.filter((item) => item.type !== 'alerts' && !decidedKeys.has(closedKey(item))).map(closedKey);
    if (keys.length === 0) return null;
    const every = keys.every((key) => selection.isSelected(key));
    const some = !every && keys.some((key) => selection.isSelected(key));
    // A pressed row keeps its box off, and the box of the group its place.
    const free = keys.filter((key) => !pressedKeys.has(key));
    return (
      <Checkbox
        testId="needs-you-group-select"
        aria-label={`Select every row of the group: ${name}`}
        checked={every}
        // A part of the rows is in the selection. A closed fold shows no box of a row.
        indeterminate={some}
        disabled={free.length === 0}
        onChange={() => {
          for (const key of free) if (selection.isSelected(key) === every) selection.toggle(key);
        }}
      />
    );
  };
  // A type that the server could not read leaves the total a floor. The top
  // bar marks the same number with "+". The group limit of the alert read is
  // a floor of the total too: the total counts the alert groups (Y3).
  const unread = data ? needsYouUnreadWords(data.unknown) : null;
  // The alert read stopped at the group limit: each count that sums the item
  // of the alert groups is a floor. Under a filter the list counts the item
  // that it holds, and under a page window that item counts its own window
  // with its own floor (review of lane H 2026-12-15). The total keeps the
  // whole queue with the 7 days of the badge, so it keeps the floor of that
  // read.
  const weekFloor = alertFloorOf(count.data);
  const alertFloor = filtering && data ? listAlertFloor(data.items, count.data) : weekFloor;
  const floorOf = (rows: readonly NeedsYouItem[]) => alertFloor && rows.some((item) => item.type === 'alerts');
  // The facts of the rule strip, when the strip is on screen.
  const stripFacts =
    data?.rule_facts &&
    (filter === null || filter === 'rule') &&
    (data.rule_facts.rules > 0 || reason !== null || data.rule_facts.auto_ack_failed)
      ? data.rule_facts
      : null;
  // The strip stands at the head of Housekeeping, before the age sections:
  // its counts hold the rules of every age. It stood above the threats, and
  // its title and its button showed again at the rules (panel of 1.6.2, O4).
  // A list with no rule keeps it after the list: the rules can fall past the
  // limit of the list, and the chip of a reason with no item must stay.
  const stripInList = stripFacts !== null && items.some((item) => item.type === 'rule');
  // The strip holds the button of the rules, except under the filter Rules and
  // under a reason, which keep the rules open.
  const stripToggles = stripInList && filter !== 'rule' && reason === null;
  // With no facts of the server no strip shows, and the group holds the button.
  const groupOpens = !stripInList && !rulesShown && items.some((item) => item.type === 'rule');
  const olderWords = data && page.range === 'all' && !reason ? olderLineWords(data.older, filter, data.total_floor) : null;
  const ruleStrip = stripFacts && (
    <RuleStrip
      facts={stripFacts}
      reason={reason}
      onReason={setReason}
      open={rulesShown}
      onToggle={
        stripToggles
          ? () => {
              // The rows can start a screen further down, under the alert
              // groups of this week: the press goes to the first rule.
              const first = sections.flatMap(({ ages }) => ages.flatMap((a) => a.items)).find((i) => i.type === 'rule');
              setRulesOpen(!rulesOpen && first !== undefined);
              if (!rulesOpen && first) setFirstRule(queueRowId(first));
            }
          : null
      }
    />
  );
  // A closed rule group under the strip leaves the screen and stays in the
  // page.
  const closedByStrip = (group: NeedsYouGroup) => stripInList && !rulesShown && group === 'rule';
  const filteredWords = (read: NeedsYouList): string => {
    const scope = [
      filter ? needsYouTypeWords(filter) : '',
      needsYouWindowWords(page.range, page.custom),
      reason ? `with the hold reason ${ruleReasonLabel(reason).toLowerCase()}` : '',
    ]
      .filter(Boolean)
      .join(', ');
    // The limit of the investigations is no limit of another type.
    const investigationsCut = read.matching_floor === true && (filter === null || filter === 'investigation');
    const floor = unread !== null || floorOf(read.items);
    if (shown && page.range !== 'all') {
      // The time range scopes each count of the page, so the total is the sum
      // of the chips. The total of the server also held the threat decisions
      // and the rules of every age (NY2-03, E-04).
      const sum = threats + housekeeping;
      const sumFloor = floor || read.matching_floor === true;
      const partFloor = filter
        ? shown[filter] === null || (filter === 'alerts' && floorOf(read.items)) || investigationsCut
        : sumFloor;
      return filterSentenceWords(filter ? (shown[filter] ?? 0) : sum, filter && !reason && sum > 0 ? sum : null, scope, partFloor, sumFloor);
    }
    return filterSentenceWords(
      filter
        ? // The one item of the alert groups counts as one row.
          filter === 'alerts' ? items.length : (shown?.[filter] ?? items.length)
        : typeof read.matching === 'number'
          ? Math.max(0, read.matching + change)
          : read.items.length,
      Math.max(0, (read.window_total ?? read.total) + change),
      scope,
      floor || investigationsCut,
      // The whole of a window holds the groups of the window, so it has the
      // floor of the list.
      unread !== null ||
        read.total_floor === true ||
        (typeof read.window_total === 'number' ? floorOf(read.items) : weekFloor),
    );
  };
  // Show every item: the time filter all, no reason, the same type.
  const clearFilter = () =>
    setParams(
      (prev) => {
        const out = new URLSearchParams(prev);
        for (const key of ['range', 'from', 'to', 'reason']) out.delete(key);
        return out;
      },
      { replace: true },
    );

  return (
    // `beside-ask` (index.css): the page ends beside the open Ask soc-ai panel.
    <div ref={rootRef} className={pageFrame('list', 'beside-ask')}>
      {/* The header: the title and one sentence that states the two parts.
          Two counts at the right stated the same parts again (panel of
          1.6.2, O3). The order of the list follows the list, so the
          first screen holds the decisions (finding system-4). */}
      <PageHeader
        title="Needs you"
        tour="queue-header"
        className="mb-4"
        // The links stood in the filter row, and a count with two digits moved
        // them to a second row (visual dogfood, NY-15).
        actions={
          <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
            {/* The fold of the session receipts closes the list, about
                1,700 px down: two cold reviewers missed it after a reload
                (walk 3 2026-12-06, decide-x1). The line names the count of
                its rows and opens it. The fold reads the rows of the list:
                no count before the read. */}
            <DecidedFoldLink n={data ? foldCount(receipts.stored, listedKeys, filter, foldBack, foldRefused) : 0} />
            {/* The one map of the objects: the chart "How this flows". The
                link sat on the Dashboard tile (usability study 2026-11-22, A17). */}
            <FlowLink className="text-meta font-medium" />
            <GlossaryButton className="text-meta font-medium" />
          </div>
        }
        sentence={
          data && headerFiltered ? (
            <>
              <span data-testid="needs-you-total">
                {filteredWords(data)}
              </span>
              {unread && ' '}
              {unread && (
                <span data-testid="needs-you-unread" className="text-warn">
                  {unread}
                </span>
              )}
            </>
          ) : data ? (
            <>
              <span data-testid="needs-you-total">
                {headerParts(data) ??
                  needsYouTotalWords(
                  // A row that this tab decided leaves the total at the
                  // press, as it leaves the sidebar and the bell. The total
                  // changed only when the read dropped the row (finding
                  // queue-20). A held row that a put back opened again
                  // waits, and the read total left it out (decide-f4). The
                  // next read recounts.
                  Math.max(0, data.total + change),
                  unread !== null || data.total_floor === true || floorOf(data.items),
                )}
              </span>
              {unread && ' '}
              {unread && (
                <span data-testid="needs-you-unread" className="text-warn">
                  {unread}
                </span>
              )}
            </>
          ) : list.error ? (
            // A failed read has no count: the error below states it. The
            // loading bar stood on after the error (walk 3 2026-12-06,
            // decide-x9).
            null
          ) : (
            // The sentence holds its place while the list loads: a dim bar
            // of fixed width, so nothing moves when the count lands
            // (finding system-15).
            <PendingCount />
          )
        }
      />

      {/* The alert counts of the range, and what soc-ai did by itself in it
          (P-01 to P-03). A failed list read has no counts, and an older
          server sends none. */}
      {(data ? data.alerts !== undefined : !list.error) && (
        <NeedsYouCounts
          alerts={data?.alerts}
          rangeLabel={countsRangeLabel(page.range, page.custom)}
          read={data?.work ?? null}
          viewKey={page.window.key}
        />
      )}

      {/* The rows wait for the two notices. A notice past the limit of that
          wait moves no row. */}
      <LateNotice rowsShown={data !== null}>
        <SystemFaultLine system={system} />
        {/* A gap in the grid data makes the count of the alert groups short. The
            gaps are those of the last 24 hours, at each time filter. */}
        <NeedsYouGridGaps system={system} read={gaps.read} />
      </LateNotice>

      {/* The filter line stands while the list loads, so the list does not
          move down 37 px when it lands (walk 3 2026-12-06, decide-x8). The
          chips take the counts of the list, and the shell count until the
          list lands. */}
      {!(list.error && !data) && (
        <div className="mt-3 flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
          <FilterChips
            filter={filter}
            counts={shown ?? partCounts(count.data)}
            unknown={unknownTypes(data?.unknown, count.data?.unknown)}
            floors={{
              alerts: shown ? alertFloor : weekFloor,
              investigation: shown ? data?.matching_floor === true : investigationsFloor(count.data),
            }}
            search={params}
          />
          <TimeRangeFilter {...page.filterProps} />
        </div>
      )}
      {data && olderWords && (
        <p data-testid="needs-you-older" className="mt-2 text-meta text-text-2">
          {olderWords}{' '}
          <Button variant="quiet" data-testid="needs-you-older-show" onClick={() => page.set('older:30d')}>
            {olderShowWords(data.older, filter)}
          </Button>
        </p>
      )}
      {/* The banner keeps one place for the life of the page: a press of
          its bar keeps its poll, its progress line and Stop when the strip
          leaves the screen. */}
      <RuleBanner
        failed={stripFacts?.auto_ack_failed ?? null}
        bulkWindow={page.bulkWindow}
        onDone={(press) => {
          if (!pressClearsSelection(press)) return;
          // The press of the banner takes rules, whatever the selection is.
          holdRows(selectable.filter((item) => item.type === 'rule').map(closedKey));
          clearSelection();
        }}
      />
      {/* The one bar at the bottom of the window: the count, "Select all
          that match the filter", the verbs and Clear. It stays mounted: a
          press that works in the background shows its progress and Stop
          after the selection is clear. The tick moves no row (bulk-chat
          round 2). */}
      <BulkBar
        testId="needs-you-bulk"
        scope="needs_you"
        targets={targets}
        allMatching={selection.matching ? matchFilter : null}
        matchingTotal={matchingTotal}
        verbs={[...NEEDS_YOU_BULK_VERBS]}
        onDone={onBulkDone}
        selection={{
          count: selection.count,
          onClear: selection.clear,
          offPageCount: selection.offPageCount,
          onClearOffPage: selection.clearOffPage,
          matching: offerMatching
            ? {
                total: matchingTotal,
                floor: matchingUnread,
                noun: matchingNoun,
                whole: matchingWhole,
                active: selection.matching,
                // Needs you has no box in a head line that selects each row,
                // so the offer comes after the first tick. It came only after
                // the sixth group box (recheck of round 2, WALK-08).
                allVisibleSelected: selection.count > 0,
                onSelectAll: selection.selectMatching,
              }
            : undefined,
        }}
        foot={
          ruleSelected ? (
            <p data-testid="needs-you-bulk-note" className="max-w-[80ch] text-meta text-dim">
              {RULE_ALERTS_STAY_OPEN}
            </p>
          ) : null
        }
      />
      {list.loading && !data ? (
        <div className="mt-2 rounded-panel border border-border bg-surface-1">
          <SkeletonRows label="Reading what needs you" />
        </div>
      ) : list.error && !data ? (
        <div className="mt-3">
          <ErrorState error={list.error} onRetry={list.refetch} label="what needs you" />
        </div>
      ) : data ? (
        <>
          <Panel className="mt-2">
            {items.length === 0 ? (
              <EmptyState>
                {unread && (!filter || (data.unknown ?? []).includes(filter))
                  ? NEEDS_YOU_EMPTY_FLOOR
                  : filtering
                    ? NEEDS_YOU_FILTER_EMPTY
                    : filter
                      ? needsYouFilterEmpty(filter)
                      : NEEDS_YOU_EMPTY}
                {filtering && ' '}
                {filtering && (
                  <Button variant="quiet" data-testid="needs-you-filter-clear" onClick={clearFilter}>
                    {NEEDS_YOU_FILTER_CLEAR}
                  </Button>
                )}
                {/* The time of the read: "nothing" is true at a time
                    (walk 3 2026-12-06, decide-x9). */}{' '}
                <span data-testid="needs-you-empty-read" className="text-faint">
                  <TimeText text={`Checked at ${utcStamp(new Date(now).toISOString())}.`} />
                </span>
              </EmptyState>
            ) : (
              // Two parts, threat decisions and housekeeping, and in each part
              // "This week" and "Older" with a count (QU2). An age group with
              // no item is left out, and a part with one age group names the
              // age on the line of the part (finding queue-7). Inside an age
              // group one heading for each severity with its count, then the
              // leads, in the order of the server (P-05).
              <div data-testid="needs-you-list" data-tour="queue-list">
                {/* The demo note, once above the rows (review 2, finding 3). */}
                <DemoListNote
                  className="px-4 py-2"
                  show={items.some((item) => (item.actions ?? []).some((a) => a.reason === DEMO_ACTION_NOTE))}
                />
                {sections.map(({ part, ages }, p) => {
                  // The part heading names the part. The header states the
                  // count of each part: the count showed five times in the
                  // first screen (finding system-4).
                  const partHeading = (
                    <h2 data-testid="needs-you-part-heading" className="text-body font-semibold text-text">
                      {part === 'housekeeping' ? (
                        <Term term="Housekeeping">{needsYouPartHeading(part, null)}</Term>
                      ) : (
                        needsYouPartHeading(part, null)
                      )}
                    </h2>
                  );
                  const single = ages.length === 1;
                  const strip = stripInList && part === 'housekeeping' ? ruleStrip : null;
                  return (
                    <section
                      key={part}
                      aria-label={NEEDS_YOU_PART_LABEL[part]}
                      data-part={part}
                      className={p > 0 ? 'border-t border-border-strong' : ''}
                    >
                      <ButtonsFold
                        className="px-4 pb-1 pt-3"
                        // One fold for the page, on the first heading (P-06).
                        buttons={
                          p === 0
                            ? [
                                ...needsYouButtons(items, leads),
                                ...needsYouPageButtons({
                                  older: olderWords && olderShowWords(data.older, filter),
                                  rules: stripToggles || groupOpens ? (rulesShown ? 'open' : 'closed') : null,
                                  banner: !!stripFacts?.auto_ack_failed,
                                  countFirst: demoMode !== 'closed',
                                  selectable,
                                  selectAll: offerMatching && matchingTotal > 1,
                                  offPage: selection.offPageCount > 0,
                                  pressUndo,
                                  undos: receipts.stored.map((r) => r.undo),
                                }),
                              ]
                            : []
                        }
                        lead={
                          <div className={cn('flex flex-wrap items-baseline gap-x-3', p > 0 && 'px-4 pb-1 pt-3')}>
                            {partHeading}
                            {part === 'threat' && (
                              <span data-testid="needs-you-order" className="min-w-0 text-meta text-dim">
                                {NEEDS_YOU_ORDER}
                              </span>
                            )}
                          </div>
                        }
                      />
                      {strip}
                      {ages.map(({ age, items: aged, groups }) => (
                        <section
                          key={age}
                          aria-label={NEEDS_YOU_AGE_LABEL[age]}
                          data-age={age}
                          hidden={aged.every((item) => closedByStrip(needsYouGroupOf(item)))}
                        >
                          <div className={single ? 'px-4 pb-1' : 'border-t border-border-2 px-4 pb-0.5 pt-2.5'}>
                            <h3
                              data-testid="needs-you-age-heading"
                              className={single ? 'text-meta text-dim' : 'text-meta font-medium text-dim'}
                            >
                              {single
                                ? needsYouSingleAgeWords(age, page.range)
                                : needsYouAgeHeading(
                                    age,
                                    // The heading counts what it shows: the strip
                                    // counts the rules of a closed group.
                                    plusBack(
                                      itemsCount(waiting(aged.filter((i) => !closedByStrip(needsYouGroupOf(i)))), alertGroups),
                                      backIn(part, age) - (closedByStrip('rule') ? backIn(part, age, 'rule') : 0),
                                    ),
                                    floorOf(aged) || cutIn(aged),
                                  )}
                            </h3>
                          </div>
                          {groups.map(({ group, items: grouped, entries: placed }) => {
                            // The heading of a severity and of the leads
                            // counts the rows that wait (P-05). The header and
                            // the strip count the housekeeping, so its headings
                            // state a count over a decided row or for a floor.
                            const decidedHere = grouped.length - waiting(grouped).length;
                            // The strip states the title of the rules, so the
                            // heading of the open rules shows no second one
                            // (visual dogfood, NY-07).
                            const underStrip = stripInList && group === 'rule';
                            const floor = floorOf(grouped) || cutIn(grouped);
                            const n =
                              part === 'threat' || decidedHere > 0 || floor
                                ? groupCount(
                                    group,
                                    waiting(grouped).length + backIn(part, age, group),
                                    alertGroups,
                                    grouped.find((item) => item.type === 'alerts'),
                                  )
                                : null;
                            const select =
                              group !== 'rule' || rulesShown
                                ? groupSelect(
                                    grouped,
                                    // One group can stand under two ages, and
                                    // under two parts.
                                    rowName(NEEDS_YOU_GROUP_LABEL[group], NEEDS_YOU_AGE_LABEL[age], NEEDS_YOU_PART_LABEL[part]),
                                  )
                                : null;
                            return (
                            <section
                              key={group}
                              aria-label={NEEDS_YOU_GROUP_LABEL[group]}
                              data-group={group}
                              hidden={closedByStrip(group)}
                              className="border-t border-border-2 first-of-type:border-t-0"
                            >
                              <div className="flex items-baseline px-4 pb-0.5 pt-1.5">
                                {select && <span className="mr-2 self-center">{select}</span>}
                                {part === 'threat' && group !== 'lead' && (
                                  // The square of SeverityTag. No severity is hollow.
                                  <span
                                    aria-hidden
                                    className="mr-2 h-1.5 w-1.5 flex-none self-center rounded-none"
                                    style={
                                      group === 'none'
                                        ? { border: `1px solid ${SEVERITY.unknown.color}` }
                                        : { background: SEVERITY[group as Severity].color }
                                    }
                                  />
                                )}
                                <h4
                                  data-testid="needs-you-group-heading"
                                  className={underStrip ? 'sr-only' : 'text-meta font-medium text-text-2'}
                                >
                                  {needsYouGroupHeading(group, n, floor, decidedHere)}
                                </h4>
                                {underStrip && (
                                  // The check box and the heading have the whole name.
                                  <span aria-hidden data-testid="needs-you-rules-select-label" className="text-meta text-dim">
                                    {rulesSelectWords(select !== null, decidedHere)}
                                  </span>
                                )}
                                {/* With no facts of the server no strip shows, and the
                                    group holds the button. */}
                                {group === 'rule' && !rulesShown && !stripInList && (
                                  <Button
                                    variant="quiet"
                                    data-testid="needs-you-rules-show"
                                    className="ml-3"
                                    onClick={() => setRulesOpen(true)}
                                  >
                                    {SHOW_RULES}
                                  </Button>
                                )}
                              </div>
                              <ol hidden={group === 'rule' && !rulesShown}>
                                {/* The rows of a fold are siblings of its line, so a row keeps
                                    its element, and an open form its text, when a later read
                                    makes the fold. */}
                                {placed.flatMap((entry) => [
                                  entry.fold && (
                                    <FoldLine
                                      key={entry.key}
                                      line={entry.line}
                                      age={age}
                                      items={entry.items}
                                      wait={longestWait(waiting(entry.items), now)}
                                      decided={entry.items.length - waiting(entry.items).length}
                                      open={entry.open}
                                      onToggle={() => (entry.open ? folds.close(entry.key, entry.items) : folds.open(entry.key))}
                                      select={groupSelect(entry.items, rowName(foldHeadline(entry.items.length), entry.line))}
                                    />
                                  ),
                                  ...(entry.fold ? entry.items : [entry.item]).map((item) => {
                                    const fold = entry.fold ? (entry.visible.has(item) ? 'open' : 'closed') : null;
                                    return (
                                  <NeedsYouRow
                                    key={`${item.type}:${item.id}`}
                                    fold={fold}
                                    select={
                                      item.type === 'alerts' ? (
                                        <span />
                                      ) : (
                                        <Checkbox
                                          testId="needs-you-select"
                                          aria-label={`Select ${needsYouRowName(item)}`}
                                          checked={selection.isSelected(closedKey(item))}
                                          disabled={decidedKeys.has(closedKey(item)) || pressedKeys.has(closedKey(item))}
                                          onChange={() => selection.toggle(closedKey(item))}
                                        />
                                      )
                                    }
                                    selected={selection.isSelected(closedKey(item))}
                                    pressed={pressedKeys.has(closedKey(item))}
                                    ruleAck={
                                      // A rule of held alerts alone has nothing that this press
                                      // takes. Its step opens the rule.
                                      item.type === 'rule' && !((item.count ?? 0) === 0 && (item.heldAlerts ?? 0) > 0) ? (
                                        <RuleAckButton
                                          ruleName={item.title}
                                          count={ruleAckCount(item)}
                                          confident={item.confident ?? 0}
                                          bulkWindow={page.bulkWindow}
                                          reasons={reasons}
                                          alertsKnown={data?.rule_facts?.alerts_known !== false}
                                          onTruePositive={item.onTruePositive ?? 0}
                                          onDone={() => holdRows([closedKey(item)])}
                                        />
                                      ) : undefined
                                    }
                                    item={item}
                                    now={now}
                                    siblings={activitySiblings(item, listRows)}
                                    decidedKeys={decidedKeys}
                                    done={done}
                                    onDone={actionDone}
                                    onRestored={actionRestored}
                                    onJump={jump}
                                    closedRow={closedRows.get(closedKey(item)) ?? null}
                                    closeOps={closeOps}
                                    dismissed={[...dismissed.values()].filter((d) => closedKey(d.item) === closedKey(item))}
                                    onDismissed={actionDismissed}
                                    written={[...written.values()].filter((w) => closedKey(w.item) === closedKey(item))}
                                    onWritten={actionWritten}
                                    heldOut={held.has(item) && !closedRows.has(closedKey(item))}
                                    active={active === closedKey(item)}
                                    keyNote={active === closedKey(item) ? keyNote : null}
                                    lead={item.type === 'lead' ? (leads.get(item.id) ?? null) : null}
                                    who={who ?? null}
                                    heights={rowHeights}
                                    onRefused={receipts.drop}
                                  />
                                    );
                                  }),
                                ])}
                              </ol>
                            </section>
                            );
                          })}
                        </section>
                      ))}
                    </section>
                  );
                })}
              </div>
            )}
            {!stripInList && ruleStrip && <div className="border-t border-border-strong">{ruleStrip}</div>}
            <DecidedFold
              stored={receipts.stored}
              shown={listedKeys}
              filter={filter}
              refused={foldRefused}
              onRefused={refusedInFold}
              back={foldBack}
              onPutBack={putBackFromFold}
            />
            {/* The bulk presses of 7 days, with Undo: the toast is no
                longer the only undo of a press (dogfood 2026-12-16). */}
            <BulkPressFold onDone={onBulkDone} onUndoable={setPressUndo} />
          </Panel>
          <StandingRuleDecisions windowed={page.range !== 'all'} />
          {/* The order of the list explains a list: an empty list has no
              order to explain (walk 3 2026-12-06, decide-x9). */}
          {items.length > 0 && (
            <details data-testid="needs-you-scope" className="mt-4 text-meta text-faint">
              <summary className="cursor-pointer select-none font-medium text-dim hover:text-text">
                Order of the list
              </summary>
              {/* Short numbered steps: one paragraph of nine sentences was
                  hard to read (walk 3 2026-12-06, decide-x7). */}
              <ol className="mt-1 flex max-w-[80ch] list-decimal flex-col gap-1 pl-5">
                {NEEDS_YOU_SCOPE_STEPS.map((step) => (
                  <li key={step}>{step}</li>
                ))}
                {data.items.length >= NEEDS_YOU_LIMIT && <li>{`The list shows the first ${NEEDS_YOU_LIMIT} items.`}</li>}
              </ol>
            </details>
          )}
        </>
      ) : null}
    </div>
  );
}

/** Where the page keeps the open folds of a list for the Back button. */
export const queueFoldsKey = (search: string) => `${queueScrollKey(search)}.folds`;

/** The folds that a press opened, and the visible rows outside them. */
interface StoredFolds {
  open: string[];
  rows: string[];
}

const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((k): k is string => typeof k === 'string') : []);

function readFolds(key: string): StoredFolds {
  try {
    const stored = JSON.parse(sessionStorage.getItem(key) ?? '{}') as Partial<Record<keyof StoredFolds, unknown>> | null;
    return { open: strings(stored?.open), rows: strings(stored?.rows) };
  } catch {
    return { open: [], rows: [] };
  }
}

/** The folds of the rows with one sentence (panel of 1.6.2, O5). A fold is
 *  closed until a press opens it. A Back shows the rows that were on screen,
 *  so the highlighted row is on screen again.
 *
 *  A later read can make a fold of rows that the analyst sees, also of a row
 *  with an open form. No row leaves the screen without a press, so each such
 *  row stays. A sweep ends its investigations one at a time, so a row that was
 *  never on screen stays behind the line: one visible row opened the whole
 *  fold, and 18 new rows showed (review 1). `view` names the filter of the
 *  list, and a new filter is a new view. */
function useFolds(view: string) {
  const { search, state } = useLocation();
  const navigation = useNavigationType();
  const storeKey = queueFoldsKey(search);
  const [restored] = useState<StoredFolds>(() => {
    const back = navigation === 'POP' || (state as { back?: unknown } | null)?.back === true;
    return back ? readFolds(storeKey) : { open: [], rows: [] };
  });
  const [pressed, setPressed] = useState<ReadonlySet<string>>(() => new Set(restored.open));
  const shown = useRef({ view, rows: new Set(restored.rows) });
  if (shown.current.view !== view) shown.current = { view, rows: new Set() };
  return {
    isVisible: (key: string, item: NeedsYouItem): boolean => pressed.has(key) || shown.current.rows.has(closedKey(item)),
    open: (key: string) => setPressed((cur) => new Set(cur).add(key)),
    close: (key: string, items: readonly NeedsYouItem[]) => {
      for (const item of items) shown.current.rows.delete(closedKey(item));
      setPressed((cur) => new Set([...cur].filter((k) => k !== key)));
    },
    /** Record the rows on screen, and the visible rows of each fold. The key is
     *  null for a row outside a fold. Null before the read. */
    useShown: (rows: readonly NeedsYouItem[], folds: readonly { key: string | null; rows: readonly string[] }[] | null) => {
      const stored =
        folds &&
        JSON.stringify({
          open: folds.flatMap((f) => (f.key !== null && pressed.has(f.key) ? [f.key] : [])),
          rows: folds.filter((f) => f.key === null || !pressed.has(f.key)).flatMap((f) => f.rows),
        } satisfies StoredFolds);
      // In the commit: a late record would undo the press that hides the rows.
      useLayoutEffect(() => {
        for (const item of rows) shown.current.rows.add(closedKey(item));
      });
      useEffect(() => {
        if (stored === null) return;
        try {
          sessionStorage.setItem(storeKey, stored);
        } catch {
          /* no storage: Back shows closed folds */
        }
      }, [stored, storeKey]);
    },
  };
}

/** The line of the investigations with one sentence: the count, the sentence
 *  one time, and the rules. Its rows follow it. */
function FoldLine({
  line,
  age,
  items,
  wait,
  decided,
  open,
  onToggle,
  select,
}: {
  line: string;
  age: NeedsYouAge;
  items: readonly NeedsYouItem[];
  /** The longest wait of the rows that still wait (visual dogfood, NY-24). */
  wait: ReturnType<typeof longestWait>;
  /** The rows that this tab decided. */
  decided: number;
  open: boolean;
  onToggle: () => void;
  select: ReactNode;
}) {
  const words = open ? 'Hide the investigations' : 'Show the investigations';
  return (
    <Row
      data-testid="needs-you-fold"
      stateWidth="wide"
      lines="two"
      select={select ?? <span />}
      headline={foldHeadline(items.length, decided)}
      // The heading states the severity: a fold holds one severity.
      state={<VerdictPill verdict={(items[0].verdict ?? null) as Verdict} showConf={false} />}
      sentence={<span data-testid="needs-you-fold-line">{line}</span>}
      notes={
        <span data-testid="needs-you-fold-rules" className="max-w-[80ch] break-words text-meta text-dim">
          {foldRuleWords(items)}
        </span>
      }
      decision={
        <Button
          variant="secondary"
          data-testid="needs-you-fold-toggle"
          aria-expanded={open}
          aria-label={`${words}: ${rowName(line.replace(/\.$/, ''), NEEDS_YOU_AGE_LABEL[age])}`}
          onClick={onToggle}
          icon={<ChevronRight size={13} style={{ transform: open ? 'rotate(90deg)' : 'none' }} />}
        >
          {words}
        </Button>
      }
      decisionLabel={foldHeadline(items.length)}
      waitAge={
        wait && (
          <span data-testid="needs-you-fold-wait" data-old={wait.old} className="whitespace-nowrap">
            <span className="font-normal text-faint">Longest wait</span> {wait.text}
          </span>
        )
      }
      waitOld={wait?.old}
      waitTitle={wait ? timeTitle(wait.since) : undefined}
    />
  );
}

/** The part of the count that an item of each type moves. The one item of
 *  the alert groups counts its groups and moves no part. */
const MARK_PART: Partial<Record<NeedsYouItem['type'], MarkPart>> = {
  campaign: 'campaigns',
  investigation: 'investigations_waiting',
  lead: 'leads_needing_decision',
  rule: 'rules_waiting',
};

/** Mark the count at each decision of this tab, and at each undo. The
 *  sentence and the group headings moved at the press, and the header, the
 *  type filters, the sidebar and the bell kept the old total for the 1 to
 *  3 s of the read (findings queue-20 and rq-4). Every surface reads the
 *  one count with the marks (lib/needsYou.tsx), so all of them move at
 *  once. A row that became decided takes 1 off its part. A decided row that
 *  waits again, and is still on the list, puts the 1 back. A row that left
 *  the list moves nothing: the read of the server states it.
 *
 *  The marks go in the commit of the render that decided the row. A mark
 *  takes the epoch of the count at its call. A passive effect can run after
 *  the next write announced its change, for example the change of an Undo.
 *  The -1 of a Dismiss then took the epoch of its Undo, and the landed read
 *  already held the Dismiss. The header and the type filter read 1 while
 *  the list held 2 (loaded run 2026-12-06). */
function useCountMarks(
  rows: readonly NeedsYouItem[],
  decidedKeys: ReadonlySet<string>,
  mark: ((part: MarkPart, delta: 1 | -1) => void) | undefined,
) {
  const marked = useRef<ReadonlyMap<string, MarkPart>>(new Map());
  useLayoutEffect(() => {
    if (!mark) return;
    const listed = new Set(rows.map(closedKey));
    const now = new Map<string, MarkPart>();
    for (const item of rows) {
      const part = MARK_PART[item.type];
      if (part && decidedKeys.has(closedKey(item))) now.set(closedKey(item), part);
    }
    for (const [key, part] of now) if (!marked.current.has(key)) mark(part, -1);
    for (const [key, part] of marked.current) if (!now.has(key) && listed.has(key)) mark(part, 1);
    marked.current = now;
  });
}

/** The sentence under the shortcut sheet on Needs you. */
export const NEEDS_YOU_KEY_NOTE =
  'The row keys act on the highlighted item. Escalate asks a confirm first. On an investigation, h writes at once. On a true positive, d asks a confirm first. On each other investigation, d writes at once. Press u to undo. On a lead, d opens the Dismiss form and writes nothing. The keys do not fire while you type in a field.';

/** Where the page keeps the highlighted row of a list for the Back button. */
export const queueActiveKey = (search: string) => `${queueScrollKey(search)}.at`;

function storeActive(key: string, row: string | null) {
  try {
    if (row) sessionStorage.setItem(key, row);
    else sessionStorage.removeItem(key);
  } catch {
    /* no storage: Back shows no highlight */
  }
}

function readActive(key: string): string | null {
  try {
    return sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

/** A control of the page: a key on it belongs to the control. */
/** A surface outside the rows that owns its own arrow keys: the Help menu,
 *  the bell panel, a picker list. */
const POPUP = '[role="menu"], [role="dialog"], [role="listbox"]';
/** The Cancel of an open confirm or form of a row. */
const OPEN_FORM = 'button[aria-label^="Cancel: "]';
const CONTROL = 'a, button, summary, select, input, textarea, [role="button"], [role="dialog"], [role="menu"]';

/** The index of the visible row beside the line of a fold: the first row after
 *  it for j, or the last row before it for k. -1 when there is none. */
function rowBeside(fold: Element, rows: readonly NeedsYouItem[], delta: 1 | -1): number {
  const side = delta > 0 ? Node.DOCUMENT_POSITION_FOLLOWING : Node.DOCUMENT_POSITION_PRECEDING;
  const isBeside = (item: NeedsYouItem) => {
    const el = document.getElementById(queueRowId(item));
    return !!el && (fold.compareDocumentPosition(el) & side) !== 0;
  };
  if (delta > 0) return rows.findIndex(isBeside);
  for (let i = rows.length - 1; i >= 0; i -= 1) if (isBeside(rows[i])) return i;
  return -1;
}

/** The row keys of the decide loop (finding queue-17): j and k move the
 *  highlight, Enter opens the item, and h, e and d press the decision of the
 *  row. A key that writes presses the button of the row, so the confirm, the
 *  scope read and the receipt of the button stay. The keys use the guard
 *  order of the Alerts keys (lib/triageKeys.ts). The page lists the row keys
 *  in the shell shortcut sheet, and "?" opens that sheet. The page had its
 *  own copy of the sheet, a second help surface. */
function useQueueKeys(ordered: readonly NeedsYouItem[]) {
  const shell = useOptionalShell();
  const navigate = useNavigate();
  const { search, state } = useLocation();
  const routerNavigation = useNavigationType();
  // The back link of a page is a PUSH with the state { back: true }. It means
  // Back, as in lib/pageScroll.ts. The list put the scroll place back after
  // that link and no highlight (release 1.6.1, navigation check).
  const navigation = (state as { back?: unknown } | null)?.back === true ? 'POP' : routerNavigation;
  const [active, setActiveState] = useState<string | null>(null);
  // The line of a decision key that found no step on the highlighted row.
  const [keyNote, setKeyNote] = useState<{ row: string; text: string } | null>(null);
  const keyHelpOpen = shell?.shortcutsOpen ?? false;
  useRowKeyHelp(NEEDS_YOU_ROW_KEY_HELP, NEEDS_YOU_KEY_NOTE);
  const orderedRef = useRef(ordered);
  orderedRef.current = ordered;
  const activeRef = useRef(active);
  activeRef.current = active;
  const storeKey = queueActiveKey(search);
  const storeKeyRef = useRef(storeKey);
  storeKeyRef.current = storeKey;
  // The line of a fold that took the last press or focus. It is no row, so it
  // holds no highlight, and it keeps the place for the next j or k.
  const foldRef = useRef<Element | null>(null);
  // Each move of the highlight is stored in the session, so a Back puts the
  // highlight back with the scroll place. Back restored the scroll and no
  // highlight, and the next j went to the first row and scrolled the page
  // up (walk 2 2026-12-06, decide-w2).
  const setActive = useCallback((row: string | null) => {
    activeRef.current = row;
    setActiveState(row);
    storeActive(storeKeyRef.current, row);
  }, []);
  // A Back or a Forward puts the stored highlight back once the list is on
  // screen. A fresh open starts with no highlight. A stored row that the
  // list no longer holds is ignored.
  const restoreDecided = useRef<string | null>(null);
  useEffect(() => {
    if (restoreDecided.current === storeKey || ordered.length === 0) return;
    restoreDecided.current = storeKey;
    if (navigation !== 'POP') return;
    const stored = readActive(storeKey);
    if (stored && ordered.some((item) => closedKey(item) === stored)) {
      activeRef.current = stored;
      setActiveState(stored);
    }
  }, [ordered, navigation, storeKey]);
  // A press or a focus outside the highlighted row moves the highlight to
  // the row of the target, or clears it. A key then never writes to a row
  // that the analyst left: h with the bell open marked row 1 as handled
  // (code review 2026-12-06, queue-r3).
  useEffect(() => {
    const follow = (e: Event) => {
      const target = e.target instanceof Element ? e.target : null;
      if (!target || target === document.body) return;
      // A modal dialog keeps the place. The dialog stops the row keys while
      // it is open, and on close the focus goes back to its opener, which
      // then moves the highlight. The focus of the dialog took the highlight
      // on each open, and the row was lost under the dialog (CI 4233).
      if (target.closest('[aria-modal="true"]')) return;
      const rowEl = target.closest<HTMLElement>('[data-testid="needs-you-item"]');
      const row = rowEl ? orderedRef.current.find((item) => queueRowId(item) === rowEl.id) : undefined;
      // A press on plain page space or on the scroll bar keeps the place.
      // It cleared the highlight, and the next j went back to the first row
      // and scrolled up (skeptic round 4, queue-r3). Only a control, a
      // dialog or a menu outside the rows takes the highlight away.
      if (!row && !target.closest(CONTROL)) return;
      foldRef.current = row ? null : target.closest('[data-testid="needs-you-fold"]');
      const next = row ? closedKey(row) : null;
      if (next !== activeRef.current) setActive(next);
    };
    document.addEventListener('focusin', follow);
    document.addEventListener('pointerdown', follow);
    return () => {
      document.removeEventListener('focusin', follow);
      document.removeEventListener('pointerdown', follow);
    };
  }, [setActive]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // A key that a menu, a dialog or a field already handled is theirs.
      // ArrowDown in the open Help menu moved the focus to row 0 and out of
      // the menu (skeptic round 4).
      if (e.defaultPrevented) return;
      const rows = orderedRef.current;
      const at = rows.findIndex((item) => closedKey(item) === activeRef.current);
      const action = resolveQueueKey(e, {
        paletteOpen: shell?.paletteOpen ?? false,
        modalOpen: shell?.modalOpen ?? false,
        keyHelpOpen,
        targetIsEditable: isEditableTarget(e.target as HTMLElement | null),
        rowCount: rows.length,
        hasFocusedRow: at >= 0,
      });
      // The shell sheet owns "?" and the Escape that closes it.
      if (!action || action.kind === 'open-help' || action.kind === 'close-help') return;
      if (action.kind === 'move') {
        const target = e.target instanceof Element ? e.target : null;
        const inRows = target?.closest('[data-testid="needs-you-item"]');
        if (!inRows && target?.closest(POPUP)) return;
      }
      if (action.kind !== 'move') {
        // A key on a control belongs to the control. Enter on "Open the
        // case" in the confirm of an escalate opened the investigation and
        // wrote no case (code review 2026-12-06, queue-r1). Enter opens the
        // row only from the row itself or from no control. A letter key
        // acts on a control inside the highlighted row only. The key o acts
        // there too: it did nothing with the focus on Dismiss (obs-10).
        const item = rows[at];
        const el = item ? document.getElementById(queueRowId(item)) : null;
        const target = e.target instanceof Element ? e.target : null;
        // The skip link and a page change put the focus on the main region. It
        // is no control, so Enter opens the highlighted row from there too.
        const onPage = !target || target === document.body || target === el || target.id === 'main-content';
        if (action.kind === 'open' && e.key === 'Enter' && !onPage) return;
        if (!onPage && target?.closest(CONTROL) && !el?.contains(target)) return;
        // An open confirm or form of the row holds a Cancel. The key o would
        // leave the page and lose the reason in it, wherever in the row the
        // focus is.
        if (action.kind === 'open' && el?.querySelector(OPEN_FORM)) return;
      }
      e.preventDefault();
      // A held key moves the highlight and does nothing else, as on Alerts. A
      // held d dismissed each action of the row.
      if (e.repeat && action.kind !== 'move') return;
      setKeyNote(null);
      if (action.kind === 'move') {
        const fold = at < 0 && foldRef.current?.isConnected ? foldRef.current : null;
        const next = rows[fold ? rowBeside(fold, rows, action.delta) : nextFocusIndex(at, action.delta, rows.length)];
        if (!next) return;
        setActive(closedKey(next));
        const el = document.getElementById(queueRowId(next));
        el?.scrollIntoView({ block: 'nearest' });
        el?.focus({ preventScroll: true });
        return;
      }
      const item = rows[at];
      const el = item ? document.getElementById(queueRowId(item)) : null;
      if (!item || !el) return;
      if (action.kind === 'open') return navigate(item.href);
      const selector =
        action.kind === 'handled'
          ? '[data-testid="needs-you-item-mark-handled"]'
          : action.kind === 'escalate'
            ? '[data-key-action="escalate"]'
            : action.kind === 'undo'
              ? '[role="note"] [data-key-action="undo"]'
              : '[data-key-action="dismiss"]';
      const button = el.querySelector<HTMLButtonElement>(`${selector}:not([disabled])`);
      // A key with no step on the row states so on the row, in one polite
      // line. It did nothing and gave no sign (review 2026-12-06, decide-f2).
      if (!button) return setKeyNote({ row: closedKey(item), text: queueKeyMiss(action.kind, item.type) });
      // The key d on a true positive opens the confirm of the Dismiss, as a
      // press of the button does (review 2 B5, panel of 1.6.2, M1).
      if (button.dataset.keyConfirm === 'true') button.dispatchEvent(new CustomEvent(KEY_DISMISS_EVENT));
      else button.click();
      // The receipt and its undo stay clear of the lower edge of the
      // screen: after the key h the undo was cut by the edge (walk 3
      // 2026-12-06, decide-x14). The row has a lower scroll margin.
      requestAnimationFrame(() => el.scrollIntoView({ block: 'nearest' }));
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [shell?.paletteOpen, shell?.modalOpen, keyHelpOpen, navigate, setActive]);
  return { active, keyNote: keyNote && keyNote.row === active ? keyNote.text : null };
}

/** True when the Alerts read of the needs-you window stopped at the group
 *  limit of the grid: the alert part, and each count that sums it, is a
 *  floor. The bell marked "200+ alert groups", and the header, the headings
 *  and the chip of this page stated 200 (review 2026-11-23, X1). */
function alertFloorOf(data: ReturnType<typeof useNeedsYouCount>['data']): boolean {
  return data?.alert_floor === true && typeof data.untriaged_groups === 'number';
}

/** True when the count of the alert groups in a filtered list is a floor.
 *  An item that counts its own window states its own floor. The floor of
 *  the 7 day read marked an exact count of the window, and an exact 7 day
 *  read left a floor of the window unmarked (review of lane H 2026-12-15).
 *  A list with no item of the alert groups counts none. An item with no
 *  count states the 7 days of the one needs-you count. */
function listAlertFloor(items: readonly NeedsYouItem[], data: ReturnType<typeof useNeedsYouCount>['data']): boolean {
  const item = items.find((i) => i.type === 'alerts');
  if (!item) return false;
  if (typeof item.count === 'number') return item.floor === true;
  return alertFloorOf(data);
}

/** The header sentence under a filter. The count of the list and the total
 *  of the queue can differ in their floor: under a reason filter the list
 *  counts no alert group, and the total counts the 7 days of the badge.
 *  A null total states the count alone. An older server sends no count of a
 *  type: the whole is then `window_total`, with the groups of the window, so
 *  the part is never larger than the whole (integrated review 2026-12-15). */
function filterSentenceWords(
  matching: number,
  total: number | null,
  scope: string,
  matchingFloor: boolean,
  totalFloor: boolean,
): string {
  if (total !== null && matchingFloor === totalFloor) return needsYouFilterSentence(matching, total, scope, matchingFloor);
  const n = (v: number) => v.toLocaleString('en-US');
  const whole = total === null ? '' : ` of ${totalFloor ? 'at least ' : ''}${n(total)}`;
  const head = `${matchingFloor ? 'At least ' : ''}${n(matching)}${whole} ${(total ?? matching) === 1 ? 'item' : 'items'}`;
  return scope ? `${head}, ${scope}.` : `${head}.`;
}

/** The counts of the list by type, with the changes of this tab. Null for a
 *  type that the list could not read: its chip shows "?". */
function shownCounts(
  counts: Partial<Record<string, number>>,
  unknown: readonly NeedsYouItemType[],
  changeOf: (type: NeedsYouItemType) => number,
): Record<NeedsYouFilter, number | null> {
  const of = (type: NeedsYouItemType) =>
    unknown.includes(type) ? null : Math.max(0, (counts[needsYouCountKey(type)] ?? 0) + changeOf(type));
  return {
    campaign: of('campaign'),
    investigation: of('investigation'),
    lead: of('lead'),
    alerts: of('alerts'),
    rule: of('rule'),
  };
}

/** The line after a press on a list that the limit of the read cut. */
const MORE_CAN_WAIT = ' More investigations can wait.';

/** The bulk offer and the line of its selection with no filter: "Select all
 *  31: 29 threat decisions and 2 rules". `cut` states that more investigations
 *  can wait than the press takes. The number of the press stays exact. */
function wholeOfferWords(threats: number, rules: number, cut: boolean): { offer: string; selected: string } {
  const n = (v: number, one: string, many: string) => `${v.toLocaleString('en-US')} ${v === 1 ? one : many}`;
  const more = cut ? MORE_CAN_WAIT : '';
  const t = n(threats, 'threat decision', 'threat decisions');
  const r = n(rules, 'rule', 'rules');
  if (threats > 0 && rules > 0) {
    const all = (threats + rules).toLocaleString('en-US');
    return { offer: `Select all ${all}: ${t} and ${r}`, selected: `All ${all} are selected: ${t} and ${r}.${more}` };
  }
  const one = rules > 0 ? r : t;
  // A later read can leave one item while the press on the list still stands.
  const selected = threats + rules === 1 ? `${one} is selected.` : `All ${one} are selected.`;
  return { offer: `Select all ${one}`, selected: `${selected}${more}` };
}

/** The same words under a filter, for a list that the limit of the read cut.
 *  More items can match the filter, so the words name the list. */
function cutOfferWords(total: number, noun = 'items'): { offer: string; selected: string } {
  const all = `${total.toLocaleString('en-US')} ${noun} of this list`;
  return { offer: `Select all ${all}`, selected: `All ${all} are selected.${MORE_CAN_WAIT}` };
}

/** True when the shell count and the list state other sums of a part. Both
 *  sides hold the changes of this tab. A part that the shell count could not
 *  read proves no difference. */
function countsDiffer(
  data: ReturnType<typeof useNeedsYouCount>['data'],
  threats: number,
  housekeeping: number,
): boolean {
  if (typeof data?.threat_decisions !== 'number' || typeof data.housekeeping_decisions !== 'number') return false;
  if (data.unknown.some((key) => key === 'untriaged_groups' || Object.values<string>(MARK_PART).includes(key))) return false;
  return data.threat_decisions !== threats || data.housekeeping_decisions !== housekeeping;
}

/** Bring the menu and the page into step. The shell count and the list poll
 *  on timers of their own, so a verdict of a sweep reached one of them up to
 *  60 s before the other (panel of 1.6.2, M13). A difference that lasts reads
 *  the older of the two again. The shell count reads again when the tab
 *  becomes visible, and the list did not: it now does the same. Both paths
 *  share one limit of one extra read in 60 s, so a lasting difference of the
 *  server cannot loop. */
function useCountsInStep(
  differ: boolean,
  list: { loading: boolean; lastUpdated: number | null; refetch: () => void },
  count: ReturnType<typeof useNeedsYouCount>,
) {
  const extraAt = useRef(Number.NEGATIVE_INFINITY);
  const readAgain = useCallback((read: () => void) => {
    if (document.hidden || Date.now() - extraAt.current < REFETCH_MS) return;
    extraAt.current = Date.now();
    read();
  }, []);
  const { loading, lastUpdated, refetch } = list;
  const { loadedAt, refetch: refetchCount } = count;
  useEffect(() => {
    if (!differ || loading) return;
    const timer = window.setTimeout(
      () => readAgain((loadedAt ?? 0) <= (lastUpdated ?? 0) ? refetchCount : refetch),
      COUNT_SETTLE_MS,
    );
    return () => window.clearTimeout(timer);
  }, [differ, loading, loadedAt, lastUpdated, refetch, refetchCount, readAgain]);
  useEffect(() => {
    const onVisible = () => readAgain(refetch);
    document.addEventListener('visibilitychange', onVisible);
    return () => document.removeEventListener('visibilitychange', onVisible);
  }, [readAgain, refetch]);
}

/** The count of a group heading. The one item of the alert groups counts
 *  its groups: under a page window the item states the groups of its own
 *  window in `count` (lane D2), and with no window the count is the one
 *  count of the list; null when that is not read. Each other group counts its
 *  items. */
function groupCount(
  group: NeedsYouGroup,
  items: number,
  alertGroups: number | null,
  alertItem?: NeedsYouItem,
): number | null {
  if (group !== 'alerts') return items;
  return typeof alertItem?.count === 'number' ? alertItem.count : alertGroups;
}

/** The count of an age group: each item once, and the item of the alert
 *  groups counts its groups. Null when that count is not read. */
function itemsCount(items: readonly NeedsYouItem[], alertGroups: number | null): number | null {
  const others = items.filter((item) => item.type !== 'alerts').length;
  const alertItem = items.find((item) => item.type === 'alerts');
  return alertItem ? sumCounts([others, groupCount('alerts', 1, alertGroups, alertItem)]) : others;
}

/** A count with the items that a put back from the fold sent back. */
function plusBack(n: number | null, back: number): number | null {
  return n === null ? null : n + back;
}

/** The sum of some counts, or null when one is not known. */
function sumCounts(counts: readonly (number | null)[]): number | null {
  return counts.some((n) => n === null) ? null : counts.reduce<number>((s, n) => s + (n ?? 0), 0);
}

/** The count of each type, from the one needs-you count. Null when the count
 *  is not read or a part is unknown. */
function partCounts(data: ReturnType<typeof useNeedsYouCount>['data']): Record<NeedsYouFilter, number | null> {
  return {
    campaign: campaignsWaiting(data),
    investigation: investigationsWaiting(data),
    lead: needsYouPart(data, 'leads_needing_decision'),
    alerts: needsYouPart(data, 'untriaged_groups'),
    rule: rulesWaiting(data),
  };
}

/** The types whose count soc-ai could not read, from the list and from the
 *  shell count. Empty before the first read. */
function unknownTypes(
  list: readonly NeedsYouItemType[] | undefined,
  parts: readonly string[] | undefined,
): ReadonlySet<NeedsYouItemType> {
  const partOf = (type: NeedsYouItemType) => (type === 'alerts' ? 'untriaged_groups' : (MARK_PART[type] ?? ''));
  return new Set([
    ...(list ?? []),
    ...NEEDS_YOU_FILTERS.map((f) => f.type).filter((type) => (parts ?? []).includes(partOf(type))),
  ]);
}

/** The other items of the queue on the activity of an item: the items with
 *  the same related group. One activity gave a true positive and a "needs
 *  more info" verdict in two groups of the list with no link (usability
 *  study 2026-11-22, B1). */
export function activitySiblings(item: NeedsYouItem, all: readonly NeedsYouItem[]): NeedsYouItem[] {
  if (!item.relatedGroupId) return [];
  return all.filter(
    (other) => other !== item && other.relatedGroupId === item.relatedGroupId && !(other.type === item.type && other.id === item.id),
  );
}

/** One chip for each type and one for every item. Each chip is a link to
 *  the page with its filter, and the chip of the filter in force is lit. */
/** The link of a type chip. It keeps the time filter of the page: a chip
 *  dropped the window of the page. It keeps the reason for every type and
 *  for Rules. A reason keeps the rule items only, so a chip of another type
 *  drops it, and its list is not empty for that cause. */
function chipLink(search: URLSearchParams | undefined, type: NeedsYouFilter | null): string {
  const out = new URLSearchParams(search);
  if (type) out.set('type', type);
  else out.delete('type');
  if (type !== null && type !== 'rule') out.delete('reason');
  const qs = out.toString();
  return qs ? `/needs-you?${qs}` : '/needs-you';
}

/** The page with every type at the same time filter: the target of a jump
 *  that a type filter or a reason hides. */
function jumpLink(search: URLSearchParams | undefined): string {
  const out = new URLSearchParams(search);
  out.delete('type');
  out.delete('reason');
  const qs = out.toString();
  return qs ? `/needs-you?${qs}` : '/needs-you';
}

function FilterChips({
  filter,
  counts,
  unknown,
  floors,
  search,
}: {
  filter: NeedsYouFilter | null;
  counts: Record<NeedsYouFilter, number | null>;
  /** The types that soc-ai could not read. Their chip shows "?", as the menu
   *  does (visual dogfood, NY-25). */
  unknown: ReadonlySet<NeedsYouItemType>;
  /** The counts that are minimums: the grid stopped at its group limit, or more
   *  investigations can wait than soc-ai read. */
  floors: Partial<Record<NeedsYouFilter, boolean>>;
  /** The params of the page, so a chip keeps the time filter. */
  search?: URLSearchParams;
}) {
  // A filter is a selection: the one filter chip of the console
  // (ListToolbar filterChipClass). The lit chip took an accent wash here,
  // a look apart from the other filter rows (seams 2026-12-06, S8).
  const chip = filterChipClass;
  return (
    <nav aria-label="Filter the list by type" data-testid="needs-you-filters" className="flex flex-wrap gap-1">
      <Link to={chipLink(search, null)} aria-current={filter === null ? 'page' : undefined} className={chip(filter === null)}>
        Every type
      </Link>
      {NEEDS_YOU_FILTERS.map(({ type, label }) => {
        const n = counts[type];
        return (
          <Link
            key={type}
            to={chipLink(search, type)}
            data-testid={`needs-you-filter-${type}`}
            aria-current={filter === type ? 'page' : undefined}
            className={chip(filter === type)}
          >
            {label}
            {typeof n === 'number' && (
              <span className={filterChipCountClass(filter === type)}>
                {n.toLocaleString()}
                {floors[type] && '+'}
              </span>
            )}
            {n === null && unknown.has(type) && <span className={filterChipCountClass(filter === type)}>?</span>}
          </Link>
        );
      })}
    </nav>
  );
}

/** A row action of the queue in the shape of the waiting-action line. */
function waitingActionOf(a: NeedsYouRowAction): WaitingAction {
  return {
    id: a.actionId,
    index: a.index,
    type: a.type as WaitingAction['type'],
    label: a.label,
    target: a.target,
    targetType: a.targetType as WaitingAction['targetType'],
    // The row states the bottom line of the verdict. The action states its write.
    rationale: a.writes,
    executable: a.executable,
    reason: a.reason,
  };
}

/** The bottom line of a row, as one sentence, and the rest of the text. The
 *  server sends the verdict text of an investigation as `headline`. A stored
 *  headline can hold the whole summary, and the row then printed a paragraph
 *  of 10 lines. The row states the first sentence. The rest is in the
 *  expanded row. No text is cut: each part shows whole. */
export function rowBottomLine(item: Pick<NeedsYouItem, 'headline'>): { line: string; rest: string; setBy: string | null } {
  if (!item.headline) return { line: '', rest: '', setBy: null };
  // The stored form of an analyst verdict leads with "Verdict set by <name>:".
  // The row states the person in its dim line (finding queue-9).
  const { by, text } = verdictSetBy(item.headline);
  const { headline, body } = splitHeadline(text, text);
  // The document ids and the context keys of the model leave the line: the
  // expanded row cites the evidence (finding queue-9).
  return { line: needsYouHeadline(plainHeadline(headline).text), rest: plainText(body), setBy: by };
}

/** The line of a close whose answer held no line. */
export const CLOSED_NO_VERDICT_LINE = 'You closed this investigation with no verdict.';

/** The result of one close with no verdict, as the page keeps it. */
interface ClosedRow {
  /** The item as the list showed it at the close. */
  item: NeedsYouItem;
  /** The place of the row in the list at the close. */
  index: number;
  line: string;
  canPutBack: boolean;
  /** The number of the last list read that started before a put back. Null
   *  while the item is closed. */
  putBack: number | null;
  /** The write that the put back undoes: a close with no verdict, a mark
   *  of "Mark as handled" (owner decision 2026-11-23), or a Dismiss or a
   *  close of a lead, whose undo reopens the lead (round 3, Q3). */
  undo: 'close' | 'handled' | 'lead';
  /** The time of the decision, ISO-8601 UTC, when the line names none. */
  at?: string;
}

/** The writes of the page to the rows of a close and of a mark. */
interface CloseOps {
  /** `colleague`: another person decided first. The row shows the receipt, and
   *  the session stores none, because this person did not decide (NY-05). */
  closed: (
    item: NeedsYouItem,
    line: string,
    undo: ClosedRow['undo'],
    canPutBack?: boolean,
    at?: string,
    colleague?: boolean,
  ) => void;
  canPutBack: (item: NeedsYouItem, canPutBack: boolean) => void;
  putBack: (item: NeedsYouItem) => void;
}

const closedKey = (item: Pick<NeedsYouItem, 'type' | 'id'>) => `${item.type}:${item.id}`;

/** One action that this tab dismissed, as the page keeps it. */
interface DismissedLine {
  /** The row of the action as the list showed it at the Dismiss. */
  item: NeedsYouItem;
  /** The place of the row in the list at the Dismiss. */
  index: number;
  action: NeedsYouRowAction;
  /** The number of the last list read that started before the Dismiss. */
  before: number;
  /** The number of the last list read that started before an Undo. Null
   *  while the action is dismissed. */
  restored: number | null;
  /** The time of the Dismiss, ISO-8601 UTC. */
  at?: string;
}

/** One action that this tab wrote to Security Onion, as the page keeps it. */
interface WrittenLine {
  /** The row of the action as the list showed it at the write. */
  item: NeedsYouItem;
  /** The place of the row in the list at the write. */
  index: number;
  action: NeedsYouRowAction;
  /** The number of the last list read that started before the write. */
  before: number;
  /** The line of the server: what soc-ai wrote. */
  line: string;
  /** The person who decided. Null when the receipt can name none. */
  by: string | null | undefined;
  /** The time of the decision, an ISO string. The receipt states it in UTC.
   *  Null when the press wrote nothing and no record states the time. */
  at: string | null;
}

/** The hover of the undo of a row receipt: the row key that presses it
 *  (decide-f11). */
export const UNDO_KEY_TITLE = 'The key u presses this undo on the highlighted item.';

/** The error of an Undo that the server did not store: the words of the line. */
const RESTORE_FAILED = 'soc-ai did not store the change. Try again.';

/** The receipt sentence of a Dismiss whose row left Needs you. The confirm
 *  of the Dismiss stated it before the press. The press now writes at once,
 *  so the receipt states it (finding queue-13). */
export const DISMISS_LEFT_NEEDS_YOU = 'The investigation left Needs you.';

/** The receipt of a Dismiss on a true positive row: the verdict stays and no
 *  case opens (review 2 B5). */
export const TP_DISMISS_STAYS = 'The true positive verdict stays, and no case opens.';

/** "anonymous dismissed the escalate." with its time: "... at 2026-12-05
 *  04:28 UTC." */
function atWords(sentence: string, at: string | undefined): string {
  return at ? sentence.replace(/\.?$/, ` at ${utcStamp(at)}.`) : sentence;
}

const failure = (e: unknown, fallback: string) => new Error(e instanceof Error && e.message ? e.message : fallback);

/** How often the page reads the lead records again while the lead items
 *  stay the same. A hunt that ends changes the state chip of its lead. */
export const LEAD_RECORDS_REFRESH_MS = 5 * 60_000;

/** The key of the lead items of a list read: a read with the same lead
 *  items reads no lead record again. */
export function leadItemsKey(items: readonly NeedsYouItem[] | undefined): string {
  return (items ?? [])
    .filter((item) => item.type === 'lead')
    .map((item) => `${item.id}|${item.detail}|${item.eventAt ?? ''}|${item.since ?? ''}`)
    .join('\n');
}

/** The records of the lead items, by id, from the read of the lead list of
 *  Hunts. The lead row on Needs you wears the state chip of that list, so
 *  the page reads the same records (shell-f6). The page reads them when the
 *  lead items change, after a write of this console, and every 5 minutes.
 *  Each list read, also the poll of each minute, read the 23 KB lead list
 *  again (code review 2026-12-06, perf-r1). A failed read leaves the state
 *  column empty. */
function useLeadRecords(data: (NeedsYouItems & { read: number }) | null): ReadonlyMap<string, Lead> {
  const key = leadItemsKey(data?.items);
  const records = useAsync<readonly Lead[]>(
    () => (key ? getLeads('needs_decision', { limit: 200 }) : Promise.resolve([])),
    [key],
    { refetchInterval: LEAD_RECORDS_REFRESH_MS },
  );
  const { refetch } = records;
  useEffect(() => onNeedsYouChanged(() => refetch()), [refetch]);
  // The page keeps the last record of each lead. A Dismiss takes the lead
  // off the read, and the held row then lost its headline and its state
  // chip while the receipt stood (round 3, Q3).
  const seen = useRef(new Map<string, Lead>());
  return useMemo(() => {
    for (const lead of records.data ?? []) seen.current.set(String(lead.id), lead);
    return new Map(seen.current);
  }, [records.data]);
}

/** True when the lead row offers the decision line of the Leads tab: a lead
 *  that is not closed. A closed lead keeps the link to its page. */
function leadDecides(lead: Lead): boolean {
  const state = leadState(lead);
  return state !== 'dismissed' && state !== 'promoted';
}

// The receipt lines of a lead row live in lib/leadWords.ts, so the Leads
// tab, the lead page and this page state them in one form (seams Y2). The
// names stay exported here for the older imports.
export { leadClosedWords, leadDismissedWords };

/** The sentence of a reopened lead with no first word "Reopened.": the
 *  state chip states it (decide-f10). */
function stripReopened(text: string): string {
  const head = `${REOPENED_LABEL}. `;
  return text.startsWith(head) ? text.slice(head.length) : text;
}

/** The receipts of the browser session (lib/sessionReceipts.ts). The state
 *  reads the store once, and each change writes it. */
function useSessionReceipts(who: string | undefined) {
  const [stored, setStored] = useState<StoredReceipt[]>(() => readReceipts());
  // The receipts belong to the user that /me names. A sign in of another
  // analyst, on this tab or on another tab, removes them (skeptic round 4,
  // queue-r2). The claim ran only in the sign-in form before.
  useEffect(() => {
    if (!who) return;
    if (claimReceipts(who)) setStored([]);
  }, [who]);
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      const user = signedInElsewhere(e);
      if (!user) return;
      if (claimReceipts(user)) setStored([]);
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, []);
  const first = useRef(true);
  useEffect(() => {
    // The first pass writes nothing: it read the store.
    if (first.current) {
      first.current = false;
      return;
    }
    writeReceipts(stored);
  }, [stored]);
  const ops = useMemo(
    () => ({
      put: (r: StoredReceipt) => setStored((cur) => withReceipt(cur, r)),
      patch: (key: string, undo: StoredUndo | null) =>
        setStored((cur) => (cur.some((r) => r.key === key) ? cur.map((r) => (r.key === key ? { ...r, undo } : r)) : cur)),
      drop: (key: string) => setStored((cur) => (cur.some((r) => r.key === key) ? cur.filter((r) => r.key !== key) : cur)),
      end: (ended: (cur: readonly StoredReceipt[]) => ReadonlySet<string>) =>
        setStored((cur) => {
          const gone = ended(cur);
          return gone.size === 0 ? cur : cur.filter((r) => !gone.has(r.key));
        }),
    }),
    [],
  );
  return { stored, ...ops };
}

/** The name of a decided row for its undo. A lead has the name that its other
 *  controls give: "lead 14". */
function decidedRowName(item: NeedsYouItem): string {
  return item.type === 'lead' ? `lead ${item.id}` : needsYouRowName(item);
}

/** The name of a dismissal for its undo: a row can hold two actions, so the
 *  name says which one, as the Dismiss of the row does. */
function dismissalName(item: NeedsYouItem, action: NeedsYouRowAction): string {
  return rowName(actionNoun(waitingActionOf(action), item.title), needsYouRowWhich(item));
}

/** The stored receipt of one decision on a row. `action` is the action key
 *  of a Dismiss or a write. */
function storedReceipt(
  item: NeedsYouItem,
  key: string,
  sentence: string,
  at: string,
  undo: StoredUndo | null,
  action?: string,
  name: string = decidedRowName(item),
): StoredReceipt {
  const { line } = rowBottomLine(item);
  return {
    key,
    row: closedKey(item),
    ...(action ? { action } : {}),
    // The rule leads a lowered row in the fold too, as in the list (NY2-07).
    headline: line && !line.includes(LOWERED_LINE) ? line : item.title,
    name,
    href: item.href,
    sentence,
    at,
    undo,
    place: {
      type: item.type,
      id: item.id,
      title: item.title,
      detail: item.detail,
      since: item.since,
      href: item.href,
      stage: item.stage,
      verdict: item.verdict,
      severity: item.severity,
      part: item.part,
      ageGroup: item.ageGroup,
      eventAt: item.eventAt,
      machines: item.machines,
      machinesMore: item.machinesMore,
      machinesDirected: item.machinesDirected,
    },
  };
}

/** The undo of a close or a mark, when the server allows a put back. */
function closedUndo(item: NeedsYouItem, undo: ClosedRow['undo'], canPutBack: boolean): StoredUndo | null {
  if (!canPutBack) return null;
  if (undo === 'lead') return { kind: 'reopen-lead', id: item.id };
  return undo === 'handled' ? { kind: 'handled', id: item.id } : { kind: 'put-back', id: item.id };
}

/** The status line of a fold row after its undo, until the list read lists
 *  the item again (round 3, Q2). */
export const FOLD_PUT_BACK_LINE = 'Put back. The item is in the list again.';

/** The word before the time of a decision in a receipt. */
const DECIDED_TIME_LABEL = 'Decided';

/** The words before the time of a write to Security Onion. The line of the
 *  server names soc-ai, which also acts with no person (NY-06). */
const decidedLabel = (who: string | null | undefined) => (who ? `${DECIDED_TIME_LABEL} by ${who}` : DECIDED_TIME_LABEL);

/** The heading of the fold of the session receipts. */
export const DECIDED_FOLD_LABEL = 'Decided from this list';
export const decidedFoldWords = (n: number) => `${DECIDED_FOLD_LABEL} · ${n}`;
/** The words of the link to the fold above the list (decide-x1). */
export const decidedFoldLinkWords = (n: number) => `${n} decided from this list`;
const DECIDED_FOLD_ID = 'needs-you-decided';

/** The receipts of the fold under the type filter: the stored receipts, the
 *  receipts whose undo the server refused, and the receipts of the rows that
 *  a put back of the fold sent back. */
function foldReceipts(
  stored: readonly StoredReceipt[],
  refused: ReadonlyMap<string, StoredReceipt>,
  back: ReadonlyMap<string, { receipt: StoredReceipt }>,
  filter: NeedsYouFilter | null,
): StoredReceipt[] {
  return [
    ...stored.filter((r) => !refused.has(r.key) && !back.has(r.row)),
    ...refused.values(),
    ...[...back.values()].map((b) => b.receipt),
  ].filter((r) => !filter || r.row.startsWith(`${filter}:`));
}

/** The number of decided rows in the fold: the fold rows whose row the list
 *  does not show, less the rows that a put back of the fold sent back. The
 *  fold counts the same rows. */
export function foldCount(
  stored: readonly StoredReceipt[],
  shown: ReadonlySet<string>,
  filter: NeedsYouFilter | null,
  back: ReadonlyMap<string, { receipt: StoredReceipt }>,
  refused: ReadonlyMap<string, StoredReceipt>,
): number {
  return foldRows(foldReceipts(stored, refused, back, filter), shown).filter((g) => !back.has(g.row)).length;
}

/** A link above the list to the fold of the session receipts: the press
 *  opens the fold and scrolls to it. No link when the fold holds no decided
 *  row. */
function DecidedFoldLink({ n }: { n: number }) {
  if (n === 0) return null;
  const open = (e: ReactMouseEvent<HTMLAnchorElement>) => {
    e.preventDefault();
    const fold = document.getElementById(DECIDED_FOLD_ID);
    if (!(fold instanceof HTMLDetailsElement)) return;
    fold.open = true;
    fold.scrollIntoView({ block: 'start', behavior: 'smooth' });
    fold.querySelector('summary')?.focus({ preventScroll: true });
  };
  return (
    <a
      href={`#${DECIDED_FOLD_ID}`}
      data-testid="needs-you-decided-link"
      onClick={open}
      className="text-meta font-medium text-accent hover:underline"
    >
      {decidedFoldLinkWords(n)}
    </a>
  );
}

/** The person and the time at the end of a stored write to Security Onion. */
const DECIDED_AT_END = new RegExp(`(${DECIDED_TIME_LABEL} by \\S+ \\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2} UTC)$`);

/** A stored receipt sentence. The person and the time of the decision stay on
 *  one line from 640 px, as on the row. On a phone a long name can take the
 *  line, so the unit can break there, and the clock keeps its zone (NY2-16). */
function StoredSentence({ text }: { text: string }) {
  const [said, decided] = text.split(DECIDED_AT_END);
  return (
    <>
      <TimeText text={said} />
      {decided && (
        <span className="sm:whitespace-nowrap">
          <TimeText text={decided} />
        </span>
      )}
    </>
  );
}

/** The decisions of this browser session whose item the list no longer
 *  shows, in a closed fold at the end of the list (decide-f1). Each row
 *  holds its receipt and the same undo write as the row receipt. The server
 *  decides each undo: a refused undo ends the stored receipt, and the row
 *  then states the refusal with no undo until the analyst leaves the page. */
function DecidedFold({
  stored,
  shown,
  filter,
  refused,
  onRefused,
  back,
  onPutBack,
}: {
  stored: readonly StoredReceipt[];
  /** The row keys of the rows that the list shows, held rows included. */
  shown: ReadonlySet<string>;
  filter: NeedsYouFilter | null;
  /** The receipts whose undo the server refused, by receipt key. */
  refused: ReadonlyMap<string, StoredReceipt>;
  /** The server refused an undo of the fold: the stored receipt ends. */
  onRefused: (r: StoredReceipt) => void;
  /** The rows that an undo of this fold sent back, until the list read
   *  lists them. Each keeps one status line at its place. */
  back: ReadonlyMap<string, { receipt: StoredReceipt }>;
  /** An undo of the fold is stored: the item waits again. */
  onPutBack: (r: StoredReceipt) => void;
}) {
  const demo = useDemo();
  const rows = foldRows(foldReceipts(stored, refused, back, filter), shown);
  if (rows.length === 0) return null;
  const decided = rows.filter((g) => !back.has(g.row)).length;
  const undoOf = (r: StoredReceipt, undo: StoredUndo) => () => {
    const blocked = actionsClosed(demo);
    if (blocked) return Promise.reject(new Error(blocked));
    const write: Promise<unknown> =
      undo.kind === 'restore'
        ? restoreAction(undo.investigationId, undo.index)
        : undo.kind === 'handled'
          ? undoHandled(undo.id)
          : undo.kind === 'reopen-lead'
            ? reopenLead(Number(undo.id))
            : putBackInNeedsYou(undo.id);
    return write
      .then(() => {
        // The status line takes the place of the row and of its button.
        const fold = document.getElementById(DECIDED_FOLD_ID);
        if (hasFocus(fold)) fold?.querySelector('summary')?.focus({ preventScroll: true });
        onPutBack(r);
      })
      .catch((e: unknown) => {
        if (undoRefused(e)) onRefused(r);
        throw failure(e, undo.kind === 'restore' ? RESTORE_FAILED : PUT_BACK_FAILED);
      });
  };
  return (
    <details id={DECIDED_FOLD_ID} data-testid="needs-you-decided" className="scroll-mt-4 border-t border-border-strong">
      <summary className="cursor-pointer select-none px-4 py-2.5 text-meta font-medium text-dim transition-colors duration-120 ease-out hover:text-text">
        {decided > 0 ? decidedFoldWords(decided) : DECIDED_FOLD_LABEL}
      </summary>
      <ol>
        {rows.map((g) =>
          back.has(g.row) ? (
            // One line in place of the row until the list read lists the
            // item again (round 3, Q2).
            <li
              key={g.row}
              role="status"
              data-testid="needs-you-decided-back"
              className="border-t border-border-2 py-3 pl-14 pr-4 text-meta text-text-2 md:pl-52"
            >
              <span className="block md:pl-12">{FOLD_PUT_BACK_LINE}</span>
            </li>
          ) : (
            <Row
              key={g.row}
              data-testid="needs-you-decided-item"
              to={g.href}
              // No box, and the column of the box: the text stays in line
              // with the rows of the list (NY-20).
              select={<span />}
              stateWidth="wide"
              lines="two"
              headline={g.headline}
              data={
                g.place && (
                  <>
                    {g.place.title !== g.headline && (
                      <span data-testid="needs-you-decided-title" className="basis-full break-words text-body text-dim">
                        {g.place.title}
                      </span>
                    )}
                    <MachineChips item={g.place} />
                  </>
                )
              }
              decided
              receipt={
                <div className="flex flex-col gap-1.5">
                  {g.receipts.map((r) => (
                    <Receipt
                      key={r.key}
                      testId="needs-you-decided-receipt"
                      at={/\bUTC\b/.test(r.sentence) ? null : r.at}
                      atLabel={DECIDED_TIME_LABEL}
                      undo={
                        r.undo
                          ? {
                              label:
                                r.undo.kind === 'restore'
                                  ? UNDO_DISMISSAL
                                  : r.undo.kind === 'reopen-lead'
                                    ? REOPEN_UNDO_LABEL
                                    : PUT_BACK_ACTION,
                              rowName: r.name ?? g.headline,
                              title: r.undo.kind === 'restore' || r.undo.kind === 'reopen-lead' ? undefined : PUT_BACK_TITLE,
                              onUndo: undoOf(r, r.undo),
                            }
                          : undefined
                      }
                    >
                      <StoredSentence text={r.sentence} />
                    </Receipt>
                  ))}
                </div>
              }
            />
          ),
        )}
      </ol>
    </details>
  );
}

/** The receipt of an action that the analyst dismissed on this page: who,
 *  what and when, and the Undo. The receipt holds no write button of the
 *  action, and the row pushes no toast. */
function DismissedReceipt({
  item,
  line,
  onRestored,
  onRefused,
}: {
  item: NeedsYouItem;
  line: DismissedLine;
  /** The server refused the undo: the stored receipt ends. */
  onRefused: (key: string) => void;
  /** The Undo is stored. The promise ends when the list shows the action again. */
  onRestored: (key: string) => void | Promise<void>;
}) {
  const demo = useDemo();
  const who = useSession().me?.username;
  const { action } = line;
  const undo = () => {
    const blocked = actionsClosed(demo);
    if (blocked) return Promise.reject(new Error(blocked));
    return restoreAction(action.investigationId, action.index)
      .then(() => onRestored(waitingKey(action.investigationId, action.index)))
      .catch((e: unknown) => {
        if (undoRefused(e)) onRefused(waitingKey(action.investigationId, action.index));
        throw failure(e, RESTORE_FAILED);
      });
  };
  return (
    <Receipt testId="needs-you-item-dismissed" undo={{ label: UNDO_DISMISSAL, rowName: dismissalName(item, action), title: UNDO_KEY_TITLE, onUndo: undo }}>
      {/* The time stands in the sentence, as in the line of the server
          after a mark or a close: one form for each receipt. */}
      <TimeText text={atWords(dismissedByWords(waitingActionOf(action), item.title, who), line.at)} />
      {/* A dismissed action of a true positive changes no verdict and opens
          no case (review 2 B5). */}
      {item.verdict === 'true_positive' && ` ${TP_DISMISS_STAYS}`}
      {/* The receipt is whole at the press. The sentence "The investigation
          left Needs you." came with the next read, about 1 s later, and the
          undo moved 113 px under the pointer (walk 4 2026-12-07,
          decide-y3). The stored receipt of the next page load states it. */}
    </Receipt>
  );
}

/** The receipt of a write to Security Onion on this page: the line of the
 *  server, then the person and the time of the decision. A press that wrote
 *  nothing states neither, unless the stored record names them. A write to
 *  Security Onion has no undo. An escalate and a comment name a case: the
 *  investigation page holds the case link. */
function WrittenReceipt({ line }: { line: WrittenLine }) {
  const onCase = line.action.type === 'escalate' || line.action.type === 'comment';
  return (
    <Receipt testId="needs-you-item-written">
      {line.line}
      {/* The person and the time of the write in UTC, as the fold states them
          (seam X7). They follow the sentence, before the link. */}
      {line.at && (line.by || !/\bUTC\b/.test(line.line)) && (
        <>
          {' '}
          <span className="text-faint sm:whitespace-nowrap">
            {decidedLabel(line.by)}{' '}
            <span className="whitespace-nowrap font-mono"><UtcTime iso={line.at} seconds={false} /></span>
          </span>
        </>
      )}
      {onCase && (
        <>
          {' '}
          <NavArrow
            to={`/investigation/${encodeURIComponent(line.action.investigationId)}`}
            aria-label={`${RESULT_OPEN_INVESTIGATION}: ${decidedRowName(line.item)}`}
            className="ml-1"
          >
            {RESULT_OPEN_INVESTIGATION}
          </NavArrow>
        </>
      )}
    </Receipt>
  );
}

/** The keys of the rows that this tab decided: a close or a mark that
 *  stands, a row that the page holds after the read dropped it, and a row
 *  whose every listed action this tab executed, dismissed or wrote. */
function decidedRowKeys(
  rows: readonly NeedsYouItem[],
  held: ReadonlySet<NeedsYouItem>,
  closed: ReadonlyMap<string, ClosedRow>,
  done: ReadonlyMap<string, number>,
  dismissed: ReadonlyMap<string, DismissedLine>,
  written: ReadonlyMap<string, WrittenLine>,
): Set<string> {
  const out = new Set<string>();
  for (const item of rows) {
    const key = closedKey(item);
    // A held row after a put back is open again: the row and the counts
    // agree at the press. The counts kept the 1 off until the next read
    // landed (review 2026-12-06, decide-f4).
    const c = closed.get(key);
    if (c?.putBack === null || (held.has(item) && !c && !undoneHeld(key, dismissed, written))) {
      out.add(key);
      continue;
    }
    const actions = item.type === 'investigation' ? (item.actions ?? []) : [];
    const settled = (a: NeedsYouRowAction) => {
      const k = waitingKey(a.investigationId, a.index);
      return done.has(k) || written.has(k) || dismissed.get(k)?.restored === null;
    };
    if (actions.length > 0 && actions.every(settled)) out.add(key);
  }
  return out;
}

/** True when the page holds the row of `key` only for Dismisses that an
 *  Undo restored. The row keeps its receipt with the busy Undo until the
 *  list read lands (rq-5), but it waits again: every count moves at the
 *  Undo. The header and the group heading kept the 1 off for about 3 s
 *  while the sidebar, the bell and the type filter put it back (round 3,
 *  Q1). A write to Security Onion has no undo and keeps the row decided. */
function undoneHeld(
  key: string,
  dismissed: ReadonlyMap<string, DismissedLine>,
  written: ReadonlyMap<string, WrittenLine>,
): boolean {
  if ([...written.values()].some((w) => closedKey(w.item) === key)) return false;
  const lines = [...dismissed.values()].filter((d) => closedKey(d.item) === key);
  return lines.length > 0 && lines.every((d) => d.restored !== null);
}

/** The items of a list read, with the row of each close that the read does
 *  not list at its place of the close. `held` holds those rows. */
export function withClosedRows(
  items: readonly NeedsYouItem[],
  closed: ReadonlyMap<string, Pick<ClosedRow, 'item' | 'index'>>,
): { rows: NeedsYouItem[]; held: ReadonlySet<NeedsYouItem> } {
  const listed = new Set(items.map(closedKey));
  const extra = [...closed.values()].filter((row) => !listed.has(closedKey(row.item))).sort((a, b) => a.index - b.index);
  const rows = [...items];
  for (const row of extra) rows.splice(Math.min(row.index, rows.length), 0, row.item);
  return { rows, held: new Set(extra.map((row) => row.item)) };
}

/** The result of "Close with no verdict" on a row. The row dropped the
 *  answer and showed a live close again until the list read landed, and a
 *  second press got a 409. Nothing on the page offered the put back (review
 *  2026-11-23, M7). The row now states the line of the server, the words of
 *  the investigation page, and offers "Put back in Needs you" by the field
 *  `canPutBack` of the investigation. The page keeps the row and its result
 *  until the analyst leaves the page (walk 2026-11-23, Q7). The receipt of
 *  the row is the one closure: no toast (finding queue-3). */
function useCloseResult(item: NeedsYouItem, row: ClosedRow | null, ops: CloseOps) {
  const onClosed = (answer: string | null, colleague?: { canPutBack: boolean }) => {
    const line = answer || CLOSED_NO_VERDICT_LINE;
    // The control read the item for the line of the colleague already.
    if (colleague) return ops.closed(item, line, 'close', colleague.canPutBack, undefined, true);
    ops.closed(item, line, 'close');
    // One read for one close: the server decides the put back.
    getInvestigation(item.id)
      .then((inv) => inv.canPutBack === true)
      .catch(() => false)
      .then((canPutBack) => ops.canPutBack(item, canPutBack));
  };
  const closed =
    row && row.putBack === null ? { line: row.line, canPutBack: row.canPutBack, undo: row.undo, at: row.at } : null;
  return { closed, onClosed };
}

/** The checks that the verdict cites with no result, in one sentence:
 *  "Rule history and prevalence check." (decide-y9). */
export function alsoCitedWords(words: readonly string[]): string {
  const low = words.map((w, i) => (i > 0 && /^[A-Z][a-z]/.test(w) ? w[0].toLowerCase() + w.slice(1) : w));
  const list = low.length <= 1 ? (low[0] ?? '') : `${low.slice(0, -1).join(', ')} and ${low[low.length - 1]}`;
  return `${list}.`;
}

const TP_WAITS_SENTENCE = 'This true positive waits for a decision.';

/** The reason of a row that offers "Mark as handled", with no sentence of
 *  the wait: the button states the decision. */
export function handledRowWhy(why: string): string {
  const rest = why.replace(TP_WAITS_SENTENCE, '').trim();
  return rest || why;
}

/** The result of "Mark as handled" on a row (owner decision 2026-11-23). One
 *  press writes, with no confirm. The row then states the line of the
 *  server and offers "Put back in Needs you" by the field `canUndoHandled`
 *  of the answer, in the receipt of the row: the page keeps the row and its
 *  result until the analyst leaves the page. No toast (finding queue-3). */
function onHandledOf(item: NeedsYouItem, ops: CloseOps) {
  return (answer: HandledResult, colleague = false) => {
    const line = answer.needsYouHandled || MARKED_HANDLED_LINE;
    ops.closed(item, line, 'handled', answer.canUndoHandled === true, undefined, colleague);
  };
}

/** The receipt of a close or a mark: the line of the server and "Put back
 *  in Needs you" when the server allows it. */
function ClosedReceipt({
  item,
  closed,
  ops,
  onRefused,
}: {
  item: NeedsYouItem;
  closed: { line: string; canPutBack: boolean; undo: ClosedRow['undo']; at?: string };
  ops: CloseOps;
  /** The server refused the put back: the stored receipt ends. */
  onRefused: (key: string) => void;
}) {
  const demo = useDemo();
  const putBack = () => {
    const blocked = actionsClosed(demo);
    if (blocked) return Promise.reject(new Error(blocked));
    const write: Promise<unknown> =
      closed.undo === 'handled'
        ? undoHandled(item.id)
        : closed.undo === 'lead'
          ? reopenLead(Number(item.id))
          : putBackInNeedsYou(item.id);
    return write
      .then(() => ops.putBack(item))
      .catch((e: unknown) => {
        if (undoRefused(e)) onRefused(closedKey(item));
        throw failure(e, PUT_BACK_FAILED);
      });
  };
  // A lead reopens: the undo of the Leads tab, in its words (round 3, Q3).
  const lead = closed.undo === 'lead';
  return (
    <Receipt
      testId="needs-you-item-closed"
      // A line that names its time in UTC shows no second time (seams Y2).
      at={/\bUTC\b/.test(closed.line) ? null : closed.at}
      atLabel={DECIDED_TIME_LABEL}
      undo={
        closed.canPutBack
          ? {
              label: lead ? REOPEN_UNDO_LABEL : PUT_BACK_ACTION,
              rowName: decidedRowName(item),
              title: lead ? UNDO_KEY_TITLE : `${PUT_BACK_TITLE} ${UNDO_KEY_TITLE}`,
              testId: lead ? 'reopen-lead' : closed.undo === 'handled' ? 'undo-handled' : 'put-back-in-needs-you',
              onUndo: putBack,
            }
          : undefined
      }
    >
      <TimeText text={closed.line} />
    </Receipt>
  );
}

/** The marks of a row: a column beside the headline, and one line that wraps
 *  where the row is one column. Four lines of marks stood above the sentence
 *  at 390 px (dogfood 2026-12-25, NY-26). */
const MARKS = 'flex flex-wrap items-center gap-x-1.5 gap-y-1 md:flex-col md:items-start';
/** One line of the marks: the verdict with the impact, then the confidence with
 *  the authorization. */
const MARK_LINE = 'flex flex-wrap items-center gap-x-1.5 gap-y-1';

/** One line of the decision of a row: an action that waits, or the receipt
 *  of an action that this tab dismissed or wrote. */
type DecisionLine =
  | { kind: 'open'; a: NeedsYouRowAction }
  | { kind: 'dismissed'; a: NeedsYouRowAction; line: DismissedLine }
  | { kind: 'written'; a: NeedsYouRowAction; line: WrittenLine };

function NeedsYouRow({
  item,
  now,
  siblings,
  done,
  onDone,
  onRestored,
  onJump,
  closedRow,
  closeOps,
  dismissed,
  onDismissed,
  written,
  onWritten,
  heldOut,
  decidedKeys,
  active = false,
  heights,
  onRefused,
  keyNote = null,
  lead = null,
  who = null,
  select,
  selected = false,
  pressed = false,
  ruleAck,
  fold = null,
}: {
  /** The row is in a fold of rows with one sentence, and the fold shows it
   *  ('open') or hides it ('closed'). Null for a row of its own. */
  fold?: 'open' | 'closed' | null;
  /** The checkbox of the bulk selection (Row `select`). */
  select?: ReactNode;
  /** The row is in the bulk selection. */
  selected?: boolean;
  /** A done press took the row, and the list read of it did not land: the
   *  buttons of the row are off (NY2-08). */
  pressed?: boolean;
  /** The row button of a rule: "Acknowledge 523 alerts". */
  ruleAck?: ReactNode;
  /** The user name of the session, for the receipt lines of a lead. */
  who?: string | null;
  item: NeedsYouItem;
  now: number;
  /** The other rows of the activity, the rows that this tab decided included. */
  siblings: readonly NeedsYouItem[];
  /** The keys of the rows that this tab decided. */
  decidedKeys: ReadonlySet<string>;
  /** The row has the keyboard highlight. */
  active?: boolean;
  /** The heights of the rows before a decision, by row key. */
  heights: Map<string, number>;
  /** The keys of the actions that this tab executed or dismissed. */
  done: ReadonlyMap<string, number>;
  onDone: (key: string) => void;
  onRestored: (key: string) => void | Promise<void>;
  onJump: (id: string) => void;
  /** The result of a close of this row on this page, or null. */
  closedRow: ClosedRow | null;
  closeOps: CloseOps;
  /** The actions of this row that this tab dismissed on this page. */
  dismissed: readonly DismissedLine[];
  onDismissed: (item: NeedsYouItem, action: NeedsYouRowAction) => void;
  /** The actions of this row that this tab wrote on this page. */
  written: readonly WrittenLine[];
  onWritten: (item: NeedsYouItem, action: NeedsYouRowAction, res: ExecuteActionResult) => void;
  /** The list read left the item out, and the page holds the row for a
   *  Dismiss or a write. */
  heldOut: boolean;
  /** The server refused an undo of a receipt of the row. */
  onRefused: (key: string) => void;
  /** The line of a decision key that found no step on this row. */
  keyNote?: string | null;
  /** The record of a lead item, as the lead list of Hunts reads it. Null
   *  before the read, and for every other type. */
  lead?: Lead | null;
}) {
  const [open, setOpen] = useState(false);
  const timeZone = useConsoleTimeZone();
  const navigate = useNavigate();
  // A press on the empty part of a row opens the item, as the headline
  // does. A press on a control, on a link, on line 3 or in the expanded
  // part does not, and neither does a press that ends a text selection.
  const openFromRow = (e: ReactMouseEvent<HTMLElement>) => {
    if (e.defaultPrevented || e.button !== 0) return;
    const target = e.target as HTMLElement;
    if (target.closest('a, button, input, textarea, select, label, summary, [role="group"], [role="note"], [data-row-detail]')) return;
    if (window.getSelection()?.toString()) return;
    navigate(item.href);
  };
  const close = useCloseResult(item, closedRow, closeOps);
  const onHandled = onHandledOf(item, closeOps);
  const age = waitAge(item.since, now);
  // An older server sends no `why`: its `detail` states why the item waits.
  // The state chip of a reopened lead states "Reopened": the sentence does
  // not open with the same word (decide-f10).
  const reopenedChip = lead !== null && lead.reopened === true && leadState(lead) === 'new' && !huntQueued(lead);
  // A lead states the sentence of its row on the Leads tab, so one lead
  // reads the same on both pages. The server sentence named a reopen while
  // the chip stated a hunt outcome (round 3, Q5). The server sentence stays
  // when the Leads tab has none.
  const leadSentence = lead ? leadRowWords(lead) : '';
  // A dropped sentence leaves no sentence: the server sentence of the wait
  // does not take its place.
  const leadStated = lead !== null && (leadSentence !== '' || leadRowSentence(lead, leadHuntResult(lead)) !== '');
  // The stage chip of a campaign row states the stage, so the detail drops
  // the same sentence (seam X5).
  const detail = item.type === 'campaign' ? detailWithoutStage(item.detail, item.stage) : item.detail;
  const marksHandled =
    item.type === 'investigation' && !!item.canMarkHandled && !heldOut && !!item.action && (item.actions ?? []).length === 0;
  const rawWhy = leadStated ? leadSentence : (reopenedChip ? stripReopened(item.why || detail) : item.why || detail);
  const why = marksHandled && rawWhy ? handledRowWhy(rawWhy) : rawWhy;
  const housekeeping = needsYouPartOf(item) === 'housekeeping';
  // The count of a campaign stands on line 1 and names what it counts.
  const alertWords = item.type === 'campaign' ? campaignAlertWords(detail) : null;
  // What the detail adds to the reason: another count of a campaign, and what
  // formed a lead, from its record (decide-y10).
  const formed = item.type === 'lead' && lead ? leadFormedWords(lead.observations ?? [], lead.kinds ?? []) : null;
  const extra =
    item.why && (item.type === 'campaign' || item.type === 'lead') && !alertWords ? formed || detail || null : null;
  const { line, rest, setBy } = rowBottomLine(item);
  const persons = personLines(item, (v) => verdictMeta(v as Verdict).label);
  const listed = item.type === 'investigation' ? (item.actions ?? []) : [];
  const keyOf = (a: NeedsYouRowAction) => waitingKey(a.investigationId, a.index);
  const mine = new Set(dismissed.map((d) => keyOf(d.action)));
  const wrote = new Set(written.map((w) => keyOf(w.action)));
  // A row that the page holds for a Dismiss offers no action of its copy:
  // no action of an item that the server left out waits.
  const actions = (heldOut ? [] : listed).filter(
    (a) => !done.has(keyOf(a)) && !mine.has(keyOf(a)) && !wrote.has(keyOf(a)),
  );
  // The line of each Dismiss and each write of this tab, at the place of its
  // action. After an Undo the action waits again, and its line is back at once.
  const lines: DecisionLine[] = [
    ...actions.map((a): DecisionLine => ({ kind: 'open', a })),
    ...dismissed
      .filter((d) => d.restored === null || !done.has(keyOf(d.action)))
      .map((d): DecisionLine => {
        const a = (!heldOut && listed.find((x) => keyOf(x) === keyOf(d.action))) || d.action;
        // A row that the read left out keeps the receipt of an Undo until
        // the list shows the action again: the row has no action to show
        // before that (finding rq-5).
        return d.restored === null || heldOut ? { kind: 'dismissed', a, line: d } : { kind: 'open', a };
      }),
    ...written.map((w): DecisionLine => ({ kind: 'written', a: w.action, line: w })),
  ].sort((x, y) => x.a.index - y.a.index);
  // The row is decided when this tab closed it, marked it, or dismissed or
  // wrote each of its actions. A decided row dims and holds its receipt in
  // place of the decision: no wait age and no sentence of the wait (finding
  // queue-1). The verdict of an investigation stays in a calm tone, because
  // it is a fact and no sign of a wait (D-26). A Dismiss of one of two
  // actions decides nothing: the other action still waits.
  const decided = !!close.closed || heldOut || (lines.length > 0 && lines.every((l) => l.kind !== 'open'));
  const firstOpen = lines.find((l) => l.kind === 'open');
  // The one reason of line 2 (P-08). A lead states the reason of the server:
  // what soc-ai observed. The chip and the open row state the result of its
  // hunt. With no observation in words, the server repeats the sentence of the
  // wait. That sentence is no reason, so the row then states the sentence of
  // the Leads tab. An older server sends no short reason, and the row then
  // states the whole text. A row in a fold does not repeat the sentence of the
  // fold.
  const leadReason = item.reasonShort ?? '';
  const waitOnly = (item.why || item.detail).startsWith(leadReason);
  const short =
    item.type === 'lead' ? (leadSentence && waitOnly ? '' : leadReason) : needsYouHeadline(item.reasonShort ?? '');
  const reason = housekeeping
    ? null
    : rowReason({ reasonShort: short, reasonShortLabel: item.reasonShortLabel }, item.type === 'investigation' ? line || why : why);
  const shownReason = reason && !(fold && reason.text === line) ? reason : null;
  // The sentence of the wait of an investigation with a write button repeats
  // the button (walk 3 2026-12-06, decide-x6).
  const waitWhy = item.type === 'investigation' && !firstOpen && why !== reason?.text ? why : '';
  // The full texts of a campaign and of a lead that the row does not state.
  const moreFacts =
    item.type === 'campaign' || item.type === 'lead'
      ? [...new Set([why !== reason?.text ? why : '', extra ?? '', ...(lead ? leadQueueFacts(lead) : [])])].filter(Boolean)
      : [];
  const receiptOf = (l: DecisionLine) =>
    l.kind === 'dismissed' ? (
      <DismissedReceipt
        key={`dismissed:${l.a.actionId}`}
        item={item}
        line={l.line}
        onRestored={onRestored}
        onRefused={onRefused}
      />
    ) : l.kind === 'written' ? (
      <WrittenReceipt key={`written:${l.a.actionId}`} line={l.line} />
    ) : null;

  // Line 3: the decision. Each action that the server lists has its write
  // button here, with the confirm of a write to Security Onion. An item with
  // no such action names its step as the link to the place of that step:
  // the row never names a button that it does not hold (finding queue-4).
  const stepName = item.action ? `${item.action.label}: ${needsYouRowName(item)}` : undefined;
  let decision: ReactNode = null;
  if (lines.length > 0) {
    decision = (
      <span data-testid="needs-you-item-actions" className={`flex min-w-0 flex-col gap-2 ${FORM_WIDE}`}>
        {lines.map((l) =>
          l.kind === 'open' ? (
            <WaitingActionLine
              key={l.a.actionId}
              row={{ id: l.a.investigationId, name: item.title, verdict: item.verdict, which: needsYouRowWhich(item) }}
              action={waitingActionOf(l.a)}
              onDone={onDone}
              onRestored={onRestored}
              onDismissed={() => onDismissed(item, l.a)}
              onExecuted={(res) => onWritten(item, l.a, res)}
              // The row keeps the receipt with its undo: no toast, and no
              // confirm before a Dismiss (findings queue-3 and queue-13). A
              // true positive asks first, from the pointer and from the key d,
              // as on the Investigations list and on the page of the
              // investigation (review 2 B5, panel of 1.6.2, M1).
              toastOnDismiss={false}
              toastOnExecute={false}
              confirmDismiss={item.verdict === 'true_positive'}
              confirmKeyDismiss={item.verdict === 'true_positive'}
              primary={l === firstOpen}
              buttonsFirst
            />
          ) : (
            <HoldRow key={`receipt:${l.a.actionId}`}>{receiptOf(l)}</HoldRow>
          ),
        )}
      </span>
    );
  } else if (item.type === 'lead' && lead && leadDecides(lead) && !close.closed && !heldOut) {
    // The decision line of the lead row of the Leads tab, with its writes
    // (round 3, Q3). A Dismiss and a Close the lead keep the row in place
    // with the receipt and "Reopen the lead".
    const leadId = Number(item.id);
    decision = (
      <HoldRow>
        <LeadQueueDecision
          lead={lead}
          // The record of the answer names the person: a colleague can have
          // decided first (NY-06).
          onDismissed={(reason, answer) => {
            const d = leadDecisionFacts('dismiss', answer, who, reason);
            closeOps.closed(item, leadDismissedWords(leadId, d.reason, d.who, d.at), 'lead', true, d.at ?? undefined, d.colleague);
          }}
          onClosed={(answer) => {
            const d = leadDecisionFacts('close', answer, who);
            closeOps.closed(item, leadClosedWords(leadId, d.who, d.at), 'lead', true, d.at ?? undefined, d.colleague);
          }}
        />
      </HoldRow>
    );
  } else if (listed.length === 0 && !close.closed && item.action) {
    if (item.type === 'investigation' && item.canMarkHandled && !heldOut) {
      // The step is the control. The fold "What the buttons do" and the text
      // for a screen reader state what the press writes (P-06).
      const writesId = `${queueRowId(item)}-writes`;
      decision = (
        <span data-testid="needs-you-item-action">
          <HoldRow>
            <MarkHandled
              invId={item.id}
              onDone={onHandled}
              testId="needs-you-item-mark-handled"
              rowName={needsYouRowName(item)}
              describedBy={writesId}
            />
          </HoldRow>
          <span id={writesId} className="sr-only">
            {HANDLED_WRITES}
          </span>
        </span>
      );
    } else if (item.type === 'rule' && ruleAck) {
      // A rule row gets its own Acknowledge (bulk plan, decision 44): one
      // press acknowledges its open false positives in the window of the
      // page. The page of the rule holds the other decisions.
      decision = (
        <span className="flex flex-wrap items-start gap-2">
          <HoldRow>{ruleAck}</HoldRow>
          <ButtonLink to={item.href} variant="secondary" size="sm" title={item.action.writes} aria-label={stepName} data-testid="needs-you-item-action">
            {item.action.label}
          </ButtonLink>
        </span>
      );
    } else if (item.type === 'campaign' || item.type === 'rule') {
      // The decision of a campaign and of a rule is on its page. The step is
      // the primary control of the row, as on an investigation row. The
      // first and most severe row had the weakest control of the page, a
      // small text link (walk 2 2026-12-06, decide-w9).
      decision = (
        <ButtonLink to={item.href} variant="primary" size="sm" title={item.action.writes} aria-label={stepName} data-testid="needs-you-item-action">
          {item.action.label}
        </ButtonLink>
      );
    } else if (item.type === 'investigation') {
      // The step has the frame, and the close beside it is quiet. The close
      // drew the eye first (dogfood 2026-12-25, NY-27).
      decision = (
        <ButtonLink to={item.href} variant="secondary" size="sm" title={item.action.writes} aria-label={stepName} data-testid="needs-you-item-action">
          {item.action.label}
        </ButtonLink>
      );
    } else {
      decision = (
        <NavArrow to={item.href} title={item.action.writes} aria-label={stepName} data-testid="needs-you-item-action">
          {item.action.label}
        </NavArrow>
      );
    }
  }
  if (item.type === 'investigation' && item.canCloseNoVerdict && !close.closed && !heldOut) {
    decision = (
      <>
        {decision}
        <CloseNoVerdict
          invId={item.id}
          onDone={close.onClosed}
          variant="quiet"
          // On a phone the close has a line of its own: its label starts in
          // the column of the text.
          className="max-sm:-ml-2.5"
          testId="needs-you-item-close"
          rowName={needsYouRowName(item)}
        />
      </>
    );
  }

  const receipt = (
    <HoldRow>
      {close.closed ? (
        <ClosedReceipt item={item} closed={close.closed} ops={closeOps} onRefused={onRefused} />
      ) : (
        <div className="flex flex-col gap-1.5">{lines.map(receiptOf)}</div>
      )}
    </HoldRow>
  );

  // A decided row keeps the height that it had before the decision. The
  // receipt is shorter than the decision line, and the row shrank by 18 to
  // 50 px: the next headline moved under the pointer, and a second press
  // opened the wrong investigation (finding rq-3). The effect runs before
  // the paint, so the row never shows the short height. An open form and the
  // open evidence are no part of that height: a row that was closed after a
  // look at its evidence kept 140 px of empty space under its receipt.
  useLayoutEffect(() => {
    const el = document.getElementById(queueRowId(item));
    if (!el) return;
    const key = closedKey(item);
    if (decided) {
      const h = heights.get(key);
      el.style.minHeight = h ? `${h}px` : '';
    } else {
      el.style.minHeight = '';
      if (!open && !el.querySelector(OPEN_FORM)) heights.set(key, el.offsetHeight);
    }
  });

  // A row of an investigation expands in place to its evidence. A row of a
  // campaign or of a lead expands when it holds more than its one reason.
  const expandable = item.type === 'investigation' || (moreFacts.length > 0 && !decided);
  const [showWords, hideWords] =
    item.type === 'investigation' ? ['Show the evidence', 'Hide the evidence'] : ['Show the full reason', 'Hide the full reason'];
  const detailId = `${queueRowId(item)}-detail`;
  // The rule name or the name of the campaign leads (P-07). A lead reads as on
  // the lead list of Hunts: the first entity in mono, then "Lead N" dim
  // (shell-f6).
  // The host name comes before the address, as on that list.
  const leadPrimary = lead?.entities[0]?.[1];
  const leadMachine = leadPrimary ? lead?.machine_names?.[leadPrimary] : undefined;
  const headline = leadPrimary ? (
    <>
      <span className={`mr-1 font-mono text-body font-medium group-hover:text-accent ${decided ? 'text-dim' : 'text-text'}`}>
        {leadMachine && leadMachine !== leadPrimary ? (
          <>
            {leadMachine} <span className="font-normal text-faint">{leadPrimary}</span>
          </>
        ) : (
          leadPrimary
        )}
      </span>{' '}
      Lead {item.id}
    </>
  ) : (
    item.title
  );

  return (
    <Row
      id={queueRowId(item)}
      tabIndex={-1}
      data-testid="needs-you-item"
      data-type={item.type}
      // The read left the item out and the page holds the row for its
      // receipt. Tests wait on it: the receipt no longer changes then.
      data-held={heldOut || undefined}
      data-open={open}
      select={select}
      selected={selected}
      hidden={fold === 'closed'}
      className={`scroll-mb-12 scroll-mt-4 outline-none focus:bg-surface-3/40 ${decided ? '' : 'cursor-pointer'} ${fold ? 'border-l-2 border-l-border-strong' : ''}`}
      onClick={decided ? undefined : openFromRow}
      to={item.href}
      stateWidth="wide"
      lines="two"
      active={active}
      headline={headline}
      headlineTestId="needs-you-item-title"
      headlineClassName={leadPrimary ? 'group text-meta font-normal text-faint' : undefined}
      decided={decided}
      decidedState={
        item.type === 'investigation' && item.verdict ? (
          <StateChip tone="neutral" testId="needs-you-item-decided-verdict" className="whitespace-nowrap">
            {verdictMeta(item.verdict as Verdict).label}
          </StateChip>
        ) : undefined
      }
      receipt={receipt}
      decisionLabel={`Actions for ${item.title}`}
      decision={
        decision && (
          <fieldset role="presentation" disabled={pressed} className="contents">
            {decision}
          </fieldset>
        )
      }
      state={
        // The marks lead: the verdict, the impact and the confidence. The
        // group heading states the severity (P-07).
        // A lead holds no verdict and no severity: its row shows no mark.
        // "No verdict" and "Unknown" on each lead row stated nothing. The
        // lead wears the state chip of the lead list of Hunts, from the same
        // record and the same component, so one lead reads as one object on
        // both pages (shell-f6, decide-f10).
        item.type === 'lead' && !item.verdict && !item.severity ? (
          lead ? (
            <LeadStatePill lead={lead} compact />
          ) : undefined
        ) : item.type === 'campaign' ? (
          // One object, one state word: the campaign wears the state chip
          // and the stage chip of the Campaigns list and the campaign page.
          // The row wore "True positive" and "Attack
          // attempted" while those pages read "Waits" and the stage (round
          // 3, Q4). A campaign on Needs you has no decision in force.
          <span data-testid="needs-you-item-marks" className={MARKS}>
            <CampaignStateChip campaign={{ status: item.campaignStatus ?? 'open', decision: null }} waitWord />
            <CampaignStageChip stage={item.stage ?? null} />
          </span>
        ) : (
        <span data-testid="needs-you-item-marks" className={MARKS}>
          <span className={MARK_LINE}>
            {/* A rule of held alerts alone sends no verdict, and "No verdict" is
                false for alerts that inherit one. */}
            {!(item.type === 'rule' && !item.verdict) && (
              <VerdictPill verdict={(item.verdict ?? null) as Verdict} showConf={false} />
            )}
            {needsYouShowsImpact(item) && <ImpactChip impact={item.impact ?? 'unknown'} short />}
            {/* The heading of the housekeeping states no severity. A severity that
                soc-ai does not hold shows no mark (finding queue-14). */}
            {housekeeping && item.severity && <SeverityTag sev={item.severity} />}
          </span>
          {(item.confidence != null || item.authorization) && (
            <span className={MARK_LINE}>
              {/* The confidence has its word. A bare number read as a score
                  (review 2026-12-06, decide-f8). */}
              {item.confidence != null && (
                <span
                  data-testid="needs-you-item-confidence"
                  title="The confidence of the verdict."
                  className="whitespace-nowrap text-meta text-faint"
                >
                  Confidence <span className="font-mono tabular-nums">{confidenceText(item.confidence)}</span>
                </span>
              )}
              {/* The authorization of the row in a tag. The why sentence that
                  named it hides on a row with an open action (review 2 B4). */}
              {item.authorization && (
                <span
                  data-testid={item.authorization.beyond ? 'needs-you-item-beyond' : 'needs-you-item-authorized'}
                  title={(item.authorization.beyond ? beyondAuthorizationTitle : authorizedTitle)(item.authorization.label)}
                  className={`whitespace-nowrap rounded-chip px-1 text-meta ${
                    item.authorization.beyond ? 'bg-danger/10 text-danger' : 'bg-surface-3 text-text-2'
                  }`}
                >
                  {item.authorization.beyond ? BEYOND_AUTHORIZATION_TAG : AUTHORIZED_TAG}
                </span>
              )}
            </span>
          )}
        </span>
        )
      }
      data={
        <>
          {alertWords && (
            <span data-testid="needs-you-item-count" className="text-meta text-dim">
              {alertWords}
            </span>
          )}
          {/* A lead headline names its first entity. A machine token that
              repeats only that address, or its host name, states nothing
              more. */}
          {!(
            leadPrimary &&
            !item.machinesMore &&
            (item.machines ?? []).length > 0 &&
            (item.machines ?? []).every((m) => m.address === leadPrimary && (!m.name || m.name === leadMachine))
          ) && <MachineChips item={item} />}
        </>
      }
      sentence={
        decided ? undefined : shownReason ? (
          <span data-testid="needs-you-item-reason">
            <span className="text-dim">{shownReason.label}:</span>{' '}
            {item.type === 'lead' ? <ToolText text={shownReason.text} /> : <TimeText text={shownReason.text} />}
          </span>
        ) : housekeeping && why ? (
          // The line of a rule names the hold and the two groups. The hover
          // states what they mean (review F3).
          <span
            data-testid="needs-you-item-detail"
            title={item.type === 'rule' ? `${HOLDS_ACKNOWLEDGE} ${EVIDENCE_GROUPS}` : undefined}
          >
            <TimeText text={why} />
          </span>
        ) : undefined
      }
      toggle={
        expandable ? (
          <Button
            variant="quiet"
            data-testid="needs-you-item-expand"
            aria-label={`${open ? hideWords : showWords}: ${needsYouRowName(item)}`}
            aria-expanded={open}
            aria-controls={detailId}
            onClick={() => setOpen((o) => !o)}
            icon={<ChevronRight size={13} style={{ transform: open ? 'rotate(90deg)' : 'none' }} />}
            className="max-md:-ml-2.5 md:-mr-2.5"
          >
            {/* The label holds the width of the longer label, so the toggle does
                not move when it opens (walk 2 2026-12-06, decide-w11). */}
            <span
              data-testid="needs-you-item-expand-label"
              className={`inline-block text-left ${item.type === 'investigation' ? 'min-w-[6.6rem]' : 'min-w-[7.1rem]'}`}
            >
              {open ? hideWords : showWords}
            </span>
          </Button>
        ) : undefined
      }
      notes={
        <>
          {persons.map((p) => (
            <PersonLine key={p.key} by={p.by} text={p.text} testId={`needs-you-item-person-${p.key}`} />
          ))}
          {/* An older server sends the person with no time. */}
          {setBy && !item.verdictChange && (
            <span data-testid="needs-you-item-set-by" className="text-meta text-dim">
              {`Verdict set by ${setBy}.`}
            </span>
          )}
          {/* A campaign that opened again: what is new since the earlier decision. */}
          {item.newFacts && (
            // Normal weight: the sentence states that nothing is new (decide-y5).
            <span data-testid="needs-you-item-new" className="max-w-[80ch] break-words text-meta text-text-2">
              {item.newFacts}
            </span>
          )}
          {/* The line of a differing verdict asks for a look: a decided
              row asks for nothing (finding queue-1). */}
          {!decided && <DifferingLine item={item} />}
          <ActivitySiblings siblings={siblings} decidedKeys={decidedKeys} onJump={onJump} />
          {item.type === 'rule' && <RuleRowFacts item={item} />}
          {/* The live region stands on the highlighted row before a key
              fills it, so a screen reader reads the line. */}
          {active && (
            <span role="status" data-testid="needs-you-key-note" className="text-meta text-dim empty:hidden">
              {keyNote}
            </span>
          )}
        </>
      }
      waitAge={
        age && (
          <span data-testid="needs-you-item-age" data-old={age.old} className="whitespace-nowrap">
            {age.text}
          </span>
        )
      }
      waitOld={age?.old}
      waitTitle={timeTitle(item.since)}
      right={
        // The time of the event that the order reads. The one item of the alert
        // groups reads no group, so it has none. "Event time unknown" on a lead
        // stated nothing.
        item.type !== 'alerts' && !(item.type === 'lead' && !item.eventAt) ? (
          <span
            data-testid="needs-you-item-event"
            title={withLocalTime(needsYouTimeWords(item), { timeZone })}
            className="whitespace-nowrap text-meta text-faint"
          >
            {/* The row holds a second time, the wait or the receipt, so
                this one has a name (decision D-29). */}
            {item.eventAt ? (
              <>
                {needsYouTimeLabel(item.type)}{' '}
                <time
                  dateTime={item.eventAt}
                  data-time="absolute"
                  title={localTitle(item.eventAt, { timeZone })}
                  className="font-mono"
                >
                  {rowTime(item.eventAt, now)}
                </time>
              </>
            ) : (
              'Event time unknown'
            )}
          </span>
        ) : undefined
      }
    >
      {expandable && open && item.type !== 'investigation' && (
        <div id={detailId} data-testid="needs-you-item-detail-block" data-row-detail className={DETAIL}>
          {moreFacts.map((text) => (
            <p key={text} data-testid="needs-you-item-detail" className="max-w-[80ch] break-words text-body text-text-2">
              {item.type === 'lead' ? <ToolText text={text} /> : <TimeText text={text} />}
            </p>
          ))}
        </div>
      )}
      {expandable && open && item.type === 'investigation' && (
        <RowDetail
          id={detailId}
          item={item}
          rest={rest}
          line={line}
          shown={shownReason?.text ?? ''}
          why={decided ? '' : waitWhy}
          changeReason={persons.find((p) => p.rest)?.rest ?? null}
          // The row names the other verdicts already: the expand repeats
          // no block of them (finding queue-10).
          relatedShown={siblings.length > 0 || differingLine(item) !== null}
        />
      )}
    </Row>
  );
}

/** The column of the open part of a row starts at 256 px, as the headline does:
 *  48 px of margin and 208 px of padding (NY-20). No divider: it made the open
 *  part read as a new row with no chip (review 2026-12-06, decide-f14). */
const DETAIL = 'flex flex-col gap-3 px-4 pb-3 pt-0 md:ml-12 md:pl-52';

/** A person and what the person did, with the time (P-09). */
function PersonLine({ by, text, testId }: { by: string; text: string; testId: string }) {
  return (
    <span data-testid={testId} className="flex min-w-0 max-w-[80ch] items-start gap-2 text-meta text-text-2">
      <span
        aria-hidden
        className="flex h-5 w-5 flex-none items-center justify-center rounded-full border border-border-input bg-surface-3 text-micro font-semibold text-dim"
      >
        {initials(by)}
      </span>
      <span className="min-w-0 break-words pt-px">
        <span className="font-medium text-text">{by}</span> <TimeText text={text} />
      </span>
    </span>
  );
}

/** The writes of a row whose controls do not move the focus themselves. A press
 *  takes its button away or turns it off, and the browser then dropped the
 *  focus on the body: the next Tab started at the top of the page (panel of
 *  1.6.2, M4). The row takes the focus at the press, never another write
 *  button. A press that opens a form or a confirm focuses that after this. */
function HoldRow({ children }: { children: ReactNode }) {
  return (
    <span
      className="contents"
      onClick={(e) => {
        if ((e.target as Element).closest('button')) focusContainer(e.currentTarget);
      }}
    >
      {children}
    </span>
  );
}

/** The other items of the queue on the same activity, each a link to its
 *  row. The row of the worst verdict leads: the list shows an investigation
 *  with another verdict after the true positive of its activity, also when
 *  that true positive is older (lib/needsYouItems.ts). */
function ActivitySiblings({
  siblings,
  decidedKeys,
  onJump,
}: {
  siblings: readonly NeedsYouItem[];
  decidedKeys: ReadonlySet<string>;
  onJump: (id: string) => void;
}) {
  if (siblings.length === 0) return null;
  return (
    <span data-testid="needs-you-item-siblings" className="flex basis-full flex-wrap items-center gap-x-2 gap-y-1 text-meta text-dim">
      <span>Same activity, also in this list:</span>
      {siblings.map((s) => (
        <a
          key={`${s.type}:${s.id}`}
          href={`#${queueRowId(s)}`}
          onClick={(e) => {
            e.preventDefault();
            onJump(queueRowId(s));
          }}
          className="inline-flex min-w-0 max-w-full flex-wrap items-center gap-x-1.5 text-text-2 hover:text-text hover:underline"
        >
          {/* A lead holds no verdict. Its title names the lead (Q5). */}
          {s.type === 'investigation' && <VerdictPill verdict={(s.verdict ?? null) as Verdict} showConf={false} />}
          {/* At 390 px a rule name of one word goes under the verdict, and it
              breaks only when the row is too narrow for it (P-01). */}
          <span className="min-w-0 [overflow-wrap:anywhere]">{s.title}</span>
          {/* A sibling that is decided keeps its place in the line,
              so the row does not move under the pointer (finding queue-19). */}
          {decidedKeys.has(closedKey(s)) && <span className="text-faint">Decided</span>}
        </a>
      ))}
    </span>
  );
}

/** The line of a row whose activity holds another verdict: a link to the
 *  block of the other verdicts on the investigation page. The line is a
 *  link in the accent, and no amber: amber states a wait (design system,
 *  2026-12-05). */
function DifferingLine({ item }: { item: NeedsYouItem }) {
  const line = differingLine(item);
  if (!line) return null;
  return (
    <span className="basis-full">
      <NavArrow to={`${item.href}#${RELATED_ANCHOR}`} data-testid="needs-you-item-related">
        {line}
      </NavArrow>
    </span>
  );
}

/** At most `n` sentences of a text, with no sentence that is the same as
 *  `skip`, and whether more of the text is left. No sentence is cut. */
export function leadSentences(text: string, n: number, skip = ''): { text: string; more: boolean } {
  const norm = (x: string) => x.replace(/\s+/g, ' ').trim();
  const out: string[] = [];
  let rest = norm(text);
  while (rest && out.length < n) {
    const { headline, body } = splitHeadline(rest, null);
    if (!headline) break;
    if (!repeatsRowLine(headline, skip)) out.push(headline);
    rest = body;
  }
  return { text: out.join(' '), more: rest.length > 0 };
}

/** The sentence of a lead row. The row renders what leadRowSentence
 *  returns, as the Leads tab does. A sentence that only states the hunt
 *  result, "Hunt result: found a threat.", repeats the state chip of the
 *  row: when the lead holds a hunt answer that the sentence left out, the
 *  row drops it (walk 3 2026-12-06, decide-x5). The answer is on the lead
 *  page. A sentence with a second fact stays. A stopped hunt with no steps
 *  and no cause on record repeats its chip "Hunt stopped" (visual dogfood,
 *  NY-25). */
export function leadRowWords(lead: Parameters<typeof leadRowSentence>[0] & Parameters<typeof leadHuntResult>[0]): string {
  const sentence = leadRowSentence(lead, leadHuntResult(lead));
  const answer = (lead.hunt_answer ?? '').trim();
  return sentence === withStop(HUNT_STOPPED_ONLY) || (answer && CHIP_ONLY.test(sentence)) ? '' : sentence;
}

/** One sentence that states the hunt result and nothing more. */
const CHIP_ONLY = /^Hunt result: [^.]+\.$/;

/** The words of a tool that a verdict cites, and the result that the model
 *  wrote for it: "tool t_origin_chain:10.1.10.40" is the origin chain check
 *  with "10.1.10.40". */
export function citedToolWords(c: { text?: string | null; target?: string | null }): { words: string; result: string } {
  const id = (c.target || '').trim() || ((c.text || '').match(/\bt_[a-z][a-z0-9_]*/)?.[0] ?? '');
  const rest = (c.text || '')
    .trim()
    .replace(/^(?:tool\s+)?t_[a-z][a-z0-9_]*\s*:?\s*/i, '')
    .trim();
  // A rest that is only a field path of the tool answer, "result.summary",
  // names where the model looked and states no fact. The row printed
  // "Rule history: result.summary" (walk 3 2026-12-06, decide-x2).
  const result = FIELD_PATH_ONLY.test(rest) ? '' : resultPairWords(rest);
  // The noun of the one label map, as every tool chip reads it (seam X6).
  return { words: toolLabel(id), result };
}

/** A path into the answer of a tool, and no other word. */
const FIELD_PATH_ONLY = /^result(?:\.[\w-]+)+$/;

/** A value that is the JSON text of a list of strings reads as words with
 *  commas: the rule tags printed as a raw JSON list (decide-x2). Any other
 *  value stays as it is, less the blank lines at its end. */
export function fieldValueWords(value: string): string {
  const v = value.trim();
  // The blank lines at the end of a payload drew an empty block under it.
  if (!v.startsWith('[')) return value.trimEnd();
  try {
    const list: unknown = JSON.parse(v);
    if (Array.isArray(list) && list.length > 0 && list.every((x) => typeof x === 'string')) return list.join(', ');
  } catch {
    /* no JSON list: the value stays */
  }
  return value.trimEnd();
}

/** The cited fields with one value each: two fields with the same value,
 *  such as the payload of the alert and of its event, show the value once
 *  with the names of both (decide-x2). The order is the order of the first
 *  field of each value. */
export function groupCitedFields<T extends { target?: string | null; value?: string | null }>(
  fields: readonly T[],
): { value: string; fields: T[] }[] {
  const out = new Map<string, { value: string; fields: T[] }>();
  for (const f of fields) {
    const value = f.value ?? '';
    const g = out.get(value) ?? { value, fields: [] };
    // One field name once: the same path cited twice names one field.
    if (!g.fields.some((o) => fieldWords(o.target ?? '') === fieldWords(f.target ?? ''))) g.fields.push(f);
    out.set(value, g);
  }
  return [...out.values()];
}

/** The expanded part of a row of an investigation: the reasoning of the
 *  verdict, the cited evidence, the open questions and one line of the
 *  other verdicts on the activity. The page reads the investigation when
 *  the row opens: one read for one press, and no read for a closed row.
 *
 *  The expand listed the names of the cited fields, and the payload showed
 *  only on the investigation page (finding queue-10). Each cited field now
 *  shows its whole value in mono. A long value scrolls in its place: no
 *  text is cut.
 *
 *  The verdicts on the range cite events by id and checks by tool, and no
 *  field: the expand said "The verdict cites no field with a stored value."
 *  on each row (finding rq-2). A cited event is now a token that opens the
 *  event, a cited check states its result, and the reasoning shows its first
 *  three sentences when the row holds no rest of the verdict text. */
function RowDetail({
  id,
  item,
  rest,
  line,
  shown,
  why,
  changeReason,
  relatedShown,
}: {
  id: string;
  item: NeedsYouItem;
  rest: string;
  /** The first sentence of the verdict text. */
  line: string;
  /** The reason that the row states: the open part does not repeat it. */
  shown: string;
  /** Why the item waits, or an empty text. */
  why: string;
  /** The reason of a changed verdict that is too long for the row. */
  changeReason: string | null;
  /** The row already names the other verdicts on the activity. */
  relatedShown: boolean;
}) {
  const inv = useAsync<Investigation>(() => getInvestigation(item.id), [item.id]);
  const citations = inv.data?.citations ?? [];
  // A field that the verdict cites, with the value of the field. A citation
  // that did not resolve is no evidence, and the investigation page lists it.
  const fields = citations.filter((c) => c.kind === 'path' && c.resolved !== false && c.target && c.value);
  // An event that the verdict cites by its id. The token opens the event.
  const events = citedEventIds(citations.filter((c) => c.resolved !== false));
  // A check that the verdict cites, with the result that the model wrote.
  const checks = citations
    .filter((c) => c.kind === 'tool' && c.resolved !== false && (c.target || c.text))
    .map(citedToolWords)
    .filter((t, i, all) => all.findIndex((o) => o.words === t.words && o.result === t.result) === i);
  const cited = fields.length + events.length + checks.length;
  // The reasoning: the rest of the verdict text of the row, or the first
  // three sentences of the summary of the investigation.
  // The lists of document ids leave the text: the chips under it hold them
  // (visual dogfood, NY-10). Each other word stays, also an account name.
  const summary = evidenceText(plainText((inv.data?.summary ?? []).map((seg) => ('v' in seg ? seg.v : '')).join(' ')));
  const restWords = evidenceText(rest);
  const after = restWords ? { text: restWords, more: false } : leadSentences(summary, 3, line);
  // The row states a short reason, so the open row states the full one (P-08).
  const lead = line === shown ? '' : line;
  const reasoning = { text: [lead, after.text].filter(Boolean).join(' '), more: after.more };
  const gap = inv.data ? gapLine(inv.data) : null;
  const questions = gap ? [gap] : (inv.data?.openQuestions ?? []);
  const related = inv.data?.related?.items ?? [];
  return (
    <div
      id={id}
      data-testid="needs-you-item-detail-block"
      data-row-detail
      className={DETAIL}
    >
      {reasoning.text && (
        <p data-testid="needs-you-item-rest" className="max-w-[80ch] break-words text-body text-text-2">
          <TimeText text={reasoning.text} />
          {reasoning.more && (
            <>
              {' '}
              <NavArrow
                to={item.href}
                aria-label={`Read the whole verdict: ${needsYouRowName(item)}`}
                data-testid="needs-you-item-read-more"
                className="whitespace-nowrap"
              >
                Read the whole verdict
              </NavArrow>
            </>
          )}
        </p>
      )}
      {changeReason && (
        <p data-testid="needs-you-item-change-reason" className="max-w-[80ch] break-words text-body text-text-2">
          Reason of the changed verdict: {changeReason}
        </p>
      )}
      {why && (
        <p data-testid="needs-you-item-detail" className="max-w-[80ch] break-words text-meta text-dim">
          <TimeText text={why} />
        </p>
      )}
      {inv.loading && !inv.data && (
        <span className="text-meta text-dim">
          <LoadingInline>Reading the investigation</LoadingInline>
        </span>
      )}
      {inv.error && !inv.data && (
        <p role="alert" className="text-meta text-dim">
          The console could not read the investigation. Open the investigation to see the evidence.
        </p>
      )}
      {inv.data && (
        <>
          <section data-testid="needs-you-item-evidence" aria-label="Cited evidence" className="flex flex-col gap-1.5">
            <h5 className="text-meta font-medium text-dim">Cited evidence</h5>
            {cited === 0 ? (
              <span className="text-meta text-faint">The verdict cites no evidence that the console can show.</span>
            ) : (
              <dl className="grid grid-cols-1 gap-x-4 gap-y-1.5 sm:grid-cols-[minmax(0,12rem)_minmax(0,1fr)]">
                {groupCitedFields(fields).map(({ value, fields: named }) => (
                  <Fragment key={named[0].target}>
                    <dt data-testid="needs-you-item-field" className="break-words text-meta text-dim">
                      {named.map((c, i) => (
                        <Fragment key={c.target}>
                          {i > 0 && ', '}
                          {c.documentId ? (
                            // A field of a stored document opens the document
                            // at the field (walk 3 2026-12-06, decide-x2).
                            <DocumentChip
                              id={c.documentId}
                              label={fieldWords(c.target ?? '')}
                              cited={{ label: fieldWords(c.target ?? ''), path: c.target ?? '', value: c.value ?? null }}
                              title={fieldChipTitle(c.target ?? '', {
                                documentId: c.documentId,
                                value: c.value,
                                resolved: c.resolved,
                              })}
                              // The accent at rest: the name opens the
                              // document (decide-y9).
                              className="text-left text-meta text-accent transition-colors duration-120 ease-out hover:underline"
                            />
                          ) : (
                            <span
                              title={fieldChipTitle(c.target ?? '', {
                                documentId: c.documentId,
                                value: c.value,
                                resolved: c.resolved,
                              })}
                            >
                              {fieldWords(c.target ?? '')}
                            </span>
                          )}
                        </Fragment>
                      ))}
                    </dt>
                    <dd className="max-h-40 min-w-0 overflow-y-auto whitespace-pre-wrap break-all font-mono text-meta text-text">
                      {fieldValueWords(value)}
                    </dd>
                  </Fragment>
                ))}
                {events.length > 0 && (
                  <>
                    <dt className="text-meta text-dim">{events.length === 1 ? 'Cited record' : 'Cited records'}</dt>
                    <dd data-testid="needs-you-item-events" className="min-w-0">
                      <CitedLines ids={events} entries={inv.data.eventTimeline?.entries ?? []} at={item.eventAt} />
                    </dd>
                  </>
                )}
                {checks.filter((t) => t.result).map((t) => (
                  <Fragment key={`${t.words}|${t.result}`}>
                    <dt className="break-words text-meta text-dim">{t.words}</dt>
                    <dd data-testid="needs-you-item-check" className="min-w-0 max-w-[80ch] break-words text-meta text-text-2">
                      {t.result}
                    </dd>
                  </Fragment>
                ))}
                {/* A check with no result is one line: two rows of "Cited by
                    the verdict." stated no result (walk 4 2026-12-07,
                    decide-y9). */}
                {checks.some((t) => !t.result) && (
                  <>
                    <dt className="break-words text-meta text-dim">Also cited</dt>
                    <dd data-testid="needs-you-item-checks-cited" className="min-w-0 max-w-[80ch] break-words text-meta text-text-2">
                      {alsoCitedWords(checks.filter((t) => !t.result).map((t) => t.words))}
                    </dd>
                  </>
                )}
              </dl>
            )}
          </section>
          {(inv.data.kind || inv.data.reportedBy) && (
            // The type of the detection and the sensor left the row (P-14).
            <p data-testid="needs-you-item-source" className="flex flex-wrap items-center gap-x-2 gap-y-1 text-meta text-dim">
              {inv.data.kind && <KindBadge kind={inv.data.kind} />}
              {inv.data.reportedBy && (
                <span>
                  Reported by <span className="font-mono text-text-2">{inv.data.reportedBy}</span>
                </span>
              )}
            </p>
          )}
          {questions.length > 0 && (
            <section data-testid="needs-you-item-questions" aria-label="Open questions" className="text-body text-text-2">
              <h5 className="text-meta font-medium text-dim">Open questions</h5>
              <ul className="mt-1 max-w-[80ch] list-disc pl-5">
                {questions.map((q) => (
                  <li key={q} className="break-words">
                    {q}
                  </li>
                ))}
              </ul>
            </section>
          )}
          {!relatedShown && related.length > 0 && (
            <p data-testid="needs-you-item-related-links" className="flex flex-wrap items-center gap-x-3 gap-y-1 text-meta text-dim">
              <span>Other verdicts on this activity:</span>
              {related.map((o) => (
                <NavArrow key={`${o.type}:${o.id}`} to={o.href} title={o.sentence}>
                  {o.title}
                </NavArrow>
              ))}
            </p>
          )}
        </>
      )}
    </div>
  );
}

/** The page of a machine. With no key the entity page resolves the value. */
function machineLink(m: NeedsYouMachine): string | undefined {
  const value = m.address || m.name;
  return value ? entityHref(value, null, m.machineKey) : undefined;
}

/** The machines of an item as chips: the name, then the address. The alert
 *  groups name no machine. Another item with no machine says so. */
function MachineChips({ item }: { item: Pick<NeedsYouItem, 'type' | 'machines' | 'machinesMore' | 'machinesDirected'> }) {
  if (item.machines === undefined || item.type === 'alerts') return null;
  const machines = item.machines ?? [];
  const more = item.machinesMore ?? 0;
  if (machines.length === 0 && more === 0) {
    return (
      <span data-testid="needs-you-item-machines" className="text-meta text-faint">
        {NO_MACHINE}
      </span>
    );
  }
  // A direction only when the record holds a source and a target (OW5).
  const directed = item.machinesDirected === true && machines.length === 2;
  return (
    <span
      data-testid="needs-you-item-machines"
      data-directed={directed}
      className="flex flex-wrap items-center gap-1.5"
    >
      {machines.map((m, i) => (
        <Fragment key={`${m.name ?? ''}|${m.address ?? ''}`}>
          {directed && i === 1 && (
            <ArrowRight
              size={12}
              data-testid="needs-you-machines-arrow"
              aria-label="to"
              className="flex-none text-dim"
            />
          )}
          <DataToken
            testId="needs-you-machine"
            // The chip was plain text, and its press opened the item.
            to={machineLink(m)}
            title={`${directed ? (i === 0 ? 'Source. ' : 'Target. ') : ''}${machineTitle(m)}`}
          >
            {[m.name, m.address].filter(Boolean).join(' ')}
          </DataToken>
        </Fragment>
      ))}
      {more > 0 && (
        <span data-testid="needs-you-machines-more" className="text-meta text-dim">
          {more === 1 ? '1 more machine' : `${more} more machines`}
        </span>
      )}
    </span>
  );
}
