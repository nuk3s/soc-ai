import { Fragment, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type MouseEvent as ReactMouseEvent, type ReactNode } from 'react';
import { ArrowRight, ChevronRight, Server } from 'lucide-react';
import { Link, useLocation, useNavigate, useNavigationType, useSearchParams } from 'react-router-dom';
import { SeverityTag, VerdictPill } from '../components/Badges';
import { RELATED_ANCHOR, differingLine } from '../components/RelatedVerdicts';
import { ImpactChip } from '../components/ConfirmedThreats';
import { CampaignStageChip, CampaignStateChip } from '../components/campaign/shared';
import { CloseNoVerdict, PUT_BACK_ACTION, PUT_BACK_FAILED, PUT_BACK_TITLE } from '../components/CloseNoVerdict';
import { detailWithoutStage } from '../lib/campaignWords';
import { MARKED_HANDLED_LINE, MarkHandled } from '../components/MarkHandled';
import { GridGapStrip } from '../components/GridGapStrip';
import { FlowLink } from '../components/HowThisFlows';
import { Panel } from '../components/Panel';
import { filterChipClass, filterChipCountClass } from '../components/ListToolbar';
import { QueueTimeline, queueAgeId, queueRowId } from '../components/queue/QueueTimeline';
import { SITUATION_RANGE, SituationStrip } from '../components/queue/SituationStrip';
import { EmptyState, ErrorState, LoadingInline, PendingCount, SkeletonRows } from '../components/States';
import { RESULT_OPEN_INVESTIGATION, WaitingActionLine, actionNoun, dismissedByWords, waitingKey } from '../components/WaitingActions';
import { DataToken } from '../components/ui/Chip';
// The lead state and the pill come from their own files, so the Needs you
// chunk does not pull the whole leads list (seams Y11).
import { LeadStatePill } from '../components/LeadStatePill';
import { REOPENED_LABEL, REOPEN_UNDO_LABEL, huntQueued, leadState } from '../lib/leadState';
import { LeadQueueDecision } from '../components/queue/LeadQueueDecision';
import { NavArrow } from '../components/ui/NavArrow';
import { ToolText } from '../components/ToolText';
import { leadClosedWords, leadDismissedWords, leadHuntResult, leadRowSentence } from '../lib/leadWords';
import { PageHeader } from '../components/ui/PageHeader';
import { usePageScroll } from '../lib/pageScroll';
import { Button, ButtonLink } from '../components/ui/Button';
import { Receipt } from '../components/ui/Receipt';
import { Row } from '../components/ui/Row';
import { useSession } from '../shell/Session';
import { useOptionalShell } from '../shell/ShellContext';
import { useRowKeyHelp } from '../shell/pageKeys';
import { isEditableTarget, NEEDS_YOU_ROW_KEY_HELP, nextFocusIndex, queueKeyMiss, resolveQueueKey } from '../lib/triageKeys';
import {
  getInvestigation,
  getLeads,
  getNeedsYouItems,
  onNeedsYouChanged,
  putBackInNeedsYou,
  reopenLead,
  restoreAction,
  undoHandled,
  type ExecuteActionResult,
  type HandledResult,
  type Lead,
  type NeedsYouItem,
  type NeedsYouItems,
  type NeedsYouRowAction,
} from '../lib/api';
import { fieldChipTitle, fieldWords } from '../lib/citations';
import { confidenceText } from '../lib/labels';
import { demoBlocked, useDemo } from '../lib/demo';
import { plainHeadline, plainText, splitHeadline } from '../lib/headline';
import { toolLabel } from '../lib/toolLabels';
import { citedEventIds } from '../lib/eventIds';
import { DocumentChip } from '../components/DocumentDrawer';
import {
  campaignsWaiting,
  investigationsWaiting,
  needsYouPart,
  needsYouTypeLink,
  useNeedsYouCount,
  type MarkPart,
  type NeedsYouFilter,
  rulesWaiting,
} from '../lib/needsYou';
import {
  NEEDS_YOU_AGE_LABEL,
  NEEDS_YOU_EMPTY,
  NEEDS_YOU_SINGLE_AGE,
  NEEDS_YOU_GROUP_LABEL,
  NEEDS_YOU_PART_LABEL,
  NO_MACHINE,
  needsYouAgeHeading,
  needsYouAgeOf,
  CAMPAIGN_TIME_LABEL,
  needsYouTimeWords,
  leadFormedWords,
  needsYouGroupOf,
  needsYouGroupHeading,
  needsYouGroups,
  needsYouHeadline,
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
  NEEDS_YOU_SCOPE_STEPS,
  needsYouPartOf,
  needsYouTotalWords,
  needsYouUnreadWords,
  waitAge,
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
import { timeTitle, utcStamp } from '../lib/timeRange';
import type { Investigation, Severity, Verdict, WaitingAction } from '../lib/types';
import { useAsync } from '../lib/useAsync';
import { useTabTitle } from '../lib/useTabTitle';
import { RuleRowFacts } from '../components/rule/RuleRowFacts';
import { StandingRuleDecisions } from '../components/rule/StandingRuleDecisions';

// ---------------------------------------------------------------------------
// Needs you: the home page of the console, and the place of decision.
//
// The console opened on a Dashboard that said no threat waited while 18 true
// positives waited here, and one decision took about 5 clicks on 2 to 4 pages
// (usability study 2026-11-22, causes 1 and 2). The owner accepted the queue
// as the home page with a situation strip for the window. The page order is
// the order of every object page: the bottom line, the picture, the decision.
//
//   1. The bottom line: two counts, threat decisions and housekeeping.
//   2. The situation strip: the last 24 hours in one line.
//   3. The picture: a timeline of the items that wait, by event time and type.
//   4. The list: two parts, and in each part "This week" and "Older".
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
 *  place, below the counts and the timeline (review 2026-11-23, R24). */
function useScrollMemory(ready: boolean) {
  const { search } = useLocation();
  return usePageScroll(ready, queueScrollKey(search));
}

/** Scroll to a row or a part of the list. A row also takes the focus. */
function reveal(target: HTMLElement, block: 'center' | 'start') {
  target.scrollIntoView({ block, behavior: 'smooth' });
  if (block === 'center') target.focus({ preventScroll: true });
}

/** A press on a link to a row or a part of this page. The page scrolls
 *  inside the shell, so a hash link alone moves the router and no row. A
 *  type filter can hide the target: the press then shows every type and
 *  goes to the target. The press did nothing and wrote a hash to the
 *  address (review 2026-11-23, R26). */
function useQueueJump(filtered: boolean): (id: string, block?: 'center' | 'start') => void {
  const navigate = useNavigate();
  const [pending, setPending] = useState<{ id: string; block: 'center' | 'start' } | null>(null);
  useEffect(() => {
    if (!pending || filtered) return;
    setPending(null);
    const target = document.getElementById(pending.id);
    if (target) reveal(target, pending.block);
  }, [pending, filtered]);
  return useCallback(
    (id: string, block: 'center' | 'start' = 'center') => {
      const target = document.getElementById(id);
      if (target) {
        reveal(target, block);
      } else if (filtered) {
        setPending({ id, block });
        navigate('/needs-you');
      }
    },
    [filtered, navigate],
  );
}

export function NeedsYou() {
  useTabTitle('Needs you');
  // The number of list reads that started. Each answer carries the number of
  // its read.
  const reads = useRef(0);
  const list = useAsync<NeedsYouItems & { read: number }>(
    () => {
      const read = ++reads.current;
      return getNeedsYouItems().then((answer) => ({ ...answer, read }));
    },
    [],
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
        storedReceipt(item, key, `${atWords(dismissedByWords(waitingActionOf(action), item.title, who), when)} ${DISMISS_LEFT_NEEDS_YOU}`, when, {
          kind: 'restore',
          investigationId: action.investigationId,
          index: action.index,
        }, key),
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
      const wroteAt = new Date().toISOString();
      const key = waitingKey(action.investigationId, action.index);
      // The place of the row at the write, as for a Dismiss.
      const place = Math.max(shownRef.current.findIndex((other) => closedKey(other) === closedKey(item)), 0);
      setWritten((cur) => new Map(cur).set(key, { item, index: place, action, before, line, at: wroteAt }));
      // A write to Security Onion has no undo. The receipt keeps the record.
      putReceipt(storedReceipt(item, key, line, wroteAt, null, key));
    },
    [putReceipt],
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
      closed: (item, line, undo, canPutBack = false, at) => {
        // The place of the row at the close, as for a Dismiss.
        const key = closedKey(item);
        const place = Math.max(shownRef.current.findIndex((other) => closedKey(other) === key), 0);
        setClosedRows((cur) => new Map(cur).set(key, { item, index: place, line, canPutBack, putBack: null, undo, at }));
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
  const [params] = useSearchParams();
  const filter = needsYouFilterOf(params.get('type'));
  // The counts of the header and of the chips are the parts of the one
  // count that the top bar states.
  const count = useNeedsYouCount();
  // The rows that an undo in the fold "Decided in this session" sent back to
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
  const jump = useQueueJump(filter !== null);
  // One clock for a render pass of the list: the ages and the timeline agree.
  const now = useMemo(() => Date.now(), [list.data]); // eslint-disable-line react-hooks/exhaustive-deps

  const data = list.data;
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
  const backItems = back.flatMap((r) => (r.place ? [r.place] : []));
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
  // The list in the order of the screen: parts, age groups and groups.
  const sections = data && items.length > 0 ? needsYouSections(items, now) : [];
  const ordered = sections.flatMap(({ ages }) =>
    ages.flatMap(({ items: aged }) => needsYouGroups(aged).flatMap(({ items: grouped }) => grouped)),
  );
  const { active, keyNote } = useQueueKeys(ordered);
  // A type that the server could not read leaves the total a floor. The top
  // bar marks the same number with "+". The group limit of the alert read is
  // a floor of the total too: the total counts the alert groups (Y3).
  const unread = data ? needsYouUnreadWords(data.unknown) : null;
  // The alert read stopped at the group limit: each count that sums the item
  // of the alert groups is a floor.
  const alertFloor = alertFloorOf(count.data);
  const floorOf = (rows: readonly NeedsYouItem[]) => alertFloor && rows.some((item) => item.type === 'alerts');

  return (
    <div ref={rootRef} className="px-6 pb-12 pt-5">
      {/* The header: the title, the two parts of the count at the right,
          and one sentence of the total. The first row of the list starts
          near 300 px: the timeline and the order of the list follow the
          list (finding system-4). */}
      <PageHeader
        title="Needs you"
        tour="queue-header"
        className="mb-4"
        actions={<PartCounts data={count.data} items={data?.items ?? null} onJump={jump} />}
        sentence={
          data ? (
            <>
              <span data-testid="needs-you-total">
                {needsYouTotalWords(
                  // A row that this tab decided leaves the total at the
                  // press, as it leaves the sidebar and the bell. The total
                  // changed only when the read dropped the row (finding
                  // queue-20). A held row that a put back opened again
                  // waits, and the read total left it out (decide-f4). The
                  // next read recounts.
                  Math.max(
                    0,
                    back.length +
                      data.total -
                      data.items.filter((item) => item.type !== 'alerts' && decidedKeys.has(closedKey(item))).length +
                      listRows.filter((item) => held.has(item) && item.type !== 'alerts' && !decidedKeys.has(closedKey(item)))
                        .length,
                  ),
                  unread !== null || floorOf(data.items),
                )}
              </span>
              {unread && (
                <span data-testid="needs-you-unread" className="ml-2 text-warn">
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

      <SituationStrip />
      {/* A gap in the grid data makes each count of the window short. */}
      <GridGapStrip range={SITUATION_RANGE} custom={null} className="mt-3" />

      {/* The filter line stands while the list loads, so the list does not
          move down 37 px when it lands (walk 3 2026-12-06, decide-x8). The
          chips take the counts of the count read. */}
      {!(list.error && !data) && (
        <div className="mt-3 flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
          <FilterChips filter={filter} counts={partCounts(count.data)} alertFloor={alertFloor} />
          {/* The fold of the session receipts closes the list, about
              1,700 px down: two cold reviewers missed it after a reload
              (walk 3 2026-12-06, decide-x1). The line names the count of
              its rows and opens it. */}
          <div className="ml-auto flex flex-wrap items-baseline gap-x-4">
            {/* The fold reads the rows of the list: no count before the read. */}
            <DecidedFoldLink n={data ? foldCount(receipts.stored, listedKeys, filter, foldBack, foldRefused) : 0} />
            {/* The one map of the objects: the chart "How this flows". The
                link sat on the Dashboard tile (usability study 2026-11-22, A17). */}
            <FlowLink className="text-meta font-medium" />
          </div>
        </div>
      )}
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
                  : filter
                    ? needsYouFilterEmpty(filter)
                    : NEEDS_YOU_EMPTY}
                {/* The time of the read: "nothing" is true at a time
                    (walk 3 2026-12-06, decide-x9). */}
                <span data-testid="needs-you-empty-read" className="ml-1 text-faint">
                  {`Read at ${utcStamp(new Date(now).toISOString())}.`}
                </span>
              </EmptyState>
            ) : (
              // Two parts, threat decisions and housekeeping, and in each part
              // "This week" and "Older" with a count (QU2). An age group with
              // no item is left out, and a part with one age group names the
              // age on the line of the part (finding queue-7). Inside an age
              // group one heading for each group with its count, in the order
              // of the server (OW5): the eye finds where the campaigns end.
              <div data-testid="needs-you-list" data-tour="queue-list">
                {sections.map(({ part, ages }, p) => {
                  // The part heading names the part. The header states the
                  // count of each part: the count showed five times in the
                  // first screen (finding system-4).
                  const partHeading = (
                    <h2 data-testid="needs-you-part-heading" className="text-body font-semibold text-text">
                      {needsYouPartHeading(part, null)}
                    </h2>
                  );
                  const single = ages.length === 1;
                  return (
                    <section
                      key={part}
                      id={partAnchor(part)}
                      aria-label={NEEDS_YOU_PART_LABEL[part]}
                      data-part={part}
                      className={p > 0 ? 'border-t border-border-strong' : ''}
                    >
                      {!single && <div className="px-4 pb-1 pt-3">{partHeading}</div>}
                      {ages.map(({ age, items: aged }) => (
                        <section key={age} id={queueAgeId(part, age)} aria-label={NEEDS_YOU_AGE_LABEL[age]} data-age={age}>
                          <div
                            className={
                              single
                                ? 'flex flex-wrap items-baseline gap-x-3 px-4 pb-0.5 pt-2.5'
                                : 'border-t border-border-2 px-4 pb-0.5 pt-2.5'
                            }
                          >
                            {single && partHeading}
                            <h3
                              data-testid="needs-you-age-heading"
                              className={single ? 'text-meta text-dim' : 'text-meta font-medium text-dim'}
                            >
                              {single
                                ? NEEDS_YOU_SINGLE_AGE[age]
                                : needsYouAgeHeading(
                                    age,
                                    plusBack(itemsCount(waiting(aged), count.data), backIn(part, age)),
                                    floorOf(aged),
                                  )}
                            </h3>
                          </div>
                          {needsYouGroups(aged).map(({ group, items: grouped }) => {
                            // The heading names the group. The filter chip
                            // and the header state the count: each count
                            // showed three times in the first screen (walk 2
                            // 2026-12-06, decide-w4). A heading over a row
                            // that this tab decided states the count that
                            // waits, so it moves at the press (round 3, Q1).
                            // A floor keeps its "+".
                            const decidedHere = grouped.length - waiting(grouped).length;
                            const floor = floorOf(grouped);
                            const n =
                              decidedHere > 0 || floor
                                ? groupCount(group, waiting(grouped).length + backIn(part, age, group), count.data)
                                : null;
                            return (
                            <section key={group} aria-label={NEEDS_YOU_GROUP_LABEL[group]} data-group={group}>
                              <h4
                                data-testid="needs-you-group-heading"
                                className="px-4 pb-0.5 pt-1.5 text-meta font-medium text-text-2"
                              >
                                {needsYouGroupHeading(group, n, floor, decidedHere)}
                              </h4>
                              <ol>
                                {grouped.map((item) => (
                                  <NeedsYouRow
                                    key={`${item.type}:${item.id}`}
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
                                ))}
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
            <DecidedFold
              stored={receipts.stored}
              shown={listedKeys}
              filter={filter}
              refused={foldRefused}
              onRefused={refusedInFold}
              back={foldBack}
              onPutBack={putBackFromFold}
            />
          </Panel>
          {/* The picture holds the items of the list: a type filter
              narrows both. With the rules filter the list said that no rule
              waits, and the chart showed 12 items of other types (walk 2
              2026-12-06, decide-w5). A filter with no item has no chart.
              The picture follows the list: the first screen holds the
              decisions (finding system-4). */}
          {/* The marks are the items that wait: a decision of this tab
              leaves the picture at the press, and an undo puts the item
              back, as every count does (round 3, Q1). */}
          <QueueTimeline
            items={[...waiting(listRows), ...backItems].filter((item) => !filter || item.type === filter)}
            now={now}
            onGo={jump}
          />
          <StandingRuleDecisions />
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
  'The row keys act on the highlighted item. Escalate asks a confirm first. On an investigation, h and d write at once. Press u to undo. On a lead, d opens the Dismiss form and writes nothing. The keys do not fire while you type in a field.';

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
const CONTROL = 'a, button, summary, select, input, textarea, [role="button"], [role="dialog"], [role="menu"]';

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
        // acts on a control inside the highlighted row only.
        const item = rows[at];
        const el = item ? document.getElementById(queueRowId(item)) : null;
        const target = e.target instanceof Element ? e.target : null;
        const onPage = !target || target === document.body || target === el;
        if (action.kind === 'open' && !onPage) return;
        if (!onPage && target?.closest(CONTROL) && !el?.contains(target)) return;
      }
      e.preventDefault();
      setKeyNote(null);
      if (action.kind === 'move') {
        const next = rows[nextFocusIndex(at, action.delta, rows.length)];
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
      button.click();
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

const partAnchor = (part: NeedsYouPart) => `queue-part-${part}`;

/** The parts of GET /needs-you that each count of the header sums: the
 *  sets of the server (needs_you_facts.THREAT_COUNT_PARTS). */
const PART_KEYS: Record<NeedsYouPart, readonly string[]> = {
  threat: ['campaigns', 'investigations_waiting', 'leads_needing_decision'],
  housekeeping: ['untriaged_groups', 'rules_waiting'],
};

/** True when the Alerts read of the needs-you window stopped at the group
 *  limit of the grid: the alert part, and each count that sums it, is a
 *  floor. The bell marked "200+ alert groups", and the header, the headings
 *  and the chip of this page stated 200 (review 2026-11-23, X1). */
function alertFloorOf(data: ReturnType<typeof useNeedsYouCount>['data']): boolean {
  return data?.alert_floor === true && typeof data.untriaged_groups === 'number';
}

/** "74", "74+" when the server could not read a part of the count, and "?"
 *  when it could read no part. The server counts an unread part as 0. The
 *  header stated a floor as an exact number while the top bar marked it with
 *  "+" (review 2026-11-23, R48). A part that sums the alert groups is also a
 *  floor when the alert read stopped at the group limit (X1). */
function partCountWords(
  n: number,
  part: NeedsYouPart,
  unknown: readonly string[],
  alertFloor: boolean,
): { words: string; title: string | undefined } {
  const unread = PART_KEYS[part].filter((key) => unknown.includes(key)).length;
  if (unread === PART_KEYS[part].length) return { words: '?', title: 'soc-ai could not read this count.' };
  const words = `${n.toLocaleString()}+`;
  if (unread > 0) return { words, title: 'soc-ai could not read each part of this count. The count is a floor.' };
  if (alertFloor && PART_KEYS[part].includes('untriaged_groups')) {
    return { words, title: 'The grid stopped at its group limit. The count is a floor.' };
  }
  return { words: n.toLocaleString(), title: undefined };
}

/** The two counts of the header, at the right of the title. Each count is a
 *  link to its part of the list. The counts show only when both parts hold
 *  items, or when a count is a floor or unread. A count is a plain number: red is a threat,
 *  never a count of decisions (design system, 2026-12-05, finding system-4). */
function PartCounts({
  data,
  items,
  onJump,
}: {
  data: ReturnType<typeof useNeedsYouCount>['data'];
  /** Every item of the list, also under a type filter. Null before the read. */
  items: readonly NeedsYouItem[] | null;
  onJump: (id: string, block?: 'center' | 'start') => void;
}) {
  const parts: { part: NeedsYouPart; n: number | undefined; sub: string }[] = [
    { part: 'threat', n: data?.threat_decisions, sub: 'Campaigns, investigations and leads.' },
    { part: 'housekeeping', n: data?.housekeeping_decisions, sub: 'Rules and alert groups with no verdict.' },
  ];
  // An older server sends no part count. The sentence of the total stays.
  if (parts.some((p) => typeof p.n !== 'number')) return null;
  const words = parts.map(({ part, n }) =>
    partCountWords(n ?? 0, part, data?.unknown ?? [], alertFloorOf(data)),
  );
  // With items in one part only, the part count repeats the total of the
  // sentence under the title, so the counts hide. The total showed five
  // times on one screen when housekeeping was 0 (finding system-4). A count
  // that is a floor or unread stays, because it states more than the total.
  const exact = words.every((w) => w.title === undefined);
  if (exact && parts.filter(({ n }) => (n ?? 0) > 0).length < 2) return null;
  return (
    <div data-testid="needs-you-parts" className="flex flex-wrap items-center gap-1">
      {parts.map(({ part, sub }, i) => {
        const { words: shown, title } = words[i];
        const listed = items?.some((item) => needsYouPartOf(item) === part) ?? false;
        const body = (
          <>
            <span title={title} className="font-mono text-lead font-semibold tabular-nums text-text">
              {shown}
            </span>
            <span className="text-meta text-dim">{NEEDS_YOU_PART_LABEL[part]}</span>
          </>
        );
        const box = 'inline-flex items-baseline gap-1.5 rounded-control px-2 py-1';
        // A part with no item in the list has no place to go to, and its
        // count is no link.
        return listed ? (
          <a
            key={part}
            href={`#${partAnchor(part)}`}
            data-testid={`needs-you-count-${part}`}
            title={sub}
            onClick={(e) => {
              e.preventDefault();
              onJump(partAnchor(part), 'start');
            }}
            className={`${box} transition-colors duration-120 ease-out hover:bg-surface-3`}
          >
            {body}
          </a>
        ) : (
          <div key={part} data-testid={`needs-you-count-${part}`} title={sub} className={box}>
            {body}
          </div>
        );
      })}
    </div>
  );
}

/** The count of a group heading. The one item of the alert groups counts
 *  its groups, from the one needs-you count; null when that is not read.
 *  Each other group counts its items. */
function groupCount(
  group: NeedsYouGroup,
  items: number,
  data: ReturnType<typeof useNeedsYouCount>['data'],
): number | null {
  return group === 'alerts' ? needsYouPart(data, 'untriaged_groups') : items;
}

/** The count of an age group: each item once, and the item of the alert
 *  groups counts its groups. Null when that count is not read. */
function itemsCount(items: readonly NeedsYouItem[], data: ReturnType<typeof useNeedsYouCount>['data']): number | null {
  const others = items.filter((item) => item.type !== 'alerts').length;
  return items.some((item) => item.type === 'alerts') ? sumCounts([others, groupCount('alerts', 1, data)]) : others;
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
function FilterChips({
  filter,
  counts,
  alertFloor,
}: {
  filter: NeedsYouFilter | null;
  counts: Record<NeedsYouFilter, number | null>;
  /** The count of the alert groups is a floor: the grid stopped at its group limit. */
  alertFloor: boolean;
}) {
  // A filter is a selection: the one filter chip of the console
  // (ListToolbar filterChipClass). The lit chip took an accent wash here,
  // a look apart from the other filter rows (seams 2026-12-06, S8).
  const chip = filterChipClass;
  return (
    <nav aria-label="Filter the list by type" data-testid="needs-you-filters" className="flex flex-wrap gap-1">
      <Link to="/needs-you" aria-current={filter === null ? 'page' : undefined} className={chip(filter === null)}>
        Every type
      </Link>
      {NEEDS_YOU_FILTERS.map(({ type, label }) => {
        const n = counts[type];
        return (
          <Link
            key={type}
            to={needsYouTypeLink(type)}
            data-testid={`needs-you-filter-${type}`}
            aria-current={filter === type ? 'page' : undefined}
            className={chip(filter === type)}
          >
            {label}
            {typeof n === 'number' && (
              <span className={filterChipCountClass(filter === type)}>
                {n.toLocaleString()}
                {alertFloor && type === 'alerts' && '+'}
              </span>
            )}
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
  closed: (item: NeedsYouItem, line: string, undo: ClosedRow['undo'], canPutBack?: boolean, at?: string) => void;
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
  /** The time of the write, an ISO string. The receipt states it in UTC. */
  at: string;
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

/** The stored receipt of one decision on a row. `action` is the action key
 *  of a Dismiss or a write. */
function storedReceipt(
  item: NeedsYouItem,
  key: string,
  sentence: string,
  at: string,
  undo: StoredUndo | null,
  action?: string,
): StoredReceipt {
  return {
    key,
    row: closedKey(item),
    ...(action ? { action } : {}),
    headline: rowBottomLine(item).line || item.title,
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
      part: item.part,
      ageGroup: item.ageGroup,
      eventAt: item.eventAt,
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

/** The heading of the fold of the session receipts. */
export const DECIDED_FOLD_LABEL = 'Decided in this session';
export const decidedFoldWords = (n: number) => `${DECIDED_FOLD_LABEL} · ${n}`;
/** The words of the link to the fold above the list (decide-x1). */
export const decidedFoldLinkWords = (n: number) => `${n} decided in this session`;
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
    const blocked = demoBlocked(demo);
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
      .then(() => onPutBack(r))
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
              className="border-t border-border-2 px-4 py-3 text-meta text-text-2 md:pl-40"
            >
              {FOLD_PUT_BACK_LINE}
            </li>
          ) : (
            <Row
              key={g.row}
              data-testid="needs-you-decided-item"
              to={g.href}
              stateWidth="wide"
              headline={g.headline}
              decided
              receipt={
                <div className="flex flex-col gap-1.5">
                  {g.receipts.map((r) => (
                    <Receipt
                      key={r.key}
                      testId="needs-you-decided-receipt"
                      at={/\bUTC\b/.test(r.sentence) ? null : r.at}
                      undo={
                        r.undo
                          ? {
                              label:
                                r.undo.kind === 'restore'
                                  ? 'Undo the dismissal'
                                  : r.undo.kind === 'reopen-lead'
                                    ? REOPEN_UNDO_LABEL
                                    : PUT_BACK_ACTION,
                              title: r.undo.kind === 'restore' || r.undo.kind === 'reopen-lead' ? undefined : PUT_BACK_TITLE,
                              onUndo: undoOf(r, r.undo),
                            }
                          : undefined
                      }
                    >
                      {r.sentence}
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
    const blocked = demoBlocked(demo);
    if (blocked) return Promise.reject(new Error(blocked));
    return restoreAction(action.investigationId, action.index)
      .then(() => onRestored(waitingKey(action.investigationId, action.index)))
      .catch((e: unknown) => {
        if (undoRefused(e)) onRefused(waitingKey(action.investigationId, action.index));
        throw failure(e, RESTORE_FAILED);
      });
  };
  return (
    <Receipt testId="needs-you-item-dismissed" undo={{ label: 'Undo the dismissal', title: UNDO_KEY_TITLE, onUndo: undo }}>
      {/* The time stands in the sentence, as in the line of the server
          after a mark or a close: one form for each receipt. */}
      {atWords(dismissedByWords(waitingActionOf(action), item.title, who), line.at)}
      {/* The receipt is whole at the press. The sentence "The investigation
          left Needs you." came with the next read, about 1 s later, and the
          undo moved 113 px under the pointer (walk 4 2026-12-07,
          decide-y3). The stored receipt of the next page load states it. */}
    </Receipt>
  );
}

/** The receipt of a write to Security Onion on this page: the line of the
 *  server. A write to Security Onion has no undo. An escalate and a comment
 *  name a case: the investigation page holds the case link. */
function WrittenReceipt({ line }: { line: WrittenLine }) {
  const onCase = line.action.type === 'escalate' || line.action.type === 'comment';
  return (
    // The time of the write, in UTC, as the fold states it (seam X7).
    <Receipt testId="needs-you-item-written" at={/\bUTC\b/.test(line.line) ? null : line.at}>
      {line.line}
      {onCase && (
        <>
          {' '}
          <NavArrow to={`/investigation/${encodeURIComponent(line.action.investigationId)}`} className="ml-1">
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
  const onClosed = (answer: string | null) => {
    const line = answer || CLOSED_NO_VERDICT_LINE;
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

/** The consequence of "Mark as handled" on a row. The verdict chip and the
 *  group heading state "true positive": the row said it four times with the
 *  server sentences (walk 4 2026-12-07, decide-y1). */
export const HANDLED_ROW_WRITES = 'Stores your name and the time. Nothing goes to Security Onion.';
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
  return (answer: HandledResult) => {
    const line = answer.needsYouHandled || MARKED_HANDLED_LINE;
    ops.closed(item, line, 'handled', answer.canUndoHandled === true);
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
    const blocked = demoBlocked(demo);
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
      undo={
        closed.canPutBack
          ? {
              label: lead ? REOPEN_UNDO_LABEL : PUT_BACK_ACTION,
              title: lead ? UNDO_KEY_TITLE : `${PUT_BACK_TITLE} ${UNDO_KEY_TITLE}`,
              testId: lead ? 'reopen-lead' : closed.undo === 'handled' ? 'undo-handled' : 'put-back-in-needs-you',
              onUndo: putBack,
            }
          : undefined
      }
    >
      {closed.line}
    </Receipt>
  );
}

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
}: {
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
  // A row that offers "Mark as handled" keeps one dim sentence of the reason
  // (decide-y1).
  const marksHandled =
    item.type === 'investigation' && !!item.canMarkHandled && !heldOut && !!item.action && (item.actions ?? []).length === 0;
  const rawWhy = leadStated ? leadSentence : (reopenedChip ? stripReopened(item.why || detail) : item.why || detail);
  const why = marksHandled && rawWhy ? handledRowWhy(rawWhy) : rawWhy;
  // The detail adds a fact that `why` does not hold: the alert events of a
  // campaign, and the observation types of a lead.
  // A lead states what formed it in a whole sentence, from its record. A
  // decided lead row drops the line (decide-y10).
  const formed = item.type === 'lead' && lead ? leadFormedWords(lead.observations ?? [], lead.kinds ?? []) : null;
  const extra = item.why && (item.type === 'campaign' || item.type === 'lead') ? formed || detail || null : null;
  const { line, rest, setBy } = rowBottomLine(item);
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
  // place of the decision: no verdict chip, no wait age and no sentence of
  // the wait (finding queue-1). A Dismiss of one of two actions decides
  // nothing: the other action still waits.
  const decided = !!close.closed || heldOut || (lines.length > 0 && lines.every((l) => l.kind !== 'open'));
  const firstOpen = lines.find((l) => l.kind === 'open');
  // An investigation row with a write button states the action in the
  // button and in its consequence. The sentence "1 recommended action waits
  // for a person." made it three times (walk 3 2026-12-06, decide-x6).
  const showWhy = !!why && !(item.type === 'investigation' && firstOpen);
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
  let decision: ReactNode = null;
  if (lines.length > 0) {
    decision = (
      <span data-testid="needs-you-item-actions" className="flex min-w-0 basis-full flex-col gap-2">
        {lines.map((l) =>
          l.kind === 'open' ? (
            <WaitingActionLine
              key={l.a.actionId}
              row={{ id: l.a.investigationId, name: item.title }}
              action={waitingActionOf(l.a)}
              onDone={onDone}
              onRestored={onRestored}
              onDismissed={() => onDismissed(item, l.a)}
              onExecuted={(res) => onWritten(item, l.a, res)}
              // The row keeps the receipt with its undo: no toast, and no
              // confirm before a Dismiss (findings queue-3 and queue-13).
              toastOnDismiss={false}
              toastOnExecute={false}
              confirmDismiss={false}
              primary={l === firstOpen}
              buttonsFirst
            />
          ) : (
            receiptOf(l)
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
      <LeadQueueDecision
        lead={lead}
        onDismissed={(reason) => {
          const at = new Date().toISOString();
          closeOps.closed(item, leadDismissedWords(leadId, reason, who, at), 'lead', true, at);
        }}
        onClosed={() => {
          const at = new Date().toISOString();
          closeOps.closed(item, leadClosedWords(leadId, who, at), 'lead', true, at);
        }}
      />
    );
  } else if (listed.length === 0 && !close.closed && item.action) {
    if (item.type === 'investigation' && item.canMarkHandled && !heldOut) {
      // The step is the control: the button names the step, and the
      // sentence states what the press writes.
      decision = (
        <span data-testid="needs-you-item-action" className="flex min-w-0 basis-full flex-wrap items-start gap-x-2 gap-y-1.5">
          <MarkHandled invId={item.id} onDone={onHandled} testId="needs-you-item-mark-handled" />
          <span className="min-w-0 max-w-[80ch] flex-[1_1_16rem] break-words pt-1.5 text-meta text-dim">
            {HANDLED_ROW_WRITES}
          </span>
        </span>
      );
    } else if (item.type === 'campaign' || item.type === 'rule') {
      // The decision of a campaign and of a rule is on its page. The step is
      // the primary control of the row, as on an investigation row. The
      // first and most severe row had the weakest control of the page, a
      // small text link (walk 2 2026-12-06, decide-w9).
      decision = (
        <ButtonLink to={item.href} variant="primary" size="sm" title={item.action.writes} data-testid="needs-you-item-action">
          {item.action.label}
        </ButtonLink>
      );
    } else {
      decision = (
        <NavArrow to={item.href} title={item.action.writes} data-testid="needs-you-item-action">
          {item.action.label}
        </NavArrow>
      );
    }
  }
  if (item.type === 'investigation' && item.canCloseNoVerdict && !close.closed && !heldOut) {
    decision = (
      <>
        {decision}
        <CloseNoVerdict invId={item.id} onDone={close.onClosed} testId="needs-you-item-close" />
      </>
    );
  }

  const receipt = close.closed ? (
    <ClosedReceipt item={item} closed={close.closed} ops={closeOps} onRefused={onRefused} />
  ) : (
    <div className="flex flex-col gap-1.5">{lines.map(receiptOf)}</div>
  );

  // A decided row keeps the height that it had before the decision. The
  // receipt is shorter than the decision line, and the row shrank by 18 to
  // 50 px: the next headline moved under the pointer, and a second press
  // opened the wrong investigation (finding rq-3). The effect runs before
  // the paint, so the row never shows the short height.
  useLayoutEffect(() => {
    const el = document.getElementById(queueRowId(item));
    if (!el) return;
    const key = closedKey(item);
    if (decided) {
      const h = heights.get(key);
      el.style.minHeight = h ? `${h}px` : '';
    } else {
      el.style.minHeight = '';
      heights.set(key, el.offsetHeight);
    }
  });

  // A row of an investigation expands in place.
  const expandable = item.type === 'investigation';
  const detailId = `${queueRowId(item)}-detail`;
  // The verdict line leads, as the investigation page states it (QU1). The
  // rule name follows in the dim line. A lead reads as on the lead list of
  // Hunts: the first entity in mono, then "Lead N" dim (shell-f6).
  const leadPrimary = lead?.entities[0]?.[1];
  const headline = leadPrimary ? (
    <>
      <span className={`mr-2 font-mono text-body font-medium group-hover:text-accent ${decided ? 'text-dim' : 'text-text'}`}>
        {leadPrimary}
      </span>
      Lead {item.id}
    </>
  ) : (
    line || item.title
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
      className={`scroll-mb-12 scroll-mt-4 outline-none focus:bg-surface-3/40 ${decided ? '' : 'cursor-pointer'}`}
      onClick={decided ? undefined : openFromRow}
      to={item.href}
      stateWidth="wide"
      active={active}
      headline={headline}
      headlineTestId={line ? 'needs-you-item-headline' : 'needs-you-item-title'}
      headlineClassName={leadPrimary ? 'group text-meta font-normal text-faint' : undefined}
      decided={decided}
      receipt={receipt}
      decisionLabel={`Actions for ${item.title}`}
      decision={decision}
      state={
        // The marks lead: the verdict, the impact and the severity. The
        // group heading names the type (finding queue-6).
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
          // and the stage chip of the Campaigns list and the campaign page,
          // then its severity. The row wore "True positive" and "Attack
          // attempted" while those pages read "Waits" and the stage (round
          // 3, Q4). A campaign on Needs you has no decision in force.
          <span data-testid="needs-you-item-marks" className="flex flex-col items-start gap-1.5">
            <CampaignStateChip campaign={{ status: item.campaignStatus ?? 'open', decision: null }} waitWord />
            <CampaignStageChip stage={item.stage ?? null} />
            <SeverityTag sev={(item.severity ?? 'unknown') as Severity} />
          </span>
        ) : (
        <span data-testid="needs-you-item-marks" className="flex flex-col items-start gap-1.5">
          <VerdictPill verdict={(item.verdict ?? null) as Verdict} showConf={false} />
          {needsYouShowsImpact(item) && <ImpactChip impact={item.impact ?? 'unknown'} />}
          {/* A severity that soc-ai does not hold shows no mark, as on the
              rule page (finding queue-14). "Impact unknown" over a bare
              "Unknown" stated nothing (walk 3 2026-12-06, decide-x6). */}
          {item.severity && <SeverityTag sev={item.severity as Severity} />}
          {/* The confidence has its word and a line of its own. A bare
              number beside the severity read as a severity score: "Low
              1.00" on a true positive (review 2026-12-06, decide-f8). */}
          {item.confidence != null && (
            <span
              data-testid="needs-you-item-confidence"
              title="The confidence of the verdict."
              className="whitespace-nowrap text-meta text-faint"
            >
              Confidence <span className="font-mono tabular-nums">{confidenceText(item.confidence)}</span>
            </span>
          )}
        </span>
        )
      }
      data={
        <>
          {line && (
            <span className="basis-full break-words text-meta text-dim">
              <span data-testid="needs-you-item-title">{item.title}</span>
              {setBy && (
                <span data-testid="needs-you-item-set-by" className="ml-3 text-faint">
                  {`Verdict set by ${setBy}.`}
                </span>
              )}
            </span>
          )}
          {/* A lead headline names its first entity. A machine token that
              repeats only that address states nothing more. */}
          {!(
            leadPrimary &&
            !item.machinesMore &&
            (item.machines ?? []).length > 0 &&
            (item.machines ?? []).every((m) => !m.name && m.address === leadPrimary)
          ) && <MachineChips item={item} />}
          {/* Why the item waits, and the fact that the detail adds, in one
              line: the lead rows were five lines tall. */}
          {((showWhy && !decided) || (extra && !(decided && item.type === 'lead'))) && (
            <span className="min-w-0 basis-full">
              <span className={`block max-w-[80ch] break-words text-meta ${marksHandled ? 'text-dim' : 'text-text-2'}`}>
                {showWhy && !decided && (
                  <span data-testid="needs-you-item-detail" className="break-words">
                    {leadSentence ? <ToolText text={leadSentence} /> : why}
                  </span>
                )}
                {showWhy && !decided && extra && ' '}
                {extra && !(decided && item.type === 'lead') && (
                  <span data-testid="needs-you-item-extra" className="text-dim">
                    {extra}
                  </span>
                )}
              </span>
            </span>
          )}
          {/* A campaign that opened again: what is new since the earlier decision. */}
          {item.newFacts && (
            // Normal weight: the sentence states that nothing is new (decide-y5).
            <span data-testid="needs-you-item-new" className="basis-full break-words text-meta text-text-2">
              {item.newFacts}
            </span>
          )}
          {/* The amber line of a differing verdict asks for a look: a decided
              row asks for nothing (finding queue-1). */}
          {!decided && <DifferingLine item={item} />}
          <ActivitySiblings siblings={siblings} decidedKeys={decidedKeys} onJump={onJump} />
          {item.type === 'rule' && (
            <span className="basis-full">
              <RuleRowFacts item={item} />
            </span>
          )}
          {/* The live region stands on the highlighted row before a key
              fills it, so a screen reader reads the line. */}
          {active && (
            <span role="status" data-testid="needs-you-key-note" className="basis-full text-meta text-dim empty:hidden">
              {keyNote}
            </span>
          )}
        </>
      }
      waitAge={
        age && (
          <span data-testid="needs-you-item-age" data-old={age.old}>
            {age.text}
          </span>
        )
      }
      waitTitle={timeTitle(item.since)}
      right={
        <>
          {/* The time of the event that the order reads. The one item of the
              alert groups reads no group, so it has none. */}
          {/* A lead reads no event time: "Event time unknown" stood on
              each lead row and stated nothing. */}
          {item.type !== 'alerts' && !(item.type === 'lead' && !item.eventAt) && (
            <span
              data-testid="needs-you-item-event"
              title={needsYouTimeWords(item)}
              className="whitespace-nowrap text-meta text-faint"
            >
              {item.type === 'campaign' && item.eventAt && <span className="block">{CAMPAIGN_TIME_LABEL}</span>}
              {item.eventAt ? <span className="font-mono">{utcStamp(item.eventAt)}</span> : 'Event time unknown'}
            </span>
          )}
          {expandable && (
            <Button
              variant="quiet"
              data-testid="needs-you-item-expand"
              aria-expanded={open}
              aria-controls={detailId}
              onClick={() => setOpen((o) => !o)}
              icon={<ChevronRight size={13} style={{ transform: open ? 'rotate(90deg)' : 'none' }} />}
              className="-mr-2.5"
            >
              {/* The label holds the width of the longer label, so the
                  toggle and its focus ring do not move when it opens
                  (walk 2 2026-12-06, decide-w11). The label ends at the
                  edge of the column, under the time above it: it ended 4
                  to 9 px left of it (walk 3 2026-12-06, decide-x10). */}
              <span data-testid="needs-you-item-expand-label" className="inline-block min-w-[6.6rem] text-right">
                {open ? 'Hide the evidence' : 'Show the evidence'}
              </span>
            </Button>
          )}
        </>
      }
    >
      {expandable && open && (
        <RowDetail
          id={detailId}
          item={item}
          rest={rest}
          headline={line}
          // The row names the other verdicts already: the expand repeats
          // no block of them (finding queue-10).
          relatedShown={siblings.length > 0 || differingLine(item) !== null}
        />
      )}
    </Row>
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
          className="inline-flex items-center gap-1.5 text-text-2 hover:text-text hover:underline"
        >
          {/* A lead holds no verdict. Its title names the lead (Q5). */}
          {s.type === 'investigation' && <VerdictPill verdict={(s.verdict ?? null) as Verdict} showConf={false} />}
          <span className="break-words">{s.title}</span>
          {/* A sibling that this tab decided keeps its place in the line,
              so the row does not move under the pointer (finding queue-19). */}
          {decidedKeys.has(closedKey(s)) && <span className="text-faint">Decided on this page</span>}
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
    if (norm(headline) !== norm(skip)) out.push(headline);
    rest = body;
  }
  return { text: out.join(' '), more: rest.length > 0 };
}

/** The sentence of a lead row. The row renders what leadRowSentence
 *  returns, as the Leads tab does. A sentence that only states the hunt
 *  result, "Hunt result: found a threat.", repeats the state chip of the
 *  row: when the lead holds a hunt answer that the sentence left out, the
 *  row drops it (walk 3 2026-12-06, decide-x5). The answer is on the lead
 *  page. A sentence with a second fact stays. */
export function leadRowWords(lead: Parameters<typeof leadRowSentence>[0] & Parameters<typeof leadHuntResult>[0]): string {
  const sentence = leadRowSentence(lead, leadHuntResult(lead));
  const answer = (lead.hunt_answer ?? '').trim();
  return answer && CHIP_ONLY.test(sentence) ? '' : sentence;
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
  const result = FIELD_PATH_ONLY.test(rest) ? '' : rest;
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
  headline,
  relatedShown,
}: {
  id: string;
  item: NeedsYouItem;
  rest: string;
  /** The line of the row: the reasoning does not repeat it. */
  headline: string;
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
  const summary = plainText((inv.data?.summary ?? []).map((seg) => ('v' in seg ? seg.v : '')).join(' '));
  const reasoning = rest ? { text: rest, more: false } : leadSentences(summary, 3, headline);
  const questions = inv.data?.openQuestions ?? [];
  const related = inv.data?.related?.items ?? [];
  return (
    <div
      id={id}
      data-testid="needs-you-item-detail-block"
      data-row-detail
      // No divider: the divider between rows made the expand read as a new
      // row with no chip (review 2026-12-06, decide-f14). The expand follows
      // line 3 of its row, in the column of the body.
      className="flex flex-col gap-3 px-4 pb-3 pt-0 md:pl-40"
    >
      {reasoning.text && (
        <p data-testid="needs-you-item-rest" className="max-w-[80ch] break-words text-body text-text-2">
          {reasoning.text}
          {reasoning.more && (
            <>
              {' '}
              <NavArrow to={item.href} data-testid="needs-you-item-read-more" className="whitespace-nowrap">
                Read the whole verdict
              </NavArrow>
            </>
          )}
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
                    <dt className="text-meta text-dim">{events.length === 1 ? 'Cited event' : 'Cited events'}</dt>
                    <dd data-testid="needs-you-item-events" className="flex min-w-0 flex-wrap items-center gap-1.5">
                      {events.map((e) => (
                        <DocumentChip key={e} id={e} />
                      ))}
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

/** The machines of an item as chips: the name, then the address. The alert
 *  groups name no machine. Another item with no machine says so. */
function MachineChips({ item }: { item: NeedsYouItem }) {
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
            icon={<Server size={11} />}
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
