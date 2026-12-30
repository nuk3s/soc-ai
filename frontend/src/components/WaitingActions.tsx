import { AlertTriangle, X } from 'lucide-react';
import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ApiError,
  dismissAction,
  executeAction,
  getActionScope,
  restoreAction,
  type ActionScope,
  type ExecuteActionResult,
} from '../lib/api';
import { DEMO_ACTION_NOTE, DEMO_DISMISS_NOTE, DEMO_ESCALATE_RESULT, actionsClosed, useDemo } from '../lib/demo';
import { withCaseNote } from '../lib/demoWords';
import { ESCALATE_SCOPE, ONE_ALERT_MARK } from '../lib/escalateScope';
import { dismissScopeNote, useDismissScope } from '../lib/dismissScope';
import { withoutDocIds } from '../lib/headline';
import { plural } from '../lib/plural';
import { isRepeat } from '../lib/repeatedWrite';
import { rowName } from '../lib/rowName';
import { useToast } from '../lib/toast';
import { focusContainer, hasFocus } from '../lib/useInlineConfirmFocus';
import type { InvestigationRow, WaitingAction } from '../lib/types';
import { useWriteStop } from '../lib/writeStop';
import { NO_UNDO, failedCauseWords } from '../lib/writeWords';
import {
  ACK_COUNTING,
  ACK_COUNT_CHANGED,
  ACK_COUNT_FAILED,
  ACK_COUNT_FRESH_MS,
  ACK_RULE_WINDOW,
  ACK_THIS_ALERT,
  ACTION_VERB,
  AckRuleLabel,
  CasesLine,
  CommentText,
  ESCALATE_COUNT_FAILED,
  PairCasesLine,
  PairNoteLine,
  DISMISS_THIS_ACTION,
  FINDING_CASE_COUNTING,
  FINDING_CASE_COUNT_FAILED,
  NO_SECOND_CASE,
  ackRuleButton,
  confirmLabel,
  dismissConfirmText,
  writeIconOf,
} from './ActionCard';
import { isBacktestReplay } from './BacktestReplayChip';
import { rationaleWithoutAnyOverride } from './ActionCard';
import { Button } from './ui/Button';
import { NavArrow } from './ui/NavArrow';
import { PressError } from './PressError';

// ---------------------------------------------------------------------------
// The waiting actions of one row of the pending-action list.
//
// The needs-you line "N recommended actions wait for you" opens the
// Investigations list filtered to the runs with a waiting action. To act, the
// analyst opened each run and came back: two page changes per run, 32 for 16
// runs (dogfood 2026-10-19, R1-I1). The row now offers the write and Dismiss
// in place. The write button names the write with the word of the action
// card: "Escalate to case", "Acknowledge", "Add comment".
//
// The controls call the client functions of the action card, so the writes go
// through the same routes, the same SO write timeout and the same needs-you
// refresh. The row follows the rules of the card: a backtest replay offers
// no button, an action the server marks not executable keeps its write button
// off with the reason, the demo blocks
// every write, a write and a dismissal ask for a confirm, and a dismissal
// offers an undo. The server refuses a run that a newer run replaced.
//
// The confirm of a Dismiss states when the investigation then leaves Needs
// you, like the card (lab round 2026-11-22, X13). It reads the answer when
// it opens: one read per press, never one per row on the list.
//
// An Acknowledge asks no question first (bulk-chat round 2, owner decision
// B). The row shows two buttons that each write at once: "Acknowledge this
// alert" and "Acknowledge rule · 34 alerts". The count is the scope read of
// the action, the read that the confirm made before. The row reads it when
// the row comes into view, so a long list reads the rows on screen only.
// ---------------------------------------------------------------------------

/** How near the window a row reads its scope, in px. */
const SEEN_MARGIN = 200;

export { ACK_COUNT_CHANGED, ACK_COUNT_FRESH_MS };

/** True once the element came within 200 px of the window. An element that
 *  is there at mount, and a browser with no IntersectionObserver, read at
 *  once. */
function useSeen(ref: RefObject<Element | null>, on: boolean): boolean {
  const [seen, setSeen] = useState(false);
  useEffect(() => {
    if (!on || seen) return;
    const el = ref.current;
    const box = el?.getBoundingClientRect();
    const near = !!box && box.bottom >= -SEEN_MARGIN && box.top <= window.innerHeight + SEEN_MARGIN;
    if (!el || near || typeof IntersectionObserver === 'undefined') {
      setSeen(true);
      return;
    }
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setSeen(true);
          observer.disconnect();
        }
      },
      { rootMargin: `${SEEN_MARGIN}px` },
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, [on, seen, ref]);
  return seen;
}

/** The note on a replay row. The words of the server and the action card. */
export const REPLAY_ACTION_NOTE = 'Not executable. This investigation is a backtest replay.';

/** The row of a finding escalate whose earlier press recorded no result. The
 *  card of the investigation states the full sentence and offers "Try again"
 *  behind a confirm. A press on the row only returned the blocked sentence. */
export const BLOCKED_CASE_ROW =
  'The case request did not finish. Open the investigation to try again.';

/** The confirm of a comment whose text did not arrive. */
export const COMMENT_TEXT_FAILED = 'soc-ai could not read the text of the comment.';

/** The link of a blocked row. */
export const BLOCKED_CASE_LINK = 'Open the investigation';

/** The control of the result of an escalate or a comment of a row. The
 *  toast states the case id as text, and the row then leaves the list. The
 *  card of the investigation reads the record and shows the case id as a
 *  link to Security Onion (range walk 2026-11-22, w5). */
export const RESULT_OPEN_INVESTIGATION = 'Open the investigation';

/** "The alert of ET X" / "Security Onion case 42" / "The finding X": what
 *  the action acts on. The row called a finding or a lead "The alert of ..."
 *  (verify 2026-10-20, V3-N4). The server names the type of the target. */
export function actionTargetText(a: WaitingAction, rule: string): string {
  if (a.targetType === 'case') {
    return a.target ? `Security Onion case ${a.target}` : 'No Security Onion case';
  }
  const name = a.target || rule;
  if (a.targetType === 'finding') return `The finding ${name}`;
  if (a.targetType === 'lead') return /^lead\b/i.test(name) ? name : `The lead ${name}`;
  return a.type === 'ack' ? `The alerts of ${name}` : `The alert of ${name}`;
}

/** The consequence of the escalate of an alert, for the name of its rule. */
const ruleCaseHint = (rule: string): string =>
  `Opens one Security Onion case for the alerts of ${rule} on these machines.`;

/** The one consequence sentence of the buttons of a Needs you row: the write,
 *  with the target as its object. "The finding X. Opens a case in Security
 *  Onion from the stored finding." opened with a noun phrase and wrapped to
 *  two lines (review 2026-12-06, decide-f13). An ack keeps the target and
 *  the write of the server, because the write names the window of the ack. */
export function consequenceText(a: WaitingAction, rule: string): string {
  const target = actionTargetText(a, rule);
  const object = target.startsWith('The ') ? `the ${target.slice(4)}` : target;
  // The case of an alert takes the other alerts of the rule on the same
  // machines too (NY-09). The confirm states the count.
  if (a.type === 'escalate' && a.targetType !== 'finding' && a.targetType !== 'lead' && a.targetType !== 'case') {
    return ruleCaseHint(a.target || rule);
  }
  if (a.type === 'escalate') return `Opens a Security Onion case for ${object}.`;
  if (a.type === 'comment' && a.targetType === 'case' && a.target) return `Adds a comment to ${target}.`;
  const why = a.rationale ? withoutDocIds(rationaleWithoutAnyOverride(a.rationale)) : '';
  return `${target}.${why ? ` ${why}` : ''}`;
}

/** The icon of a write button. A check reads as done, so it marks the ack
 *  alone. An escalate opens a case, the one write with no undo, and a
 *  comment writes on a case (decide-f13). */
/** The icon of the write, from the one source of the action card. */
function writeIcon(type: WaitingAction['type']) {
  const Icon = writeIconOf(type);
  return <Icon size={13} />;
}

/** "the escalation of ET X": the action as a noun, for a toast. */
export function actionNoun(a: WaitingAction, rule: string): string {
  const name = a.target || rule;
  if (a.type === 'escalate') return `the escalation of ${name}`;
  if (a.type === 'ack') return `the acknowledgement of ${name}`;
  return a.target ? `the comment on Security Onion case ${a.target}` : 'the comment';
}

/** "You dismissed the escalation of ET X.": the result of a Dismiss. The
 *  toast and the row of Needs you state it. */
export function dismissedWords(a: WaitingAction, rule: string): string {
  return `You dismissed ${actionNoun(a, rule)}.`;
}

/** "j.chen dismissed the escalation of ET X.": the receipt of a Dismiss on
 *  Needs you, in the third person of the receipts of the server ("anonymous
 *  marked this investigation as handled"). With no user name the words are
 *  those of `dismissedWords` (finding queue-3: one voice). */
export function dismissedByWords(a: WaitingAction, rule: string, who: string | null | undefined): string {
  return who ? `${who} dismissed ${actionNoun(a, rule)}.` : dismissedWords(a, rule);
}

/** The alerts that an acknowledge leaves open because of their verdict. */
const heldSentence = (held: number): string =>
  `soc-ai leaves ${plural(held, 'alert')} with a true positive or needs more info verdict open.`;

/** The consequence of the write, in one sentence, stated in the confirm. An
 *  ack reads its count from the server first, like the action card. */
export function actionConfirmText(
  a: WaitingAction,
  rule: string,
  scope: ActionScope | null,
  scopeState: 'idle' | 'loading' | 'error',
): string {
  const name = a.target || rule;
  if (a.type === 'escalate') {
    // A promoted finding has no alert. Its case comes from the finding, and
    // the server states the alerts that the case attaches.
    if (a.targetType !== 'finding' && scope?.pairAlerts) return scope.sentence;
    // The count of the other alerts failed: in the read of the console, or in
    // the read of the server, which then sends no count (NY2-05).
    if (a.targetType !== 'finding' && (scopeState === 'error' || (scope?.scope === 'alert' && scope.count === null))) {
      return ESCALATE_COUNT_FAILED;
    }
    if (a.targetType !== 'finding') return `Open a Security Onion case for the alert of ${name}. ${ONE_ALERT_MARK}`;
    if (scope?.scope === 'finding') return scope.sentence;
    // The words of the action card while the count is not known. The
    // sentence named no alert while the case attached the cited alerts
    // (review 2026-11-23, M4).
    if (scopeState === 'loading') return FINDING_CASE_COUNTING;
    if (scopeState === 'error') return FINDING_CASE_COUNT_FAILED;
    return `Open a Security Onion case for the finding ${name}.`;
  }
  if (a.type === 'comment') {
    return a.target
      ? `Add a comment to Security Onion case ${a.target}.`
      : 'Add a comment to a Security Onion case.';
  }
  if (scopeState === 'loading') return ACK_COUNTING;
  if (scopeState === 'error') return ACK_COUNT_FAILED;
  // The grid did not answer the group read. The press sends the group scope,
  // and the server plans the group again.
  if (scope?.scope === 'group' && scope.count == null) return ACK_COUNT_FAILED;
  if (scope?.scope === 'group' && scope.count != null) {
    if (scope.count === 0) return scope.sentence;
    const head = `Acknowledge ${plural(scope.count, 'alert')} of ${name} in Security Onion.`;
    return scope.held > 0 ? `${head} ${heldSentence(scope.held)}` : head;
  }
  const one = `Acknowledge the alert of ${name} in Security Onion.`;
  return scope?.scope === 'alert' && scope.held > 0 ? `${one} ${heldSentence(scope.held)}` : one;
}

/** The facts of the investigation that a line reads. A row of the
 *  Investigations list and an item of the queue both hold them. */
export type WaitingActionRow = Pick<InvestigationRow, 'id' | 'name' | 'ranBy'> & {
  /** The verdict in force. The Dismiss question names a true positive. */
  verdict?: string | null;
  /** What tells this row from another row of the same rule: a time, a host. */
  which?: string | null;
};

/** The key of one action across the list: the run and the report position. */
export const waitingKey = (runId: string, index: number): string => `${runId}:${index}`;

export function WaitingActions({
  row,
  which,
  onDone,
  onRestored,
}: {
  row: InvestigationRow;
  which?: string | null;
  /** The action left the pending set: executed or dismissed. */
  onDone: (key: string) => void;
  /** An undo put a dismissed action back. */
  onRestored: (key: string) => void;
}) {
  const actions = row.waitingActions ?? [];
  if (actions.length === 0) return null;
  return (
    <FocusHolder rowId={row.id}>
      {/* One filled button for one row: the first line leads, as on the
          row of Needs you. The list showed "Escalate to case" and
          "Acknowledge rule" both filled (recheck of round 2, RC-CON-09). */}
      {actions.map((a, i) => (
        <WaitingActionLine
          key={a.id}
          row={{ ...row, which }}
          action={a}
          onDone={onDone}
          onRestored={onRestored}
          primary={i === 0}
        />
      ))}
    </FocusHolder>
  );
}

/** The part of a row that holds the focus after a write. It goes away with the
 *  last action, and the focus fell on the body. It then goes to the next row
 *  with a waiting action, to the row before it, or to the page. */
function FocusHolder({ rowId, children }: { rowId: string; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    return () => {
      if (!el?.contains(document.activeElement)) return;
      const rows = Array.from(document.querySelectorAll<HTMLElement>('[data-waiting-row]'));
      const at = rows.indexOf(el);
      const next = rows[at + 1] ?? rows[at - 1];
      if (next) next.focus({ preventScroll: true });
      else focusContainer(el.parentElement);
    };
  }, []);
  return (
    <div ref={ref} data-testid={`waiting-actions-${rowId}`} data-waiting-row={rowId} tabIndex={-1} className="flex flex-col gap-2">
      {children}
    </div>
  );
}

/** The event that the key d sends to the Dismiss of a line that asks first
 *  on a key (`confirmKeyDismiss`). */
export const KEY_DISMISS_EVENT = 'soc-ai:key-dismiss';

export function WaitingActionLine({
  row,
  action: a,
  onDone,
  onRestored,
  onDismissed,
  toastOnDismiss = true,
  onExecuted,
  toastOnExecute = true,
  confirmDismiss = true,
  confirmKeyDismiss = false,
  primary = true,
  buttonsFirst = false,
}: {
  row: WaitingActionRow;
  action: WaitingAction;
  onDone: (key: string) => void;
  onRestored: (key: string) => void;
  /** The server stored the Dismiss. Called before `onDone`. */
  onDismissed?: (key: string) => void;
  /** Push the toast with the Undo after a Dismiss. A row that keeps a
   *  receipt of the dismissal with its own undo sets false: the receipt
   *  states the fact once (design system, 2026-12-05, finding queue-2). */
  toastOnDismiss?: boolean;
  /** The write is done: the answer of the server. Called before `onDone`. */
  onExecuted?: (res: ExecuteActionResult) => void;
  /** Push the toast of the result after a write. A row that keeps a receipt
   *  of the write sets false (finding queue-3: one closure, no toast). */
  toastOnExecute?: boolean;
  /** Ask a confirm before a Dismiss. A row that keeps a receipt with an
   *  Undo sets false: the Undo makes the confirm a second press for
   *  nothing, as on "Mark as handled" (finding queue-13). */
  confirmDismiss?: boolean;
  /** The key d opens the confirm of the Dismiss, also when a press of the
   *  button writes at once. A true positive row of Needs you sets it: the key
   *  dismissed its escalation with no confirm (review 2 B5). */
  confirmKeyDismiss?: boolean;
  /** The write button is the one primary of its row. A second action line
   *  of the same row sets false. */
  primary?: boolean;
  /** The line of a row of Needs you: the buttons alone. The target and the
   *  write are text for a screen reader. */
  buttonsFirst?: boolean;
}) {
  const demo = useDemo();
  const { toast } = useToast();
  const navigate = useNavigate();
  const [confirm, setConfirm] = useState<'write' | 'dismiss' | null>(null);
  const [busy, setBusy] = useState<'executing' | 'dismissing' | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scope, setScope] = useState<ActionScope | null>(null);
  const [scopeState, setScopeState] = useState<'idle' | 'loading' | 'error'>('idle');
  // The scope of the press of an ack: the one alert or the rule.
  const [pressed, setPressed] = useState<'group' | 'alert' | null>(null);
  const executeRef = useRef<HTMLButtonElement>(null);
  const dismissRef = useRef<HTMLButtonElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  // The button that opened the confirm. The focus goes back to it on close.
  const openerRef = useRef<HTMLButtonElement | null>(null);

  const key = waitingKey(row.id, a.index);
  // What the Dismiss does to Needs you, read while its confirm is open. The
  // confirm holds the press until the server answers.
  const dismissScope = useDismissScope(confirm === 'dismiss', [{ id: row.id, index: a.index }]);
  const dismissNote = dismissScopeNote(dismissScope, row.id);
  // The alert of an escalate is already on a case: the scope route says so.
  const onCases =
    confirm === 'write' && a.type === 'escalate' && scope?.cases && scope.cases.length > 0
      ? scope.cases
      : null;
  // The case of a finding writes to alerts that the scope read counts. The
  // confirm states the count, and the press waits for it. An ack opens no
  // confirm: its rule button states the count (owner decision B).
  const counted = a.type === 'escalate' && a.targetType === 'finding';
  // A comment without its text reads it when the confirm opens. The press
  // needs the text: a comment has no undo, so the analyst sees what the write
  // sends (CI-31).
  const commentRead = a.type === 'comment' && !a.commentText;
  const commentText = a.type === 'comment' ? a.commentText || scope?.commentText : null;
  const rule = row.name;
  // A replay offers no action at all. The server closes every action of a
  // replay and refuses each write, the dismissal too. The client keeps the
  // rule, so an older server or a stale flag cannot offer the button.
  const replay = isBacktestReplay(row.ranBy);
  // A finding escalate that waits on "Try again" offers no write on the row.
  // The card of the investigation holds the retry and its confirm.
  const blockedCase = a.type === 'escalate' && a.retry === true && !replay;
  // The demo shows its main action at work (outside review 2, G2). The
  // server marks the Escalate of the demo not executable with the demo note.
  // The row offers the press, and the press shows a recorded result with no
  // write. Any other block keeps the button off.
  const demoPress =
    demo && a.type === 'escalate' && !a.executable && a.reason === DEMO_ACTION_NOTE && !replay && !blockedCase;
  const [demoResult, setDemoResult] = useState<string | null>(null);
  const canExecute = (a.executable || demoPress) && !replay && !blockedCase;
  const reason = replay ? REPLAY_ACTION_NOTE : a.executable || demoPress ? null : a.reason;
  // A fault stops each write to Security Onion, so the escalate, which has no
  // undo, is off until the fault ends (decision E-05). The demo writes nothing.
  const systemStop = useWriteStop();
  const stop = a.type === 'escalate' && !demo ? systemStop : null;
  // The word of the action card names the write. "Execute" named nothing.
  const verb = ACTION_VERB[a.type] ?? a.label;
  const what = `${verb} for ${rule}`;
  // On the Investigations list the row is the investigation, so the button
  // names the action, as the card does (CI-28). On Needs you the press takes
  // the whole row.
  const dismissLabel = buttonsFirst ? 'Dismiss' : DISMISS_THIS_ACTION;
  // The action as a noun, for the toasts: "the escalation of ET X".
  const noun = actionNoun(a, rule);
  // The name of each button ends with the action and the row, because a list
  // of the buttons of a page reads names only (panel 1.6.2, M16).
  const onRow = rowName(a.targetType === 'case' && a.target ? `Security Onion case ${a.target}, ${rule}` : a.target || rule, row.which);
  const onAction = rowName(noun, row.which);
  // Each button reads the target and the write as its description.
  const targetId = useId();
  // A row of Needs you states the target and the write for a screen reader and
  // in the hover. On screen the fold "What the buttons do" states each write
  // one time (plan 1.7.0-rc2, P-06). The sentence stood under each row.
  const target = buttonsFirst ? (
    <span id={targetId} data-testid="waiting-action-consequence" className="sr-only">
      {consequenceText(a, rule)}
    </span>
  ) : (
    <span id={targetId} className="min-w-0 break-words text-text-2">
      {actionTargetText(a, rule)}
    </span>
  );

  // An escalate names the cases the alert is already on, and a comment names
  // its text when the row does not hold it. The read happens
  // when the confirm opens: one read per press, never one per row on the
  // list. Until the read of an alert escalate answers, the confirm states the
  // default write. The execute route opens no second case whatever the
  // confirm said.
  useEffect(() => {
    if (confirm !== 'write' || (a.type !== 'escalate' && !commentRead)) return;
    let live = true;
    setScopeState('loading');
    // A row that left the page before the read starts sends no read.
    Promise.resolve()
      .then(() => (live ? getActionScope(row.id, a.index) : null))
      .then((s) => {
        if (!live) return;
        setScope(s ?? null);
        // An answer with no text leaves the analyst as a failed read does.
        setScopeState(commentRead && !s?.commentText ? 'error' : 'idle');
      })
      .catch(() => {
        if (!live) return;
        // The count of an earlier read does not stand for this press.
        setScope(null);
        setScopeState('error');
      });
    return () => {
      live = false;
    };
  }, [confirm, a.type, a.index, row.id, commentRead]);

  // An ack states its count on the rule button before the press. The row
  // reads the scope when it comes into view (owner decision B), and again
  // when the pointer or the focus comes to the rule button after
  // ACK_COUNT_FRESH_MS, and after the server refused a changed count.
  const isAck = a.type === 'ack';
  const lineRef = useRef<HTMLDivElement>(null);
  const seen = useSeen(lineRef, isAck && canExecute);
  const [readKey, setReadKey] = useState(0);
  const readAt = useRef(0);
  useEffect(() => {
    if (!isAck || !canExecute || !seen) return;
    let live = true;
    // The first read holds the rule button. A read again keeps the old
    // label until the answer lands, so the button does not turn off under
    // the pointer.
    if (readKey === 0) setScopeState('loading');
    readAt.current = Date.now();
    // A row that left the page before the read starts sends no read. The
    // read went out after the unmount of a test, and the run printed
    // "ECONNREFUSED 127.0.0.1:3000" (round 2 integration, point 4).
    Promise.resolve()
      .then(() => (live ? getActionScope(row.id, a.index) : null))
      .then((s) => {
        if (!live) return;
        readAt.current = Date.now();
        // An answer with no scope gives no count, as a failed read does.
        setScope(s ?? null);
        setScopeState(s ? 'idle' : 'error');
      })
      .catch(() => {
        if (!live) return;
        readAt.current = Date.now();
        setScopeState('error');
      });
    return () => {
      live = false;
    };
  }, [isAck, canExecute, seen, a.index, row.id, readKey]);
  const readAgainWhenOld = () => {
    if (!isAck || !canExecute || !seen || busy !== null) return;
    if (Date.now() - readAt.current < ACK_COUNT_FRESH_MS) return;
    readAt.current = Date.now();
    setReadKey((k) => k + 1);
  };
  const ruleButton = ackRuleButton(scope, scopeState, canExecute);
  // The count that the rule button states, or null when it states none.
  const statedCount = scopeState === 'idle' && scope?.scope === 'group' && scope.count != null ? scope.count : null;

  // The focus moves into the confirm, onto Cancel: the button that writes
  // nothing. Enter on the write button then never writes by accident. The
  // focus moves nothing on the page: the scroll below places the question.
  useEffect(() => {
    if (confirm) cancelRef.current?.focus({ preventScroll: true });
  }, [confirm]);

  // The question stays clear of the lower edge of the window. The key d scrolled
  // the row before the question had its height, and the window then cut the
  // ring of Cancel (second visual dogfood, WK2-07). The queue effect and the
  // count arrive later and add a line, so the scroll runs again for them. A
  // question that the analyst scrolled out of the window stays there.
  const confirmRef = useRef<HTMLDivElement>(null);
  const placed = useRef(false);
  useLayoutEffect(() => {
    const el = confirmRef.current;
    if (!confirm || !el) {
      placed.current = false;
      return;
    }
    const { top, bottom } = el.getBoundingClientRect();
    if (placed.current && (top > window.innerHeight || bottom < 0)) return;
    placed.current = true;
    el.scrollIntoView?.({ block: 'nearest' });
  }, [confirm, dismissNote, scope, scopeState]);

  // A fault can turn the opener off while the question is open, and a button
  // that is off takes no focus. The row then takes it.
  const focusOpener = () => {
    if (openerRef.current?.disabled) focusContainer(lineRef.current);
    else openerRef.current?.focus();
  };

  // Escape closes the open confirm wherever the focus is on the row, and
  // when the focus is on no control at all. The confirm closed only while
  // the focus was inside it (verify 2026-10-20, V3-N9). A key on a control
  // outside the row belongs to that control.
  useEffect(() => {
    if (!confirm) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.defaultPrevented) return;
      const target = e.target instanceof Node ? e.target : null;
      const rowEl = lineRef.current?.closest('[data-waiting-row]') ?? lineRef.current;
      const onRow = !!target && !!rowEl && rowEl.contains(target);
      const nowhere = target === document.body || target === document.documentElement;
      if (!onRow && !nowhere) return;
      e.preventDefault();
      setConfirm(null);
      focusOpener();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [confirm]);

  const open = (which: 'write' | 'dismiss', opener: HTMLButtonElement | null) => {
    openerRef.current = opener;
    setError(null);
    setConfirm(which);
  };
  const close = () => {
    setConfirm(null);
    focusOpener();
  };
  // The key d sends KEY_DISMISS_EVENT to the Dismiss button of a line that
  // asks first on a key.
  useEffect(() => {
    const button = dismissRef.current;
    if (!confirmKeyDismiss || !button) return;
    const onKeyDismiss = () => {
      openerRef.current = button;
      setError(null);
      setConfirm('dismiss');
    };
    button.addEventListener(KEY_DISMISS_EVENT, onKeyDismiss);
    return () => button.removeEventListener(KEY_DISMISS_EVENT, onKeyDismiss);
  }, [confirmKeyDismiss]);

  // A write takes its confirm away or turns its button off. The row takes the
  // focus before that, never another write button (panel 1.6.2, M4).
  const holdFocus = () => {
    if (hasFocus(lineRef.current)) focusContainer(lineRef.current);
  };

  const execute = (writeScope: 'group' | 'alert') => {
    holdFocus();
    setConfirm(null);
    if (demoPress) {
      setDemoResult(DEMO_ESCALATE_RESULT);
      return;
    }
    const blocked = actionsClosed(demo);
    if (blocked) {
      setError(blocked);
      return;
    }
    setPressed(writeScope);
    setBusy('executing');
    setError(null);
    // The rule press sends the count of its label. The server writes nothing
    // when its plan holds another count.
    const expected = a.type === 'ack' && writeScope === 'group' ? statedCount : null;
    (expected != null
      ? executeAction(row.id, a.index, 'group', false, null, expected)
      : a.type === 'escalate' && !counted && scope?.pairAlerts
        ? // The confirm stated the other alerts of the rule on the same machines.
          executeAction(row.id, a.index, undefined, false, null, null, scope.pairAlerts)
        : executeAction(row.id, a.index, a.type === 'ack' ? writeScope : undefined)
    )
      .then((res) => {
        // The reason of the failed writes of a group ack, in words (walk
        // 2026-12-12, state C). The error of one write states its own reason.
        const why = failedCauseWords(res.failed_cause, 'acknowledge', res.failed_no_answer ?? false);
        if (res.status !== 'executed') {
          setError([res.error || 'The write to Security Onion failed.', why].filter(Boolean).join(' '));
          return;
        }
        // A press that wrote nothing reads in the info tone. The list asks
        // the server again, and the server decides whether the action waits.
        // A press with a failed write is a fault.
        const wroteNothing = res.count === 0 || isRepeat(res);
        // An escalate and a comment have a Security Onion case. The row
        // leaves the list after the write, so the toast stays until the
        // analyst closes it, and it opens the investigation with the case
        // link. A case id is something to copy.
        const onCase = a.type === 'escalate' || a.type === 'comment';
        onExecuted?.({ ...res, detail: withCaseNote(res.detail, a.type === 'escalate') });
        if (toastOnExecute) toast({
          tone: why ? 'danger' : wroteNothing ? 'info' : 'success',
          message: withCaseNote(
            [res.detail || `soc-ai executed ${noun}.`, why].filter(Boolean).join(' '),
            a.type === 'escalate',
          ),
          ...(onCase
            ? {
                action: {
                  label: RESULT_OPEN_INVESTIGATION,
                  onClick: () => navigate(`/investigation/${encodeURIComponent(row.id)}`),
                },
                duration: 0,
              }
            : {}),
        });
        onDone(key);
      })
      .catch((e: unknown) => {
        setError(e instanceof Error ? e.message : 'The request failed.');
        // The alerts of the rule changed after the count. Nothing was
        // written. The row reads the new count for the label.
        if (e instanceof ApiError && e.status === 409 && e.reason === ACK_COUNT_CHANGED) {
          readAt.current = Date.now();
          setReadKey((k) => k + 1);
        }
      })
      .finally(() => setBusy(null));
  };

  const restore = () => {
    const blocked = actionsClosed(demo);
    if (blocked) {
      toast({ tone: 'info', message: blocked });
      return;
    }
    restoreAction(row.id, a.index)
      .then(() => onRestored(key))
      .catch((e: unknown) =>
        toast({
          tone: 'danger',
          message: e instanceof Error ? e.message : 'soc-ai did not store the change. Try again.',
        }),
      );
  };

  const dismiss = () => {
    holdFocus();
    setConfirm(null);
    if (actionsClosed(demo)) {
      setError(null);
      setDemoResult(DEMO_DISMISS_NOTE);
      return;
    }
    setBusy('dismissing');
    setError(null);
    dismissAction(row.id, a.index)
      .then(() => {
        if (toastOnDismiss) {
          toast({
            tone: 'info',
            message: dismissedWords(a, rule),
            action: { label: 'Undo', onClick: restore },
          });
        }
        onDismissed?.(key);
        onDone(key);
      })
      .catch((e: unknown) =>
        setError(e instanceof Error ? e.message : 'soc-ai did not store the change. Try again.'),
      )
      .finally(() => setBusy(null));
  };

  return (
    <div ref={lineRef} data-testid={`waiting-action-${row.id}-${a.index}`} className="flex flex-col gap-1">
      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-body">
        {replay && (
          <>
            <span className="font-semibold text-text">{verb}</span>
            <span className="text-faint">·</span>
          </>
        )}
        {!buttonsFirst && target}
        {!replay && (
          // The buttons wrap on a narrow row. Two Acknowledge buttons ran
          // past the edge of the Needs you row at 390 px (bulk-chat round 2).
          <span
            className={
              buttonsFirst
                ? 'flex min-w-0 max-w-full flex-wrap items-center gap-2'
                : 'ml-auto flex min-w-0 max-w-full flex-wrap items-center justify-end gap-2'
            }
          >
            {blockedCase ? (
              // A navigation is a NavArrow, not a button (finding system-2).
              <NavArrow
                to={`/investigation/${encodeURIComponent(row.id)}`}
                aria-label={`${BLOCKED_CASE_LINK}: ${onRow}`}
                aria-describedby={targetId}
                data-testid="waiting-action-open-investigation"
              >
                {BLOCKED_CASE_LINK}
              </NavArrow>
            ) : isAck ? (
              // Two writes with no confirm: the one alert, and the alerts of
              // the rule with the count of the scope read. The rule button
              // keeps the key action of the write it replaces.
              <>
                <Button
                  data-key-action="ack-alert"
                  data-testid="waiting-action-ack-alert"
                  variant={primary && !ruleButton.shown ? 'primary' : 'secondary'}
                  icon={writeIcon(a.type)}
                  aria-label={`${ACK_THIS_ALERT}: ${onRow}`}
                  aria-describedby={targetId}
                  disabled={busy !== null || !canExecute}
                  loading={busy === 'executing' && pressed === 'alert'}
                  title={reason ?? NO_UNDO}
                  onClick={() => execute('alert')}
                >
                  {ACK_THIS_ALERT}
                </Button>
                {ruleButton.shown && (
                  <Button
                    ref={executeRef}
                    data-key-action={a.type}
                    data-testid="waiting-action-ack-rule"
                    variant={primary ? 'primary' : 'secondary'}
                    // The label keeps the width of its longest form. On a narrow row the
                    // button shrinks to the row, and the label wraps inside its border.
                    className="wrap-label shrink max-w-full"
                    icon={writeIcon(a.type)}
                    aria-label={`${ruleButton.label}: ${onRow}`}
                    aria-describedby={targetId}
                    disabled={busy !== null || !canExecute || ruleButton.off}
                    loading={busy === 'executing' && pressed === 'group'}
                    title={reason ?? `${ruleButton.title} ${NO_UNDO}`}
                    onPointerEnter={readAgainWhenOld}
                    onFocus={readAgainWhenOld}
                    onClick={() => execute('group')}
                  >
                    <AckRuleLabel label={ruleButton.label} />
                  </Button>
                )}
              </>
            ) : (
              // The write that leads is the one primary of the line. No
              // button is green (design system, 2026-12-05, finding system-2).
              <Button
                ref={executeRef}
                data-key-action={a.type}
                variant={confirm === 'write' || !primary ? 'secondary' : 'primary'}
                icon={writeIcon(a.type)}
                aria-label={`${verb}: ${onRow}`}
                aria-describedby={targetId}
                aria-expanded={confirm === 'write'}
                disabled={busy !== null || !canExecute || !!stop}
                loading={busy === 'executing'}
                title={reason ?? stop ?? (buttonsFirst ? consequenceText(a, rule) : undefined)}
                onClick={() => (confirm === 'write' ? close() : open('write', executeRef.current))}
              >
                {verb}
              </Button>
            )}
            {/* The row form has one Dismiss: the quiet button with no
                icon of the lead row (walk 3 2026-12-06, decide-x10). */}
            <Button
              ref={dismissRef}
              data-key-action="dismiss"
              data-key-confirm={confirmKeyDismiss ? 'true' : undefined}
              variant={buttonsFirst ? 'quiet' : 'secondary'}
              icon={buttonsFirst ? undefined : <X size={13} />}
              // A row can hold two actions, so the name says which one.
              aria-label={`${dismissLabel}: ${onAction}`}
              aria-describedby={targetId}
              aria-expanded={confirmDismiss || confirmKeyDismiss ? confirm === 'dismiss' : undefined}
              disabled={busy !== null}
              loading={busy === 'dismissing'}
              onClick={() =>
                confirm === 'dismiss' ? close() : !confirmDismiss ? dismiss() : open('dismiss', dismissRef.current)
              }
            >
              {dismissLabel}
            </Button>
            {busy && (
              <span className="text-meta text-dim">
                {busy === 'executing' ? 'Writing to Security Onion' : 'Storing the dismissal'}
              </span>
            )}
          </span>
        )}
        {buttonsFirst && target}
      </div>
      {/* The row of the Investigations list states the window of the count.
          A row of Needs you states it in the write sentence of the server. */}
      {isAck && !replay && !blockedCase && !buttonsFirst && ruleButton.shown && canExecute && (
        <div data-testid="waiting-action-window" className="text-meta leading-[1.5] text-dim">
          {ACK_RULE_WINDOW}
        </div>
      )}
      {/* The rule button holds this fact in its hover. With the scope of one
          alert, the row has no rule button (AL-18). */}
      {isAck && canExecute && scope?.scope === 'alert' && scope.held > 0 && (
        <div data-testid="waiting-action-held" className="text-meta leading-[1.5] text-dim">
          {heldSentence(scope.held)}
        </div>
      )}
      {/* The sentence of an override goes: the headline and the chip of
          the row state the verdict (triage-w7). */}
      {a.rationale && !buttonsFirst && rationaleWithoutAnyOverride(a.rationale) && (
        <div data-testid="waiting-action-why" className="text-meta leading-[1.5] text-dim">
          {withoutDocIds(rationaleWithoutAnyOverride(a.rationale))}
        </div>
      )}
      {/* A row of Needs you stays short: its confirm holds the text. */}
      {!buttonsFirst && confirm !== 'write' && <CommentText text={commentText} />}
      {blockedCase && (
        <div data-testid="waiting-action-blocked" className="text-meta leading-[1.5] text-warn">
          {BLOCKED_CASE_ROW}
        </div>
      )}
      {/* The demo note shows once at the top of the list, so the row leaves
          it out. The button keeps it in its hover (review 2, finding 3). */}
      {reason && !blockedCase && !(demo && reason === DEMO_ACTION_NOTE) && (
        <div data-testid="waiting-action-reason" className="text-meta leading-[1.5] text-faint">
          {reason}
        </div>
      )}
      {error && (
        <PressError alert text={error} className="text-meta leading-[1.5] text-danger" />
      )}
      {demoResult && (
        <div data-testid="waiting-action-demo-result" role="status" className="text-meta leading-[1.5] text-dim">
          {demoResult}
        </div>
      )}
      {confirm && (
        <div
          ref={confirmRef}
          data-testid="waiting-action-confirm"
          role="group"
          aria-label={confirm === 'write' ? `Confirm: ${what}` : `Confirm dismiss: ${what}`}
          onKeyDown={(e) => {
            if (e.key === 'Escape') {
              e.stopPropagation();
              e.preventDefault();
              close();
            }
          }}
          // The confirm is one line and the buttons, with no box: one
          // border depth (design system, 2026-12-05, finding queue-11).
          className="mt-1 scroll-mb-12"
        >
          <div className="mb-2.5 flex items-start gap-2 text-body leading-[1.5] text-text-2">
            {/* A caution is neutral text. Amber marks a thing that waits on
                the analyst, so only the icon keeps it: the line guards the
                one write with no undo (walk 3 2026-12-06, decide-x13). */}
            <AlertTriangle size={13} className="mt-1 flex-none text-warn" />
            {onCases ? (
              <span>
                <CasesLine cases={onCases} complete={scope?.casesComplete ?? false} />
                {NO_SECOND_CASE}
              </span>
            ) : (
              <span>
                {confirm === 'write'
                  ? demoPress && !counted
                    ? ESCALATE_SCOPE
                    : actionConfirmText(a, rule, scope, !counted && scopeState === 'loading' ? 'idle' : scopeState)
                  : dismissNote
                    ? `${dismissConfirmText(row.verdict)} ${dismissNote}`
                    : dismissConfirmText(row.verdict)}
                {/* The words of the action card. An escalate of an alert on
                    a case writes nothing, and takes the branch above. */}
                {confirm === 'write' && <span data-testid="waiting-action-no-undo"> {NO_UNDO}</span>}
                {confirm === 'write' && a.type === 'escalate' && (scope?.pairCases?.length ?? 0) > 0 && (
                  <PairCasesLine cases={scope?.pairCases ?? []} className="mt-1" />
                )}
                {confirm === 'write' && a.type === 'escalate' && scope?.pairNote && (
                  <PairNoteLine note={scope.pairNote} className="mt-1" />
                )}
              </span>
            )}
          </div>
          {confirm === 'write' && <CommentText text={commentText} className="mb-2.5" />}
          {confirm === 'write' && commentRead && scopeState === 'error' && (
            <div className="mb-2.5 flex flex-wrap items-baseline gap-x-2 text-meta leading-[1.5] text-dim">
              {COMMENT_TEXT_FAILED}
              <NavArrow
                to={`/investigation/${encodeURIComponent(row.id)}`}
                aria-label={`${BLOCKED_CASE_LINK}: ${onRow}`}
              >
                {BLOCKED_CASE_LINK}
              </NavArrow>
            </div>
          )}
          <div className="flex flex-wrap gap-2">
            {confirm === 'write' ? (
              <>
                <Button
                  variant="primary"
                  icon={writeIcon(a.type)}
                  onClick={() => execute('group')}
                  // The count of a finding case is the scope of the press.
                  // The press waits for it, as the Dismiss waits for its
                  // scope.
                  title={stop ?? undefined}
                  disabled={
                    !!stop || ((counted || commentRead) && scopeState === 'loading') || (commentRead && !commentText)
                  }
                  aria-label={`${confirmLabel(a.type, scope, !!onCases)}: ${onRow}`}
                >
                  {confirmLabel(a.type, scope, !!onCases)}
                </Button>
              </>
            ) : (
              // A dismissal has an undo, so it is no red (finding queue-12).
              <Button icon={<X size={13} />} onClick={dismiss} disabled={dismissScope.state === 'reading'} aria-label={`Confirm dismiss: ${onAction}`}>
                Confirm dismiss
              </Button>
            )}
            <Button ref={cancelRef} variant="quiet" onClick={close} aria-label={`Cancel: ${onAction}`}>
              Cancel
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
