import { AlertTriangle, X } from 'lucide-react';
import { useEffect, useId, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  dismissAction,
  executeAction,
  getActionScope,
  restoreAction,
  type ActionScope,
  type ExecuteActionResult,
} from '../lib/api';
import { demoBlocked, useDemo } from '../lib/demo';
import { dismissScopeNote, useDismissScope } from '../lib/dismissScope';
import { plainHeadline } from '../lib/headline';
import { plural } from '../lib/plural';
import { useToast } from '../lib/toast';
import type { InvestigationRow, WaitingAction } from '../lib/types';
import { NO_UNDO } from '../lib/writeWords';
import {
  ACK_COUNTING,
  ACK_COUNT_FAILED,
  ACK_RULE_LABEL,
  ACTION_VERB,
  CasesLine,
  DISMISS_CONFIRM_TEXT,
  FINDING_CASE_COUNTING,
  FINDING_CASE_COUNT_FAILED,
  NO_SECOND_CASE,
  confirmLabel,
  writeIconOf,
} from './ActionCard';
import { isBacktestReplay } from './BacktestReplayChip';
import { rationaleWithoutAnyOverride } from './ActionCard';
import { Button } from './ui/Button';
import { NavArrow } from './ui/NavArrow';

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
// ---------------------------------------------------------------------------

/** The note on a replay row. The words of the server and the action card. */
export const REPLAY_ACTION_NOTE = 'Not executable. This investigation is a backtest replay.';

/** The row of a finding escalate whose earlier press recorded no result. The
 *  card of the investigation states the full sentence and offers "Try again"
 *  behind a confirm. A press on the row only returned the blocked sentence. */
export const BLOCKED_CASE_ROW =
  'The case request did not finish. Open the investigation to try again.';

/** The link of a blocked row. */
export const BLOCKED_CASE_LINK = 'Open the investigation';

/** The control of the result of an escalate or a comment of a row. The
 *  toast states the case id as text, and the row then leaves the list. The
 *  card of the investigation reads the record and shows the case id as a
 *  link to Security Onion (range walk 2026-11-22, w5). */
export const RESULT_OPEN_INVESTIGATION = 'Open the investigation';

/** The confirm button of an ack while its count is not known. The card and
 *  the queue row use one constant, so that the two labels cannot differ
 *  (review 2026-11-23, R22 and N3). */
export { ACK_RULE_LABEL };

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

/** The one consequence sentence of line 3 of a Needs you row: the write,
 *  with the target as its object. "The finding X. Opens a case in Security
 *  Onion from the stored finding." opened with a noun phrase and wrapped to
 *  two lines (review 2026-12-06, decide-f13). An ack keeps the target and
 *  the write of the server, because the write names the window of the ack. */
export function consequenceText(a: WaitingAction, rule: string): string {
  const target = actionTargetText(a, rule);
  const object = target.startsWith('The ') ? `the ${target.slice(4)}` : target;
  if (a.type === 'escalate') return `Opens a Security Onion case for ${object}.`;
  if (a.type === 'comment' && a.targetType === 'case' && a.target) return `Adds a comment to ${target}.`;
  const why = a.rationale ? withoutDocIds(rationaleWithoutAnyOverride(a.rationale)) : '';
  return `${target}.${why ? ` ${why}` : ''}`;
}

/** A Security Onion document id: 20 letters, digits, "_" or "-", in two
 *  cases. */
const DOC_ID = /^[A-Za-z0-9_-]{20}$/;
const isDocId = (x: string) => DOC_ID.test(x) && /[a-z]/.test(x) && /[A-Z]/.test(x);

/** The reason with no cited document id. The decision line printed "a
 *  confirmed Kerberoasting signature (yQRpbKABrLbNECWivgi1)" (review
 *  2026-12-06, triage-y5). A parenthesis that holds a word other than an id
 *  stays. */
export function withoutDocIds(text: string): string {
  const ids = (text.match(/[A-Za-z0-9_-]{20}/g) ?? []).filter(isDocId);
  if (ids.length === 0) return text;
  return plainHeadline(text, ids).text;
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
    if (a.targetType !== 'finding') return `Open a Security Onion case for the alert of ${name}.`;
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
    return scope.held > 0
      ? `${head} soc-ai leaves ${plural(scope.held, 'alert')} with a true positive or needs more info verdict open.`
      : head;
  }
  return `Acknowledge the alert of ${name} in Security Onion.`;
}

/** The facts of the investigation that a line reads. A row of the
 *  Investigations list and an item of the queue both hold them. */
export type WaitingActionRow = Pick<InvestigationRow, 'id' | 'name' | 'ranBy'>;

/** The key of one action across the list: the run and the report position. */
export const waitingKey = (runId: string, index: number): string => `${runId}:${index}`;

export function WaitingActions({
  row,
  onDone,
  onRestored,
}: {
  row: InvestigationRow;
  /** The action left the pending set: executed or dismissed. */
  onDone: (key: string) => void;
  /** An undo put a dismissed action back. */
  onRestored: (key: string) => void;
}) {
  const actions = row.waitingActions ?? [];
  if (actions.length === 0) return null;
  return (
    <div data-testid={`waiting-actions-${row.id}`} data-waiting-row={row.id} className="flex flex-col gap-2">
      {actions.map((a) => (
        <WaitingActionLine
          key={a.id}
          row={row}
          action={a}
          onDone={onDone}
          onRestored={onRestored}
        />
      ))}
    </div>
  );
}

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
  /** The write button is the one primary of its row. A second action line
   *  of the same row sets false. */
  primary?: boolean;
  /** The buttons lead the line and the target follows, as line 3 of a
   *  `Row` reads: the decision, then its consequence. */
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
  // The count of an ack is not known: the read is on its way or failed. The
  // press then writes the alerts of the rule, as the confirm text says.
  const ackUncounted = a.type === 'ack' && (scopeState !== 'idle' || scope === null);
  // An ack and the case of a finding write to alerts that the scope read
  // counts. The confirm states the count, and the press waits for it.
  const counted = a.type === 'ack' || (a.type === 'escalate' && a.targetType === 'finding');
  const rule = row.name;
  // A replay offers no action at all. The server closes every action of a
  // replay and refuses each write, the dismissal too. The client keeps the
  // rule, so an older server or a stale flag cannot offer the button.
  const replay = isBacktestReplay(row.ranBy);
  // A finding escalate that waits on "Try again" offers no write on the row.
  // The card of the investigation holds the retry and its confirm.
  const blockedCase = a.type === 'escalate' && a.retry === true && !replay;
  const canExecute = a.executable && !replay && !blockedCase;
  const reason = replay ? REPLAY_ACTION_NOTE : a.executable ? null : a.reason;
  // The word of the action card names the write. "Execute" named nothing.
  const verb = ACTION_VERB[a.type] ?? a.label;
  const what = `${verb} for ${rule}`;
  // The action as a noun, for the toasts: "the escalation of ET X".
  const noun = actionNoun(a, rule);
  // Each button reads the target as its description, so a screen reader
  // tells two rows apart.
  const targetId = useId();
  // Line 3 of a row reads the decision, then one consequence sentence: the
  // target and what the press writes in one dim span.
  // The row names the rule on line 2. An escalate of the alert of that rule
  // reads "for the alert" on screen, and keeps the rule name for a screen
  // reader, so two rows stay apart (walk 3 2026-12-06, decide-x6). While the
  // confirm of the write is open, the confirm states the write, and the
  // line hides the same sentence (decide-x13).
  const rowAlert = a.type === 'escalate' && a.targetType !== 'finding' && a.targetType !== 'lead' && a.targetType !== 'case' && (!a.target || a.target === rule);
  // A finding that line 2 names reads "for the finding" in the same way: the
  // full name wrapped to two lines at 1100 px (walk 4 2026-12-07, decide-y11).
  const rowFinding = a.type === 'escalate' && a.targetType === 'finding' && (!a.target || a.target === rule);
  const target = buttonsFirst ? (
    <span
      id={targetId}
      data-testid="waiting-action-consequence"
      className={`min-w-0 max-w-[80ch] flex-[1_1_16rem] break-words text-meta text-dim ${confirm === 'write' ? 'sr-only' : ''}`}
    >
      {rowAlert || rowFinding ? (
        <>
          <span aria-hidden>{`Opens a Security Onion case for the ${rowFinding ? 'finding' : 'alert'}.`}</span>
          <span className="sr-only">{consequenceText(a, rule)}</span>
        </>
      ) : (
        consequenceText(a, rule)
      )}
    </span>
  ) : (
    <span id={targetId} className="min-w-0 break-words text-text-2">
      {actionTargetText(a, rule)}
    </span>
  );

  // An ack states its count before the write, and an escalate names the
  // cases the alert is already on. The read happens when the confirm opens:
  // one read per press, never one per row on the list. Until the read of an
  // alert escalate answers, the confirm states the default write. The execute
  // route opens no second case whatever the confirm said.
  useEffect(() => {
    if (confirm !== 'write' || (a.type !== 'ack' && a.type !== 'escalate')) return;
    let live = true;
    setScopeState('loading');
    Promise.resolve()
      .then(() => getActionScope(row.id, a.index))
      .then((s) => {
        if (!live) return;
        setScope(s ?? null);
        setScopeState('idle');
      })
      .catch(() => live && setScopeState('error'));
    return () => {
      live = false;
    };
  }, [confirm, a.type, a.index, row.id]);

  // The focus moves into the confirm, onto Cancel: the button that writes
  // nothing. Enter on the write button then never writes by accident.
  useEffect(() => {
    if (confirm) cancelRef.current?.focus();
  }, [confirm]);

  // Escape closes the open confirm wherever the focus is on the row, and
  // when the focus is on no control at all. The confirm closed only while
  // the focus was inside it (verify 2026-10-20, V3-N9). A key on a control
  // outside the row belongs to that control.
  const lineRef = useRef<HTMLDivElement>(null);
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
      openerRef.current?.focus();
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
    openerRef.current?.focus();
  };

  const execute = (writeScope: 'group' | 'alert') => {
    setConfirm(null);
    const blocked = demoBlocked(demo);
    if (blocked) {
      setError(blocked);
      return;
    }
    setBusy('executing');
    setError(null);
    executeAction(row.id, a.index, a.type === 'ack' ? writeScope : undefined)
      .then((res) => {
        if (res.status !== 'executed') {
          setError(res.error || 'The write to Security Onion failed.');
          return;
        }
        // A press that wrote nothing reads in the info tone. The list asks
        // the server again, and the server decides whether the action waits.
        const wroteNothing = res.count === 0;
        // An escalate and a comment have a Security Onion case. The row
        // leaves the list after the write, so the toast stays until the
        // analyst closes it, and it opens the investigation with the case
        // link. A case id is something to copy.
        const onCase = a.type === 'escalate' || a.type === 'comment';
        onExecuted?.(res);
        if (toastOnExecute) toast({
          tone: wroteNothing ? 'info' : 'success',
          message: res.detail || `soc-ai executed ${noun}.`,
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
      .catch((e: unknown) => setError(e instanceof Error ? e.message : 'The request failed.'))
      .finally(() => setBusy(null));
  };

  const restore = () => {
    const blocked = demoBlocked(demo);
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
    setConfirm(null);
    const blocked = demoBlocked(demo);
    if (blocked) {
      setError(blocked);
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
          <span className={buttonsFirst ? 'flex flex-none items-center gap-2' : 'ml-auto flex flex-none items-center gap-2'}>
            {blockedCase ? (
              // A navigation is a NavArrow, not a button (finding system-2).
              <NavArrow
                to={`/investigation/${encodeURIComponent(row.id)}`}
                aria-describedby={targetId}
                data-testid="waiting-action-open-investigation"
              >
                {BLOCKED_CASE_LINK}
              </NavArrow>
            ) : (
              // The write that leads is the one primary of the line. No
              // button is green (design system, 2026-12-05, finding system-2).
              <Button
                ref={executeRef}
                data-key-action={a.type}
                variant={confirm === 'write' || !primary ? 'secondary' : 'primary'}
                icon={writeIcon(a.type)}
                aria-describedby={targetId}
                aria-expanded={confirm === 'write'}
                disabled={busy !== null || !canExecute}
                loading={busy === 'executing'}
                title={reason ?? undefined}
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
              variant={buttonsFirst ? 'quiet' : 'secondary'}
              icon={buttonsFirst ? undefined : <X size={13} />}
              aria-describedby={targetId}
              aria-expanded={confirmDismiss ? confirm === 'dismiss' : undefined}
              disabled={busy !== null}
              loading={busy === 'dismissing'}
              onClick={() =>
                !confirmDismiss ? dismiss() : confirm === 'dismiss' ? close() : open('dismiss', dismissRef.current)
              }
            >
              Dismiss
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
      {/* The sentence of an override goes: the headline and the chip of
          the row state the verdict (triage-w7). */}
      {a.rationale && !buttonsFirst && rationaleWithoutAnyOverride(a.rationale) && (
        <div data-testid="waiting-action-why" className="text-meta leading-[1.5] text-dim">
          {withoutDocIds(rationaleWithoutAnyOverride(a.rationale))}
        </div>
      )}
      {blockedCase && (
        <div data-testid="waiting-action-blocked" className="text-meta leading-[1.5] text-warn">
          {BLOCKED_CASE_ROW}
        </div>
      )}
      {reason && !blockedCase && (
        <div data-testid="waiting-action-reason" className="text-meta leading-[1.5] text-faint">
          {reason}
        </div>
      )}
      {error && (
        <div role="alert" className="text-meta leading-[1.5] text-danger">
          {error}
        </div>
      )}
      {confirm && (
        <div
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
          className="mt-1"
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
                  ? actionConfirmText(a, rule, scope, counted ? scopeState : 'idle')
                  : dismissNote
                    ? `${DISMISS_CONFIRM_TEXT} ${dismissNote}`
                    : DISMISS_CONFIRM_TEXT}
                {/* The words of the action card. An escalate of an alert on
                    a case writes nothing, and takes the branch above. */}
                {confirm === 'write' && <span data-testid="waiting-action-no-undo"> {NO_UNDO}</span>}
              </span>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            {confirm === 'write' ? (
              <>
                <Button
                  variant="primary"
                  icon={writeIcon(a.type)}
                  onClick={() => execute('group')}
                  // The count of an ack and of a finding case is the scope
                  // of the press. The press waits for it, as the Dismiss
                  // waits for its scope.
                  disabled={counted && scopeState === 'loading'}
                >
                  {ackUncounted ? ACK_RULE_LABEL : confirmLabel(a.type, scope, !!onCases)}
                </Button>
                {/* A failed scope read offers the buttons of a failed group read. */}
                {a.type === 'ack' && (scope?.scope === 'group' || scopeState === 'error') && (
                  <Button onClick={() => execute('alert')}>Acknowledge this alert only</Button>
                )}
              </>
            ) : (
              // A dismissal has an undo, so it is no red (finding queue-12).
              <Button icon={<X size={13} />} onClick={dismiss} disabled={dismissScope.state === 'reading'}>
                Confirm dismiss
              </Button>
            )}
            <Button ref={cancelRef} variant="quiet" onClick={close}>
              Cancel
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
