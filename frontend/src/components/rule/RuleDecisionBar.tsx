import { useEffect, useId, useState } from 'react';
import { CalendarClock, CheckCircle2, EyeOff, Loader2, ShieldOff, XCircle } from 'lucide-react';
import {
  endRuleDecision,
  emitNeedsYouChanged,
  postRuleDecision,
  type RuleDecisionChoice,
  type RuleDecisionDetail,
  type RuleDecisionRecord,
} from '../../lib/api';
import { demoBlocked, useDemo } from '../../lib/demo';
import {
  END_LEAVE_OPEN_LABEL,
  END_LEAVE_OPEN_WRITES,
  END_STANDING_LABEL,
  END_STANDING_WRITES,
  INCLUDE_TRUE_POSITIVE_PAIRS_HINT,
  INCLUDE_WEAK_HINT,
  LEFT_OPEN_RESULT,
  NOTE_HINT,
  NOTE_LABEL,
  acknowledgeLabel,
  acknowledgeSelection,
  acknowledgeWrites,
  doneReceiptWords,
  historyWords,
  includeTruePositivePairsLabel,
  includeWeakLabel,
  leaveOpenLabel,
  leaveOpenRefusedWords,
  leaveOpenWrites,
  leftOpenInForceWords,
  planFor,
  planWrites,
  progressWords,
  resultWords,
  standingInForceWords,
  standingLabel,
  standingRefusedWords,
  standingWrites,
} from '../../lib/ruleDecision';
import { NO_UNDO } from '../../lib/writeWords';
import { Button } from '../ui/Button';
import { RuleMute } from './RuleMute';
import { RuleNextStep } from './RuleNextStep';

/** How often the bar reads the rule again while soc-ai writes. */
export const PROGRESS_POLL_MS = 1500;

// The text under a button holds to 80 characters (finding queue-15).
const WRITES = 'mt-1 max-w-[80ch] break-words text-meta text-dim';

function errorText(err: unknown): string {
  return err instanceof Error && err.message ? err.message : 'soc-ai did not store the decision. Try again.';
}

/**
 * The decision on a rule (round 3, RC3). The main button acknowledges the
 * false positives with checked evidence. A check box adds the ones with weak evidence,
 * off by default, and absent when the rule holds none. The second choice also
 * lets soc-ai acknowledge each later false positive of the rule for the term
 * that the server sends, 30 days by default;
 * the console hides it with the reason when the server refuses it. Each
 * button states what it writes before the press, and no button asks again:
 * the owner rule for an acknowledge.
 *
 * After the press the bar states the progress, reads the rule again until the
 * record is done, and then states the result. A failed result states the
 * failure and keeps the buttons. A standing decision in force shows its end
 * date, its count and "End the standing decision".
 *
 * The third choice, "Leave open", writes nothing to Security Onion (RU1). It
 * takes the rule out of Needs you for the term. A rule that an analyst left
 * open shows the end date and the button that puts it back.
 */
export function RuleDecisionBar({
  detail: d,
  onRefresh,
  nothingOpenLine = true,
  history = true,
  onDecided,
}: {
  detail: RuleDecisionDetail;
  /** Read the rule again. */
  onRefresh: () => void;
  /** Show the decisions on record under the bar. The rule page sets false
   *  and shows them in a brief section of their own (decide-x15). */
  history?: boolean;
  /** A decision press of this bar was stored. */
  onDecided?: () => void;
  /** State "No open false positive of this rule waits on you." The rule
   *  page sets false: its header states the same sentence (finding
   *  queue-14). */
  nothingOpenLine?: boolean;
}) {
  const demo = useDemo();
  const noteId = useId();
  const [includeWeak, setIncludeWeak] = useState(false);
  const [includeTp, setIncludeTp] = useState(false);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState<RuleDecisionChoice | 'end' | 'end-leave-open' | null>(null);
  const [error, setError] = useState<string | null>(null);
  // The record of the press in this tab. The history of the server holds the
  // newer state of the same record. With no press here, a decision that soc-ai
  // still writes, from another tab or before a reload, shows its progress.
  const [pressed, setPressed] = useState<RuleDecisionRecord | null>(null);
  const record = pressed
    ? (d.history.find((h) => String(h.id) === String(pressed.id)) ?? pressed)
    : (d.history.find((h) => h.state === 'acknowledging') ?? null);
  const writing = record?.state === 'acknowledging';

  // Read the rule again while soc-ai writes. Each new read starts the next wait.
  useEffect(() => {
    if (!writing) return;
    const t = window.setTimeout(onRefresh, PROGRESS_POLL_MS);
    return () => window.clearTimeout(t);
  }, [writing, d, onRefresh]);

  // The end of the write moves the needs-you count.
  const done = record !== null && record.state !== 'acknowledging';
  useEffect(() => {
    if (done) emitNeedsYouChanged();
  }, [done]);

  // The false positives on the machines of a true positive are a third
  // choice, off by default: the main button leaves them out (F4).
  const tpConfident = Math.min(d.confident.count, d.truePositivePairs?.confident ?? 0);
  const tpWeak = Math.min(d.weak.count, d.truePositivePairs?.weak ?? 0);
  const confident = d.confident.count - tpConfident;
  const weak = d.weak.count - tpWeak;
  // A rule with none that has checked evidence offers the group with weak
  // evidence on the main button, and the check box goes.
  const weakOnly = confident === 0 && weak > 0;
  const withWeak = weakOnly || (includeWeak && weak > 0);
  const tpN = tpConfident + (withWeak ? tpWeak : 0);
  const withTp = includeTp && tpN > 0;
  const n = confident + (withWeak ? weak : 0) + (withTp ? tpN : 0);
  const plan = planFor(d.plans, withWeak, withTp);
  const locked = busy !== null || writing;
  const offerStanding = d.canStanding && !d.standing;

  const decide = (decision: RuleDecisionChoice) => {
    const blocked = demoBlocked(demo);
    if (blocked) {
      setError(blocked);
      return;
    }
    setBusy(decision);
    setError(null);
    // "Leave open" selects no investigation: it sends no group.
    const selects = decision !== 'leave_open';
    postRuleDecision(d.ruleKey, {
      decision,
      includeWeak: selects && withWeak,
      note: note.trim(),
      ...(selects && withTp ? { includeTruePositivePairs: true } : {}),
    })
      .then((answer) => {
        setPressed(answer);
        onDecided?.();
        setNote('');
        onRefresh();
      })
      .catch((err: unknown) => setError(errorText(err)))
      .finally(() => setBusy(null));
  };

  const end = (which: 'standing' | 'leave_open' = 'standing') => {
    const blocked = demoBlocked(demo);
    if (blocked) {
      setError(blocked);
      return;
    }
    setBusy(which === 'leave_open' ? 'end-leave-open' : 'end');
    setError(null);
    (which === 'leave_open' ? endRuleDecision(d.ruleKey, 'leave_open') : endRuleDecision(d.ruleKey))
      .then(() => onRefresh())
      .catch((err: unknown) => setError(errorText(err)))
      .finally(() => setBusy(null));
  };

  return (
    <section
      aria-label="The decision on the rule"
      data-testid="rule-decision-bar"
      // The one tinted frame of the page while a decision waits: an amber
      // wash with no border (design system, 2026-12-05). With nothing open
      // the bar holds the result, the mute and the history, with no frame.
      className={d.confident.count + d.weak.count > 0 ? 'rounded-control bg-warn/[0.06] px-4 py-3' : ''}
    >
      {d.standing && (
        <div data-testid="rule-standing" className="mb-2.5 border-b border-border-2 pb-2.5">
          <div className="flex items-start gap-2 text-body leading-[1.5] text-text">
            <CalendarClock size={14} aria-hidden className="mt-1 flex-none text-dim" />
            <span className="min-w-0 break-words">{standingInForceWords(d.standing)}</span>
          </div>
          <div className="mt-2 pl-6">
            <Button size="md" disabled={locked} loading={busy === 'end'} onClick={() => end()}>
              {END_STANDING_LABEL}
            </Button>
            <div data-testid="rule-end-writes" className={WRITES}>
              {END_STANDING_WRITES}
            </div>
          </div>
        </div>
      )}

      {d.leftOpen && (
        <div data-testid="rule-left-open" className="mb-2.5 border-b border-border-2 pb-2.5">
          <div className="flex items-start gap-2 text-body leading-[1.5] text-text">
            <EyeOff size={14} aria-hidden className="mt-1 flex-none text-dim" />
            <span className="min-w-0 break-words">{leftOpenInForceWords(d.leftOpen)}</span>
          </div>
          <div className="mt-2 pl-6">
            <Button
              size="md"
              data-testid="rule-end-leave-open"
              disabled={locked}
              loading={busy === 'end-leave-open'}
              onClick={() => end('leave_open')}
            >
              {END_LEAVE_OPEN_LABEL}
            </Button>
            <div data-testid="rule-end-leave-open-writes" className={WRITES}>
              {END_LEAVE_OPEN_WRITES}
            </div>
          </div>
        </div>
      )}

      {record && record.decision === 'leave_open' ? (
        // The press of "Leave open" acknowledged nothing: no count of alerts.
        !d.leftOpen && !record.endedAt && (
          <div data-testid="rule-decision-result" data-state={record.state} className="mb-2.5 text-body leading-[1.5]">
            <span className="flex items-start gap-2 font-medium text-text">
              <CheckCircle2 size={14} aria-hidden className="mt-1 flex-none text-success" />
              <span className="min-w-0 break-words">{LEFT_OPEN_RESULT}</span>
            </span>
            <RuleNextStep ruleKey={d.ruleKey} />
          </div>
        )
      ) : record && (
        <div data-testid="rule-decision-result" data-state={record.state} className="mb-2.5 text-body leading-[1.5]">
          {record.state === 'acknowledging' ? (
            <span className="flex items-center gap-2 text-text">
              <Loader2 size={13} aria-hidden className="flex-none animate-spin text-accent" /> {progressWords(record.alerts)}
            </span>
          ) : record.state === 'failed' ? (
            <span role="alert" className="flex items-start gap-2 font-semibold text-danger">
              <XCircle size={14} aria-hidden className="mt-1 flex-none" />
              <span className="min-w-0 break-words">{resultWords(record)}</span>
            </span>
          ) : (
            <>
              <span className="flex items-start gap-2 font-medium text-text">
                <CheckCircle2 size={14} aria-hidden className="mt-1 flex-none text-success" />
                <span className="min-w-0 break-words">{doneReceiptWords(record)}</span>
              </span>
              {/* The decision is done: the next decision, and the way back
                  (finding queue-14). */}
              <RuleNextStep ruleKey={d.ruleKey} />
            </>
          )}
        </div>
      )}

      {d.confident.count + d.weak.count === 0 ? (
        nothingOpenLine && (
          <p data-testid="rule-nothing-open" className="break-words text-body text-text-2">
            No open false positive of this rule waits on you.
          </p>
        )
      ) : (
        <>
          <div>
            {/* The one primary of the page (finding queue-15). */}
            <Button
              variant="primary"
              size="md"
              data-testid="rule-acknowledge"
              disabled={locked || n === 0}
              loading={busy === 'acknowledge'}
              onClick={() => decide('acknowledge')}
            >
              {acknowledgeLabel(
                confident + (withTp ? tpConfident : 0),
                weak + (withTp && withWeak ? tpWeak : 0),
                withWeak,
                plan,
              )}
            </Button>
            {/* The label states the count of the alerts (RU3a). The line
                of the write names the false positives that the press takes:
                one line for the two counts (finding queue-15). */}
            {weakOnly && (
              <div data-testid="rule-weak-first" className="mt-1 break-words text-meta font-semibold text-warn">
                {INCLUDE_WEAK_HINT}
              </div>
            )}
            <div data-testid="rule-acknowledge-writes" className={WRITES}>
              {acknowledgeWrites(n, plan, {
                known: d.planKnown,
                scanMax: d.scanMax,
                days: d.openAlertsDays,
                selection:
                  planWrites(plan) > 0 && n > 0
                    ? acknowledgeSelection(
                        confident + (withTp ? tpConfident : 0),
                        weak + (withTp && withWeak ? tpWeak : 0),
                        withWeak,
                      )
                    : undefined,
              })}
            </div>
            <div data-testid="rule-acknowledge-undo" className={WRITES}>
              {NO_UNDO}
            </div>
          </div>

          {weak > 0 && !weakOnly && (
            <label className="mt-2 flex cursor-pointer items-start gap-2 text-body text-text">
              <input
                type="checkbox"
                data-testid="rule-include-weak"
                className="mt-1"
                checked={includeWeak}
                disabled={locked}
                onChange={(e) => setIncludeWeak(e.target.checked)}
              />
              <span className="min-w-0 break-words">
                {includeWeakLabel(weak)}
                <span className="block text-meta text-dim">{INCLUDE_WEAK_HINT}</span>
              </span>
            </label>
          )}

          {tpN > 0 && (
            <label className="mt-2 flex cursor-pointer items-start gap-2 text-body text-text">
              <input
                type="checkbox"
                data-testid="rule-include-true-positive-pairs"
                className="mt-1"
                checked={includeTp}
                disabled={locked}
                onChange={(e) => setIncludeTp(e.target.checked)}
              />
              <span className="min-w-0 break-words">
                {includeTruePositivePairsLabel(tpN)}
                <span className="block text-meta text-danger">{INCLUDE_TRUE_POSITIVE_PAIRS_HINT}</span>
              </span>
            </label>
          )}

          {offerStanding ? (
            <div className="mt-2.5">
              <Button
                size="md"
                data-testid="rule-standing-choice"
                disabled={locked || n === 0}
                loading={busy === 'standing'}
                onClick={() => decide('standing')}
              >
                {standingLabel(d.standingDays)}
              </Button>
              <div data-testid="rule-standing-writes" className={WRITES}>
                {standingWrites(n, d.standingDays)}
              </div>
            </div>
          ) : (
            !d.standing && (
              <p data-testid="rule-standing-refused" className="mt-2.5 flex items-start gap-2 break-words text-meta text-dim">
                <ShieldOff size={13} aria-hidden className="mt-0.5 flex-none" />
                <span className="min-w-0">{standingRefusedWords(d.canStandingWhy)}</span>
              </p>
            )
          )}

          {d.canLeaveOpen ? (
            <div className="mt-2.5">
              <Button
                size="md"
                data-testid="rule-leave-open"
                disabled={locked}
                loading={busy === 'leave_open'}
                onClick={() => decide('leave_open')}
              >
                {leaveOpenLabel(d.standingDays)}
              </Button>
              <div data-testid="rule-leave-open-writes" className={WRITES}>
                {leaveOpenWrites(d.standingDays)}
              </div>
            </div>
          ) : (
            !d.leftOpen &&
            d.canLeaveOpenWhy && (
              <p data-testid="rule-leave-open-refused" className="mt-2.5 flex items-start gap-2 break-words text-meta text-dim">
                <ShieldOff size={13} aria-hidden className="mt-0.5 flex-none" />
                <span className="min-w-0">{leaveOpenRefusedWords(d.canLeaveOpenWhy)}</span>
              </p>
            )
          )}

          <div className="mt-2.5">
            <label htmlFor={noteId} className="mb-1 block text-meta font-semibold text-dim">
              {NOTE_LABEL}
            </label>
            <textarea
              id={noteId}
              data-testid="rule-note"
              value={note}
              maxLength={2000}
              rows={2}
              disabled={locked}
              onChange={(e) => setNote(e.target.value)}
              className="w-full max-w-[640px] rounded-control border border-border-input bg-bg px-3 py-2 text-body text-text outline-none focus:border-accent"
            />
            <div className="mt-0.5 text-meta text-faint">{NOTE_HINT}</div>
          </div>
        </>
      )}

      {error && (
        <div role="alert" data-testid="rule-decision-error" className="mt-2 break-words text-body text-danger">
          {error}
        </div>
      )}

      {/* Mute and the rule decision are one place (RU2). */}
      <RuleMute detail={d} onRefresh={onRefresh} />

      {history && d.history.length > 0 && (
        <div className="mt-3 border-t border-border-2 pt-2.5">
          <h3 className="label-caps">Decisions on this rule</h3>
          <RuleHistory history={d.history} className="mt-1" />
        </div>
      )}
    </section>
  );
}

/** The decisions on record of a rule, newest first as the server sends
 *  them. */
export function RuleHistory({
  history,
  className,
}: {
  history: RuleDecisionDetail['history'];
  className?: string;
}) {
  return (
    <ul data-testid="rule-history" className={`flex flex-col gap-0.5 ${className ?? ''}`}>
      {history.map((h) => (
        <li key={String(h.id)} className="break-words text-meta leading-[1.5] text-text-2">
          {historyWords(h)}
          {h.note && <span className="text-dim"> Note: {h.note}</span>}
        </li>
      ))}
    </ul>
  );
}
