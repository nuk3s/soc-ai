import { useEffect, useState } from 'react';
import { Briefcase, CheckCircle2, Clock, ExternalLink, HelpCircle, ShieldCheck } from 'lucide-react';
import {
  acknowledgeCampaign,
  getCampaignCloseScope,
  reopenCampaign,
  retryCampaignCase,
  revokeCampaignAuthorization,
  type CampaignDetail,
  type CampaignHuntAnswer,
} from '../../lib/api';
import { acknowledgementOf, decisionState, remainsToAcknowledge } from '../../lib/campaignDecision';
import {
  ACKNOWLEDGE_REST_ACTION,
  ACKNOWLEDGE_UNREAD,
  AUTHORIZE_ACTION,
  CASE_ACTION,
  CASE_FAILED,
  CASE_LINK,
  CASE_PENDING,
  CASE_PENDING_DETAIL,
  CASE_REOPEN_ACTION,
  CASE_REOPEN_CONFIRM,
  CASE_RETRY_ACTION,
  CASE_RETRY_FAILED,
  CASE_SUBMIT_EXISTING,
  KNOWN_CASE_LEAD,
  KNOWN_CASE_NO_DECISION,
  CLOSE_ACTION,
  DECISION_FAILED,
  REASON_REQUIRED,
  REOPEN_ACTION,
  REOPEN_CONFIRM,
  REVOKE_ACTION,
  REVOKE_CONFIRM,
  acknowledgedSentence,
  authorizedSentence,
  caseAttachedWords,
  caseCommentsWords,
  caseFailureWords,
  caseLaterVerdictsWords,
  caseOpenSentence,
  casePendingSince,
  caseRetryConfirm,
  decisionNote,
  decisionSentence,
  insideWords,
  knownCase,
  waitsSentence,
} from '../../lib/campaignWords';
import { actionsClosed, useDemo } from '../../lib/demo';
import { useDemoCopy } from '../../lib/demoCopy';
import { DEMO_CASE_LIVE, DEMO_CASE_OPEN, DEMO_CASE_REOPEN_CONFIRM, DEMO_KNOWN_CASE_LEAD } from '../../lib/demoWords';
import { Button } from '../ui/Button';
import { DataToken } from '../ui/Chip';
import { SinceDecisionLines } from './SinceDecision';
import { TimeText } from '../TimeText';
import { useFormInPlace } from '../../lib/useInlineConfirmFocus';
import { PressError } from '../PressError';
import { ReasonMark } from './ReasonMark';

/** The indent of the lines under the state line: the icon and its gap. */
const INDENT = 'pl-[27px]';

function errorText(err: unknown): string {
  return err instanceof Error && err.message ? err.message : DECISION_FAILED;
}

/** The decision of the campaign: the first line under its title, because the
 *  decision is why the analyst opens the page. One line of state and one
 *  button. A campaign that waits reads as work in the warning tone, with the
 *  three decisions side by side in one visual weight: "Open one case", for
 *  an admin "Record authorized activity", and "Close with a reason". A case
 *  that Security Onion refused states the reason in that bar. A request for
 *  a case with no readable answer reads calm, with the one button "Try
 *  again". A campaign with a case states since when, who, the link to the
 *  case, the alerts attached, the comments of soc-ai and "Open the campaign again". A closed campaign reads calm: who closed
 *  it, when, the reason, the note, the alerts that soc-ai acknowledged, and
 *  the button "Open again". When alerts of the close are left to acknowledge,
 *  the button "Acknowledge the remaining alerts" stands in the row "Waits on
 *  the analyst" (AcknowledgeRest). An authorized campaign reads calm too: the label,
 *  who, when, the expiry, the investigations inside, and the button "Revoke"
 *  while the authorization is in force. Open again and Revoke state what they
 *  write before the press. Revoke asks for a reason.
 *
 *  A decision with no form here states itself with no button. A campaign
 *  that is not active, or a server that sends no decision, shows no bar. */
/** True when the bar states what is new since the earlier decision. The
 *  banner then holds the newest hunt answer beside the hunt of the reopen
 *  (W1), and the header does not state the answer a second time. */
export function sinceInBar(c: CampaignDetail): boolean {
  return Boolean(c.sinceDecision) && decisionState(c) === 'waits' && c.case?.state !== 'pending';
}

/** True when the wait starts at the reopen that the lines of the earlier
 *  decision state: "Opened again on <time>". The wait line then states no
 *  time, so the time shows once (walk 2026-12-06, objects-w5 and shell-w7). */
export function waitStartsAtReopen(c: CampaignDetail): boolean {
  const reopened = c.sinceDecision?.reopenedAt;
  if (!reopened || !c.waitsSince || !sinceInBar(c)) return false;
  return Date.parse(reopened) === Date.parse(c.waitsSince);
}

export function DecisionBar({
  campaign: c,
  onCloseRequest,
  onDecided,
  onAuthorizeRequest,
  onCaseRequest,
  canAuthorize = false,
  onShowNew,
  answer = null,
  answerLinkText,
  since = true,
}: {
  campaign: CampaignDetail;
  onCloseRequest: () => void;
  onDecided: (next: CampaignDetail) => void;
  /** Opens the dialog "Record authorized activity". */
  onAuthorizeRequest?: () => void;
  /** Opens the dialog "Open one case". A server with no case field offers no case. */
  onCaseRequest?: () => void;
  /** True for an admin, or for a session the console cannot read. */
  canAuthorize?: boolean;
  /** Opens the investigations of the campaign with only the new ones (SD3). */
  onShowNew?: () => void;
  /** The newest hunt answer, with the status of its finding, that the bar
   *  of a reopened campaign states (objects-1). */
  answer?: (CampaignHuntAnswer & { findingStatus?: string | null }) | null;
  /** The words of the link of that answer. */
  answerLinkText?: string;
  /** False when the page states the lines of the earlier decision in a part
   *  of its own: the campaign header puts them in "Decision in force". */
  since?: boolean;
}) {
  const demo = useDemo();
  const copies = useDemoCopy().mode === 'open';
  const [confirming, setConfirming] = useState(false);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const form = useFormInPlace(
    confirming,
    () => {
      setConfirming(false);
      setError(null);
    },
    busy,
  );
  const refuse = (text: string) => {
    setError(text);
    form.refused();
  };
  const state = decisionState(c);
  if (state === 'unknown') return null;

  if (state === 'waits' && c.case?.state === 'pending') {
    return <PendingCaseBar campaign={c} onDecided={onDecided} />;
  }

  if (state === 'waits') {
    const failure = c.case?.state === 'failed' ? caseFailureWords(c.case.failure) : null;
    // One primary among the decisions (design system, 2026-12-05,
    // objects-17). A campaign holds confirmed true positives, so the case is
    // the press that an analyst makes first. With no case on this server the
    // close is the primary. The other decisions stay secondary.
    const caseOffered = Boolean(onCaseRequest) && c.case !== undefined;
    // Security Onion already holds a case for the campaign: the press
    // records it and opens no second case, so the button says so.
    const held = caseOffered ? knownCase(c.changes) : null;
    return (
      <div data-testid="campaign-decision" data-state="waits">
        <div className="flex items-start gap-3">
          <Clock size={15} aria-hidden className="mt-0.5 flex-none text-warn" />
          <span data-testid="campaign-decision-state" className="min-w-0 break-words text-body text-text">
            <TimeText text={waitsSentence(waitStartsAtReopen(c) ? null : c.waitsSince)} />
          </span>
        </div>
        {/* The case that Security Onion holds stands above the buttons
            as a sentence, so the press below reads as the next step. It
            stood under "Record the case", and a stranger could not tell
            if the case was recorded (walk 3, objects-x6). */}
        {held && (
          <p data-testid="campaign-known-case" className={`mt-1.5 break-words text-body text-text-2 ${INDENT}`}>
            {`${copies ? DEMO_KNOWN_CASE_LEAD : KNOWN_CASE_LEAD} `}
            {held.url ? (
              <a href={held.url} target="_blank" rel="noopener noreferrer" title={CASE_LINK} className="max-w-full">
                <DataToken icon={<ExternalLink size={11} />} className="hover:text-text hover:underline">
                  {held.id}
                </DataToken>
              </a>
            ) : (
              <DataToken>{held.id}</DataToken>
            )}
            {`. ${KNOWN_CASE_NO_DECISION}`}
          </p>
        )}
        {/* The decisions wrap as one group, so no button stands alone on a line. */}
        <div data-testid="campaign-decisions" className={`mt-2 flex flex-wrap gap-2 ${INDENT}`}>
          {caseOffered && (
            <Button size="md" variant="primary" data-testid="campaign-case" onClick={onCaseRequest}>
              {held ? CASE_SUBMIT_EXISTING : CASE_ACTION}
            </Button>
          )}
          {canAuthorize && onAuthorizeRequest && (
            <Button size="md" data-testid="campaign-authorize" onClick={onAuthorizeRequest}>
              {AUTHORIZE_ACTION}
            </Button>
          )}
          <Button
            size="md"
            variant={caseOffered ? 'secondary' : 'primary'}
            data-testid="campaign-close"
            onClick={onCloseRequest}
          >
            {CLOSE_ACTION}
          </Button>
        </div>
        {failure !== null && (
          <div data-testid="campaign-case-failed" className={`mt-1.5 break-words text-body text-text-2 ${INDENT}`}>
            {failure ? `${CASE_FAILED} ${failure}` : CASE_FAILED}
          </div>
        )}
        {/* A campaign that opened again states the earlier decision and
            what is new since it, under the decisions. */}
        {since && c.sinceDecision && (
          <SinceDecisionLines
            since={c.sinceDecision}
            onShowNew={onShowNew}
            answer={answer}
            answerLinkText={answerLinkText}
          />
        )}
      </div>
    );
  }

  const decision = c.decision;
  if (!decision) return null;
  if (state === 'authorized' && c.authorization) {
    return <AuthorizedBar campaign={c} onDecided={onDecided} />;
  }
  const closed = state === 'closed';
  const onCase = state === 'case';
  // A close and a case clear the same way.
  const reopenable = closed || onCase;
  const ack = closed ? acknowledgementOf(c.changes, decision) : null;
  const noteText = decisionNote(decision.note);
  const Icon = closed ? CheckCircle2 : onCase ? Briefcase : ShieldCheck;
  const soCase = onCase ? c.case : null;
  // The count of the case stays, and the graph loses the alert of an
  // investigation of the case that a person sets to another verdict (CI-20).
  const laterVerdicts =
    soCase && (soCase.alerts ?? 0) > 0
      ? caseLaterVerdictsWords(c.memberActions, { id: soCase.id, openedAt: soCase.openedAt || decision.at })
      : '';

  const reopen = () => {
    const blocked = actionsClosed(demo);
    if (blocked) {
      refuse(blocked);
      return;
    }
    setBusy(true);
    setError(null);
    reopenCampaign(c.id, { note: note.trim() })
      .then((next) => {
        form.landed();
        setConfirming(false);
        setNote('');
        onDecided(next);
      })
      .catch((err: unknown) => refuse(errorText(err)))
      .finally(() => setBusy(false));
  };

  return (
    <div data-testid="campaign-decision" data-state={state}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <div className="flex min-w-0 flex-[1_1_20rem] items-start gap-3">
          <Icon size={15} aria-hidden className="mt-0.5 flex-none text-dim" />
          <span data-testid="campaign-decision-state" className="min-w-0 flex-1 break-words text-body text-text-2">
            <TimeText text={onCase ? caseOpenSentence(soCase, decision, copies ? DEMO_CASE_OPEN : undefined) : decisionSentence(decision)} />
            {/* The sample data has no campaign with a case, so the visitor opened it. */}
            {onCase && copies && ` ${DEMO_CASE_LIVE}`}
          </span>
        </div>
        {soCase?.url && (
          <a
            data-testid="campaign-case-link"
            href={soCase.url}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex flex-none items-center gap-1 whitespace-nowrap text-body font-semibold text-accent hover:underline"
          >
            {CASE_LINK}
            <ExternalLink size={12} aria-hidden />
          </a>
        )}
        {reopenable && !confirming && (
          <Button
            ref={form.openerRef}
            data-testid="campaign-reopen"
            onClick={() => {
              setError(null);
              setConfirming(true);
            }}
          >
            {onCase ? CASE_REOPEN_ACTION : REOPEN_ACTION}
          </Button>
        )}
      </div>
      {soCase && (typeof soCase.alerts === 'number' || typeof soCase.comments === 'number') && (
        <div className={`mt-1.5 flex flex-wrap gap-1.5 ${INDENT}`}>
          {typeof soCase.alerts === 'number' && (
            <DataToken testId="campaign-case-alerts">{caseAttachedWords(soCase.alerts)}</DataToken>
          )}
          {typeof soCase.comments === 'number' && (
            <DataToken testId="campaign-case-comments">{caseCommentsWords(soCase.comments)}</DataToken>
          )}
        </div>
      )}
      {laterVerdicts && (
        <p data-testid="campaign-case-later-verdicts" className={`mt-1.5 break-words text-body text-text-2 ${INDENT}`}>
          {laterVerdicts}
        </p>
      )}
      {(noteText || ack) && (
        <div className={`mt-1 flex flex-col gap-0.5 ${INDENT} text-body text-dim`}>
          {noteText && (
            <span data-testid="campaign-decision-note" className="break-words">
              {noteText}
            </span>
          )}
          {ack && (
            <span data-testid="campaign-decision-ack" className="break-words">
              {acknowledgedSentence(ack.detail)}
            </span>
          )}
        </div>
      )}
      {confirming && (
        <div ref={form.formRef} onKeyDown={form.onKeyDown} data-testid="campaign-reopen-confirm" className={`mt-2 border-t border-border-2 ${INDENT} pt-2`}>
          <p className="break-words text-body leading-snug text-text-2">
            {!onCase ? REOPEN_CONFIRM : copies ? DEMO_CASE_REOPEN_CONFIRM : CASE_REOPEN_CONFIRM}
          </p>
          <label htmlFor={`reopen-note-${c.id}`} className="mt-2 block text-meta font-semibold text-dim">
            Note
          </label>
          <input
            id={`reopen-note-${c.id}`}
            data-testid="campaign-reopen-note"
            value={note}
            maxLength={2000}
            onChange={(e) => setNote(e.target.value)}
            className="mt-1 w-full rounded-control border border-border-input bg-bg px-2.5 py-1.5 text-body text-text outline-none focus:border-accent"
          />
          <div className="mt-2 flex flex-wrap gap-2">
            <Button variant="primary" data-testid="campaign-reopen-submit" loading={busy} onClick={reopen}>
              {onCase ? CASE_REOPEN_ACTION : REOPEN_ACTION}
            </Button>
            <Button
              variant="quiet"
              disabled={busy}
              onClick={form.cancel}
              data-form-cancel
            >
              Cancel
            </Button>
          </div>
        </div>
      )}
      {error && (
        <PressError alert text={error} className={`mt-1.5 ${INDENT} text-body text-danger`} />
      )}
    </div>
  );
}

/** Whether the remaining alerts of a close wait on the analyst. `unknown`:
 *  the close scope is in work, or the grid gave no count. */
export type RestState = 'waits' | 'none' | 'unknown';

/**
 * "Acknowledge the remaining alerts" of a closed campaign. The
 * acknowledgement of a close runs after the close, and a restart in that
 * minute loses the rest. The button sat in the bar of the decision, and the
 * row "Waits on the analyst" read "Nothing of this campaign waits on you."
 * beside it (review of the design refresh, R18). An acknowledge changes no
 * decision: it is a write that waits, so the header puts it in that row.
 * `onState` tells the header whether the rest waits.
 */
export function AcknowledgeRest({
  campaign: c,
  onDecided,
  onState,
  primary = false,
}: {
  campaign: CampaignDetail;
  onDecided: (next: CampaignDetail) => void;
  onState?: (state: RestState) => void;
  /** True when the button is the one press of a header part. The rest of a
   *  close is a follow-up and not a wait, so the button is secondary unless
   *  nothing else in the part asks for a press (review 2026-12-06,
   *  objects-r1). */
  primary?: boolean;
}) {
  const demo = useDemo();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // The alerts that the close scope still counts: undefined before the read,
  // null when the grid did not answer.
  const [scopeAlerts, setScopeAlerts] = useState<number | null | undefined>(undefined);
  const [reads, setReads] = useState(0);
  const decision = c.decision;
  const closedId = decisionState(c) === 'closed' && decision ? c.id : null;
  useEffect(() => {
    if (closedId === null) return;
    let live = true;
    Promise.resolve()
      .then(() => getCampaignCloseScope(closedId))
      .then((scope) => {
        if (live) setScopeAlerts(scope?.alerts ?? null);
      })
      .catch(() => {
        if (live) setScopeAlerts(null);
      });
    return () => {
      live = false;
    };
  }, [closedId, reads]);
  const rest = closedId !== null && !!decision && remainsToAcknowledge(c.changes, decision, scopeAlerts);
  const restState: RestState =
    closedId === null ? 'none' : rest ? 'waits' : scopeAlerts == null ? 'unknown' : 'none';
  useEffect(() => {
    onState?.(restState);
  }, [restState, onState]);

  if (closedId === null) return null;
  if (!rest) {
    // The close scope is in work. The part keeps the height of the button,
    // so the button that lands about 1 s later pushes nothing down (walk
    // 2026-12-06, objects-w8). The header gives the line "Nothing waits" of
    // a closed campaign the same height, so a read with no rest does not
    // move the part either.
    if (scopeAlerts === undefined) {
      return <div aria-hidden data-testid="campaign-acknowledge-pending" className="h-8" />;
    }
    // The grid gave no count, so the page cannot say that no alert remains.
    return scopeAlerts === null ? (
      <p data-testid="campaign-acknowledge-unread" className="break-words text-body text-text-2">
        {ACKNOWLEDGE_UNREAD}
      </p>
    ) : null;
  }
  const acknowledgeRest = () => {
    const blocked = actionsClosed(demo);
    if (blocked) {
      setError(blocked);
      return;
    }
    setBusy(true);
    setError(null);
    acknowledgeCampaign(c.id)
      .then((next) => {
        onDecided(next);
        setReads((n) => n + 1);
      })
      .catch((err: unknown) => setError(errorText(err)))
      .finally(() => setBusy(false));
  };
  return (
    <div data-testid="campaign-acknowledge-rest-row">
      <Button variant={primary ? 'primary' : 'secondary'} size="md" data-testid="campaign-acknowledge-rest" loading={busy} onClick={acknowledgeRest}>
        {ACKNOWLEDGE_REST_ACTION}
        {scopeAlerts != null && scopeAlerts > 0 && (
          <span data-testid="campaign-acknowledge-count" className="ml-1.5 font-mono tabular-nums">
            {scopeAlerts.toLocaleString('en-US')}
          </span>
        )}
      </Button>
      {error && (
        <PressError alert text={error} className="mt-1.5 text-body text-danger" />
      )}
    </div>
  );
}

/** The bar of an authorized campaign. Revoke shows while the authorization is
 *  in force: an expired one still covers the past and holds no mark to clear
 *  for a later event. */
function AuthorizedBar({
  campaign: c,
  onDecided,
}: {
  campaign: CampaignDetail;
  onDecided: (next: CampaignDetail) => void;
}) {
  const demo = useDemo();
  const [confirming, setConfirming] = useState(false);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const form = useFormInPlace(
    confirming,
    () => {
      setConfirming(false);
      setError(null);
    },
    busy,
  );
  const refuse = (text: string) => {
    setError(text);
    form.refused();
  };
  const a = c.authorization;
  if (!a) return null;
  const inForce = a.state === 'active' && Date.parse(a.expiresAt) > Date.now();
  const noteText = decisionNote(a.note ?? c.decision?.note);

  const revoke = () => {
    if (!reason.trim()) {
      refuse(REASON_REQUIRED);
      return;
    }
    const blocked = actionsClosed(demo);
    if (blocked) {
      refuse(blocked);
      return;
    }
    setBusy(true);
    setError(null);
    revokeCampaignAuthorization(c.id, { reason: reason.trim() })
      .then((next) => {
        form.landed();
        setConfirming(false);
        setReason('');
        onDecided(next);
      })
      .catch((err: unknown) => refuse(errorText(err)))
      .finally(() => setBusy(false));
  };

  return (
    <div data-testid="campaign-decision" data-state="authorized">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <div className="flex min-w-0 flex-[1_1_20rem] items-start gap-3">
          <ShieldCheck size={15} aria-hidden className="mt-0.5 flex-none text-text-2" />
          <span data-testid="campaign-decision-state" className="min-w-0 flex-1 break-words text-body text-text-2">
            <TimeText text={authorizedSentence(a, c.decision)} />
          </span>
        </div>
        {/* On a narrow page the details follow the sentence and Revoke is
            last, in line with the text. With room, Revoke is beside the
            sentence. */}
        <div className={`order-1 -mt-1 flex basis-full flex-col gap-0.5 sm:order-2 ${INDENT} text-body text-dim`}>
          <span data-testid="campaign-decision-inside" className="break-words">
            {`${insideWords(a.inside)}.`}
          </span>
          {noteText && (
            <span data-testid="campaign-decision-note" className="break-words">
              {noteText}
            </span>
          )}
        </div>
        {inForce && !confirming && (
          <div className={`order-2 sm:order-1 ${INDENT} sm:pl-0`}>
            <Button
              ref={form.openerRef}
              data-testid="campaign-revoke"
              onClick={() => {
                setError(null);
                setConfirming(true);
              }}
            >
              {REVOKE_ACTION}
            </Button>
          </div>
        )}
      </div>
      {confirming && (
        <div ref={form.formRef} onKeyDown={form.onKeyDown} data-testid="campaign-revoke-confirm" className={`mt-2 border-t border-border-2 ${INDENT} pt-2`}>
          <p className="break-words text-body leading-snug text-text-2">{REVOKE_CONFIRM}</p>
          <div className="mt-2">
            <label htmlFor={`revoke-reason-${c.id}`} className="text-meta font-semibold text-dim">
              Reason
            </label>
            <ReasonMark id={`revoke-reason-${c.id}-mark`} />
          </div>
          <input
            id={`revoke-reason-${c.id}`}
            data-testid="campaign-revoke-reason"
            value={reason}
            maxLength={2000}
            aria-required
            aria-describedby={`revoke-reason-${c.id}-mark`}
            onChange={(e) => setReason(e.target.value)}
            className="mt-1 w-full rounded-control border border-border-input bg-bg px-2.5 py-1.5 text-body text-text outline-none focus:border-accent"
          />
          <div className="mt-2 flex flex-wrap gap-2">
            <Button
              variant="primary"
              data-testid="campaign-revoke-submit"
              disabled={!reason.trim()}
              loading={busy}
              onClick={revoke}
            >
              {REVOKE_ACTION}
            </Button>
            <Button
              variant="quiet"
              disabled={busy}
              onClick={form.cancel}
              data-form-cancel
            >
              Cancel
            </Button>
          </div>
        </div>
      )}
      {error && (
        <PressError alert text={error} className={`mt-1.5 ${INDENT} text-body text-danger`} />
      )}
    </div>
  );
}

/** The bar of a request for a case whose answer soc-ai could not read. It
 *  reads calm: what soc-ai knows, and the one button "Try again". The press
 *  states what it writes before it sends: an audit record, and the request
 *  clears. Security Onion can hold the case, so the analyst looks first. */
function PendingCaseBar({
  campaign: c,
  onDecided,
}: {
  campaign: CampaignDetail;
  onDecided: (next: CampaignDetail) => void;
}) {
  const demo = useDemo();
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const form = useFormInPlace(
    confirming,
    () => {
      setConfirming(false);
      setError(null);
    },
    busy,
  );
  const since = c.case ? casePendingSince(c.case) : '';

  const retry = () => {
    const blocked = actionsClosed(demo);
    if (blocked) {
      setError(blocked);
      return;
    }
    setBusy(true);
    setError(null);
    retryCampaignCase(c.id)
      .then((next) => {
        form.landed();
        setConfirming(false);
        onDecided(next);
      })
      .catch((err: unknown) => {
        setError(err instanceof Error && err.message ? err.message : CASE_RETRY_FAILED);
        form.refused();
      })
      .finally(() => setBusy(false));
  };

  return (
    <div data-testid="campaign-decision" data-state="case_pending">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <div className="flex min-w-0 flex-[1_1_20rem] items-start gap-3">
          <HelpCircle size={15} aria-hidden className="mt-0.5 flex-none text-text-2" />
          <span data-testid="campaign-decision-state" className="min-w-0 flex-1 break-words text-body text-text">
            {CASE_PENDING}
          </span>
        </div>
        {!confirming && (
          <Button
            ref={form.openerRef}
            data-testid="campaign-case-retry"
            onClick={() => {
              setError(null);
              setConfirming(true);
            }}
          >
            {CASE_RETRY_ACTION}
          </Button>
        )}
      </div>
      <div className={`mt-1 flex flex-col gap-0.5 ${INDENT} text-body text-dim`}>
        {since && <span className="break-words"><TimeText text={since} /></span>}
        <span className="break-words">{CASE_PENDING_DETAIL}</span>
      </div>
      {confirming && (
        <div ref={form.formRef} onKeyDown={form.onKeyDown} data-testid="campaign-case-retry-confirm" className={`mt-2 border-t border-border-2 ${INDENT} pt-2`}>
          <p className="break-words text-body leading-snug text-text-2">{caseRetryConfirm(c.title)}</p>
          <div className="mt-2 flex flex-wrap gap-2">
            <Button variant="primary" loading={busy} onClick={retry}>
              {CASE_RETRY_ACTION}
            </Button>
            <Button
              variant="quiet"
              disabled={busy}
              onClick={form.cancel}
              data-form-cancel
            >
              Cancel
            </Button>
          </div>
        </div>
      )}
      {error && (
        <PressError alert text={error} className={`mt-1.5 ${INDENT} text-body text-danger`} />
      )}
    </div>
  );
}
