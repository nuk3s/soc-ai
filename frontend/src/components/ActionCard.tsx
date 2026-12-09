import { AlertTriangle, Briefcase, Check, CircleCheck, ExternalLink, Loader2, MessageSquare, Network, X, type LucideIcon } from 'lucide-react';
import { useEffect, useState, type ReactNode } from 'react';
import { NavArrow } from './ui/NavArrow';
import { getActionScope, type ActionScope, type InvestigationCampaign } from '../lib/api';
import { campaignHolds } from '../lib/campaignDecision';
import { dismissScopeNote, useDismissScope } from '../lib/dismissScope';
import { ACTION_CAMPAIGN_NOTE, CASE_LINK, OPEN_CAMPAIGN, campaignDecidedNoWait } from '../lib/campaignWords';
import { utcStamp } from '../lib/timeRange';
import type { ActionTag, CaseLink, RecommendedAction } from '../lib/types';
import type { InvestigationRuleDecision } from '../lib/api';
import { DECIDE_ON_RULE, OPEN_RULE_DECISION, ruleOpenWords, ruleReceiptWords } from '../lib/ruleDecision';
import { NO_UNDO } from '../lib/writeWords';
import { RULE_ICON } from './rule/RuleRowFacts';
import { Button } from './ui/Button';
import { Receipt } from './ui/Receipt';

// ---------------------------------------------------------------------------
// One recommended action, from the recommendation to the record.
//
// Dogfood 2026-10-06 found four faults on this card:
//
// - "Acknowledge alert" acknowledged every alert of the rule from the last 7
//   days on one click (first hour S2). The card now states the scope before
//   the click, asks for a confirm, and offers "Acknowledge this alert only".
// - Escalate and Dismiss acted on the first click (investigation S2). Every
//   write and every dismissal now has the confirm step Override verdict has.
// - Dismiss changed one tab and nothing else (first hour S4). The server
//   stores it with the actor and the time, and the card offers an undo.
// - "Executed · anonymous" had no time and could not tell an auto-ack from a
//   colleague (investigation S3). The record names who and when.
// ---------------------------------------------------------------------------

/** The icon of each write, the one source for the action card and for the
 *  rows of Needs you. The card showed a check mark on "Escalate to case" and
 *  a warning triangle beside its title, and Needs you showed a briefcase for
 *  the same write (review round 3, T1). */
export const WRITE_ICON: Record<ActionTag, LucideIcon> = {
  ack: Check,
  escalate: Briefcase,
  comment: MessageSquare,
};

/** The icon of a write. A type that the console does not know reads as the
 *  check mark, so an older server draws no broken card. */
export function writeIconOf(tag: ActionTag | null | undefined): LucideIcon {
  return (tag && WRITE_ICON[tag]) || Check;
}

/** The plain form of a sentence, for the test of a repeat: lower case, one
 *  space, and no end stop. */
function sameSentence(a: string, b: string): boolean {
  const norm = (t: string) => t.toLowerCase().replace(/\s+/g, ' ').replace(/[.\s]+$/, '').trim();
  return norm(a) !== '' && norm(a) === norm(b);
}

const SCOPE_STOP = new Set(['a', 'an', 'one', 'the', 'this', 'that', 'in', 'on', 'to', 'of']);
function contentWords(t: string): string[] {
  return t
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, ' ')
    .split(/\s+/)
    .filter((w) => w && !SCOPE_STOP.has(w));
}

/** The rationale with each sentence that only restates the scope line taken
 *  out. An override wrote "Open a Security Onion case for this alert." over
 *  the scope line "Open one Security Onion case for this alert." (review of
 *  triage-16). A sentence repeats the scope when it starts with the same
 *  verb and holds no word that the scope does not hold. Exported for tests. */
export function rationaleWithoutScope(rationale: string, scope: string): string {
  const scopeWords = contentWords(scope);
  if (scopeWords.length === 0) return rationale;
  const inScope = new Set(scopeWords);
  const kept = rationale
    .split(/(?<=[.!?])\s+/)
    .filter((sentence) => {
      const words = contentWords(sentence);
      const repeats = words.length >= 2 && words[0] === scopeWords[0] && words.every((w) => inScope.has(w));
      return !repeats;
    });
  return kept.join(' ').trim();
}

/** The rationale with the sentence of an analyst override taken out. After
 *  an override the server writes the card rationale "<user> set the verdict
 *  to false positive. Acknowledge the alert." The chip, the receipt and the
 *  strip state that verdict already (review 2026-12-06, triage-w7). `by` is
 *  the analyst of the override. Exported for tests. */
export function rationaleWithoutOverride(rationale: string, by: string): string {
  const lead = `${by.trim().toLowerCase()} set the verdict to `;
  const sentences = rationale.split(/(?<=[.!?])\s+/);
  const isOverride = (t: string) => t.trim().toLowerCase().startsWith(lead);
  if (!sentences.some(isOverride)) return rationale;
  // The server follows the sentence of the override with the fixed step of
  // the card (routes_actions._override_actions). The title and the scope
  // line state that step, and "for this alert" was wrong on a finding.
  return sentences
    .filter((t) => !isOverride(t) && !OVERRIDE_STEPS.has(t.trim().toLowerCase()))
    .join(' ')
    .trim();
}

/** The rationale with the sentence of any analyst override taken out, for a
 *  surface that does not know the analyst, such as a row of the Needs you
 *  view. The view printed "anonymous set the verdict to true positive. Open
 *  a Security Onion case for this alert." under the row whose headline and
 *  chip state that verdict (review 2026-12-06, triage-w7). */
export function rationaleWithoutAnyOverride(rationale: string): string {
  const sentences = rationale.split(/(?<=[.!?])\s+/);
  // Any user name: a login such as "first.last" or an email holds a dot.
  const isOverride = (t: string) =>
    /^.{1,128}? set the verdict to (?:true positive|false positive|needs more info)\.$/i.test(t.trim());
  if (!sentences.some(isOverride)) return rationale;
  return sentences
    .filter((t) => !isOverride(t) && !OVERRIDE_STEPS.has(t.trim().toLowerCase()))
    .join(' ')
    .trim();
}

/** The fixed steps that the server writes after the sentence of an override. */
const OVERRIDE_STEPS = new Set(['open a security onion case for this alert.', 'acknowledge the alert.']);

/** The word on the button that starts each write. "Execute" named nothing. */
export const ACTION_VERB: Record<ActionTag, string> = {
  ack: 'Acknowledge',
  escalate: 'Escalate to case',
  comment: 'Add comment',
};

/** What a write does, when the server did not say. Escalate and comment have
 *  one target each, so the card can state it without a round trip. */
const DEFAULT_SCOPE: Record<ActionTag, string> = {
  ack: 'Acknowledge this alert in Security Onion.',
  escalate: 'Open one Security Onion case for this alert.',
  comment: 'Add a comment to a Security Onion case.',
};

/** What the escalate of a promoted finding does, while the server counts the
 *  alerts that the case attaches. The server then states the whole effect. */
export const FINDING_CASE_SCOPE = 'Open one Security Onion case for this finding.';
export const FINDING_CASE_COUNTING =
  'Open one Security Onion case for this finding. soc-ai is counting the alerts that the case attaches.';
export const FINDING_CASE_COUNT_FAILED =
  'Open one Security Onion case for this finding. soc-ai could not count the alerts that the case attaches.';

/** The dismiss confirm. The row of the pending-action list asks the same.
 *  The confirm adds the queue effect of the press, which it reads from the
 *  server when it opens (lib/dismissScope). */
export const DISMISS_CONFIRM_TEXT =
  'Dismiss this recommended action. soc-ai records your name and the time. You can undo it.';
/** What an escalate does when the alert is already on a case. The execute
 *  route opens no second case and records the action as done. */
export const NO_SECOND_CASE =
  'soc-ai opens no second case. The press records this action as done.';

/** "The alert is already on cases A, B." A list the grid did not confirm
 *  names its cases as a finding, like the Alerts escalate confirm. */
export function casesHead(count: number, complete: boolean): string {
  const noun = count === 1 ? 'case' : 'cases';
  return complete ? `The alert is already on ${noun}` : `soc-ai found the alert on ${noun}`;
}

/** The case sentence as plain text, for a confirm. */
export function casesSentence(cases: readonly CaseLink[], complete: boolean): string {
  return `${casesHead(cases.length, complete)} ${cases.map((c) => c.id).join(', ')}.`;
}

/** One case id, as a link to its page in the Security Onion console. A case
 *  with no page reads as its id. */
export function CaseId({ c }: { c: CaseLink }) {
  return c.url ? (
    <a
      href={c.url}
      target="_blank"
      rel="noopener noreferrer"
      className="font-mono text-accent hover:underline"
    >
      {c.id}
    </a>
  ) : (
    <span className="font-mono">{c.id}</span>
  );
}

/** The result of a write, with the id of its case as a link to the case in
 *  Security Onion. The card read "soc-ai created case <id>" as plain text
 *  (range walk 2026-11-22, w5). A result that names no case id gets the link
 *  of the campaign case, "Open the case", after its words. */
export function CaseText({ text, c }: { text: string; c?: CaseLink | null }) {
  const at = c?.id ? text.indexOf(c.id) : -1;
  if (!c || at < 0) {
    return (
      <>
        {text}
        {c?.url && (
          <a
            href={c.url}
            target="_blank"
            rel="noopener noreferrer"
            className="ml-2 inline-flex items-center gap-1 whitespace-nowrap font-semibold text-accent hover:underline"
          >
            {CASE_LINK}
            <ExternalLink size={12} aria-hidden />
          </a>
        )}
      </>
    );
  }
  return (
    <>
      {text.slice(0, at)}
      <CaseId c={c} />
      {text.slice(at + c.id.length)}
    </>
  );
}

/** A result that names one case or more, with each case id as a link to its
 *  case in Security Onion. The bar "No automatic action" named the cases of
 *  its escalate as plain text (review of the design refresh, M5). A case with
 *  no page reads as its id. */
export function CasesText({ text, cases }: { text: string; cases: readonly CaseLink[] }) {
  const parts: ReactNode[] = [];
  let rest = text;
  for (;;) {
    // The first id in the rest of the text. At one place, the longer id wins.
    let at = -1;
    let hit: CaseLink | null = null;
    for (const c of cases) {
      const i = c.id ? rest.indexOf(c.id) : -1;
      if (i < 0) continue;
      if (hit === null || i < at || (i === at && c.id.length > hit.id.length)) {
        at = i;
        hit = c;
      }
    }
    if (hit === null) break;
    parts.push(rest.slice(0, at), <CaseId key={`case-${parts.length}`} c={hit} />);
    rest = rest.slice(at + hit.id.length);
  }
  parts.push(rest);
  return <>{parts}</>;
}

/** What a comment writes, around the id of its case. The server binds the
 *  case: the case that the escalate of this investigation recorded, or the
 *  case of the campaign that holds it. That escalate opened the case, or it
 *  found the alert on the case and opened none. `caseFrom` is `escalate` for
 *  both, so the sentence states what holds for both: the card said "This
 *  investigation opened the case." under an escalate card that read "soc-ai
 *  opened no second case." (review 2026-11-22, C8). The scope route states
 *  each sentence in the same words. With no case, the card and the route
 *  name no case of the investigation (V4). */
export function commentScopeWords(
  from: RecommendedAction['caseFrom'],
  campaignTitle?: string | null,
): { before: string; after: string } {
  const title = campaignTitle?.trim();
  return {
    before: 'Add a comment to Security Onion case ',
    after:
      from === 'campaign'
        ? title
          ? `. The case belongs to the campaign ${title}.`
          : '. The case belongs to the campaign of this investigation.'
        : from === 'escalate'
          ? '. The escalate of this investigation recorded the case.'
          : '.',
  };
}

/** The step of a comment that waits on the escalate of the same page. */
export const ESCALATE_FIRST = 'Escalate to case';

/** The case sentence with each case a link to its page in the Security Onion
 *  console. A case with no page reads as its id. */
export function CasesLine({
  cases,
  complete,
  className,
}: {
  cases: readonly CaseLink[];
  complete: boolean;
  className?: string;
}) {
  return (
    <div data-testid="action-cases" className={className}>
      {casesHead(cases.length, complete)}{' '}
      {cases.map((c, i) => (
        <span key={c.id}>
          {i > 0 && ', '}
          <CaseId c={c} />
        </span>
      ))}
      .
    </div>
  );
}
/** The ack scope while the server counts, and when it could not count. The
 *  server answers the same words as `_ACK_GROUP_UNREAD` when the grid did not
 *  answer the group read (soc_ai/api/webui/routes_actions.py). */
export const ACK_COUNTING = 'soc-ai is counting the alerts this ack covers.';
export const ACK_COUNT_FAILED =
  'soc-ai could not count the alerts. The ack covers the unacknowledged alerts of this rule from the last 7 days. If the grid does not answer again, the ack covers this alert only.';

/** "2026-10-19 03:12 UTC": the date, clock time and zone of an ISO instant,
 *  or null when it does not parse. A bare "03:12" named no day and no zone
 *  (dogfood 2026-10-19, R2-D17). The form is the one of the investigation
 *  page (utcStamp): the page showed one event in three forms (AA5). */
export function clockTime(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return null;
  return utcStamp(d.toISOString());
}

/** "Executed by auto-ack at 03:12": who or what wrote, and when. A record
 *  with no time names the actor alone. */
export function executedLine(by: string, at?: string | null): string {
  const when = clockTime(at);
  return when ? `Executed by ${by} at ${when}` : `Executed by ${by}`;
}

/** The words of the receipt of a write, after the name of who wrote it:
 *  "alice executed this action." The time follows in UTC. */
export const EXECUTED_WORDS = 'executed this action.';

/** The undo of a dismissed action. Needs you names the same undo with the
 *  same words (decide-x11). */
export const UNDO_DISMISSAL = 'Undo the dismissal';

/** "Dismissed by alice at 11:09". */
export function dismissedLine(by: string, at?: string | null): string {
  const when = clockTime(at);
  return when ? `Dismissed by ${by} at ${when}` : `Dismissed by ${by}`;
}

/** The confirm button of an ack while its count is not known: the read is
 *  on its way or failed. The press sends the group scope, and the server
 *  acknowledges the alerts of the rule. The label read "Acknowledge this
 *  alert" (review 2026-11-23, R22 on the queue row, N3 on the card). */
export const ACK_RULE_LABEL = 'Acknowledge the alerts of the rule';

/** The label of the confirm button: the write, with its count. An escalate
 *  of an alert already on a case writes nothing, and the press records the
 *  action as done. An ack with no scope or no count from the server states
 *  the write of the press, the alerts of the rule. */
export function confirmLabel(tag: ActionTag, scope: ActionScope | null, onCase = false): string {
  if (tag === 'ack') {
    if (scope?.scope === 'group' && scope.count != null) {
      return scope.count === 1 ? 'Acknowledge 1 alert' : `Acknowledge ${scope.count} alerts`;
    }
    return scope?.scope === 'alert' ? 'Acknowledge this alert' : ACK_RULE_LABEL;
  }
  if (tag === 'escalate') {
    if (onCase) return 'Record as done';
    // The case of a finding also attaches and marks the alerts it cites.
    if (scope?.scope === 'finding' && scope.count) {
      return scope.count === 1
        ? 'Open the case and attach 1 alert'
        : `Open the case and attach ${scope.count} alerts`;
    }
    return 'Open the case';
  }
  return 'Add the comment';
}

export type ActionDecision = 'approved' | 'executing' | 'failed' | 'dismissing';

export interface ActionDismissalState {
  by: string;
  at: string | null;
}

export function ActionCard({
  action,
  index,
  invId,
  decision,
  message,
  executedBy,
  dismissal,
  dismissError,
  onExecute,
  onDismiss,
  onUndoDismiss,
  disabledReason,
  lockedReason,
  confirmRequest,
  cases,
  casesComplete = false,
  findingCase = false,
  campaign = null,
  ruleDecision = null,
  onEscalateFirst,
  framed = true,
  headline,
  primary = true,
  overriddenBy = null,
}: {
  action: RecommendedAction;
  /** The position of the action in the report. The server keys on it. */
  index: number;
  invId: string;
  decision?: ActionDecision;
  message?: string;
  /** The current user name, for the record of a write made from this tab. */
  executedBy?: string;
  /** The standing dismissal: the server's, or the one this tab just made. */
  dismissal?: ActionDismissalState | null;
  /** Why the last dismissal or undo did not land. */
  dismissError?: string | null;
  onExecute: (scope: 'group' | 'alert', opts?: { retry?: boolean }) => void;
  onDismiss: () => void;
  onUndoDismiss: () => void;
  /** Set when the action has no Security Onion target (a promoted finding).
   *  The write button is off with this as its tooltip. Dismiss still works. */
  disabledReason?: string;
  /** Set when a newer run replaced this one. Every button is off. */
  lockedReason?: string;
  /** A new value opens the write confirm: the chat asked for this action. */
  confirmRequest?: number;
  /** The cases the alert is already on. An escalate names and links each
   *  one, and a press then opens no second case (V3-N2). */
  cases?: readonly CaseLink[];
  /** False when the grid did not confirm the case list. */
  casesComplete?: boolean;
  /** The run is a promoted finding. Its escalate opens a case from the
   *  finding, and the card says so. */
  findingCase?: boolean;
  /** The campaign of the investigation. When the campaign holds it, the card
   *  names the campaign and sends the analyst there. The write stays. */
  campaign?: InvestigationCampaign | null;
  /** Set when the investigation is an open false positive. The open
   *  Acknowledge states the open false positives of its rule and links the
   *  rule page. */
  ruleDecision?: InvestigationRuleDecision | null;
  /** Opens the confirm of the escalate card of the same page. Set when that
   *  card can write. A comment that waits on the case of the escalate then
   *  offers the step as a link. */
  onEscalateFirst?: () => void;
  /** The card has its own frame. Inside the investigation brief it has none:
   *  the brief is the frame, and a divider parts two cards. */
  framed?: boolean;
  /** The verdict headline of the page. A rationale that repeats it word for
   *  word does not show: the scope line under it states the effect
   *  (triage-16). */
  headline?: string | readonly (string | null | undefined)[];
  /** The write button is the one primary of its block. A card whose action
   *  waits on no one draws it as a secondary button, so a block holds one
   *  primary at most (review 2026-12-05, triage-f2). */
  primary?: boolean;
  /** The analyst of an override on the page. The card then drops the
   *  sentence of the server that states the override again. */
  overriddenBy?: string | null;
}) {
  const WriteIcon = writeIconOf(action.tag);
  const rationaleRepeats = (Array.isArray(headline) ? headline : [headline]).some(
    (h) => typeof h === 'string' && sameSentence(action.rationale ?? '', h),
  );
  const [confirm, setConfirm] = useState<'write' | 'dismiss' | null>(null);
  const [scope, setScope] = useState<ActionScope | null>(null);
  const [scopeState, setScopeState] = useState<'idle' | 'loading' | 'error'>('idle');
  // What the Dismiss does to Needs you, read while its confirm is open. The
  // confirm holds the press until the server answers.
  const dismissScope = useDismissScope(confirm === 'dismiss', [{ id: invId, index }]);
  const dismissNote = dismissScopeNote(dismissScope, invId);

  // The system already carried this out (e.g. auto-ack). Render it done — never
  // offer the analyst an Approve/Execute button for an already-applied action.
  const applied = action.applied === true && !decision;
  // A closed action: the server closed it with a note and nobody executed it.
  // A backtest replay closes every action this way ("Not executable. This run
  // is a backtest replay."). It reads grey, never as a green write.
  const closedNote =
    applied && action.appliedNote && action.appliedNote !== 'Already acknowledged' && !action.appliedBy
      ? action.appliedNote
      : null;
  const dismissed = !!dismissal && !applied && decision !== 'approved';
  // The undo of a dismissal waits while a write runs, and a locked card
  // offers no write.
  const undoHeld = decision === 'dismissing' || !!lockedReason;
  const eff = applied ? 'approved' : decision;
  const pending =
    !applied &&
    !dismissed &&
    (!decision || decision === 'failed' || decision === 'dismissing');
  // The write is done: the card shows its receipt. A done action shows a
  // neutral done icon beside its title. The icon of the write stayed there,
  // a warning triangle on an executed escalate (review round 3, T3).
  const done = !pending && !dismissed && !closedNote && decision !== 'executing';
  // The time of a write from this tab, kept from the render that first shows
  // it. The receipt read the clock on each render, so its time moved with
  // every read of the page (seam X7).
  const [wroteAt, setWroteAt] = useState<string | null>(null);
  if (decision === 'approved' && wroteAt === null) setWroteAt(new Date().toISOString());
  const Icon = done ? CircleCheck : WriteIcon;
  // The card builds the campaign sentence, with its link, from the campaign
  // of the investigation. The server sends the same sentence as `note` with
  // the code `campaign`, so the card states it once.
  const ownCampaignNote = !!campaign && campaignHolds(campaign);
  // A campaign with a decision in force asks for nothing (OW4): the card
  // states the decision in place of "Open the case on the campaign."
  const decidedNoWait = ownCampaignNote ? campaignDecidedNoWait(campaign) : null;
  // The server states why a write can act against an analyst verdict. The
  // row of the pending-action list reads the same rule (R1-I1 follow-up).
  const blockedReason = action.blockedReason || undefined;
  // The Escalate of an investigation that a campaign holds: the one case of
  // the activity opens on the campaign. The server blocks the write, and the
  // card states the block with the link of the campaign. It is no button.
  // A comment of a held investigation waits on the same step while the
  // campaign has no case (walk 2026-11-22, w2). It is no button either.
  const campaignComment = action.tag === 'comment' && action.blockedCode === 'no_campaign_case';
  const campaignCase =
    !!blockedReason &&
    (campaignComment || (action.tag === 'escalate' && (action.noteCode === 'campaign' || ownCampaignNote)));
  const campaignHref = action.noteHref?.trim() || (campaign ? `/campaigns/${campaign.id}` : null);
  // The rule of the server says that the run has no Security Onion alert: a
  // promotion, an anchor outside the alert feed, or no alert id. The scope
  // "for this alert" is then not true. The card of a promoted lead read "Open
  // one Security Onion case for this alert." over that reason (walk
  // 2026-11-23, Q2). The reason stands alone.
  const noAlert =
    (action.tag === 'ack' || action.tag === 'escalate') &&
    !!blockedReason &&
    (action.blockedCode === 'hunt_kind_no_so_target' || action.blockedCode === 'missing_alert_id');
  const serverNote =
    action.note && action.note.trim() && !(action.noteCode === 'campaign' && (ownCampaignNote || campaignCase))
      ? action.note.trim()
      : null;
  const writeOffReason = lockedReason ?? disabledReason ?? blockedReason;
  const canWrite = pending && !writeOffReason;
  // A card that a rule blocks states its reason and offers no write button.
  // A dimmed primary beside the reason read as a step that waits (review
  // 2026-12-05, shell-f1, triage-f2). Dismiss stays: it writes nothing to
  // Security Onion. A record that a newer investigation replaced offers no
  // button at all.
  const writeShown = !campaignCase && !blockedReason;

  useEffect(() => {
    if (confirmRequest != null && canWrite) setConfirm('write');
    // canWrite is read at the time of the request.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [confirmRequest]);

  // State the scope before the click. Only an ack needs the server: its plan
  // depends on the grid. The other two have one target each.
  useEffect(() => {
    // An ack and the case of a finding write to more than one alert. The
    // server states how many before the click.
    const counted = action.tag === 'ack' || (action.tag === 'escalate' && findingCase);
    if (!canWrite || !counted) return;
    let live = true;
    setScopeState('loading');
    getActionScope(invId, index)
      .then((s) => {
        if (!live) return;
        setScope(s ?? null);
        setScopeState('idle');
      })
      .catch(() => live && setScopeState('error'));
    return () => {
      live = false;
    };
    // A failed press can leave the finding with no recorded result. The
    // server then answers the blocked state, so the read runs again.
  }, [canWrite, action.tag, findingCase, invId, index, decision]);

  // The alert is already on a case. The escalate states it and links each
  // case. The execute route opens no second case.
  const onCases = action.tag === 'escalate' && cases && cases.length > 0 ? cases : null;
  // The one case that the press of a comment writes to, from the server.
  const commentCase = action.tag === 'comment' && action.case ? action.case : null;
  const commentWords = commentCase ? commentScopeWords(action.caseFrom, campaign?.title) : null;
  const commentSentence =
    commentCase && commentWords ? `${commentWords.before}${commentCase.id}${commentWords.after}` : null;
  const scopeSentence = onCases
    ? NO_SECOND_CASE
    : action.tag === 'ack'
      ? scope?.sentence ??
        (scopeState === 'loading'
          ? ACK_COUNTING
          : scopeState === 'error'
            ? ACK_COUNT_FAILED
            : DEFAULT_SCOPE.ack)
      : action.tag === 'escalate' && findingCase
        ? scope?.sentence ??
          (scopeState === 'loading'
            ? FINDING_CASE_COUNTING
            : scopeState === 'error'
              ? FINDING_CASE_COUNT_FAILED
              : FINDING_CASE_SCOPE)
        : commentSentence ?? DEFAULT_SCOPE[action.tag];
  // The scope line shows on a pending card. The rationale then does not state
  // the same effect a second time.
  const scopeShown = pending && !campaignCase && !noAlert;
  const rationaleScoped =
    scopeShown && !commentSentence
      ? rationaleWithoutScope(action.rationale ?? '', scopeSentence)
      : action.rationale;
  const rationaleShown =
    overriddenBy && rationaleScoped ? rationaleWithoutOverride(rationaleScoped, overriddenBy) : rationaleScoped;
  // A failed scope read offers the buttons of a failed group read: the press
  // plans the group, and "this alert only" writes the one alert.
  const groupAck = action.tag === 'ack' && (scope?.scope === 'group' || scopeState === 'error');
  // The count of an ack is the scope of the press, and the press waits for
  // it, as the queue row does (R22). A read on its way or a failed read
  // gives no count: the label then states the alerts of the rule (N3).
  const ackCounting = action.tag === 'ack' && scopeState === 'loading';
  const labelScope = action.tag === 'ack' && scopeState !== 'idle' ? null : scope;
  // An earlier press on this finding recorded no result. A press opens no
  // case, so the one control is "Try again", behind its own confirm.
  const retryCase = action.tag === 'escalate' && findingCase && scope?.retry === true;

  // The frame of the card in tokens. A failed write is the one red. A done
  // write keeps the neutral frame: its receipt line states it in green.
  const frame = eff === 'failed' ? 'border-danger/35 bg-surface-1' : 'border-border-2 bg-surface-1';

  return (
    <div
      data-testid={`action-card-${index}`}
      data-framed={framed}
      className={`transition-opacity ${framed ? `rounded-panel border p-4 ${frame}` : 'py-1'} ${dismissed ? 'opacity-70' : ''}`}
    >
      <div className="flex items-start gap-3">
        {/* A neutral icon: the action is a thing to do, not a threat. The
            red triangle of an escalate read as a second verdict. */}
        <span className="mt-px flex text-dim">
          <Icon size={16} />
        </span>
        <div className="min-w-0 flex-1" data-tag={action.tag}>
          {/* The title names the action. The tag word beside it repeated the
              title ("Escalate to case escalate"), so it is gone (triage-16). */}
          <div className="text-body font-semibold">{action.title}</div>
          {!rationaleRepeats && rationaleShown && (
            <div data-testid="action-rationale" className="mt-1 max-w-[80ch] text-body leading-[1.5] text-dim">
              {rationaleShown}
            </div>
          )}
        </div>
      </div>

      {decision === 'failed' && message && (
        <div className="mt-2.5 pl-7 font-mono text-meta leading-[1.5] text-danger">
          {message}
        </div>
      )}

      {dismissError && (
        <div role="alert" className="mt-2.5 pl-7 text-meta leading-[1.5] text-danger">
          {dismissError}
        </div>
      )}

      {dismissed ? (
        // The dismissal is a receipt, in the form and with the undo words of
        // Needs you (components/ui/Receipt, review 2026-12-06, decide-x11).
        // The fieldset disables the undo while a write runs and on a locked
        // card, as the button of the card did.
        <fieldset disabled={undoHeld} className="mt-3 min-w-0 pl-7">
          <Receipt
            testId="action-dismissed"
            undo={{
              label: UNDO_DISMISSAL,
              // The press does nothing while the undo is held, also where a
              // disabled fieldset still lets a click through.
              onUndo: () => {
                if (!undoHeld) onUndoDismiss();
              },
              title: lockedReason,
              testId: 'action-undo-dismiss',
            }}
          >
            {`${dismissedLine(dismissal!.by, dismissal!.at)}.`}
          </Receipt>
        </fieldset>
      ) : pending ? (
        <>
          {onCases && (
            <CasesLine
              cases={onCases}
              complete={casesComplete}
              className="mt-2.5 pl-7 text-meta leading-[1.5] text-text-2"
            />
          )}
          {/* The scope of a write the card offers. The case of a held
              investigation opens on the campaign, so the card states no scope.
              A write with no alert to act on states no scope either. */}
          {/* A locked card states its reason and no scope: the page offers
              no write (review round 3, T9). */}
          {!campaignCase && !noAlert && !lockedReason && (
            <div
              data-testid="action-scope"
              className={`${onCases ? 'mt-1' : 'mt-2.5'} pl-7 text-meta leading-[1.5] text-text-2`}
            >
              {commentCase && commentWords ? (
                <>
                  {commentWords.before}
                  <CaseId c={commentCase} />
                  {commentWords.after}
                </>
              ) : (
                scopeSentence
              )}
            </div>
          )}
          {action.pendingNote && (
            <div className="mt-1 pl-7 text-meta leading-[1.5] text-faint">
              {action.pendingNote}
            </div>
          )}
          {/* An open false positive: one decision for the whole rule. */}
          {action.tag === 'ack' && ruleDecision && ruleDecision.count > 0 && (
            <div
              data-testid="action-rule-decision"
              className="mt-1 flex flex-wrap items-baseline gap-x-2 gap-y-0.5 pl-7 text-meta leading-[1.5] text-text-2"
            >
              <span className="min-w-0 break-words">
                <RULE_ICON size={11} aria-hidden className="mr-1 inline-block align-[-1px] text-dim" />
                {ruleOpenWords(ruleDecision.count)}
              </span>
              <NavArrow to={ruleDecision.href} className="flex-none">
                {DECIDE_ON_RULE}
              </NavArrow>
            </div>
          )}
          {/* An ack the record calls done and the grid does not show. The
              card offers it again and names the earlier write. */}
          {action.appliedBy && (
            <div data-testid="action-earlier-write" className="mt-1 pl-7 text-meta leading-[1.5] text-faint">
              Earlier write: {executedLine(action.appliedBy, action.appliedAt).replace(/^Executed /, '')}.
            </div>
          )}
          {lockedReason && (
            <div data-testid="action-locked" className="mt-1 pl-7 text-meta leading-[1.5] text-dim">
              {lockedReason}
            </div>
          )}
          {campaignCase && (
            <div
              data-testid="action-campaign-case"
              className="mt-1 flex flex-wrap items-baseline gap-x-2 gap-y-0.5 pl-7 text-meta leading-[1.5] text-text-2"
            >
              <span className="min-w-0 break-words">
                <Network size={11} aria-hidden className="mr-1 inline-block align-[-1px] text-dim" />
                {ownCampaignNote && campaign && (
                  <>
                    {ACTION_CAMPAIGN_NOTE.before}
                    <span className="font-semibold">{campaign.title.trim()}</span>
                    {'. '}
                  </>
                )}
                {campaignComment ? blockedReason : decidedNoWait ?? blockedReason}
              </span>
              {campaignHref && (
                <NavArrow to={campaignHref} className="flex-none">
                  {OPEN_CAMPAIGN}
                </NavArrow>
              )}
            </div>
          )}
          {ownCampaignNote && campaign && !campaignCase && (
            <div
              data-testid="action-campaign"
              className="mt-1 flex flex-wrap items-baseline gap-x-2 gap-y-0.5 pl-7 text-meta leading-[1.5] text-text-2"
            >
              <span className="min-w-0 break-words">
                <Network size={11} aria-hidden className="mr-1 inline-block align-[-1px] text-dim" />
                {ACTION_CAMPAIGN_NOTE.before}
                <span className="font-semibold">{campaign.title.trim()}</span>
                {decidedNoWait ? `. ${decidedNoWait}` : ACTION_CAMPAIGN_NOTE.after}
              </span>
              <NavArrow to={`/campaigns/${campaign.id}`} className="flex-none">
                {OPEN_CAMPAIGN}
              </NavArrow>
            </div>
          )}
          {/* A note of the server that the card builds no sentence for: a
              code the console does not know, or a campaign note with no
              campaign link. The card states it as plain text. */}
          {serverNote && (
            <div data-testid="action-note" className="mt-1 break-words pl-7 text-meta leading-[1.5] text-text-2">
              {serverNote}
            </div>
          )}
          {!lockedReason && blockedReason && !campaignCase && (
            <div data-testid="action-blocked" className="mt-1 pl-7 text-meta leading-[1.5] text-dim">
              {blockedReason}
              {action.tag === 'comment' && action.blockedCode === 'no_case_for_comment' && onEscalateFirst && (
                <Button
                  variant="secondary"
                  data-testid="action-escalate-first"
                  onClick={onEscalateFirst}
                  className="ml-2"
                >
                  {ESCALATE_FIRST}
                </Button>
              )}
            </div>
          )}
          {confirm === 'write' ? (
            // An amber line and the buttons, with no box: one border depth
            // (design system, 2026-12-05, finding queue-11).
            <div data-testid="action-confirm" className="ml-[31px] mt-3">
              <div className="mb-2.5 flex items-start gap-2 text-body leading-[1.5] text-warn">
                <AlertTriangle size={13} className="mt-px flex-none" />
                <span>
                  {retryCase
                    ? scope?.retrySentence ?? scopeSentence
                    : onCases
                      ? `${casesSentence(onCases, casesComplete)} ${scopeSentence}`
                      : `This writes to Security Onion. ${scopeSentence}`}
                  {/* An escalate of an alert on a case writes nothing. */}
                  {!onCases && <span data-testid="action-no-undo"> {NO_UNDO}</span>}
                </span>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="primary"
                  size="md"
                  icon={<WriteIcon size={14} />}
                  onClick={() => {
                    setConfirm(null);
                    if (retryCase) onExecute('group', { retry: true });
                    else onExecute('group');
                  }}
                  disabled={ackCounting}
                >
                  {retryCase ? 'Try again' : confirmLabel(action.tag, labelScope, !!onCases)}
                </Button>
                {groupAck && (
                  <Button
                    size="md"
                    onClick={() => {
                      setConfirm(null);
                      onExecute('alert');
                    }}
                  >
                    Acknowledge this alert only
                  </Button>
                )}
                <Button variant="quiet" size="md" onClick={() => setConfirm(null)}>
                  Cancel
                </Button>
              </div>
            </div>
          ) : confirm === 'dismiss' ? (
            <div data-testid="dismiss-confirm" className="ml-[31px] mt-3">
              <div className="mb-2.5 flex items-start gap-2 text-body leading-[1.5] text-warn">
                <AlertTriangle size={13} className="mt-px flex-none" />
                <span>
                  {DISMISS_CONFIRM_TEXT}
                  {dismissNote && <span data-testid="dismiss-scope"> {dismissNote}</span>}
                </span>
              </div>
              <div className="flex flex-wrap gap-2">
                {/* A dismissal has an undo, so it is no red (finding queue-12). */}
                <Button
                  size="md"
                  icon={<X size={14} />}
                  onClick={() => {
                    setConfirm(null);
                    onDismiss();
                  }}
                  disabled={dismissScope.state === 'reading'}
                >
                  Confirm dismiss
                </Button>
                <Button variant="quiet" size="md" onClick={() => setConfirm(null)}>
                  Cancel
                </Button>
              </div>
            </div>
          ) : lockedReason ? null : (
            <div className="mt-3 flex gap-2 pl-7">
              {writeShown && (
                // The write that leads is the one primary. Green is for done, so
                // no button is green (design system, 2026-12-05, finding system-2).
                <Button
                  variant={primary ? 'primary' : 'secondary'}
                  size="md"
                  icon={<WriteIcon size={14} />}
                  onClick={() => setConfirm('write')}
                  disabled={!canWrite}
                  title={writeOffReason}
                >
                  {retryCase ? 'Try again' : decision === 'failed' ? 'Retry' : ACTION_VERB[action.tag]}
                </Button>
              )}
              <Button
                size="md"
                icon={<X size={14} />}
                onClick={() => setConfirm('dismiss')}
                disabled={decision === 'dismissing'}
              >
                Dismiss
              </Button>
            </div>
          )}
        </>
      ) : closedNote ? (
        <div data-testid="action-closed" className="mt-3 pl-7 text-body font-semibold text-dim">
          {closedNote}
        </div>
      ) : decision === 'executing' ? (
        <div
          className="mt-3 flex items-center gap-2 pl-7 text-body font-medium text-dim"
        >
          <Loader2 size={14} className="animate-spin" /> Writing to Security Onion
        </div>
      ) : (
        <div className="mt-3 pl-7">
          {/* The receipt of the write: who, what and when in UTC, in the
              neutral tone. A bold green line said it (review round 3, T3). */}
          {applied && action.ruleDecisionReceipt ? (
            <Receipt testId="action-record">
              {ruleReceiptWords(action.ruleDecisionReceipt.at ?? action.appliedAt)}
            </Receipt>
          ) : applied && action.appliedNote === 'Already acknowledged' ? (
            <Receipt testId="action-record">The alert is already acknowledged in Security Onion.</Receipt>
          ) : (
            <Receipt
              testId="action-record"
              who={applied ? action.appliedBy ?? 'auto-ack' : executedBy ?? 'You'}
              at={applied ? action.appliedAt : wroteAt}
            >
              {EXECUTED_WORDS}
            </Receipt>
          )}
          {/* The receipt of a rule decision links the decision. */}
          {applied && action.ruleDecisionReceipt?.href && (
            <NavArrow
              to={action.ruleDecisionReceipt.href}
              data-testid="action-rule-receipt-link"
              className="mt-0.5"
            >
              {OPEN_RULE_DECISION}
            </NavArrow>
          )}
          {/* The receipt of a rule decision states the write. The detail of
              the server states it again with another actor, "soc-ai
              acknowledged this alert" (review 2026-12-06, triage-w6). A
              message of this tab still shows. */}
          {(message || (applied && action.appliedDetail && !action.ruleDecisionReceipt)) && (
            <div data-testid="action-result" className="mt-1 text-meta leading-[1.5] text-dim">
              <CaseText text={message || action.appliedDetail || ''} c={action.case} />
            </div>
          )}
        </div>
      )}
    </div>
  );
}
