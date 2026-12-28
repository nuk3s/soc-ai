// ---------------------------------------------------------------------------
// The steps of the flow strip, from the real data of one object.
//
// The owner asked "What is the user flow?" (2026-10-07). Each detail page now
// carries one line that names where the object sits in the flow:
//
//   alert drawer, investigation page:  Alert → Investigation → Verdict → Action in Security Onion
//   lead page, lead hunt:              Hit → Lead → Hunt → Investigations → Verdicts → Actions
//   manual hunt:                       Objective → Hunt → Investigations → Verdicts → Actions
//
// A step is done, current, next or not yet. The current step is the object
// the page shows. A done step links to its object when the object has a page.
// The next step names the control that moves the flow to it, or names none
// when soc-ai does the work.
//
// Every rule reads stored fields. A step the data cannot prove is never done.
// ---------------------------------------------------------------------------

import { LEAD_COVERED } from './campaignWords';
import { DECIDE_ON_RULE, ruleDecisionHeadWords } from './ruleDecision';
import { INVESTIGATE_AGAIN, INVESTIGATE_WITH_QUESTIONS } from './writeWords';
import { ACTION_VERB, RECORD_ESCALATE } from '../components/ActionCard';
import type { LeadDetail } from './api';
import {
  VERDICT_LABELS,
  notJudgedCount,
  threatCountSentence,
  type ThreatCounts,
  type VerdictKey,
} from './labels';
import type { HuntDetailData, HuntFinding, Investigation } from './types';

export type FlowStepState = 'done' | 'current' | 'next' | 'not_yet';

/** One step of the flow strip. */
export interface FlowStep {
  /** A stable key: "alert", "hunt", "verdict". */
  key: string;
  /** A short noun: "Hunt", "Verdict". */
  label: string;
  state: FlowStepState;
  /** The object of the current step is finished. The step keeps its box and
   *  gets the tick of a done step (CI-41). */
  complete?: boolean;
  /** The page of the object. A done or current step links to it. */
  to?: string;
  /** On the next step: the control that moves the flow to this step. */
  control?: string;
  /** A short count or state after the noun: "2 of 3 done", "running". */
  note?: string;
  /** The hover sentence. */
  title?: string;
  /** "warn" paints the step amber: an investigation of it ended with no
   *  verdict, or a threat finding is not judged. */
  tone?: 'warn';
}

// ── The fields of the hunt investigation phase ─────────────────────────────
//
// A hunt investigates what it finds (owner, 2026-10-07). The server states the
// count on the hunt and the investigation on each finding. The fields ride
// beside the types and not inside them, the way lib/leadDecisions.ts carries
// the decision fields. An older server sends none of them, and the strip then
// reads the `investigation` block a finding already carries.

/** The fields the investigation phase adds to a hunt. */
export interface HuntInvestigationFields {
  findingsInvestigated?: number | null;
  findingsTotal?: number | null;
  findingsConfirmed?: number | null;
  findingsFalsePositive?: number | null;
  threatFindingCount?: number | null;
}

/** The fields the investigation phase adds to a finding. */
export interface FindingInvestigationFields {
  investigationId?: string | null;
  verdict?: string | null;
  investigationStatus?: string | null;
  pendingActions?: number | null;
}

export type FlowFinding = HuntFinding & FindingInvestigationFields;
export type FlowHunt = Omit<HuntDetailData, 'findings'> &
  HuntInvestigationFields & { findings: FlowFinding[] };

/** The investigation of one finding, in one shape. */
export interface FindingInvestigation {
  id: string;
  /** running, complete, error, cancelled or interrupted. */
  status: string;
  verdict: string | null;
  /** Recommended actions that wait for the analyst. Null when the server
   *  does not say. */
  pendingActions: number | null;
}

/** The status words of an investigation in flight. The hunt route says
 *  "running", the investigation route says "investigating". */
const IN_FLIGHT = new Set(['running', 'investigating', 'queued']);

/** The investigation of a finding, from the new fields or from the older
 *  `investigation` block. Null when the finding has none. */
export function findingInvestigation(f: FlowFinding): FindingInvestigation | null {
  const legacy = f.investigation ?? null;
  const id = f.investigationId ?? legacy?.id ?? null;
  if (!id) return null;
  const verdict = f.verdict ?? legacy?.verdict ?? null;
  const raw = f.investigationStatus ?? legacy?.status ?? (verdict ? 'complete' : 'running');
  return {
    id,
    status: IN_FLIGHT.has(raw) ? 'running' : raw,
    verdict,
    pendingActions: typeof f.pendingActions === 'number' ? f.pendingActions : null,
  };
}

/** The verdict in screen words: "true positive". */
function verdictNote(verdict: string): string {
  return (VERDICT_LABELS[verdict as VerdictKey]?.label ?? verdict.replace(/_/g, ' ')).toLowerCase();
}

/** The two verdicts the model committed to. */
const SETTLED = new Set(['true_positive', 'false_positive']);

/** The words of each write, "Acknowledge or Escalate to case", in the order the
 *  card lists them. The card of an escalate whose alert is on a case opens no
 *  second one, and its button records the escalate (panel 1.6.2, M8). */
function controlWords(tags: string[], onCase = false): string {
  const verbs = tags.map((t) =>
    t === 'escalate' && onCase ? RECORD_ESCALATE : ACTION_VERB[t as keyof typeof ACTION_VERB] ?? t,
  );
  return [...new Set(verbs)].join(' or ');
}

/** The control of the settled bar, on a run that recommended no write. */
const SETTLED_BAR_CONTROL = controlWords(['ack', 'escalate']);

/** One next step at most. The first step a builder marked next keeps the
 *  mark, and a later one reads not yet, with no control: two next steps
 *  would name two controls for one move. */
function settle(steps: FlowStep[]): FlowStep[] {
  let nextSeen = false;
  return steps.map((s) => {
    if (s.state !== 'next') return s;
    if (!nextSeen) {
      nextSeen = true;
      return s;
    }
    return { key: s.key, label: s.label, state: 'not_yet', to: s.to, note: s.note };
  });
}

// ── The investigation ───────────────────────────────────────────────────────

export interface InvestigationFlowOptions {
  /** The run reached a terminal state with no verdict, or the client gave up
   *  on it. The page computes this, so the strip and the page agree. */
  failed?: boolean;
  /** The run is an open false positive that waits on one decision for its
   *  rule (round 3, part 2: F5). The strip names that step. */
  ruleDecision?: { href: string; count: number } | null;
  /** An action of this run was executed in this tab, before the next read. */
  actedHere?: boolean;
  /** The run writes nothing: a backtest replay. */
  noWrites?: boolean;
  /** The run is inside an authorized activity scope. It requests no case. */
  authorized?: boolean;
  /** A campaign with a decision in force holds the run: the sentence of the
   *  decision ("The analyst closed the campaign on {date}. No action
   *  waits."). The strip then names no write as the next step (OW4). */
  campaignDecided?: string | null;
  /** The page offers "Mark as handled": a true positive that waits with no
   *  step that the console can write (owner decision 2026-11-23). */
  markHandled?: boolean;
  /** The line of a mark of "Mark as handled" that holds the investigation
   *  out of Needs you, or null. */
  handled?: string | null;
  /** The row step of Needs you when the investigation waits there with no
   *  waiting action and no mark, or null (R2C-02). */
  waitsStep?: string | null;
  /** The buttons that the bar "No automatic action" of the page offers. The
   *  bar offers no escalate for an alert on a case (panel 1.6.2, M8). Empty
   *  when the page offers none. Absent, the strip names both. */
  barControls?: readonly string[];
}

/** The control and the words of "Mark as handled" in the strip. */
export const MARK_HANDLED_CONTROL = 'Mark as handled';
const MARK_HANDLED_STEP =
  'soc-ai cannot execute an action for this investigation. Mark it as handled after the work by hand.';
/** The title of the step of a true positive that waits with each write
 *  blocked: the sentence of Needs you. */
const WAITS_DECISION_STEP = 'This true positive waits for a decision.';
/** The label of the action step after a mark: the words of the card. */
export const WORK_BY_HAND_STEP = 'Work by hand';

/** The summary of the report that a pipeline error writes. */
export const FALLBACK_SUMMARY_RE = /^Synth-first pipeline fallback:/;

/** True when the investigation failed after its report, so a verdict of
 *  soc-ai stands on it, or stood before an analyst changed it (CI-36). The
 *  report of a pipeline error holds no verdict of soc-ai. */
export function failedAfterReport(
  inv: Pick<
    Investigation,
    'status' | 'verdict' | 'fallback' | 'rationale' | 'summary' | 'citations' | 'resolution'
  >,
): boolean {
  if (inv.status !== 'error' && inv.status !== 'cancelled' && inv.status !== 'interrupted') return false;
  const text = (inv.summary ?? []).map((seg) => ('v' in seg ? seg.v : '')).join('').trim();
  if (inv.fallback || FALLBACK_SUMMARY_RE.test(inv.rationale ?? '') || FALLBACK_SUMMARY_RE.test(text)) return false;
  const via = inv.resolution?.resolved_via;
  if (via !== 'manual' && via !== 'chat') return inv.verdict !== 'untriaged';
  // A second change of the verdict stores the verdict of the first analyst as
  // the original one. So the text of the report must be there too.
  const before = inv.resolution?.original_verdict;
  return !!before && before !== 'untriaged' && (text !== '' || (inv.citations ?? []).length > 0);
}

/** The flow of one investigation, for the alert drawer and the page. */
export function investigationFlow(
  inv: Pick<
    Investigation,
    | 'kind'
    | 'status'
    | 'verdict'
    | 'actions'
    | 'alertAcked'
    | 'huntId'
    | 'huntObjective'
    | 'promotedFinding'
    | 'subject'
    | 'supersededBy'
    | 'fallback'
    | 'id'
    | 'failure'
    | 'resolution'
    | 'openQuestions'
    | 'alertCases'
    | 'rationale'
    | 'summary'
    | 'citations'
  >,
  opts: InvestigationFlowOptions = {},
): FlowStep[] {
  const fromHunt = inv.kind === 'hunt' || inv.subject?.type === 'hunt';
  const byAnalyst = inv.resolution?.resolved_via === 'manual' || inv.resolution?.resolved_via === 'chat';
  // With no recorded question the page offers no questions, so the strip names
  // the plain start (walk 2026-11-23, Q13, and CI-05).
  const noQuestion = (inv.openQuestions?.length ?? 0) === 0;
  const steps: FlowStep[] = [];
  if (fromHunt) {
    const leadId = inv.subject?.lead_id ?? null;
    if (leadId != null) {
      steps.push({ key: 'lead', label: 'Lead', state: 'done', to: `/leads/${leadId}` });
    }
    const huntId = inv.huntId ?? inv.subject?.hunt_id ?? null;
    steps.push({
      key: 'hunt',
      label: 'Hunt',
      state: 'done',
      to: huntId ? `/hunts/${encodeURIComponent(huntId)}` : undefined,
      title: 'The hunt that found the evidence of this investigation.',
    });
  } else {
    steps.push({
      key: 'alert',
      label: 'Alert',
      state: 'done',
      title: 'The alert that Security Onion raised.',
    });
  }

  const running = inv.status === 'investigating' && !opts.failed;
  const failed =
    !!opts.failed ||
    inv.status === 'error' ||
    inv.status === 'cancelled' ||
    inv.status === 'interrupted' ||
    !!inv.fallback ||
    (inv.status === 'complete' && inv.verdict === 'untriaged');
  // An analyst set the verdict of an investigation that failed. The strip
  // read "no verdict" beside it (CI-36).
  const noVerdict = failed && !byAnalyst;
  // It failed after its report, so "no verdict" is false. The page offers a
  // new investigation and none of the actions, so the step stays the next one.
  const kept = noVerdict && failedAfterReport(inv);
  const permanent = inv.status === 'error' && !!inv.failure?.permanent;
  steps.push({
    key: 'investigation',
    label: 'Investigation',
    state: 'current',
    complete: inv.status === 'complete' && !failed,
    note: running ? 'in progress' : noVerdict && !kept ? 'no verdict' : failed ? 'did not finish' : undefined,
    title: 'This investigation. It ends in a verdict, recommended actions and an audit record.',
  });

  // The control that starts a new investigation. The page of a finding holds
  // the button when it can name the finding. Without it, the page points at
  // the hunt, so the strip does too.
  const fromHuntPage = fromHunt && !(inv.promotedFinding && inv.huntObjective != null);
  const again = fromHuntPage ? 'Open an investigation' : INVESTIGATE_AGAIN;
  let verdict: FlowStep;
  if (running) {
    verdict = { key: 'verdict', label: 'Verdict', state: 'next', title: 'soc-ai reaches the verdict.' };
  } else if (noVerdict) {
    verdict = inv.supersededBy
      ? { key: 'verdict', label: 'Verdict', state: 'next', title: 'A newer investigation replaced this one.' }
      : permanent
        ? // The failure panel says no new investigation can help, so the
          // strip names none either (R2-D4).
          {
            key: 'verdict',
            label: 'Verdict',
            state: 'next',
            title: 'A new investigation cannot change the recorded cause.',
          }
        : { key: 'verdict', label: 'Verdict', state: 'next', control: again };
    if (kept) verdict.note = verdictNote(inv.verdict);
  } else if (!SETTLED.has(inv.verdict)) {
    verdict = inv.supersededBy
      ? // A newer run answered or replaced this one, and every action here is
        // off. The strip offered Request more info next to "Its actions are
        // off" (V1-A7).
        // No step waits on this record, so the step is no next step. Its
        // dashed frame read as a wait under "Nothing waits on you" (review
        // 2026-12-06, triage extra to w3).
        {
          key: 'verdict',
          label: 'Verdict',
          state: 'not_yet',
          note: verdictNote(inv.verdict),
          title: 'A newer investigation replaced this one. Its actions are off.',
        }
      : {
          key: 'verdict',
          label: 'Verdict',
          state: 'next',
          note: verdictNote(inv.verdict),
          ...(permanent
            ? { title: 'A new investigation cannot change the recorded cause.' }
            : { control: fromHunt || noQuestion ? again : INVESTIGATE_WITH_QUESTIONS }),
        };
  } else {
    verdict = { key: 'verdict', label: 'Verdict', state: 'done', note: verdictNote(inv.verdict) };
  }
  steps.push(verdict);

  const action: FlowStep = { key: 'action', label: 'Action in Security Onion', state: 'not_yet' };
  if (verdict.state === 'done') {
    const pending = inv.actions.filter((a) => a.applied !== true && a.dismissed !== true);
    // The server states whether each action waits, by the rule of Needs you.
    // An open action that waits on no one is no next step: the strip named
    // "Acknowledge" beside "No action waits on you." (review 2026-12-05,
    // triage-f2). An older server sends no `waits`, and every open action
    // then counts.
    const ruled = inv.actions.some((a) => a.waits !== undefined);
    const waits = pending.filter((a) => !ruled || a.waits === true);
    const applied =
      opts.actedHere || inv.actions.some((a) => a.applied === true) || inv.alertAcked === true;
    // A write other than the ack still waits. An acknowledged alert does not
    // settle an escalate: after an override to true positive the strip read
    // the old auto-ack as the action (R2-D22).
    const waiting = waits.filter((a) => a.tag !== 'ack');
    const onCase = (inv.alertCases?.length ?? 0) > 0;
    if (opts.campaignDecided && !applied) {
      // The analyst decided on the campaign that holds the run. No action
      // waits, and the strip asked for an escalate (dogfood 2026-11-17, N12).
      action.state = 'done';
      action.note = 'none waits';
      action.title = opts.campaignDecided;
    } else if (opts.authorized && !applied) {
      // The run matches an authorized activity. No action waits, and the
      // strip names no write as the next step.
      action.state = 'done';
      action.note = 'none requested';
      action.title = 'This investigation matches an authorized activity. It requests no case.';
    } else if (opts.handled && !opts.actedHere) {
      // The analyst did the work by hand and marked the investigation.
      // Nothing went to Security Onion. The caller passes the line only while
      // the mark stands and no write waits. An alert that Security Onion
      // holds as acknowledged does not change the step: the strip named "Add
      // comment" after such a mark (review of 2026-11-23).
      // The step is the work by hand, by the card of the same name. The label
      // "Action in Security Onion" claimed a write beside a receipt that says
      // soc-ai wrote nothing to Security Onion (review 2026-12-06, decide-w7).
      action.label = WORK_BY_HAND_STEP;
      action.state = 'done';
      action.note = 'handled';
      action.title = opts.handled;
    } else if (opts.markHandled && !opts.actedHere && !inv.supersededBy) {
      // No step of the strip can write: the text action read "Add comment",
      // a control that the page does not offer for it.
      action.state = 'next';
      action.control = MARK_HANDLED_CONTROL;
      action.title = MARK_HANDLED_STEP;
    } else if (
      opts.waitsStep &&
      !opts.actedHere &&
      !inv.supersededBy &&
      pending.some((a) => !!a.blockedReason)
    ) {
      // Needs you holds the investigation, and its step is the Dismiss of
      // each write that a rule blocks. The strip read "none waits" beside
      // the row of Needs you (R2C-02).
      action.state = 'next';
      action.control = opts.waitsStep;
      action.title = WAITS_DECISION_STEP;
    } else if (!opts.actedHere && !inv.supersededBy && waiting.length > 0) {
      action.state = 'next';
      action.control = controlWords(waiting.map((a) => a.tag), onCase);
    } else if (opts.ruleDecision && opts.ruleDecision.count > 0 && !applied && !inv.supersededBy) {
      // The acknowledge waits on one decision for the rule, and no queue
      // holds it alone. The strip read "Acknowledge, next" beside "0 actions
      // wait on you" (dogfood 2026-11-19, D8).
      action.state = 'next';
      action.control = DECIDE_ON_RULE;
      action.to = opts.ruleDecision.href;
      action.title = `${ruleDecisionHeadWords(opts.ruleDecision.count)} ${DECIDE_ON_RULE}.`;
    } else if (applied) {
      action.state = 'done';
    } else if (inv.supersededBy) {
      action.title = 'A newer investigation replaced this one. Its actions are off.';
    } else if (waits.length > 0) {
      action.state = 'next';
      action.control = controlWords(waits.map((a) => a.tag), onCase);
    } else if (pending.length > 0) {
      action.note = 'none waits';
      action.title = 'No action waits on you. The open actions stay on the page.';
    } else if (inv.actions.length > 0) {
      // Every recommendation was dismissed. The decision is made, and
      // nothing went to Security Onion.
      action.state = 'done';
      action.note = 'none taken';
    } else if (!fromHunt && !opts.noWrites && opts.barControls?.length !== 0) {
      action.state = 'next';
      action.control = opts.barControls?.join(' or ') ?? SETTLED_BAR_CONTROL;
    } else {
      action.note = 'none recommended';
    }
  }
  steps.push(action);
  return settle(steps);
}

// ── The hunt tail: Investigations, Verdicts, Actions ───────────────────────

/** The subject findings of a hunt: the threat findings. A run failure and a
 *  visibility gap name no evidence to investigate. */
function subjectFindings(findings: readonly FlowFinding[]): FlowFinding[] {
  return findings.filter((f) => (f.category ?? 'threat') === 'threat');
}

/** True when the investigation phase of the server planned the hunt: the
 *  server then counts the verdicts. A plan count of 0 beside threat findings
 *  is a hunt the server did not plan, and the analyst opened each
 *  investigation by hand. */
function phasePlanned(hunt: Pick<FlowHunt, 'findingsTotal'>, subject: readonly FlowFinding[]): boolean {
  return typeof hunt.findingsTotal === 'number' && (hunt.findingsTotal > 0 || subject.length === 0);
}

/** The count of threat findings that the strip and the verdict line divide
 *  by. The plan count of the server can hold observation findings that the
 *  investigation phase planned too. A hunt that the server counts with no
 *  threat finding, and whose cards hold none, has no threat verdict to wait
 *  on. Lead 19 read "Investigations 0 of 2 findings with a verdict" in amber
 *  on a closed lead whose two findings were observations (review
 *  2026-12-06, hunt-w1). */
function threatTotal(
  hunt: Pick<FlowHunt, 'findingsTotal' | 'threatFindingCount'>,
  subject: readonly FlowFinding[],
  planned: boolean,
): number {
  if (!planned) return subject.length;
  const plan = hunt.findingsTotal as number;
  if (typeof hunt.threatFindingCount !== 'number') return plan;
  return Math.min(plan, Math.max(hunt.threatFindingCount, subject.length));
}

/** The verdict counts of the threat findings of a hunt. A planned hunt reads
 *  the counts of the server. A hunt the server did not plan has no server
 *  count, and the finding cards answer: each threat finding whose
 *  investigation ended with a true positive or a false positive verdict.
 *  The brief read "0 confirmed" beside a card that read "True positive 0.75"
 *  (review 2026-12-05, hunt-f1). */
export function huntVerdictCounts(
  hunt: Pick<
    FlowHunt,
    'findings' | 'findingsTotal' | 'findingsConfirmed' | 'findingsFalsePositive' | 'threatFindingCount'
  >,
): ThreatCounts {
  const subject = subjectFindings(hunt.findings ?? []);
  const planned = phasePlanned(hunt, subject);
  const done = subject
    .map(findingInvestigation)
    .filter((i): i is FindingInvestigation => i?.status === 'complete');
  const cards = (verdict: string) => done.filter((i) => i.verdict === verdict).length;
  const total = threatTotal(hunt, subject, planned);
  // The threat findings whose card shows no verdict: no investigation, or
  // one that has not ended with a verdict (round 3, H1).
  const noVerdict = subject.filter((f) => {
    const inv = findingInvestigation(f);
    return !(inv?.status === 'complete' && inv.verdict);
  }).length;
  return {
    noVerdict,
    confirmed: planned ? (hunt.findingsConfirmed ?? cards('true_positive')) : cards('true_positive'),
    falsePositives: planned
      ? (hunt.findingsFalsePositive ?? cards('false_positive'))
      : cards('false_positive'),
    threatFindings: Math.max(hunt.threatFindingCount ?? subject.length, total),
  };
}

const HUNT_STOPPED = new Set(['error', 'cancelled', 'interrupted']);

/** The finding the catalog composer writes for a query that failed. */
function isRunFailureFinding(f: FlowFinding): boolean {
  return f.category === 'visibility_gap' && (f.title ?? '').endsWith(': could not run');
}

/** A hunt that ended with no result: the server says could_not_run, or every
 *  finding records a failed query. Its stepper must not read as a clean hunt. */
function couldNotRun(hunt: FlowHunt): boolean {
  if (hunt.outcome === 'could_not_run') return true;
  const findings = hunt.findings ?? [];
  return findings.length > 0 && findings.every(isRunFailureFinding);
}

/** "1 of 2 findings": the subject findings whose investigation ended. The
 *  step counts findings, the way the hunt label does. Two findings can share
 *  one investigation, so the count of runs can be lower (R3-D4). */
function findingsNote(investigated: number, total: number): string {
  return `${investigated} of ${total === 1 ? '1 finding' : `${total} findings`}`;
}

/** The hover sentence when findings share an investigation, or undefined.
 *  "2 findings share 1 investigation." */
function sharedRunsTitle(findings: number, runs: number): string | undefined {
  if (runs <= 0 || runs >= findings) return undefined;
  return `${findings} findings share ${runs === 1 ? '1 investigation' : `${runs} investigations`}.`;
}

/** The step sentence when no open threat finding can start an investigation:
 *  each one cites no event. The card turns its control off for that reason,
 *  and the step offered the control the card refused (V1-H1). */
const NO_EVENT_TO_INVESTIGATE =
  'No threat finding without an investigation cites an event. An investigation needs at least one event.';

/** The investigations of a list of findings, once each. Two findings can
 *  share one investigation, and its actions wait once. */
function distinctRuns(invs: FindingInvestigation[]): FindingInvestigation[] {
  const seen = new Set<string>();
  return invs.filter((i) => {
    if (seen.has(i.id)) return false;
    seen.add(i.id);
    return true;
  });
}

/** The three steps after a finished hunt, from its findings. */
function huntTail(hunt: FlowHunt | null, retry: string): FlowStep[] {
  const investigations: FlowStep = { key: 'investigations', label: 'Investigations', state: 'not_yet' };
  const verdicts: FlowStep = { key: 'verdicts', label: 'Verdicts', state: 'not_yet' };
  const actions: FlowStep = { key: 'actions', label: 'Actions', state: 'not_yet' };
  if (!hunt) return [investigations, verdicts, actions];
  if (HUNT_STOPPED.has(hunt.status) || (hunt.status === 'complete' && couldNotRun(hunt))) {
    // A hunt that stopped or could not run has no investigation to come.
    // Hunt again belongs to the Hunt step, and the brief holds the button.
    // The trail named "Investigations · Hunt again" (review 2026-12-06,
    // hunt-x11).
    void retry;
    return [investigations, verdicts, actions];
  }
  if (hunt.status === 'running') {
    // The server sends a plan count of 0 on a hunt that has not ended. The
    // findings arrive with the report.
    investigations.state = 'next';
    investigations.title = 'soc-ai investigates the findings when the hunt ends.';
    return [investigations, verdicts, actions];
  }
  const subject = subjectFindings(hunt.findings);
  const invs = subject.map(findingInvestigation);
  // A plan count of 0 beside threat findings is a hunt the server did not
  // plan: a hunt from before the phase, or one with the switch off. The
  // analyst opens each investigation by hand.
  const phase = phasePlanned(hunt, subject);
  const total = threatTotal(hunt, subject, phase);
  // The server count of investigated findings holds the observations too.
  // When the plan holds observations, the cards count the ended threat
  // investigations. An observation that ended first read "1 of 1" while the
  // threat investigation still ran, and the strip turned amber with "Open an
  // investigation" (skeptic round 4, hunt-w1).
  const withObservations = phase && total < (hunt.findingsTotal as number);
  const investigated =
    phase && typeof hunt.findingsInvestigated === 'number' && !withObservations
      ? hunt.findingsInvestigated
      : withObservations
        ? invs.filter((i) => !!i && i.status !== 'running').length
        : invs.filter((i) => i?.status === 'complete').length;
  if (total === 0) {
    // A finding that names no threat, an observation or a visibility gap,
    // gives the hunt nothing to investigate. The note says which case it is.
    const any = (hunt.findings ?? []).length > 0;
    investigations.note = any ? 'no threat finding' : 'no findings';
    investigations.title = any
      ? 'The hunt reported findings, and none names a threat to investigate.'
      : 'The hunt reported no findings.';
    return [investigations, verdicts, actions];
  }
  const done = invs.filter((i): i is FindingInvestigation => i?.status === 'complete');
  investigations.note = findingsNote(Math.min(investigated, total), total);
  if (investigated < total) {
    // The hunt investigates its findings. An older server does not, and the
    // analyst opens each investigation by hand.
    if (phase) {
      investigations.state = 'next';
      investigations.title = 'soc-ai investigates each threat finding.';
    } else if (subject.some((f) => !findingInvestigation(f) && (f.citations ?? []).length > 0)) {
      investigations.state = 'next';
      investigations.control = OPEN_AN_INVESTIGATION;
    } else {
      // Every open threat finding cites no event, and its card turns the
      // control off. The step names the reason and offers no control.
      investigations.title = NO_EVENT_TO_INVESTIGATE;
    }
    return [investigations, verdicts, actions];
  }
  // The one threat count sentence. The server counts the verdicts the
  // outcome label reads. An older server sends no count, and the cards answer.
  const sentence: ThreatCounts = huntVerdictCounts(hunt);
  verdicts.note = threatCountSentence(sentence);
  // Every investigation ended, and the step is done only when each ended
  // with a verdict. The strip read "Investigations 4 of 4" with a check
  // beside a card that read "Investigation failed, re-run." (review
  // 2026-11-12).
  const withVerdict = Math.min(total, done.filter((i) => !!i.verdict).length);
  if (withVerdict < total) {
    const missing = total - withVerdict;
    investigations.state = 'next';
    investigations.tone = 'warn';
    investigations.note = `${findingsNote(withVerdict, total)} with a verdict`;
    const open = subject.filter((f) => {
      const inv = findingInvestigation(f);
      return !(inv?.status === 'complete' && inv.verdict);
    });
    if (open.some((f) => (f.citations ?? []).length > 0)) {
      investigations.control = 'Open an investigation';
      investigations.title =
        missing === 1
          ? '1 investigation ended with no verdict. Open an investigation on its finding.'
          : `${missing} investigations ended with no verdict. Open an investigation on each finding.`;
    } else {
      investigations.title = NO_EVENT_TO_INVESTIGATE;
    }
    verdicts.tone = 'warn';
    return [investigations, verdicts, actions];
  }
  investigations.state = 'done';
  const runs = distinctRuns(done);
  investigations.title = sharedRunsTitle(done.length, runs.length);
  if (runs.length === 1) investigations.to = `/investigation/${encodeURIComponent(runs[0].id)}`;
  if (notJudgedCount(sentence) > 0) {
    // A run reached needs more info or inconclusive, or a threat finding has
    // no run. The analyst judges it on its investigation page.
    verdicts.state = 'next';
    verdicts.tone = 'warn';
    verdicts.control = 'View investigation';
    verdicts.title = 'A threat finding needs more info. Open its investigation and set the verdict.';
    return [investigations, verdicts, actions];
  }
  verdicts.state = 'done';
  const known = runs.filter((i) => i.pendingActions !== null);
  const waiting = known.reduce((n, i) => n + (i.pendingActions ?? 0), 0);
  if (waiting > 0) {
    actions.state = 'next';
    actions.note = waiting === 1 ? '1 action waits on you' : `${waiting} actions wait on you`;
    // An investigation of a hunt finding has no alert to acknowledge, so the
    // step names the page that holds the action (HHC-08).
    actions.control = 'View investigation';
  } else if (known.length > 0 && known.length === runs.length) {
    actions.state = 'done';
    actions.note = 'none waiting';
  } else {
    actions.state = 'next';
    actions.control = 'View investigation';
    actions.title = 'Open each investigation to act on its verdict.';
  }
  return [investigations, verdicts, actions];
}

// ── The lead ────────────────────────────────────────────────────────────────

/** The flow of one lead, for the lead page. `hunt` is the newest hunt on the
 *  lead when the page could read it. */
export function leadFlow(
  lead: Pick<
    LeadDetail,
    'status' | 'hunt_id' | 'hunt_status' | 'hunt_queued' | 'investigation_id' | 'dismissed_reason' | 'campaign'
  > &
    Partial<Pick<LeadDetail, 'closed_by_hunt_verdicts' | 'investigation_exists'>> & {
      decisions?: readonly { action: string; by?: string | null; reason?: string | null }[];
    },
  hunt: FlowHunt | null,
  /** The public demo starts no hunt. */
  demo = false,
): FlowStep[] {
  const closedByHunt = lead.status === 'dismissed' && lead.dismissed_reason === 'hunt_clean';
  const dismissed = lead.status === 'dismissed' && !closedByHunt;
  const promoted = lead.status === 'promoted';
  // The Lead step states the word of the pill. A lead that soc-ai closed on
  // the verdicts of its hunt reads "closed". A lead that an analyst promoted
  // reads "promoted", as its pill does: the pill read "Promoted" and the step
  // read "closed" for one lead (review 2026-12-06, hunt-w2). The rule is
  // closedOnVerdicts of components/LeadsStrip.tsx.
  const lastPromote = [...(lead.decisions ?? [])].reverse().find((d) => d.action === 'promoted');
  const promotedBySocAi =
    typeof lead.closed_by_hunt_verdicts === 'boolean'
      ? lead.closed_by_hunt_verdicts
      : lastPromote?.by === 'system:hunt' && lastPromote?.reason === 'finding_verdict';
  const steps: FlowStep[] = [
    { key: 'hit', label: 'Hit', state: 'done', title: 'The hits and observations that formed this lead.' },
    {
      key: 'lead',
      label: 'Lead',
      state: 'current',
      note: dismissed
        ? 'dismissed'
        : closedByHunt || (promoted && promotedBySocAi)
          ? 'closed'
          : promoted
            ? 'promoted'
            : undefined,
    },
  ];
  const huntTo = lead.hunt_id ? `/hunts/${encodeURIComponent(lead.hunt_id)}` : undefined;
  // An older server names the hunt and not its status. The lead status then
  // says whether it still runs.
  const status =
    lead.hunt_status ??
    (lead.status === 'hunting' ? 'running' : lead.hunt_id ? 'complete' : null);
  const huntStep: FlowStep = { key: 'hunt', label: 'Hunt', state: 'not_yet', to: huntTo };
  if (!lead.hunt_id) {
    huntStep.to = undefined;
    if (lead.campaign && !dismissed && !closedByHunt && !promoted) {
      // A lead of a campaign has no hunt of its own as its next step. The
      // hunts of the campaign cover it, and the analyst decides on the campaign.
      huntStep.note = 'by the campaign';
      huntStep.title = LEAD_COVERED;
    } else if (lead.hunt_queued) {
      huntStep.state = 'next';
      huntStep.note = 'queued';
      huntStep.title = demo ? 'The demo starts no hunt.' : "The lead's hunt starts within a minute.";
    } else if (!dismissed && !closedByHunt && !promoted) {
      huntStep.state = 'next';
      huntStep.control = 'Hunt this lead';
    }
  } else if (status === 'running') {
    huntStep.state = 'next';
    huntStep.note = 'running';
  } else if (status && HUNT_STOPPED.has(status)) {
    huntStep.state = 'next';
    huntStep.note = 'stopped';
    huntStep.control = 'Hunt again';
  } else {
    huntStep.state = 'done';
  }
  steps.push(huntStep);

  let tail: FlowStep[];
  const huntInvestigated = !!hunt && typeof hunt.findingsTotal === 'number' && hunt.findingsTotal > 0;
  if (promoted && huntInvestigated) {
    // The hunt investigated its findings and their verdicts closed the lead.
    // The hunt states each verdict and the actions that wait.
    tail = huntTail(hunt, 'Hunt again');
  } else if (promoted && lead.investigation_id && lead.investigation_exists === false) {
    // The lead names an investigation that no longer exists: a retention
    // purge or a delete removed it. The step states that and links nowhere.
    // The trail offered "Verdicts · View investigation" beside the aside
    // that read "The investigation no longer exists" (review 2026-12-06,
    // hunt-w10). An older server sends no flag, and the link stays.
    tail = [
      {
        key: 'investigations',
        label: 'Investigations',
        state: 'not_yet',
        note: 'deleted',
        title: 'The investigation of this lead no longer exists.',
      },
      { key: 'verdicts', label: 'Verdicts', state: 'not_yet' },
      { key: 'actions', label: 'Actions', state: 'not_yet' },
    ];
  } else if (promoted && lead.investigation_id) {
    // An analyst opened one investigation on the lead's hunt. The lead record
    // names it and not its verdict. The lead is closed and waits on nothing,
    // so the trail names no next step, as for a dismissed lead. The
    // Investigations step keeps its link (review 2026-12-06, hunt-x3).
    tail = [
      {
        key: 'investigations',
        label: 'Investigations',
        state: 'done',
        to: `/investigation/${encodeURIComponent(lead.investigation_id)}`,
        title: 'Open the investigation to read its verdict.',
      },
      { key: 'verdicts', label: 'Verdicts', state: 'not_yet' },
      { key: 'actions', label: 'Actions', state: 'not_yet' },
    ];
  } else if (huntStep.state === 'done') {
    tail = hunt
      ? huntTail(hunt, 'Hunt again')
      : [
          {
            key: 'investigations',
            label: 'Investigations',
            state: 'next',
            control: 'Read hunt',
            title: 'Read the hunt to see the investigations of its findings.',
          },
          { key: 'verdicts', label: 'Verdicts', state: 'not_yet' },
          { key: 'actions', label: 'Actions', state: 'not_yet' },
        ];
  } else {
    tail = huntTail(null, 'Hunt again');
  }
  const chain = [...steps, ...tail];
  if (!dismissed) return settle(chain);
  // A dismissed lead names no next step. The steps after the lead that are
  // not done wait. The receipt of the page holds Reopen the lead: the strip
  // named "Investigations · Reopen" as a next step, and a dismissed lead
  // waits on nothing (round 3, H9).
  const at = chain.findIndex((s, i) => i > 1 && s.state !== 'done');
  return chain.map((s, i) => {
    if (at < 0 || i < at) return s;
    return { key: s.key, label: s.label, state: 'not_yet' };
  });
}

// ── The hunt ────────────────────────────────────────────────────────────────

/** The first step of a hunt: what started it. */
function huntOrigin(hunt: Pick<FlowHunt, 'kind' | 'starter' | 'campaign'>, leadId: number | null): FlowStep[] {
  // A change of a campaign started the hunt. The starter names it, whatever
  // kind the store gives the hunt. An older server sends no starter, and the
  // stored kind `campaign` answers.
  if (hunt.starter === 'campaign' || hunt.kind === 'campaign') {
    return [
      {
        key: 'campaign',
        label: 'Campaign',
        state: 'done',
        to: hunt.campaign ? `/campaigns/${hunt.campaign.id}` : undefined,
        title: 'A change of the campaign started this hunt.',
      },
    ];
  }
  if (leadId != null || hunt.kind === 'lead' || hunt.starter === 'lead') {
    return [
      { key: 'hit', label: 'Hit', state: 'done', title: 'The hits and observations that formed the lead.' },
      { key: 'lead', label: 'Lead', state: 'done', to: leadId != null ? `/leads/${leadId}` : undefined },
    ];
  }
  if (hunt.kind === 'scheduled' || hunt.starter === 'schedule') {
    return [{ key: 'schedule', label: 'Schedule', state: 'done' }];
  }
  if (hunt.kind === 'triggered' || hunt.starter === 'catalog') {
    return [{ key: 'analytic', label: 'Analytic', state: 'done' }];
  }
  return [{ key: 'objective', label: 'Objective', state: 'done', title: 'The objective an analyst typed.' }];
}

/** The flow of one hunt, for the hunt page. `leadClosed` is true when the
 *  lead of the hunt is closed or dismissed: the step "Open an investigation"
 *  is then no next step, because nothing waits on the analyst (review
 *  2026-12-07, hunt-y3). The step keeps its control, so the brief can name
 *  the findings with no verdict in one dim line. */
export function huntFlow(hunt: FlowHunt, leadId: number | null = null, opts: { leadClosed?: boolean } = {}): FlowStep[] {
  const stopped = HUNT_STOPPED.has(hunt.status);
  const noRun = !stopped && hunt.status === 'complete' && couldNotRun(hunt);
  const phase = typeof hunt.findingsTotal === 'number';
  const investigating =
    hunt.status === 'investigating' ||
    (phase && hunt.status !== 'running' && !stopped &&
      (hunt.findingsInvestigated ?? 0) < (hunt.findingsTotal as number));
  const huntStep: FlowStep = {
    key: 'hunt',
    label: 'Hunt',
    state: 'current',
    note:
      hunt.status === 'running'
        ? 'running'
        : stopped
          ? 'stopped'
          : noRun
            ? 'could not run'
            : investigating
              ? 'investigating'
              : undefined,
    title: 'This hunt. It returns findings. soc-ai investigates each threat finding when the hunt ends.',
  };
  const steps = settle([...huntOrigin(hunt, leadId), huntStep, ...huntTail(hunt, 'Hunt again')]);
  if (!opts.leadClosed) return steps;
  return steps.map((s) =>
    s.state === 'next' && s.control === OPEN_AN_INVESTIGATION ? { ...s, state: 'not_yet' as const } : s,
  );
}

/** The control of the Investigations step of a hunt whose threat findings
 *  wait on an investigation that the analyst opens. */
export const OPEN_AN_INVESTIGATION = 'Open an investigation';
