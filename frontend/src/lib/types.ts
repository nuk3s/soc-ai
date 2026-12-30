// ---------------------------------------------------------------------------
// Domain types — the shape of the FastAPI JSON API the next increment will wire.
// Screens consume these via src/lib/api.ts; never import mock data directly.
// ---------------------------------------------------------------------------

import type { CampaignStage, HostCampaign, HostName, InvestigationCampaign } from './api';
import type { InvestigationRuleDecision, RuleDecisionReceipt } from './api';
import type { RelatedActivity } from './api';

export type Verdict =
  | 'true_positive'
  | 'false_positive'
  | 'needs_more_info'
  | 'inconclusive'
  | 'untriaged';

/** 'unknown' is what the backend reports for an alert whose document carries no
 *  `event.severity_label`. It is not a rung on the ladder and must not be
 *  rendered as one: on the measured grid every alert in the 24 hour queue was
 *  unlabelled, and folding them into 'low' put the highest-signal detections on
 *  the range at the bottom of the screen. */
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown';

/** How a detection group is scoped. The first four name a detector; 'unnamed'
 * is the group of alerts that carry no `rule.name` at all (OpenCanary honeypot
 * events, on the range this was measured on), named by their `event.dataset`
 * instead. It travels with the group because expanding or acknowledging one
 * posts the kind back, and only 'unnamed' resolves the group's name against
 * the dataset rather than a rule name.
 *
 * 'alert' names no detector on purpose: it is an alert-labelled document from a
 * dataset the feed does not map, which on the measured grid was every Elastic
 * Defend endpoint alert. Rendering those as 'suricata' claimed a sensor that
 * produced none of them. */
export type DetectionKind = 'suricata' | 'sigma' | 'notice' | 'hunt' | 'unnamed' | 'alert';

/** The newest action that a person applied to an investigation. */
export interface RowHandled {
  action: 'escalated' | 'acknowledged' | 'commented' | 'dismissed' | string;
  at?: string | null;
  caseId?: string | null;
  /** The user name of the person who pressed. Absent on an older server. */
  by?: string | null;
}

/** Human triage state on an alert assignment (E2.3). "unassigned" (no owner) is
 * modelled as the ABSENCE of state (null), so a set state is always one of these. */
export type TriageState = 'owned' | 'in_review' | 'done';

/** A FAILED retry stacked on top of a rule's STANDING verdict (E2.1): the newest
 * run crashed (error/cancelled/interrupted) or fell back, while an older genuine
 * verdict still stands. Surfaces the "stayed at Needs Info" mystery — the row
 * keeps its real verdict, and this note flags that the last re-run died. */
export interface LastAttempt {
  /** error | cancelled | interrupted | fallback */
  status: string;
  /** short relative time the failed retry ran ("5m"). */
  ago: string;
  /** The failed investigation. An older server sends none. */
  id?: string;
}

export interface AlertEvent {
  id?: string;
  /** Flow endpoints. NOT nullable on the wire: the backend substitutes the
   * literal "—" when the event has none, so emptiness has to be tested for by
   * value (see `pivotTarget` in Alerts.tsx) — a truthiness check passes it. */
  src: string;
  dst: string;
  host: string;
  /** Address of the machine the detection fired ON (its endpoint agent), for
   * host-shaped detections — Sigma process/file rules carry no source.ip or
   * destination.ip at all, so this is the analyst's only pivotable address.
   * Deliberately NOT a flow endpoint: the backend keeps it out of src/dst
   * because those are the sweep's cluster key and would assert a connection
   * nobody observed. Absent (undefined/null) on ordinary flow alerts. */
  hostIp?: string | null;
  proto?: string;
  sev?: string;
  port?: number | null;
  ts?: string;
  ago?: string;
  /** True when this exact event's es_id was directly investigated. */
  investigated?: boolean;
  /** Investigation id whose verdict applies to this event (direct or inherited). */
  invId?: string | null;
  /** Human-readable reason when the verdict is inherited rather than direct. */
  inheritedReason?: string | null;
  /** Relative time of the investigation that gave this event its verdict
   * ("8m" → "investigated 8m ago"), for both direct and inherited cases. */
  investigatedAt?: string | null;
  /** true when the verdict this event carries came from a pipeline-failure
   * fallback run (E1.2). Optional — the backend only stamps it on the group badge
   * today; kept here so a future per-event marker degrades cleanly. */
  fallback?: boolean;
  /** A failed retry stacked on this event's standing verdict (E2.1). Optional —
   * the backend stamps it on the group badge today; kept here for parity so a
   * future per-event marker degrades cleanly. */
  lastAttempt?: LastAttempt | null;
  /** The verdict and the confidence that apply to this event. Absent while
   *  the run is in flight, and on an event no investigation covers. */
  verdict?: string | null;
  conf?: number | null;
  /** The person who set the verdict of the run behind `invId`. null when soc-ai
   *  reached the verdict. Absent on an older server. */
  verdictBy?: string | null;
  /** The ISO time when that person set it. Absent on an older server. */
  verdictSetAt?: string | null;
  /** Security Onion stored the flag on this alert (read from `_source`).
   *  False or absent means the grid states nothing: an index mapped without
   *  the field reads false (review 2026-12-06, triage-w11). */
  acknowledged?: boolean;
  escalated?: boolean;
  /** What an earlier escalate of this alert left open: Security Onion did not
   *  answer it, and a case can exist. Null on every other event. */
  escalationNote?: string | null;
  /** Why soc-ai leaves this alert open under the false positive that it
   *  inherits: `ioc_hit` or `ioc_unread`, and the sentence with the step of
   *  the analyst. Null on every other event. */
  holdReason?: string | null;
  holdNote?: string | null;
  /** The machine of each end of the flow. Null when no machine with a name or
   *  a role holds the address. Absent on an older server. */
  srcMachine?: HostName | null;
  dstMachine?: HostName | null;
}

/** Another group of the window that shares a flow with a row (R2-I9).
 *
 * `flow`: an alert of each group carries the same network.community_id, within
 * 1 hour of the other.
 * `hosts`: an alert of each group runs between the same two hosts within 5
 * minutes of the other. */
export interface AlertSibling {
  name: string;
  kind: DetectionKind;
  /** The verdict the row of the sibling shows. null for a pipeline error. */
  verdict: string | null;
  conf: number | null;
  /** The run behind that verdict. null for an untriaged sibling. */
  invId: string | null;
  signals: Array<'flow' | 'hosts'>;
}

/** One Security Onion case, and its page in the Security Onion console. */
export interface CaseLink {
  id: string;
  /** null when the server names no Security Onion host. */
  url: string | null;
  /** The person who opened the case through soc-ai: a user name or
   *  "token:<name>". Absent when soc-ai has no record of it. */
  escalatedBy?: string | null;
  /** The ISO time of that escalate. Absent from an older server. */
  escalatedAt?: string | null;
}

/** How many of the checked citations of a report are in its evidence. */
export interface CitationCount {
  resolved: number;
  total: number;
}

/** The lead that a list row names, and how many more leads hold it. */
export interface RowLead {
  id: number;
  more: number;
}

/** A grouped-by-detection row in the Alerts console. */
export interface AlertGroup {
  id: string;
  /** The alerts of the group that inherit a false positive and that soc-ai
   *  leaves open, whether a blocklist lists an indicator of one, and the
   *  sentence that names the indicators. */
  heldAlerts?: number;
  heldHit?: boolean;
  heldNote?: string | null;
  name: string;
  kind: DetectionKind;
  sev: Severity;
  count: number;
  verdict: Verdict;
  conf: number | null;
  latest: string;
  /** raw ISO timestamp for latest event — used for chronological sorting. */
  latestTs?: string;
  /** verdict inherited from a sibling/parent group (dashed pill, "· inherited"). */
  inherited: boolean;
  /** The user name of the owner, if any. */
  owner?: string;
  /** The ISO time when the owner took the group. Absent on an older server. */
  ownedAt?: string | null;
  /** human triage state on the assignment (E2.3): "owned" | "in_review" | "done".
   * null/undefined when the rule is unassigned (no owner) — "unassigned" is the
   * absence of an owner, so state is only meaningful alongside an owner. */
  state?: TriageState | null;
  /** The person who set the state. Null or absent when the store holds no name,
   *  such as a state from before the server kept it. */
  stateBy?: string | null;
  events: AlertEvent[];
  /** the investigation behind the verdict badge — the drawer opens it directly. */
  invId?: string;
  /** when the verdict is inherited, a short reason (same detection, other alert). */
  inheritedReason?: string;
  /** representative flow from the group's latest event — both hosts (src → dst). */
  src?: string | null;
  dst?: string | null;
  /** true while the rule's latest investigation is still running — show "Triaging…" pill. */
  triaging?: boolean;
  /** number of acknowledged events in this group (from ES aggs), or null when the
   * grid cannot answer — Elastic Defend's endpoint alert index does not map the
   * flag, so its aggregation reads 0 for a cleared group and an untouched one
   * alike. null renders an "unknown" chip; 0 renders nothing. */
  ackedCount?: number | null;
  /** number of escalated events in this group (from ES aggs), or null on the same
   * indices and for the same reason as {@link ackedCount}. */
  escalatedCount?: number | null;
  /** The person of the newest acknowledge that soc-ai has on record for the
   *  alerts of the group in the window. It does not say who acknowledged the
   *  others. Absent when soc-ai has no record. */
  ackedBy?: string | null;
  /** The ISO time of that press. Absent on an older server. */
  ackedAt?: string | null;
  /** The person who deleted the investigation of an alert of the group. Null
   *  once a new investigation of that alert exists. */
  deletedBy?: string | null;
  /** The ISO time of that delete. Null with no delete. Absent on an older
   *  server. */
  deletedAt?: string | null;
  /** How many alerts of the group hold an escalate that Security Onion did
   *  not answer. Absent from an older server. */
  unconfirmedEscalations?: number;
  /** true when the rule's standing verdict is a pipeline-failure fallback (E1.2) —
   * the badge renders a "pipeline error — retry" chip and the Dashboard excludes it
   * from the Needs-info KPI. */
  fallback?: boolean;
  /** true for a group of a muted rule. Only a feed that includes the muted
   *  rules sends one. */
  muted?: boolean;
  /** a FAILED retry stacked on top of the standing verdict (E2.1): the newest run
   * crashed or fell back while an older genuine verdict still stands. Renders a
   * small red "· last retry failed {ago}" hint next to the verdict chip and a
   * retry affordance on the row. None when the newest run IS the standing verdict. */
  lastAttempt?: LastAttempt | null;
  /** How many alerts of this rule each verdict holds, one count per alert
   *  with its newest verdict. Absent on an older server. */
  verdictCounts?: Record<string, number>;
  /** The machine the latest alert fired on, or the sensor that reported it,
   *  and how many distinct sources the group holds. Absent on an older
   *  server. */
  host?: string | null;
  srcCount?: number | null;
  /** The worst verdict among those alerts, when it is worse than `verdict`,
   *  and the run that holds it. Since 2026-10-14 the server reads the runs of
   *  the page window only. */
  worstVerdict?: string | null;
  worstConf?: number | null;
  worstInvId?: string | null;
  /** The verdict an analyst set on the alert behind the badge, on any run of
   *  it, the analyst, and that run. Absent from an older server. */
  analystVerdict?: string | null;
  analystBy?: string | null;
  /** The ISO time when that analyst set it. Absent from an older server. */
  analystSetAt?: string | null;
  analystInvId?: string | null;
  /** The window verdict: the worst verdict among the runs made inside the
   *  page window, and the run that holds it. null when the group has no run
   *  in the window. Absent on an older server. */
  windowVerdict?: string | null;
  windowConf?: number | null;
  windowInvId?: string | null;
  /** The ISO time of the run behind the standing verdict `verdict`. The row
   *  states the age of an inherited verdict from it. */
  verdictAt?: string | null;
  /** The other groups of the window that share a flow with this one, worst
   *  verdict first, and how many there are. null or absent: no sibling data
   *  (the query asked for no links, or the grid did not answer). */
  siblings?: AlertSibling[] | null;
  siblingCount?: number | null;
  /** True when a size limit of the sibling read cut data that can hold a
   *  sibling of this group, so `siblingCount` is a floor (V3-N1). null or
   *  absent: no sibling data, or an older server. */
  siblingsPartial?: boolean | null;
  /** The Security Onion cases the escalated alerts of the group are on.
   *  Absent unless the query asked for links. */
  cases?: CaseLink[];
  /** True when `cases` covers every escalated alert of the group. The server
   *  reads the newest escalated alerts only, so a long list can be partial. */
  casesComplete?: boolean;
  /** The recommended actions that wait for a person on the true positive
   *  runs of the group, under the needs-you rule. A group with one is in the
   *  "Needs decision" view. Absent on an older server. */
  waitingActions?: number;
  /** The headline of the run behind `invId` and of the run behind
   *  `windowInvId`. The row states the one of the run its verdict shows as
   *  its reason line. Absent on an older server. */
  headline?: string | null;
  windowHeadline?: string | null;
  /** The reason of the row in one whole sentence, and its label: "open" for a
   *  question that waits, else "why" (P-08). A sentence has no length limit. The
   *  server takes a question only when it has 160 characters or less. It is of
   *  the investigation whose verdict the row shows. Null when the group has no
   *  verdict. Absent on an older server. */
  reasonShort?: string | null;
  reasonShortLabel?: 'why' | 'open' | null;
  /** The answer of the citation check on the run behind `invId` and on the
   *  run behind `windowInvId`: how many of its checked citations are in the
   *  evidence. null when the check judged no citation, on a pipeline error
   *  and after an override. Absent on an older server. */
  citations?: CitationCount | null;
  windowCitations?: CitationCount | null;
  /** The newest open lead that holds an observation of the alert of the run
   *  behind `invId` and of the run behind `windowInvId`, and how many more
   *  there are. Absent on an older server. */
  lead?: RowLead | null;
  windowLead?: RowLead | null;
  /** The campaign of the investigation that the group names as its verdict.
   *  Null when it is in no campaign. Absent on an older server. */
  campaign?: InvestigationCampaign | null;
  /** The campaign of the investigation behind `windowInvId`. Null when it is in
   *  no campaign. Absent on an older server. */
  windowCampaign?: InvestigationCampaign | null;
  /** The source and the target of the run behind `invId` and of the run
   *  behind `windowInvId`. The row shows the hosts of the run whose verdict
   *  the pill shows. Absent on an older server. */
  verdictSrc?: string | null;
  verdictDst?: string | null;
  windowSrc?: string | null;
  windowDst?: string | null;
  /** The state of the event of the run behind `invId` and of the run behind
   *  `windowInvId`, when the list hides that event. Absent on an older
   *  server. */
  verdictClosed?: 'escalated' | 'acknowledged' | null;
  windowClosed?: 'escalated' | 'acknowledged' | null;
  /** The person who set the verdict of the run behind `invId` and of the run
   *  behind `windowInvId`. null when soc-ai reached the verdict. Absent on an
   *  older server. */
  verdictBy?: string | null;
  windowBy?: string | null;
  /** The ISO times when these two persons set their verdicts, on the page or in
   *  the chat. Absent on an older server. */
  verdictSetAt?: string | null;
  windowSetAt?: string | null;
}

/** Returned by GET /api/v1/alerts/empty-reason: why the queue is showing nothing.
 *
 * Fetched only when the list came back empty. An empty queue has two causes
 * that look identical on screen: the grid is quiet, or the configured alerts
 * filter does not match how this grid labels an alert. `unknown` is the third
 * answer and it is never folded into `quiet`, because a read that failed is not a
 * calm network. */
export interface AlertsEmptyReason {
  reason: 'not_empty' | 'quiet' | 'filter_mismatch' | 'bad_filter' | 'unknown' | 'gap';
  hint: string;
}

// ---- Grid gaps -------------------------------------------------------------

/** One recorded hole in the grid data, from GET /api/v1/grid/gaps.
 *
 * `probe`: soc-ai saw the grid unreadable. `sweep`: the grid answered, but
 * documents stopped on most hosts of one plane, and `plane` names it.
 * `operator`: an operator recorded a gap that soc-ai did not see. */
export interface GridGap {
  id: number;
  source: 'probe' | 'sweep' | 'operator';
  plane: string | null;
  started_at: string;
  /** null while the gap is open. */
  ended_at: string | null;
  open: boolean;
  /** Whole seconds. For an open gap, the server counts up to now. */
  duration_s: number;
  detail: string;
  /** The hits this gap wrote that nobody marked benign yet. 0 for an open
   *  gap. Absent on an older server. */
  hits_to_review?: number;
}

/** One hit a grid gap wrote, from GET /api/v1/grid/gaps/{id}/hits. The event
 *  window is the one the server rule read. */
export interface GridGapHit {
  id: number;
  analytic_id: string;
  analytic_title: string;
  entity_kind: string;
  entity_key: string;
  kind: string;
  kind_label: string;
  summary: string | null;
  recorded_in_shadow: boolean;
  lead_id: number | null;
  event_start: string;
  event_end: string;
  born_at: string | null;
  /** The event window lies inside the gap plus the settle margin. Absent on
   *  an older server. */
  inside_gap?: boolean;
  /** The review selects the hit for the mark. A spike and a hit that only
   *  overlaps the gap stay unselected. Absent on an older server. */
  selected_by_default?: boolean;
  /** Why the review leaves the hit unselected, one sentence each. */
  reasons?: string[];
}

/** A hold of the daily hit limit, and the hits in its window that a grid gap
 *  wrote. `return_offered`: the other hits stay inside the limit and the hold
 *  names no other breach. */
export interface GridGapHold {
  analytic_id: string;
  title: string;
  hits: number;
  gap_hits: number;
  /** The gap hits that are spikes. A gap does not explain a spike. */
  spike_hits?: number;
  budget: number;
  return_offered: boolean;
  gap_ids: number[];
  held_at: string;
}

/** GET /api/v1/grid/gaps/{id}/hits: the hits one gap wrote, the leads that
 *  hold them, and the holds they caused. `hits` stops at 500 rows; `count`
 *  is exact. */
export interface GridGapHits {
  gap: GridGap;
  review_start: string;
  review_end: string;
  settle_minutes: number;
  /** The note each mark carries: "Grid gap from ... to ...". */
  note: string;
  count: number;
  hits: GridGapHit[];
  /** The hits of `count` that the review selects by default. */
  selected_count?: number;
  leads: number[];
  held: GridGapHold[];
}

/** POST /api/v1/grid/gaps/{id}/hits/benign. */
export interface GridGapBenignResult {
  marked: number;
  ids: number[];
  leads: number[];
  note: string;
  held: GridGapHold[];
}

/** Returned by GET /api/v1/grid/gaps: the gaps that overlap [since, until],
 *  oldest first. */
export interface GridGaps {
  since: string;
  until: string;
  gaps: GridGap[];
}

// ---- Representative-event picker -------------------------------------------

/** Returned by GET /api/v1/alerts/representative — the most-common-flow event. */
export interface RepresentativeOut {
  alert_id: string;
  src_ip: string | null;
  dst_ip: string | null;
  dst_port: number | null;
  matched: number;
  total: number;
  reason: string;
}

// ---- Investigation ---------------------------------------------------------

export type TimelineGroup =
  | 'Prefetch & pivots'
  | 'Indicator enrichment'
  | 'Tool calls'
  | 'Decision'
  | 'Routing'
  | 'Validators'
  | 'Oracle'
  | 'Error';

/** One act of a person that no action of the page states any more. */
export interface EarlierReceipt {
  action: 'acknowledged' | 'escalated' | 'commented';
  by?: string | null;
  at: string;
  /** The case of an escalate or a comment, when soc-ai has it on record. */
  caseId?: string | null;
  /** True when the press found the alert acknowledged or on a case. Null when
   *  the record cannot tell. */
  already?: boolean | null;
  /** The person opened `caseId` for this campaign, and the case holds the
   *  alert. Absent on each other act and on an older server. */
  campaignTitle?: string | null;
}

export interface TimelineStep {
  id: string;
  group: TimelineGroup;
  title: string;
  time: string;
  detail: string;
  /** The tool of a tool call step, such as `t_prevalence`. Absent on other
   *  steps and from an older server. */
  tool?: string | null;
  /** True when the tool call or the follow-up check of the step failed. The
   *  title of a follow-up check never says so. Absent on other steps. */
  failed?: boolean | null;
  /** True when soc-ai refused the call, so no tool ran. Absent on other
   *  steps and from an older server. */
  refused?: boolean | null;
  /** The rows that the tool returned to the model, at most the bound of the
   *  server (review 1, F1). Absent when the result holds no rows. */
  rows?: { id?: string | null; fields: Record<string, string> }[] | null;
  /** The count of rows that the model saw. */
  rowsSeen?: number | null;
  /** The count of records that the tool found, when the tool states it. */
  rowsFound?: number | null;
  /** True when the grid stopped its count at `rowsFound`. The tool then found
   *  at least that many records. */
  rowsFoundAtLeast?: boolean | null;
  /** The bound of the server when it cut the rows. */
  rowsBound?: number | null;
  /** The same query on the Hunt page of Security Onion. */
  huntUrl?: string | null;
}

export type ActionTag = 'ack' | 'escalate' | 'comment';

export interface RecommendedAction {
  id: string;
  title: string;
  tag: ActionTag;
  rationale: string;
  /** LEGACY (removed approval gate): always null/false from current backends;
   *  kept for wire-compat with old exports. Never actionable. */
  token?: string;
  pending?: boolean;
  /** already carried out by the system (e.g. auto-ack) — render done, not actionable. */
  applied?: boolean;
  /** why it reads as done ("Already acknowledged", "Executed · analyst"); absent = auto-ack default. */
  appliedNote?: string | null;
  /** why a PENDING ack is waiting for a human while auto-ack is armed
   * (severity/exploit-class guard, or confidence below threshold). */
  pendingNote?: string | null;
  /** A pending escalate: until this time, ISO UTC, soc-ai opens no case for the
   *  alert, because an earlier escalate got no answer. The card offers no write
   *  before it. Null when nothing holds the alert. Absent on an older server. */
  heldUntil?: string | null;
  /** Who or what carried the action out: "auto-ack" or a user name. Also set
   *  on an ack the grid no longer shows acknowledged, to name the earlier write. */
  appliedBy?: string | null;
  /** When the action was carried out, ISO UTC. */
  appliedAt?: string | null;
  /** What the write did, from the stored receipt. */
  appliedDetail?: string | null;
  /** An analyst dismissed the recommendation. The server stores it. */
  dismissed?: boolean;
  dismissedBy?: string | null;
  dismissedAt?: string | null;
  /** Why the card offers no write. The server decides with one rule for the
   *  card, the row of the pending-action list, the needs-you count and the
   *  execute route: replay, superseded run, promoted finding or lead, anchor
   *  of a promotion, no alert, analyst verdict, comment with no case, demo.
   *  Dismiss stays on. Absent on an older server. */
  blockedReason?: string | null;
  /** The code of the rule behind `blockedReason`. `no_campaign_case`: a
   *  comment waits on the case of the campaign. `no_case_for_comment`: a
   *  comment waits on the escalate of this page. Absent on an older server. */
  blockedCode?: string | null;
  /** The Security Onion case of the action, from the records of soc-ai. A
   *  done escalate: the case that the press opened or found. A comment: the
   *  case that the press writes to, or wrote to. Absent on an older server. */
  case?: CaseLink | null;
  /** Where the case of an open comment comes from: `escalate` for the case
   *  that the escalate of this investigation recorded, `campaign` for the
   *  case of the campaign that holds it. The escalate opened that case, or
   *  it found the alert on the case and opened none. */
  caseFrom?: 'escalate' | 'campaign' | null;
  /** An open comment: the text that the press writes to the case. Absent on
   *  an older server. */
  commentText?: string | null;
  /** A note on an action that stays executable and waits on no one.
   *  `campaign` for an investigation that a campaign holds. The card builds
   *  that sentence from the campaign link. It states the `note` of any other
   *  code as plain text. Absent on an older server. */
  noteCode?: string | null;
  /** The note in words: "Part of the campaign {title}. Decide on the campaign." */
  note?: string | null;
  /** The page of the note: the campaign page for the code `campaign`. */
  noteHref?: string | null;
  /** True when the action waits for a person, by the one rule of Needs you.
   *  The page counts these in "N actions wait for you". An open acknowledge
   *  of a false positive waits for no one. Absent on an older server. */
  waits?: boolean;
  /** The receipt of an acknowledge that a rule decision wrote. Null on every
   *  other action. Absent on an older server. */
  ruleDecisionReceipt?: RuleDecisionReceipt | null;
}

export interface ResolutionProvenance {
  original_verdict: string;
  resolved_via: 'chat' | 'manual';
  resolved_by: string;
  resolved_at: string;
  source_message_id?: number;
}

/** Pipeline-failure provenance (E1.2). Present ONLY on a run whose verdict is a
 * synth-failure fallback (model truncation, gateway 5xx) — a needs_more_info the
 * pipeline never reasoned to. Renders as a distinct "pipeline error — retry"
 * chip, NOT the amber Needs-info pill. Distinct from ResolutionProvenance
 * (manual/chat override) so the two never conflate. */
export interface FallbackProvenance {
  provenance: 'pipeline_fallback' | string;
  phase?: string | null;
  errorType?: string | null;
  hint?: string | null;
}

/** A disposition the investigation chat's agent drafted for the analyst to apply. */
export interface VerdictProposal {
  verdict: Verdict;
  confidence: number;
  rationale: string;
  citations: string[];
  recommended_actions: { tool_name: string; tool_args: Record<string, unknown>; rationale: string }[];
}

/** A sweep the Dashboard chat's agent wrote for the analyst to confirm — never
 *  auto-started. Written by `propose_hunt`, the general chat's mirror of
 *  `propose_verdict`. */
export interface HuntProposal {
  /** The hunt brief the agent wrote, sharpened by what it just looked at. */
  objective: string;
  /** One line on what the sweep would settle that the turn could not. */
  why: string;
}

/** Fields every chat row carries, whatever it proposes. `messageId`/`validation`/
 *  `objection`/`token`/`applied` are serialized only on proposal rows
 *  (`_chat_msg_out` gates them on `PROPOSAL_KINDS`), but they stay here rather
 *  than on each variant so a reader can ask about them without narrowing. */
interface ChatMessageBase {
  role: 'user' | 'assistant';
  text: string;
  tools?: string;
  /** Row id the apply/resolve call echoes back. */
  messageId?: number;
  validation?: 'pass' | 'fail';
  objection?: string | null;
  token?: string;
  /** Whether the proposal was already acted on. `false` (not absent) on hunt rows. */
  applied?: boolean;
  /** The chat action cards of the message, in order. Each names a proposal of
   *  `GET /chat/actions/{id}`. `token` comes only to the operator who asked,
   *  and only while the proposal is open. Any kind of message can carry
   *  cards, beside a verdict or a hunt proposal. Absent on an older server. */
  actions?: { id: number; token?: string }[];
  /** The console list of the last list that the answer read, a path of the
   *  console. The server writes it, never the model. Absent on an older server. */
  consoleHref?: string | null;
  /** The tool of each read of the answer that the grid did not answer, one name
   *  for each failed call. Null when no read failed. Absent on an older server. */
  failedTools?: string[] | null;
  /** The tool of each query of the answer that the grid rejected and that no
   *  later query repaired. Null for no such query. Absent on an older server. */
  rejectedTools?: string[] | null;
}

/** An ordinary answer: prose, maybe a tools footer, nothing to confirm. */
export interface ChatAnswerMessage extends ChatMessageBase {
  kind?: undefined;
  proposal?: undefined;
}

export interface ChatVerdictProposalMessage extends ChatMessageBase {
  kind: 'verdict_proposal';
  proposal: VerdictProposal;
  /** The sentences that the server built from the store before the press: the
   *  verdict that the press replaces, and a leave from Needs you. Never model
   *  text. Set on an open card that passed the gate, on a read of the thread. */
  warning?: string[] | null;
  /** The key of the read that gave `warning`. Apply sends it back, and the
   *  server refuses the press with 409 `card_changed` when the investigation
   *  changed after the read. The console offers Apply only with a key. */
  verdictState?: string | null;
  /** Who pressed Apply, and when (ISO UTC). */
  appliedBy?: string | null;
  appliedAt?: string | null;
  /** The one-time token of the Undo. Only for the operator who pressed Apply
   *  and for an admin, and only before the undo. */
  undoToken?: string | null;
  /** Who undid the apply, and when (ISO UTC). */
  undoneBy?: string | null;
  undoneAt?: string | null;
}

export interface ChatHuntProposalMessage extends ChatMessageBase {
  kind: 'hunt_proposal';
  proposal: HuntProposal;
}

/**
 * One row of any chat thread — the backend serializes every surface through a
 * single `ChatMessageOut`, so one type serves them all.
 *
 * A discriminated union on `kind`, deliberately: `proposal`'s SHAPE depends on
 * which agent wrote it (`PROPOSAL_KINDS` in api/webui/_timeline.py is the
 * authority), and typing it as one shape is how the second kind arrived — a
 * hunt proposal that could not be expressed without a cast. Adding a third kind
 * means adding a variant here, and every site that reads `proposal` without
 * narrowing on `kind` stops compiling, instead of silently reading `undefined`
 * off a shape it never expected.
 */
export type ChatMessage =
  | ChatAnswerMessage
  | ChatVerdictProposalMessage
  | ChatHuntProposalMessage;

export type EntityKind = 'compromised' | 'c2' | 'internal' | 'host';
export type EdgeKind = 'beacon' | 'lateral' | 'flow' | 'enrich';

export interface GraphNode {
  id: string;
  /** 0–100 percentages */
  x: number;
  y: number;
  kind: EntityKind;
  label: string;
  /** short locator line under the label ("US · AS13335 Cloudflare" / "internal"). */
  sub?: string;
  /** true when threat intel (blocklist/MISP) flagged this entity. */
  flagged?: boolean;
  /** intel sources behind the flag (bounded server-side; shown in the tooltip). */
  flagSources?: string[];
}

export interface GraphEdge {
  from: string;
  to: string;
  kind: EdgeKind;
  label?: string;
}

/**
 * What an investigation investigated, when the subject is a whole hunt.
 *
 * An alert investigation has one rule and one event. A hunt investigation has
 * an objective, a set of findings and every document those findings cite, so
 * there is no rule to name and no single event to show. The page reads this
 * block where an alert page reads `alert`.
 *
 * Absent on an alert investigation and on a backend that predates the subject
 * column, so every consumer treats absence as "an alert subject".
 */
/** The finding an investigation was promoted from (routes_hunts.promoted_finding_out). */
export interface PromotedFinding {
  /** The index in the hunt report, from 0. */
  ordinal: number;
  /** The number the hunt page prints: "F2". */
  label: string;
  title: string;
  hosts: string[];
  /** The other end of the anchor flow. null when the finding names no end of it. */
  attacker: string | null;
  /** The host the finding names. */
  victim: string | null;
  /** The two ends of the anchor flow, in the direction of the flow, by the
   *  rule of the Investigations list (QU4). Both null when the run holds no
   *  flow direction. Absent from an older server. */
  source?: string | null;
  target?: string | null;
  huntId: string;
  /** The plain title of the hunt, the one the bell and the list read. */
  huntTitle: string;
  /** What the finding observed. */
  detail?: string;
  /** The documents the finding cites. */
  citations?: string[];
  /** The note of a text that names a known machine that is no host of the
   *  finding. null for no note. Absent from an older server. */
  nameNote?: string | null;
}

/** The server sends the stored subject as it is and does not check its
 *  shape. So each list can be absent, and the page reads each one with a
 *  default. Six demo rows had no ordinals and no document ids, and their
 *  pages crashed (outside review 2, A1). */
export interface InvestigationSubject {
  type: 'hunt';
  hunt_id: string;
  /** Absent on a legacy row whose hunt was deleted: the server tops the
   *  objective up from the hunt row only while that row exists (outside
   *  review 3, R-13). */
  objective?: string;
  /** The findings the investigation read, by their ordinal on the hunt. */
  finding_ordinals?: number[];
  /** The title of each of those findings, in the order of the ordinals.
   *  Absent on a backend that sends the ordinals alone, and the page then
   *  names the ordinals. */
  finding_titles?: string[];
  /** The lead the hunt started from, or null when an analyst started it.
   *  Absent on a legacy row, which the page reads as no lead. */
  lead_id?: number | null;
  /** Every document the findings cite, by id. */
  document_ids?: string[];
  /** The lead's observations, by id. */
  observation_ids?: number[];
  /** Present on a run that judged one finding of the hunt. A row stored
   *  before change E has no key and judged the whole hunt. */
  judges?: 'finding';
}

/** One document on the Event timeline. `at` and `end` are ISO UTC times.
 *  `end` is set when the document lasts, a Zeek conn with a duration.
 *  `source` and `destination` are "address" or "address:port". `findings`
 *  holds the 0-based ordinals of the hunt findings that cite the document. */
export interface EventTimelineEntry {
  id: string;
  at: string;
  end?: string | null;
  dataset?: string | null;
  source?: string | null;
  destination?: string | null;
  host?: string | null;
  label: string;
  cited: boolean;
  /** The citations that name the document. A Zeek uid differs from `id`, so
   *  the page joins a citation to its entry here. An older server sends none. */
  citedAs?: string[];
  findings: number[];
  wave: number;
}

/** One wave of the Event timeline: its number from 1, its start and end in
 *  ISO UTC, its document count, and the addresses of its two ends. */
export interface EventTimelineWave {
  n: number;
  start: string;
  end: string;
  documents: number;
  sources: string[];
  destinations: string[];
}

/** The documents of a run in event-time order, with the waves (change D).
 *  Every time is UTC. `basis` picks the intro: an alert run, an
 *  investigation of a hunt finding, or a hunt. */
export interface EventTimeline {
  basis: 'alert' | 'finding' | 'hunt_subject' | 'hunt';
  entries: EventTimelineEntry[];
  waves: EventTimelineWave[];
  /** A new wave starts after a gap of more than this many minutes. */
  gapMinutes: number;
  /** Cited documents with no stored event time. They are not on the list. */
  untimed: number;
  /** Later documents past the list cap. */
  omitted: number;
}


/** A gate changed the verdict of a run. The summary keeps the text of the
 *  model, and this record states the change. */
export interface VerdictChange {
  /** The gate, as the event trail names it. */
  gate: string;
  fromVerdict: string;
  toVerdict: string;
  /** The reason, in one or two sentences. */
  reason: string;
  /** The evidence the gate looked for and did not find. */
  missing: string[];
  /** Each step that changed the verdict, in order: the vote and the gates.
   *  `fromVerdict` above is the verdict of the model. */
  steps?: { gate: string; fromVerdict: string; toVerdict: string }[];
}

/** The authorized activity a run matched, as the list and the run page read
 *  it. `state` is active, expired or revoked. An expired authorization keeps
 *  the mark of its runs. After a revoke the run gets normal handling again. */
export interface AuthorizationRef {
  id: number;
  label: string;
  state: 'active' | 'expired' | 'revoked';
  /** ISO UTC. */
  expiresAt: string;
  /** The analyst who recorded it. */
  by: string;
}

/** The archive state of one record (migration 0080): when, by whom and why
 *  the record went to the archive. A record that is not archived answers
 *  null. Archive changes no verdict and no decision. */
export interface ArchivedState {
  at: string;
  by: string | null;
  reason: string | null;
}

export interface Investigation {
  /** The archive state. Null for a live record. Absent on an older server. */
  archived?: ArchivedState | null;
  id: string;
  /** alert-group id this investigation was opened from (drawer routing). */
  groupId: string;
  /** The campaign of the investigation. Null when it is in no campaign.
   *  Absent on an older server. */
  campaign?: InvestigationCampaign | null;
  /** The authorized activity this run matched. The id stays after a revoke.
   *  Both are null on a run that matched none. Absent from an older server. */
  authorizationId?: number | null;
  authorization?: AuthorizationRef | null;
  /** The one line of a run that is outside an authorized scope. It names the
   *  part that failed. Null when no scope has anything to say. */
  outsideAuthorizedScope?: string | null;
  /** The one line of a clear from Needs you (`soc-ai needs-you clear`).
   *  Null when no clear stands. Absent from an older server. */
  needsYouCleared?: string | null;
  /** True when the investigation waits in Needs you with a verdict that is
   *  not settled, by the rule of the queue. The page then offers "Close with
   *  no verdict". Absent from an older server. */
  canCloseNoVerdict?: boolean;
  /** True when only a close with no verdict holds the investigation out of
   *  Needs you, so it waits again when the close goes. The page then offers
   *  "Put back in Needs you". Absent from an older server. */
  canPutBack?: boolean;
  /** The one line of a mark of "Mark as handled" that stands: who marked
   *  the investigation and when. Null when no mark stands. Absent from an
   *  older server. */
  needsYouHandled?: string | null;
  /** True when the investigation is a true positive that waits in Needs you
   *  with no step that the console can write. The page then offers "Mark as
   *  handled". Absent from an older server. */
  canMarkHandled?: boolean;
  /** True when only the mark holds the investigation out of Needs you. The
   *  page then offers "Put back in Needs you". Absent from an older server. */
  canUndoHandled?: boolean;
  /** The label of the row step of Needs you when the investigation waits
   *  there with no waiting action and no "Mark as handled", for example
   *  "Dismiss the recommended action". Null or absent when it does not wait
   *  that way, and from an older server (R2C-02). */
  waitsNoActionStep?: string | null;
  name: string;
  kind: DetectionKind;
  /** The source address of the alert as a display string. */
  host: string;
  /** The destination address of the alert as a display string. */
  ip: string;
  /** The source address, null when the alert names none. Absent from an
   *  older server. */
  srcIp?: string | null;
  /** The destination address, null when the alert names none. */
  dstIp?: string | null;
  /** The host that reported the alert. It is never one end of the flow. */
  reportedBy?: string | null;
  verdict: Verdict;
  conf: number;
  rationale: string;
  /** structured summary so citations can be rendered as accent superscripts. */
  summary: SummarySegment[];
  // 'error' arrives when the backend reaper marks a stuck run as failed;
  // 'interrupted' when a restart cut a run off (benign, re-huntable) — the
  // drawer renders a terminal state for both.
  status: 'complete' | 'investigating' | 'error' | 'cancelled' | 'interrupted';
  elapsedLabel: string;
  /** real elapsed seconds at fetch time — seeds the ticker so it survives nav. */
  elapsedSec?: number;
  actions: RecommendedAction[];
  timeline: TimelineStep[];
  /** Ordered model reasoning traces (the <think> blocks) — the "show your work". */
  reasoning?: string[];
  nodes: GraphNode[];
  edges: GraphEdge[];
  seedChat: ChatMessage[];
  // Richer analyst context — surfaced in the wide permalink layout (the compact
  // drawer omits these). Optional so investigations without them degrade cleanly.
  sev?: Severity;
  alert?: AlertMeta;
  /** Pooled over both ends of the alert. Read hostContexts when it is present. */
  hostContext?: HostSignal[];
  /** One entry per end of the alert, named, with its alerts split by side. */
  hostContexts?: HostContextEnd[];
  /** All alert types of `hostContext`, before the server cut the list. Absent
   *  on an older server. */
  hostSignalsTotal?: number | null;
  meta?: InvMeta;
  /** Structured Oracle (2nd-opinion) adjudication — present only when Oracle was consulted. */
  oracle?: OracleAdjudication | null;
  /** One-line blast-radius summary shown in the collapsed entity-graph bar. */
  graphNote?: string;
  /** True when no malware feed was loaded, so soc-ai checked the reputation of
   *  no address. An older server sends none. */
  reputationUnchecked?: boolean;
  /** The direction of the alert's flow: `lateral` (internal to internal),
   *  `inbound`, `outbound` or `external`. Null when an end is unknown. Only
   *  `lateral` is lateral movement. Absent from an older server. */
  graphScope?: 'lateral' | 'inbound' | 'outbound' | 'external' | null;
  /** The host context counts alerts within this many hours each side of the
   *  alert. Absent from an older server. */
  hostContextWindowHours?: number | null;
  /** True when soc-ai could not read all alerts of the hosts of this alert.
   *  An empty list is then no proof of absence. Absent from an older server. */
  hostContextGap?: boolean;
  /** How many reads of the grid failed in this investigation. */
  gridReadsFailed?: number;
  /** The sentence on failed and incomplete reads behind a settled verdict. */
  gridNote?: string | null;
  /** The longest time that an investigation can take, in minutes. */
  runLimitMinutes?: number | null;
  /** Unresolved gaps from a needs_more_info verdict — seeds the resolve-in-chat flow. */
  openQuestions?: string[];
  /** One entry for each open question: what soc-ai knows now that answers
   *  it, else null (B2). Absent from an older server. */
  openQuestionNotes?: (string | null)[];
  /** The sentence of the reasoning that names the gap, for an unsettled
   *  verdict of soc-ai with no recorded question. The row of Needs you states
   *  the same sentence. Absent from an older server. */
  openQuestionGap?: string | null;
  /** What people did on the alert of this investigation before an analyst verdict
   *  replaced the actions, the oldest first (panel 1.6.2, F6). */
  earlierReceipts?: EarlierReceipt[];
  /** The report's citations with their type. An `id` citation names a document
   *  the page links to the event drawer. */
  citations?: InvestigationCitation[];
  /** Why an errored run failed, from its recorded `error` event. */
  failure?: InvestigationFailure | null;
  /** The id of a later run that replaced this one, when there is one. */
  supersededBy?: string | null;
  /** What that later run reached: its status, and its verdict once it has one. */
  supersededRun?: SupersededRun | null;
  /** The verdict an analyst set on the alert, on any run of it. A newer
   *  model run can carry another verdict while this one stands. Absent from
   *  an older server. */
  standingAnalystVerdict?: StandingAnalystVerdict | null;
  /** Why no write from this page can reach Security Onion: a promotion
   *  landed the run, or a promotion uses its alert as the anchor. The page
   *  then offers no settled bar and no escalate from the chat. Absent from an
   *  older server. */
  writeBlockedReason?: string | null;
  /** Why a guard left the acknowledge of the alert to a person, in the words
   *  of the action card, or the alerts that inherit the verdict and stay
   *  open for a blocklist or MISP fact. The bar "No automatic action" states it: a run with
   *  no recommended action has no card. Absent from an older server. */
  ackHold?: string | null;
  /** 'finding' or 'lead' when a promotion landed this run. The server
   *  decides, with the rule that its action rule reads. Absent from an older
   *  server. */
  promotedKind?: 'finding' | 'lead' | null;
  /** The Security Onion cases the alert of this run is already on, read
   *  when an escalate waits. The escalate card names and links each one. */
  alertCases?: CaseLink[];
  /** False when the grid did not confirm the case list. */
  alertCasesComplete?: boolean;
  /** The cases of other alerts with the same rule and machines. The page
   *  names them beside an escalate and blocks nothing. Absent from an older
   *  server. */
  pairCases?: CaseLink[];
  /** On a backtest replay only: the live run of the alert. A new run started
   *  from the replay replaces its verdict. Absent from an older server. */
  alertLiveRun?: SupersededRun | null;
  /** A run in flight: what it does now, in words. */
  currentStep?: string | null;
  /** A run in flight: how long runs on this grid take, from the newest
   *  finished runs. Null while the store holds fewer than three. */
  typicalRun?: { lowMin: number; highMin: number; medianMin: number; samples: number } | null;
  /** Every host, address, user and domain the run names, each with its
   *  page. Render each with `EntityLink`. Absent from an older server. */
  entities?: EntityRef[];
  /** The documents of the run in event-time order, in UTC. null while the
   *  run runs and when fewer than two documents have a stored time. An older
   *  server omits the field. */
  eventTimeline?: EventTimeline | null;
  /** Manual or chat provenance — present when the AI verdict was overridden. */
  resolution?: ResolutionProvenance;
  /** Post-validator override note — present when a validator auto-corrected the verdict. */
  validatorNote?: string | null;
  /** The text of the model, when a gate changed its verdict. The headline and
   *  the summary are then the reason of the gate, and the page prints this
   *  text under the label "The model wrote". null on every other run. */
  modelText?: string | null;
  /** The verdict change of a gate. The page prints it as one labeled line
   *  under the headline, and `openQuestions` lists its missing evidence.
   *  null when no gate changed the verdict. Absent from an older server. */
  verdictChange?: VerdictChange | null;
  /** One summary of the evidence checks: the checks that the verdict
   *  passed, with their basis, and the checks that held it (review 1, D5).
   *  null when no check of the model stands. Absent from an older server. */
  gateSummary?: string | null;
  /** Pipeline-failure provenance (E1.2) — present ONLY when this run failed before
   * reaching a verdict (model truncation / gateway 5xx). Drives the drawer's
   * "failed before reaching a verdict" panel + Re-run, not the amber NMI block. */
  fallback?: FallbackProvenance | null;
  /** Operator ack of a fallback run (dismiss-error, taken back by dismiss-error/undo) — renders the dismissed line and its Undo. */
  errorDismissed?: boolean;
  /** The time (ISO, UTC) and the actor of that ack (migration 0077). The
   *  dismissed line states both. null with no ack. A row dismissed before
   *  0077 has the time and a null actor. Absent from an older server. */
  errorDismissedAt?: string | null;
  errorDismissedBy?: string | null;
  /** Live acked state of this investigation's alert in Security Onion (false on ES error). */
  alertAcked?: boolean;
  /** Promotion provenance (kind === 'hunt'): the source hunt and its objective
   *  for the provenance strip. huntObjective is null when the hunt was deleted
   *  (no FK server-side — the link may dangle). */
  huntId?: string | null;
  huntObjective?: string | null;
  /** The finding the analyst promoted, for the page to name first:
   *  "Promoted finding: F2, <title>" and attacker to victim from the finding.
   *  null on a run no finding promoted, and when the hunt is gone. */
  promotedFinding?: PromotedFinding | null;
  /** What this run investigated, when the subject is a whole hunt rather than
   *  one alert. Absent on an alert investigation. */
  subject?: InvestigationSubject;
  /** synthetic-evaluation marker (migration 0032): this run investigated PLANTED
   * synthetic attack scenarios — badged so it can never be read as real activity. */
  isSynthEval?: boolean;
  /** The budget class the run ran in: cheap, standard, deep or rule_prior.
   *  Null on a run stored before the classes existed, and while the run is in flight. */
  runClass?: string | null;
  /** Why the run ended in its class. Null when the report does not say. */
  runClassReason?: string | null;
  /** Set when the investigation is an open false positive: a guard held its
   *  acknowledge. The card of the Acknowledge links the rule page. Null on
   *  every other investigation. Absent on an older server. */
  ruleDecision?: InvestigationRuleDecision | null;
  /** The other objects of the activity of this investigation, each with an
   *  exact relation. Null when the server could not read them. Absent on an
   *  older server. */
  related?: RelatedActivity | null;
}

/** One citation of the report. `kind` is 'id', 'run', 'path', 'tool' or 'unknown'. */
export interface InvestigationCitation {
  text: string;
  kind: string;
  target?: string | null;
  /** The validator's answer. Null when the run recorded no validation. */
  resolved?: boolean | null;
  /** A `path` citation: the grid document that holds the field. Null when
   *  no document holds it, or the stored context lacks the field. */
  documentId?: string | null;
  /** A `path` citation: the value of the field in the stored context. */
  value?: string | null;
  /** True when the server cut `value` at 2,000 characters. */
  valueTruncated?: boolean;
}

/** The newer run of the same alert that replaced a run. */
/** The verdict an analyst set on an alert, and the run it is on. */
export interface StandingAnalystVerdict {
  investigationId: string;
  verdict: string;
  /** The person, when the resolution names one. */
  by?: string | null;
  /** 'manual' for an override, 'chat' for a chat proposal the analyst applied. */
  via: string;
  /** ISO UTC time of the resolution. */
  at?: string | null;
}

export interface SupersededRun {
  id: string;
  status: string;
  verdict?: Verdict | null;
  conf?: number | null;
}

/** The recorded cause of a failed run. `permanent`: a re-run cannot change it. */
export interface InvestigationFailure {
  cause: string;
  hint?: string | null;
  permanent: boolean;
  /** The class of the cause: gateway, token_limit, time_limit, stopped, grid or
   *  other. Absent from an older server. */
  kind?: string | null;
}

/** The triggering detection's raw facts — the "what fired" reference panel. */
export interface AlertMeta {
  id?: string;
  rule: string;
  sid?: string;
  classtype?: string;
  category?: string;
  src: string;
  dst: string;
  proto: string;
  action: string; // 'allowed' | 'blocked'
  /** The alert's own @timestamp (ISO) — when the detection actually fired. */
  time?: string | null;
  count: number;
  /** The account the alert names. */
  user?: string | null;
  /** The machine the alert names. */
  host?: string | null;
}

/** How the verdict was produced — the investigation provenance panel. */
export interface InvMeta {
  /** The model that the run asked for, or the configured model when the run
   *  recorded none. */
  model: string;
  /** A model call of the run hit the output token limit and ran again with
   *  low reasoning. The page marks the model line. */
  lowReasoning?: boolean;
  /** The gateway model groups that served the run. null when the run
   *  recorded none. Absent from an older server. */
  servedModel?: string | null;
  /** The models that the calls of the run asked for. null when the run
   *  recorded none. */
  requestedModel?: string | null;
  /** The gateway served the run from a fallback route: its fallback count is
   *  above zero, or a model group is not the model that the call asked for. */
  servedFallback?: boolean;
  oracle?: string;
  ranBy: string;
  ranAt: string;
  /** The time of the event that the investigation judges (ISO UTC). */
  eventAt?: string;
  toolCalls: number;
  pivots: number;
}

/** Structured Oracle (2nd-opinion model) adjudication result. */
export interface OracleAdjudication {
  escalated: boolean;
  reason?: string;
  localVerdict?: string;
  localConfidence?: number;
  oracleVerdict?: string;
  oracleConfidence?: number;
  model?: string;
  redacted?: boolean;
  redactionNote?: string;
  changed?: boolean;
  /** The Oracle answered another verdict and cited no evidence that resolves.
   * Its answer is an opinion on the run. The local verdict stands. */
  withheld?: boolean;
  /** Why the Oracle gave no verdict, as one sentence. Null when it answered
   *  or the run recorded no reason. Absent from an older server. */
  noAnswer?: string | null;
}

export type SummarySegment =
  | { t: 'text'; v: string }
  | { t: 'mono'; v: string; tone?: 'amber' | 'green' }
  | { t: 'cite'; n: number };

export interface InvestigationRow {
  /** The archive state. Null for a live record. Absent on an older server. */
  archived?: ArchivedState | null;
  id: string;
  name: string;
  kind: DetectionKind;
  verdict: Verdict;
  conf: number | null;
  host: string;
  /** destination IP — paired with `host` (source) for the full flow. */
  dst?: string | null;
  /** The machine the alert fired on. A host-log alert has no destination, and
   *  the list names this machine in place of a flow. Absent on an older
   *  backend and null on a row whose alert named no machine. */
  hostName?: string | null;
  /** The hosts that the finding of a finding investigation names, when the
   *  row holds no source. The list names them with no arrow. */
  findingHosts?: string[] | null;
  status: 'complete' | 'running' | 'error' | 'cancelled' | 'interrupted';
  /** When soc-ai started the investigation: relative words and ISO time. */
  when: string;
  ts?: string;
  /** The time of the event that the investigation judges (ISO UTC), and its
   *  relative words. The When column, the window and the order read it. */
  eventAt?: string;
  eventWhen?: string;
  chatCount?: number;
  /** the alert this run investigated — retries of the same alert share it. */
  alertId?: string;
  /** the canonical run for its alert (latest complete, else latest); others nest under it. */
  isPrimary?: boolean;
  /** true when this run's needs_more_info is a pipeline-failure fallback (E1.2) —
   * rendered as a "pipeline error — retry" chip, filterable, excluded from the NMI KPI. */
  fallback?: boolean;
  /** true when this run ended in a failure state having reached NO verdict. The other
   * half of "produced nothing usable": a fallback at least wrote a report to be marked,
   * these wrote nothing, so a count keyed on `fallback` alone never saw them. */
  noVerdict?: boolean;
  /** operator ack of a failed run (dismiss-error): the Dashboard's pipeline-error KPI
   * counts only `(fallback || noVerdict) && !errorDismissed`; the row itself is unchanged. */
  errorDismissed?: boolean;
  /** The time (ISO, UTC) and the actor of that ack (migration 0077), for the
   *  title of the "Dismissed" chip. null with no ack. A row dismissed before
   *  0077 has the time and a null actor. */
  errorDismissedAt?: string | null;
  errorDismissedBy?: string | null;
  /** synthetic-evaluation marker (migration 0032): this run investigated PLANTED
   * synthetic attack scenarios — badged so it can never be read as real activity. */
  isSynthEval?: boolean;
  /** What the run investigated: one alert, or a whole hunt. The row carries a
   *  type chip for a hunt subject, beside the detection type. Absent on a
   *  backend that predates the subject column, and the row then reads as an
   *  alert, which is what every row before this release was. */
  subjectType?: 'alert' | 'hunt';
  /** The budget class the run ran in: cheap, standard, deep or rule_prior.
   *  Null on a run stored before the classes existed, and while it runs. */
  runClass?: string | null;
  /** Who started the run: an analyst, the scheduler, a sweep, or "backtest"
   *  for a backtest replay. The list marks a replay with a chip. */
  ranBy?: string;
  /** The recommended actions of the run that wait for a person. Filled only
   *  when the list is asked for `pending_action=true`. Null otherwise. */
  pendingActions?: number | null;
  /** Those actions, for Execute and Dismiss on the row (dogfood 2026-10-19,
   *  R1-I1). Filled under the same filter only. Absent on an older server. */
  waitingActions?: WaitingAction[] | null;
  /** The authorized activity the run matched. Both are null on a run that
   *  matched none. Absent on an older server. */
  authorizationId?: number | null;
  authorization?: AuthorizationRef | null;
  /** The first line of the run: the verdict, the impact, and the host names
   *  and roles. Null on a run that states none. Absent on an older server. */
  firstLine?: string | null;
  /** The headline of the run: the sentence the Alerts row and the
   *  investigation page state. Null on a run with no verdict and on a
   *  pipeline error. Absent on an older server. */
  headline?: string | null;
  /** The impact of a true positive: succeeded, attempted, unknown or none.
   *  Null on every other verdict. Absent on an older server. */
  impact?: string | null;
  /** The campaign of the investigation. Null when it is in no campaign.
   *  Absent on an older server. */
  campaign?: InvestigationCampaign | null;
  /** The reason of the impact guard when it lowered "succeeded": "Impact:
   *  attempted. The report cites no record that proves success." Null when the
   *  stored report holds no change. Absent on an older server. */
  impactNote?: string | null;
  /** The failed view only (QU5): the class of the cause, the cause in one
   *  sentence, and the later verdict of the alert. Null on other rows. */
  failureKind?: string | null;
  failureCause?: string | null;
  /** The newest action that a person applied: an escalate, an acknowledge,
   *  a comment, or a dismissal that no undo ended. Null when no person
   *  acted. Absent on an older server (review 2 B6). */
  handled?: RowHandled | null;
  /** How many checked citations of the verdict are in the evidence. Null when
   *  the check judged no citation, on a pipeline error and after a manual
   *  override. Absent on an older server (M7). */
  citations?: CitationCount | null;
  laterVerdict?: LaterVerdict | null;
}

/** One recommended action that waits for a person, as a list row carries it.
 *  `index` is the position in the report, the key of the action routes. The
 *  row offers Execute only when `executable` is true. `reason` says why not. */
export interface WaitingAction {
  id: string;
  index: number;
  type: ActionTag;
  /** The type in the operator's words: "Escalate to case", "Acknowledge". */
  label: string;
  /** The rule of the alert, the case id of a comment, or the title of a
   *  finding or a lead. */
  target: string | null;
  /** What the action acts on. */
  targetType: 'alert' | 'case' | 'finding' | 'lead' | null;
  rationale: string;
  executable: boolean;
  reason: string | null;
  /** The escalate of a finding only: an earlier press recorded no result and
   *  the finding is on no case. The card of the investigation offers "Try
   *  again", and the row offers no Escalate. Absent on an older server. */
  retry?: boolean;
  /** A comment: the text that the press writes to the case. Absent on an
   *  older server. */
  commentText?: string | null;
}

/** One SQL page of GET /api/v1/investigations — the /dossiers list shape.
 *
 * `total` / `running` / `truePositives` are counted SERVER-SIDE over the same
 * filter set as `rows`. Never re-derive them from `rows`: the page is capped,
 * and a page-local tally describing itself as the filter set's is the
 * phantom-untriaged defect this shape exists to prevent. `totalAll` / `active`
 * describe the whole store (empty-store vs. no-match copy; poll gating). */
export interface InvestigationList {
  rows: InvestigationRow[];
  total: number;
  running: number;
  truePositives: number;
  totalAll: number;
  active: boolean;
  /** The clamped values the server actually used — page by these. */
  limit: number;
  offset: number;
  /** Set when an `errorState` partition was decided over a capped read the
   *  filter set outgrew, which makes `total` a FLOOR rather than a count. */
  partial?: boolean;
  /** The backtest replays the other filters match. With replays left out
   *  (the default) the rows and the figures do not count them. With
   *  `includesBacktest` they do. An older server sends neither field. */
  backtestReplays?: number;
  includesBacktest?: boolean;
  /** Echo of the `entity` filter: every key of the machine the filter read.
   *  Null or absent when the request named no entity. */
  entityKeys?: string[] | null;
  /** With `tpParts`, the parts of the true positives of the filter set. Null
   *  when the set outgrew one read. An older server sends none. */
  truePositiveParts?: TruePositiveParts | null;
  /** The failed view only (QU5): the retry rule of a failed alert from the
   *  settings in force. Null on another view. An older server sends none. */
  retryRule?: RetryRule | null;
}

/** The retry rule of a failed alert (QU5). Only a scheduled sweep retries. */
export interface RetryRule {
  enabled: boolean;
  sweepMinutes: number;
  sweepWindow: string;
  firstWaitMinutes: number;
  slowWaitHours: number;
  limit: number;
  /** The rule in words. */
  sentence: string;
}

/** A verdict that an investigation started after a failed one gave its
 *  alert (QU5). `source` is `alert` for the same alert, `pair` for another
 *  alert of the same rule, source and target, whose verdict it inherits. */
export interface LaterVerdict {
  investigationId: string;
  verdict: string;
  confidence: number | null;
  source: 'alert' | 'pair';
  at: string | null;
}

/** The true positives of a filter set, split by the rule of the True
 *  positives tile. The parts add up to `total`. */
export interface TruePositiveParts {
  total: number;
  /** The verdict stands, and no decision or authorization holds it. */
  waiting: number;
  /** A campaign with a decision in force holds it. */
  decided: number;
  /** An authorization mark holds it. */
  authorized: number;
  /** A later run of the alert or finding replaced it, or a follow-up answered it. */
  superseded: number;
  /** The rest whose verdict does not stand. */
  other: number;
  /** The campaigns of the decided part, the most first. */
  campaigns: { id: number; title: string; state: string; investigations: number }[];
  /** The analyst decided on the investigation itself: a resolution, each
   *  action applied or dismissed, or an acknowledge or an escalate of an
   *  investigation with no action. An older server sends none. */
  handled?: number;
  /** The earlier decision of a reopened campaign covered it (W2). An older
   *  server sends none. */
  earlier?: number;
  /** The part of `waiting` that a campaign with no decision in force holds:
   *  the analyst decides on the campaign, so Needs you lists the campaign and
   *  not these investigations. `waiting - waitingInCampaign` is the count of
   *  Needs you, the count of the Hosts row (review 2026-12-05, objects-2).
   *  An older server sends none. */
  waitingInCampaign?: number;
  /** The campaigns of `waitingInCampaign`, the most first. */
  waitingCampaigns?: { id: number; title: string; investigations: number }[];
  /** The reopened campaigns of the part `earlier`, the most first. */
  earlierCampaigns?: {
    id: number;
    title: string;
    investigations: number;
    decision: string | null;
    decidedAt: string | null;
  }[];
}

// ---- Hunts -----------------------------------------------------------------
// A Hunt is broader than an Investigation: it correlates across hosts/time or a
// free-form objective and lands findings + a narrative (a HuntReport), not a
// single-alert verdict. These mirror the /api/v1/hunts* JSON shapes.

/** `investigating`: the hunt landed its report and the investigations of its
 *  subject findings run (2026-10-07). The hunt has not ended. */
export type HuntStatus =
  | 'running'
  | 'investigating'
  | 'complete'
  | 'error'
  | 'cancelled'
  | 'interrupted';
/** The assessment the model stated in the report of a hunt, folded by the
 *  server (soc_ai/hunting/assessment.py). Null on a report with no valid
 *  value and on a hunt from before the field. */
export type HuntAssessment = 'no_malicious_indication' | 'suspicious' | 'malicious' | 'cannot_determine';
/** The one outcome of a hunt. The last four come from the investigations of
 *  the hunt's subject findings (soc_ai/hunting/outcome.py). */
export type HuntOutcome =
  | 'threat_found'
  | 'no_threat'
  | 'no_answer'
  | 'suspicious'
  | 'could_not_run'
  | 'running'
  | 'investigating'
  | 'threats_confirmed'
  | 'no_threat_confirmed'
  | 'not_confirmed';
/** Where the investigation of one finding is. `failed` covers an error, a
 *  restart, a pipeline fallback and a run that never started. `over_cap` is a
 *  finding past the hunt's cap, which the analyst opens by hand. */
export type FindingInvestigationStatus =
  | 'queued'
  | 'running'
  | 'complete'
  | 'failed'
  | 'cancelled'
  | 'over_cap'
  /** A campaign holds the finding: no new stage, no new machine, no later
   *  event. soc-ai opened no investigation, and the link names the campaign. */
  | 'campaign';
/** The four codes a backend before 2026-10-06 sends. */
export type LegacyHuntOutcome = 'threats' | 'clean' | 'gap' | 'failed' | '';
export type HuntKind = 'chat' | 'scheduled' | 'triggered' | 'lead';
/** The class that started a hunt. `campaign`: soc-ai hunted on a change of a
 *  campaign. */
export type HuntStarter = 'analyst' | 'schedule' | 'lead' | 'catalog' | 'campaign';

/** One row in the Hunts list. */
export interface HuntRow {
  /** The archive state. Null for a live record. Absent on an older server. */
  archived?: ArchivedState | null;
  id: string;
  objective: string;
  kind: HuntKind;
  status: HuntStatus;
  findingCount: number;
  /** Findings that claim a threat (visibility gaps and observations excluded). */
  threatFindingCount?: number;
  /** How the hunt ended (soc_ai/hunting/outcome.py). The list row, the hunt
   *  page and the bell read this one field. The legacy codes are what a
   *  backend before 2026-10-06 sends. */
  outcome?: HuntOutcome | LegacyHuntOutcome;
  /** The words every surface prints for `outcome`. The backend's word wins.
   *  Absent on a row an older backend answered. */
  outcome_label?: string;
  /** Why a hunt could not run, the gap a hunt could not answer, or the
   *  assessment of the hunt when the label claims another one. Empty when the
   *  label says it all. */
  outcome_headline?: string;
  /** The assessment of the model. The outcome reads it. Absent from an older
   *  server. */
  assessment?: HuntAssessment | null;
  /** The assessment the hunt states: `assessment`, else the opening words of
   *  the narrative. A read for the list row; absent from an older server. */
  stated_assessment?: HuntAssessment | null;
  /** The plain title of the hunt: a catalog run reads "<analytic>, last 24 h"
   *  and a lead hunt "Lead 6 hunt: domainadmin on SR-DC01". */
  title?: string;
  /** The steps of a hunt that stopped, else null (lib/labels.ts huntStopLabel). */
  steps?: number | null;
  affectedHosts: number;
  /** The hosts that the hunt page lists under "Hosts named": each host that a
   *  finding names, and the affected hosts. An older server omits it. */
  hostsNamed?: number;
  confidence: number | null;
  startedBy: string;
  /** The class that started the hunt. startedBy keeps the actor name. */
  starter?: HuntStarter;
  /** The lead a lead-started hunt came from. */
  leadId?: number | null;
  /** The campaign of the hunt: the campaign a campaign hunt answers, or the
   *  campaign that holds the lead or the findings of the hunt. Null for none.
   *  Absent on an older server. */
  campaign?: InvestigationCampaign | null;
  when: string;
  ts: string;
  /** Follow-up chat messages on this hunt (0 = no chat log). */
  chatCount?: number;
  /** synthetic-evaluation marker (migration 0032): this hunt ran against PLANTED
   * synthetic attack scenarios — badged so it can never be read as real activity. */
  isSynthEval?: boolean;
  /** The investigations of the subject findings (migration 0063): how many of
   *  the subject findings have an ended investigation, a failed one included,
   *  and how many subject findings there are. 0 and 0 on a hunt with none. */
  findingsInvestigated?: number;
  findingsTotal?: number;
  /** The threat findings whose verdict is true positive, and those whose
   *  verdict is false positive. A finding that restates an earlier finding
   *  counts the verdict that answers for it. An older server omits both. */
  findingsConfirmed?: number;
  findingsFalsePositive?: number;
  /** The degraded mark of a hunt that completed: the reason code and the
   *  sentence the console prints. null on a hunt with no mark. The one code
   *  today is "no_reasoning_trace": the model returned no reasoning trace,
   *  and earlier hunts carried one. An older server omits both. */
  degraded?: string | null;
  degradedNote?: string | null;
}

export interface HuntStat {
  label: string;
  value: string;
  sub: string;
  tone: 'accent' | 'sigma' | 'warn' | 'danger';
}

/** One finding a hunt turned up, backed by evidence. */
export interface HuntFinding {
  title: string;
  detail: string;
  severity: string;
  /** 'threat' | 'visibility_gap' | 'observation' — only threat findings drive
   *  the "Malicious/Suspicious activity found" disposition headline. */
  category?: string;
  hosts: string[];
  citations: string[];
  /** Set by the deterministic post-hunt citation gate when it stripped
   *  non-resolving citations or capped severity (mirrors Investigation). */
  validatorNote?: string | null;
  /** A CATALOG finding's detail is the spec's authoring-time prose followed by
   *  this run's result. This is that first half, sent by the composer that
   *  joined them, and it is always the head of `detail`. Absent on a model's
   *  finding and on catalog hunts recorded before the field existed. */
  specRationale?: string | null;
  /** The analytic an analyst drafted from this finding, while it is not
   *  retired. The card links it and offers no second draft. */
  analyticId?: string | null;
  /** Documents this candidate matched, for the "3 of 4 matching documents"
   *  note beside the citation chips (a bucket cites at most three ids).
   *  Absent on a gap finding, which counted no candidate documents. */
  matchedDocs?: number | null;
  /** The newest investigation promoted from this finding, or null/absent when
   *  never promoted. An errored/cancelled/interrupted promotion frees the
   *  re-promote slot server-side, so the card falls back to Investigate even
   *  though this is non-null — status is what decides the card's state, not
   *  presence alone. */
  investigation?: {
    id: string;
    status: string;
    verdict?: string | null;
    conf?: number | null;
    /** The campaign of the investigation. Null when it is in no campaign.
     *  Absent on an older server. */
    campaign?: InvestigationCampaign | null;
  } | null;
  /** The investigation of this finding, flat (2026-10-07). The hunt opens one
   *  for each subject finding, or reuses the run of the same subject. Null on
   *  a finding with none. Absent from an older backend. */
  investigationId?: string | null;
  verdict?: string | null;
  confidence?: number | null;
  investigationStatus?: FindingInvestigationStatus | null;
  /** The newest investigation of this finding, when it failed or was cancelled
   *  with no verdict and the earlier verdict above stands. Null in every other
   *  case. Absent from an older backend. */
  failedInvestigationId?: string | null;
  /** Recommended actions of the investigation that wait for a person. */
  pendingActions?: number;
  /** The person who set the verdict of the investigation by hand. Null on a
   *  verdict of soc-ai. Absent from an older backend. */
  verdictBy?: string | null;
  /** The time that person set the verdict. */
  verdictAt?: string | null;
  /** Who put the investigation on the finding: the hunt opened it, the hunt
   *  reused a run of the same subject, or an analyst opened it. */
  investigationOrigin?: 'opened' | 'reused' | 'manual' | null;
  /** The other findings of this hunt, by 0-based ordinal, that read the same
   *  investigation. Absent from an older backend. */
  sharedWith?: number[];
  /** The finding of this hunt, by 0-based ordinal, that the investigation was
   *  opened for. Null when another hunt opened it. */
  investigationSubject?: number | null;
  /** The earlier finding this one restates: the hunt that reported it, its
   *  0-based ordinal there and its title. The finding names no new entity and
   *  cites nothing new, so the investigation of the earlier finding answers
   *  and the hunt started no new one. Null on a finding with its own run.
   *  Absent from an older backend. */
  /** The campaign that holds the finding, on the link state `campaign`.
   *  Absent on an older server. */
  campaign?: InvestigationCampaign | null;
  restates?: {
    huntId: string;
    ordinal: number;
    title: string;
    /** The verdict of the latest run of the earlier finding, read live. */
    verdict?: string | null;
    /** Whether that run answers for this finding. Only a true positive does.
     *  false leaves this finding with no investigation of its own. */
    answers?: boolean;
  } | null;
}

// ---- Detection bridge (1.3 slice 3): draft-detection review pane ----------
// Both wire shapes match the backend pydantic models field-for-field
// (soc_ai/detection/models.py) — no camelCase translation, same convention
// as the rest of this file's snake_case wire mirrors.

/** Deterministic "would-have-fired" evidence — set by the backend validator,
 *  never the drafting model. */
export interface DryRunResult {
  ran: boolean;
  hit_count: number;
  total_is_lower_bound: boolean;
  /** Up to 5 ES `_id`s that matched — rendered as chips in the review pane. */
  sample_ids: string[];
  window_days: number;
  /** Set when the dry run could not run at all (bad/whitelist-rejected OQL,
   *  grid down) — the review pane shows this instead of a hit count. */
  error: string | null;
}

/** A drafted detection: the Sigma rule to export + the OQL that IS its
 *  dry-run logic. Returned by `draftFindingDetection`/`draftInvestigationDetection`
 *  — export-only (copy/download in the review pane), never written to
 *  Security Onion by soc-ai. */
export interface SigmaDraft {
  title: string;
  sigma_yaml: string;
  oql: string;
  rationale: string;
  /** Set by the deterministic Sigma-schema validator, never the model. */
  validator_note: string | null;
  schema_ok: boolean | null;
  dry_run: DryRunResult | null;
}

export interface HuntAction {
  title: string;
  rationale: string;
}

/** One (category/time, value) datum in a model-authored hunt chart. */
export interface HuntChartPoint {
  x: string;
  y: number;
}

/** A model-authored chart of a numeric series pulled from tool results (e.g. a
 *  beacon-interval histogram, bytes-over-time). Only charts that survived the
 *  post-hunt chart gate (source_citations resolved to gathered evidence) reach
 *  the client — an invented series is dropped and never rendered. */
export interface HuntChart {
  kind: 'bar' | 'line' | 'timeline';
  title: string;
  xLabel?: string;
  yLabel?: string;
  series: HuntChartPoint[];
  sourceCitations?: string[];
}

/** One finding in a hunt-diff bucket — light: title + severity + category. */
export interface HuntDiffEntry {
  title: string;
  severity: string;
  category: string;
}

/** The finding-level diff of a hunt vs the previous COMPLETE run of the SAME
 *  objective (new / persisting / not reported this run), with the baseline
 *  run's timestamp. Present only when a previous completed run exists.
 *  `notReported` was `resolved`: the comparison knows that this run did not
 *  report the finding, and it does not know that the activity stopped. */
export interface HuntDiff {
  new: HuntDiffEntry[];
  persisting: HuntDiffEntry[];
  notReported: HuntDiffEntry[];
  previousHuntId: string;
  previousTs: string;
  previousWhen: string;
}

/** A hunt's full detail: objective, status, narrative, findings, trace timeline. */
export interface HuntDetailData {
  /** The sentence on the reads of the grid that failed or left out a cluster.
   *  Null after whole reads. Absent from an older server. */
  gridNote?: string | null;
  id: string;
  objective: string;
  /** The stored kind. A campaign hunt is stored as `campaign`
   *  (soc_ai/hunting/campaign_hunt.py KIND), a type the list filter names. */
  kind: HuntKind | 'campaign';
  status: HuntStatus;
  narrative: string;
  findings: HuntFinding[];
  /** Model-authored charts that survived the post-hunt chart gate (optional). */
  charts?: HuntChart[];
  affectedHosts: string[];
  mitreTechniques: string[];
  recommendedActions: HuntAction[];
  /** The recommended steps the console cannot take: a wider window, a
   *  replayed corpus, a sensor to turn on. Absent from an older backend. */
  operatorActions?: HuntAction[];
  /** null when nothing scored the hunt: a catalog hunt is one query from a
   *  written spec and its report carries no confidence at all. 0 is a
   *  measurement (a model that landed on zero) and renders as 0.00. */
  confidence: number | null;
  startedBy: string;
  elapsedLabel: string;
  elapsedSec: number;
  ts: string;
  timeline: TimelineStep[];
  /** The class that started the hunt. startedBy keeps the actor name. The
   *  detail route sends it since 2026-11-24. An older server sends none, and
   *  `kind` answers instead. */
  starter?: HuntStarter;
  /** The campaign of the hunt. See HuntRow. */
  campaign?: InvestigationCampaign | null;
  /** The lead a lead-started hunt came from. Absent on a route that sends
   *  none, and the hunts list answers instead. */
  leadId?: number | null;
  /** "vs last run" finding diff — null/absent on the first run of an objective. */
  diff?: HuntDiff | null;
  /** synthetic-evaluation marker (migration 0032): this hunt ran against PLANTED
   * synthetic attack scenarios — badged so it can never be read as real activity. */
  isSynthEval?: boolean;
  /** The outcome, its label, its sentence and the assessment. The same four
   *  the list row carries. Absent from an older backend. */
  outcome?: HuntOutcome;
  outcome_label?: string;
  outcome_headline?: string;
  assessment?: HuntAssessment | null;
  /** The plain title, the one the bell and the list read. */
  title?: string;
  /** The steps of a hunt that stopped, else null (lib/labels.ts huntStopLabel). */
  steps?: number | null;
  /** What a running hunt does now: "the model reads the results". null on a
   *  hunt that has ended. */
  currentStep?: string | null;
  /** How long agent hunts on this grid take: the middle half of the recent
   *  finished runs, in whole minutes. null while the store holds too few. */
  typicalRun?: { lowMin: number; highMin: number; medianMin: number; samples: number } | null;
  /** The investigations of the subject findings and their verdicts. See
   *  HuntRow. */
  findingsInvestigated?: number;
  findingsTotal?: number;
  findingsConfirmed?: number;
  findingsFalsePositive?: number;
  /** The threat findings of the report, a subject or not. */
  threatFindingCount?: number;
  /** The documents the findings cite, in event-time order, in UTC. null
   *  while the hunt runs and when fewer than two cited documents have a
   *  stored time. An older server omits the field. */
  eventTimeline?: EventTimeline | null;
  /** The degraded mark of a hunt that completed. See HuntRow. */
  degraded?: string | null;
  degradedNote?: string | null;
  /** The raw error of a hunt that ended in an error: the exception name and
   *  its message. `outcome_headline` states the plain cause, and the page
   *  shows this text behind a toggle. null on a hunt with no stored error. */
  errorDetail?: string | null;
}

export interface HostContextEnd {
  ip: string;
  /** Which end of the alert this host is: "source" or "destination". */
  end: string;
  asSource: HostSignal[];
  asDestination: HostSignal[];
  /** All alert types of each list, before the server cut it. Absent on an
   *  older server. */
  hostSignalsTotal?: { asSource?: number | null; asDestination?: number | null } | null;
}

export interface HostSignal {
  time: string;
  label: string;
  tone: Severity;
  /** bar width 0–100 */
  w: number;
  sev: string;
}

// ---- Entity pivot page (E3.5) ----------------------------------------------
// A read-model merging an entity's (host or IP) investigations + hunt findings
// into one time-sorted timeline — "what do we know about this box". Mirrors the
// /api/v1/entity/{value} JSON shape (EntityOut). Distinct from the graph's
// EntityKind (node role); this is the URL value's cheap ip-vs-host class.

export type EntityValueKind = 'ip' | 'host' | 'unknown';

/** One merged item in an entity's timeline — an investigation OR a hunt finding. */
export interface EntityTimelineItem {
  ts: string;
  kind: 'investigation' | 'hunt_finding';
  title: string;
  /** investigation-only */
  verdict?: Verdict | null;
  confidence?: number | null;
  /** hunt_finding-only */
  severity?: string | null;
  category?: string | null;
  /** hunt_finding-only: the verdict of the investigation of the finding that
   *  stands, by the rule of Needs you. Null when that one is not complete or
   *  has no verdict. Absent from an older server. */
  finding_verdict?: Verdict | null;
  /** in-app SPA path to the source investigation / hunt. */
  link: string;
}

export interface EntitySummary {
  investigationCount: number;
  huntFindingCount: number;
  latestVerdict?: Verdict | null;
  /** Investigations with a true-positive verdict. Absent from an older server. */
  truePositiveCount?: number;
  /** Every lead that names the entity, and the ones still open. */
  leadCount?: number;
  openLeadCount?: number;
  /** Observations on the entity in the last 30 days, from every source. */
  observationCount?: number;
  /** The investigations that name the entity and wait on a decision, by
   *  the rule of Needs you. Null when the server could not read
   *  the rule. Absent from an older server. */
  waitingCount?: number | null;
  /** The part of `waitingCount` that the entity filter of the Investigations
   *  list does not hold: a lead or a hunt finding names the entity, and the
   *  alert does not. Absent from an older server. */
  waitingDirect?: EntityWaiting[];
  /** The newest observation and the newest lead that the two counts hold.
   *  Null when there is none. Absent from an older server (HHC-20). */
  newestObservation?: EntityNewestObservation | null;
  newestLead?: EntityNewestLead | null;
}

/** One investigation that waits, for a direct link. */
export interface EntityWaiting {
  id: string;
  title: string;
}

/** The newest observation on an entity: its sentence and its time. */
export interface EntityNewestObservation {
  summary: string;
  at?: string | null;
  /** True when the analytic that wrote it is not live. */
  shadow?: boolean;
  /** The reason when an analyst marked it benign. An observation with no such
   *  mark comes first, so a reason means that each one has the mark. */
  dismissed_reason?: string | null;
  /** True when an analyst marked a newer observation benign. */
  newer_dismissed?: boolean;
}

/** The state and the result of the newest lead that names an entity, with
 *  the field names of a row of GET /leads. */
export interface EntityNewestLead {
  id: number;
  status: string;
  hunt_status?: 'running' | 'complete' | 'error' | 'interrupted' | 'cancelled' | null;
  hunt_outcome?: string | null;
  hunt_outcome_label?: string | null;
  /** The threat findings of the hunt that have no verdict. */
  findings_without_verdict?: number;
  dismissed_reason?: string | null;
  closed_by_hunt_verdicts?: boolean;
  /** The campaign that holds an open lead. */
  campaign_id?: number | null;
}

/** What an entity value is. `address` is inside the internal ranges and
 *  `external_address` is outside them. `name` is a name soc-ai knows nothing
 *  about yet. */
export type EntityType = 'address' | 'external_address' | 'host' | 'user' | 'domain' | 'name';

/** An entity's full pivot view: value + kind + merged newest-first timeline. */
export interface EntityDetail {
  /** The window of the timeline and the counts, ISO UTC. Absent on an older
   *  server. */
  window_since?: string | null;
  window_until?: string | null;
  value: string;
  kind: EntityValueKind;
  timeline: EntityTimelineItem[];
  summary: EntitySummary;
  /** The address of the one host the dossier knows by this name. Null when no
   *  host, or more than one, answers to it. Absent from an older server. */
  host_ip?: string | null;
  /** The machine that holds this address or name. Null when none does. */
  host_key?: string | null;
  /** What the value is. Absent from an older server. */
  type?: EntityType;
  /** The first and the last time soc-ai recorded the entity. */
  first_seen?: string | null;
  last_seen?: string | null;
  /** For a domain: the addresses joined to it. */
  domain_machines?: number | null;
  /** The first name of the machine that holds the value. */
  host_name?: string | null;
  /** Every key the counts read: the value first, then the other addresses,
   *  names and the agent of its machine. Absent from an older server. */
  machine_keys?: string[];
  /** The loaded feeds that list the value now, in a sentence. Null when no
   *  feed lists it. Absent from an older server. */
  feed_line?: string | null;
}

/** One host, address, user or domain a record names, with the page that
 *  answers for it. `role` says where the record names it. */
export interface EntityRef {
  value: string;
  type: EntityType;
  role: 'source' | 'destination' | 'reporter' | 'lead' | string;
  /** The machine that holds the value, when one does. */
  host_key: string | null;
  /** The in-app path. A machine opens its page in one step. */
  href: string;
}

/** One palette hit from GET /search/entities. Two hits never share both
 *  lines. */
export interface EntitySearchHit {
  type: 'user' | 'domain' | 'address' | 'external_address' | 'hunt';
  value: string;
  label: string;
  detail: string;
  href: string;
}

// ---- Config ----------------------------------------------------------------

/** db = saved in the console. env = the environment or .env. default = the code default. */
export type SettingSource = 'db' | 'env' | 'default';
export type SettingApply = 'hot-apply' | 'restart';
export type SettingType = 'toggle' | 'number' | 'select' | 'text';

export interface Setting {
  key: string;
  /** human label shown as the field title (the raw key is a secondary hint). */
  label: string;
  help: string;
  source: SettingSource;
  apply: SettingApply;
  type: SettingType;
  value: boolean | number | string;
  bounds?: string;
  options?: string[];
  /** Day-1 tier (server-curated): true = shown by default; false = folded
   * behind the section's "Advanced" reveal. Never hardcode which keys are
   * day1 on the frontend — this flag is the only source of truth. */
  day1: boolean;
  /** The origin and value under a DB override ('env' or 'default'). Absent on
   *  an older server. */
  base_source?: 'env' | 'default' | null;
  base_value?: boolean | number | string | null;
  /** The code default of the setting. */
  default?: boolean | number | string | null;
  /** A restart setting whose saved value is not the running value yet. */
  pending_restart?: boolean;
}

export interface SettingGroup {
  title: string;
  /** Top-level Config-page header this group nests under (server-owned map). */
  parent?: string;
  items: Setting[];
}

export interface ApiToken {
  id: number;
  name: string;
  prefix: string;
  created: string;
  used: string;
}

export interface AdminUser {
  id: number;
  username: string;
  role: string;         // "admin" | "analyst"
  disabled: boolean;
  status: string;       // free-text, "" when unset
  lastLoginAt?: string; // ISO timestamp or undefined
}

export interface Me {
  username: string;
  role: string;
  status: string;
  /** Whether a real user ROW is behind this session. False for a bearer-token
   *  caller and for a deployment running with authentication off: both are
   *  states where per-user features cannot mean what they say. Optional so a
   *  page served by an older build reads as "unknown" rather than "no". */
  signed_in?: boolean;
  /** True while the bootstrap admin signs in with the generated password. */
  password_is_generated?: boolean;
}

export interface Config {
  groups: SettingGroup[];
  tokens: ApiToken[];
  users: AdminUser[];
  dangerHost: string;
}

// ── Danger-zone types ─────────────────────────────────────────────────────────

export type DangerSettingType = 'secret' | 'text' | 'bool' | 'csv';
export type DangerSettingSource = 'env' | 'db' | 'unset';

export interface DangerSetting {
  key: string;
  label: string;
  type: DangerSettingType;
  isSet: boolean;
  source: DangerSettingSource;
  hot: boolean;
  /** The current value of a non-secret setting. A secret row never has one. */
  value?: string | null;
  /** soc-ai cannot run without it. An unset optional secret is no fault. */
  required?: boolean;
  /** The saved value waits for a restart. */
  pending_restart?: boolean;
}

export interface ConnTestResult {
  ok: boolean;
  detail: string;
}

// ---- About + update check --------------------------------------------------

/** `/about` as the API serves it: build metadata plus the feature flags a screen
 *  has to know BEFORE it renders. */
export interface AboutInfo {
  version: string;
  /**
   * The source commit of the running build, when the image or the deploy
   * recorded one. Null on a build that recorded none. OPTIONAL because an
   * older backend omits it. A version alone cannot name an unreleased build.
   */
  commit?: string | null;
  repo_url: string;
  license: string;
  update_check_enabled: boolean;
  /**
   * The Dashboard assistant's kill switch. It rides on this response — a payload
   * every session already fetches — so the SPA can hide the box instead of
   * mounting one whose first GET is a guaranteed 403.
   *
   * OPTIONAL because an older backend omits it, and "unknown" has to mean ON:
   * the setting defaults on, so treating a missing field as off would silently
   * delete the feature for anyone running a mixed build.
   */
  general_chat_enabled?: boolean;
  /**
   * The detection-bridge "Draft detection" affordance's kill switch
   * (Investigation / hunt-finding screens) — rides on this response for the
   * same reason `general_chat_enabled` does: a screen that renders the
   * button optimistically and only THEN discovers the route 403s teaches
   * nothing but distrust.
   *
   * OPTIONAL for the same mixed-build reason as `general_chat_enabled`, but
   * the missing-field default is the OPPOSITE: this setting defaults OFF, so
   * an older backend (or a failed probe) omitting the field must mean
   * "hidden", not "shown" — the inverse of general_chat_enabled's fail-open.
   */
  sigma_authoring_enabled?: boolean;
}

export interface UpdateCheckResult {
  enabled: boolean;
  ok: boolean;
  current_version: string;
  latest_version: string | null;
  update_available: boolean;
  detail: string;
}

// ---- Bulk re-hunt ----------------------------------------------------------

export interface RehuntResult {
  started: { invId: string; newInvId: string; alertEsId: string }[];
  skipped: { invId: string; reason: string }[];
}

// Bulk re-hunt on the Hunts page: each re-hunt is a CLEAN re-run of the
// objective (no prior-narrative seeding), and the batch is throttled — only the
// first few are STARTED, the rest come back skipped/"queued" (routes_hunts.py
// ::bulk_rehunt _REHUNT_START_CAP).
export interface HuntRehuntResult {
  started: { old_id: string; new_id: string; objective: string }[];
  skipped: { id: string; reason: string }[];
}

export interface HuntBulkDeleteResult {
  deleted: string[];
  not_found: string[];
}

// ---- Shell -----------------------------------------------------------------

export interface Workspace {
  name: string;
  env: 'prod' | 'staging';
}

export interface Notification {
  id: string;
  tone: 'danger' | 'warn' | 'accent';
  title: string;
  when: string;
  href?: string | null;
  /** synthetic-evaluation marker (migration 0032): the run this entry describes
   * executed against PLANTED scenarios — badged so the bell can never read a
   * planted attack as real activity. Absent on non-run entries (dep outages,
   * dossier conflicts). */
  isSynthEval?: boolean;
  /** Whether the operator may silence this entry. Absent or true for every
   * ordinary notification, because dismissal on a stable id is the mechanism the
   * whole bell runs on. False is for a finding that must not be silenceable
   * from local storage: an audit record whose content no longer matches its
   * own hash. Those rows carry no dismiss control and "Clear all" steps over
   * them, because a tamper alarm that one click can sweep away is not one. */
  dismissible?: boolean;
  /** How a hunt ended, on a hunt row: threat_found, no_threat, no_answer,
   *  could_not_run or running. Absent on every other row. */
  outcome?: string | null;
  /** Which section of the Notifications screen holds the row. */
  group?: string;
  /** The moment the row describes, as ISO-8601 UTC: the finish of a run, the
   *  start of a run in flight, the start of an outage. Null on a row with no
   *  moment. Dismiss all hides every dismissible row at or before its own
   *  moment, the rows it never loaded too. */
  at?: string | null;
  /** The stage of the campaign on a campaign row (`campaign:{change id}`).
   *  Null when no stage is proven. Absent on every other row and on an older
   *  server. */
  stage?: CampaignStage | null;
}

// ── Backtest ("prove it on my last N days") ─────────────────────────────────
// Replay soc-ai's triage over a sample of already-dispositioned alerts and
// compare its verdicts to the analyst's REAL Security Onion disposition.

/** 'cancelled': an operator stopped the run after the alert in flight. The
 *  run keeps the results of the alerts it finished (R5-I9). */
export type BacktestRunStatus = 'running' | 'complete' | 'error' | 'cancelled';

/** The two ground-truth disposition labels + the two settled soc-ai verdicts,
 * plus the hedge and the "no verdict produced" bucket. */
export type HumanDisposition = 'true_positive' | 'false_positive';
export type SocVerdict =
  | 'true_positive'
  | 'false_positive'
  | 'needs_more_info'
  | 'inconclusive'
  | 'no_verdict';

/** One replayed alert: what the analyst said vs. what soc-ai said. */
export interface BacktestRow {
  alert_id: string;
  rule_name: string;
  human_disposition: HumanDisposition;
  soc_ai_verdict: SocVerdict | null;
  match: boolean;
  /** The replay investigation behind the verdict. Null when the server found
   *  no replay for the row. An older server sends no field. */
  investigation_id?: string | null;
}

/** human_disposition → { soc verdict → count }. */
export type BacktestConfusion = Record<HumanDisposition, Record<SocVerdict, number>>;

export interface BacktestMetrics {
  /** Over the DECIDED rows only — a replay that produced no verdict is a row
   *  soc-ai never judged, not a row it got wrong. Read with `completion_rate`. */
  agreement_rate: number;
  /** Decided rows / sampled rows: how much of the backtest actually ran. */
  completion_rate?: number;
  /** Of the acknowledged alerts soc-ai decided, the share it called a false
   *  positive. An agreement figure: auto-acknowledge applies more tests. An
   *  older server sends `fp_reduction` only, with the same value. */
  fp_agreement_rate?: number;
  fp_reduction: number;
  missed_tp: number;
  n_needs_more_info: number;
  n_no_verdict?: number;
  counts: {
    total: number;
    decided?: number;
    no_verdict?: number;
    human_tp: number;
    human_fp: number;
    human_fp_decided?: number;
    agreements: number;
    fp_cleared: number;
  };
}

/** How much of the sample was replayed, and whether the run was cut short.
 *  A backtest that lost the grid mid-run used to finalize `complete` with the
 *  blind replays priced as model disagreement — a persisted, wrong conclusion
 *  about model quality caused by an infrastructure failure. */
export interface BacktestCompletion {
  total: number;
  decided: number;
  no_verdict: number;
  completion_rate: number;
  degraded: boolean;
  reason: string | null;
}

/** Where a cancelled run stopped: `after` alerts of the `of` planned. */
export interface BacktestCancel {
  after: number;
  of: number;
  by?: string | null;
}

export interface BacktestResults {
  metrics: BacktestMetrics;
  completion?: BacktestCompletion;
  confusion: BacktestConfusion;
  missed_tp_rows: BacktestRow[];
  rows: BacktestRow[];
  caveat: string;
  /** Present on a run an operator cancelled (R5-I9). */
  cancel?: BacktestCancel;
}

export interface BacktestParams {
  window_days: number;
  sample_size: number;
  requested_sample_size?: number;
  min_severity: string | null;
}

/** The current/last backtest: live progress while running, stored results when
 * complete. Mirrors the backend BacktestStatusOut. */
export interface Backtest {
  active: boolean;
  backtest_id: string | null;
  total: number;
  replayed: number;
  failed: number;
  finished_at: string | null;
  current: string | null;
  note: string | null;
  params: BacktestParams | null;
  results: BacktestResults | null;
  status: BacktestRunStatus | null;
  sampled: number | null;
  /** The newest attempt when it started no run. It sits beside the stored run
   *  and never changes it: a note merged onto the old run read as that run's
   *  own note (fleet 2026-10-01, RO11). */
  refused?: { reason: string; hint: string } | null;
  /** How many alerts the operator asked for, and why fewer were replayed. */
  requested?: number | null;
  skipped_reason?: string | null;
  /** The server cap on a sample. GET /backtest sends it while no run is
   *  active. */
  max_sample?: number | null;
  /** The median time of one replay, for the cost of the next run. Null when
   *  the store holds no completed run. */
  estimate?: BacktestEstimate | null;
  /** An operator asked the live run to stop after the alert in flight. The
   *  server holds it, so a reload reads it back (R5-I9). */
  cancel_requested?: boolean;
}

export interface BacktestEstimate {
  seconds_per_alert: number;
  /** How many completed runs the median covers. */
  runs: number;
  /** 'backtest': the recent replays. 'investigations': the store holds no
   *  replay, so the median reads the recent investigations. */
  basis: string;
}

/** One stored run in the list of past runs (GET /backtests). A run that did
 *  not complete carries no rates. */
export interface BacktestRunSummary {
  backtest_id: string;
  status: BacktestRunStatus;
  started_at: string | null;
  finished_at: string | null;
  sampled: number | null;
  requested: number | null;
  window_days: number | null;
  min_severity: string | null;
  listed: boolean;
  agreement_rate: number | null;
  fp_agreement_rate: number | null;
  missed_tp: number | null;
  human_tp: number | null;
  human_fp: number | null;
}

export interface StartBacktestOpts {
  windowDays: number;
  sampleSize: number;
  minSeverity?: string;
}

// ── Host dossier ("what IS this host?") ─────────────────────────────────────
// Per field the backend keeps TWO physically separate lanes — what the network
// sweep inferred, and what an operator declared — and stores no "current value"
// anywhere. A resolver decides the effective answer at read time, operator lane
// first, so everything below is already-resolved output. Screens render it; they
// never compose an effective value of their own, or the UI and the investigation
// prompt would start describing different hosts.

/** The 12 dossier fields (DOSSIER_FIELDS in soc_ai/dossier/types.py). Spelled as
 *  a union so a mistyped field name is a compile error rather than a 400. Every
 *  response carries all twelve, in the backend's render order — screens map the
 *  response array, they don't hold their own list to sort by. */
export type DossierFieldName =
  | 'hostname'
  | 'mac'
  | 'os_family'
  | 'os_detail'
  | 'role'
  | 'services_offered'
  | 'management_plane'
  | 'domain_membership'
  | 'is_static_addressed'
  | 'activity_profile'
  | 'criticality'
  | 'policy_notes';

/** The three fields a scalar cannot carry: their `value` is null and the answer
 *  rides in `value_json` — including when an operator overrides them. */
export type DossierJsonFieldName = 'services_offered' | 'activity_profile' | 'management_plane';

/** The provenance ladder, weakest first. Not a scale of certainty but of
 *  directness: what the host did, leaked, announced, reported, then answered. */
export type DossierProvenance = 'behaviour' | 'telemetry' | 'banner' | 'hostlog' | 'osquery';

/** Where a resolved value came from. `operator` is NOT a rung on the ladder — it
 *  is the other lane, and it wins outright. */
export type DossierSource = 'operator' | DossierProvenance;

export type DossierStrength = 'strong' | 'weak' | 'none';

/** Why a field did NOT resolve. `no_signal` and `stale` are different answers:
 *  nothing was ever found vs. nobody has re-checked what was. */
export type DossierUnresolvedReason = 'stale' | 'low_confidence' | 'no_signal';

/** How this build disagrees with a standing override, ordered by how deeply each
 *  undermines it: a different machine now answers on the address (`rebound`), the
 *  evidence the field rested on is gone (`retracted`), or the evidence simply
 *  points elsewhere (`mismatch`). */
export type DossierConflictKind = 'mismatch' | 'retracted' | 'rebound';

/** Column the host list is ordered by. `stale` sorts by how long since the
 *  builder last had anything to say about the host. `importance` is what the
 *  screen LANDS on: declared criticality first, then named, then any host a
 *  human has touched. `attention` inverts that emphasis — broken builds first,
 *  then open conflicts, then operator-declared, then named — and stays one
 *  click away in the sort control, because on an estate where almost nothing
 *  has been built yet it fills the whole first screen with dashes. */
export type DossierSortKey =
  | 'importance'
  | 'attention'
  | 'last_seen'
  | 'first_seen'
  | 'ip'
  | 'stale'
  | 'event_count';

/** The `?health=` prefilter: hosts with no clean build on record (never built,
 *  or the last build errored) — the same set `DossierSummary.never_built`
 *  counts, so the tile and the filtered view cannot disagree. */
export type DossierHealthFilter = 'broken';

/** The `?source=` prefilter: hosts carrying an operator declaration, or hosts
 *  running purely on inference. */
export type DossierLane = 'operator' | 'inferred';

/** The `?activity=` prefilter: `active` keeps only hosts with observed events
 *  (`event_count > 0`) — the Hosts screen's default, hiding the DNS-only
 *  census entries that otherwise drown the list. */
export type DossierActivityFilter = 'active';

/** An OPEN disagreement, with the state of its rate limiter. Present only while
 *  the lanes actually disagree — the backend NULLs it the moment they agree
 *  again, so a non-null conflict is always live. `prompt_count` survives that
 *  reset (it is history, and the notification cycle id). */
export interface DossierConflict {
  kind: DossierConflictKind | null;
  first_seen_at: string | null;
  observations: number;
  last_prompted_at: string | null;
  prompt_count: number;
  snoozed_until: string | null;
}

/** One resolved field, list-weight: the answer without the paper trail. The
 *  host list can be 200 hosts x 12 fields, so the evidence blob and both
 *  lanes' bookkeeping are detail-page weight. */
export interface DossierFieldBrief {
  field: DossierFieldName;
  value: string | null;
  value_json: unknown;
  /** Null when nothing resolved — read `reason` for why. */
  source: DossierSource | null;
  confidence: number;
  strength: DossierStrength;
  reason: DossierUnresolvedReason | null;
  overridden: boolean;
  conflict_kind: DossierConflictKind | null;
  /** The sweep's guess underneath a withheld answer, so a list row can name it.
   *  Absent from an older server. */
  inferred_value?: string | null;
  /** Last build that EVALUATED this field. A stale row states its age from it. */
  last_run_at?: string | null;
}

/** One resolved field with BOTH lanes and the evidence behind them. The
 *  `inferred_*` half is populated even when an operator override wins: an
 *  override suppresses effect, never observation, and the reconsider card argues
 *  from exactly this pair. */
export interface DossierField extends DossierFieldBrief {
  evidence: Record<string, unknown>;
  observed_at: string | null;
  first_seen: string | null;
  /** Last build that EVALUATED this field, even if it concluded nothing. Null
   *  means never evaluated — "no signal" and "not looked at yet" differ. */
  last_run_at: string | null;
  retracted_at: string | null;
  operator_actor: string | null;
  operator_note: string | null;
  operator_set_at: string | null;
  inferred_value: string | null;
  inferred_value_json: unknown;
  inferred_confidence: number | null;
  inferred_source: DossierProvenance | null;
  /** Why the inference lane alone does not resolve, or null when it does.
   *  Under a declaration it says what removing the declaration leaves.
   *  Absent from an older server. */
  inference_reason?: DossierUnresolvedReason | null;
  conflict: DossierConflict | null;
}

/** One host in the host list. */
export interface DossierRow {
  ip: string;
  /** False for an address the sweep has never seen. That is a real answer served
   *  200 with twelve no_signal fields — "no dossier for this host" — not an error. */
  found: boolean;
  fields: DossierFieldBrief[];
  first_seen: string | null;
  last_seen: string | null;
  last_built_at: string | null;
  last_observed_at: string | null;
  event_count: number;
  /** Set when a DIFFERENT machine appears to hold this address now: an override
   *  on this row may describe a host that has moved on. */
  identity_rebound_at: string | null;
  build_error: string | null;
  override_count: number;
  conflict_count: number;
  /** An agent ON this machine is currently reporting about itself — any field
   *  whose inference lane holds a LIVE value at the hostlog rung, per the
   *  resolver's gates. Explicit on the wire because a client cannot derive it:
   *  an override masks the winning `source` on the field it takes, and the
   *  staleness window is a server knob. Same definition the summary's
   *  `reporting` counts, so the strip and the rows cannot disagree. */
  reporting: boolean;
}

/** One host's full dossier. Narrows `fields` the way the backend's DossierOut
 *  narrows DossierRowOut's — same rows, with the paper trail attached. */
/** One dimension of a host's behavioural profile. `coverage` is the
 *  load-bearing field: `measured` over an empty set means the host genuinely
 *  does none of this, `blind` means no plane on the grid can answer for it,
 *  `learning` means under seven days of history. Rendered identically those
 *  are the most dangerous three words in the app. */
export interface ProfileDimension {
  dimension: string;
  shape: 'categorical' | 'numeric' | 'active_hours' | string;
  coverage: 'measured' | 'learning' | 'blind' | 'behind_proxy' | 'unmeasurable' | string;
  /** The Elasticsearch reason when coverage is `unmeasurable`. Absent from an
   *  older backend. */
  coverage_reason?: string | null;
  support_days: number;
  window_days: number;
  summary: string;
  top: [string, number][];
}

export interface Dossier extends DossierRow {
  fields: DossierField[];
  /** Served on the same read as the fields, so the two cannot describe
   *  different builds of the same host. Empty for a host never profiled;
   *  absent from an older backend, which the page reads as empty. */
  profile?: ProfileDimension[];
  /** The other keys this machine is stored under: its strong hostnames, and a
   *  first label no other host shares. Observations and leads written under the
   *  host name belong on this page. Absent from an older server. */
  aliases?: string[];
  /** Whether the profile sweep runs on this deployment. Absent from an older
   *  server, and the profile panel then names both causes. */
  profiles_enabled?: boolean | null;
  /** The days of events each sweep counts: the `dossier_lookback_days`
   *  setting. The event and connection counts on the host page cover this
   *  window, and the page says so beside each count. Absent from an older
   *  server, and the page then names the sweep window without a number. */
  lookback_days?: number | null;
}

export interface DossierList {
  rows: DossierRow[];
  /** The whole match set, not the page — the pager must not have to guess it
   *  from a short page. */
  total: number;
  limit: number;
  offset: number;
}

/** One disagreement that has earned the operator's attention. Carries both
 *  lanes in BOTH shapes: the three JSON-shaped fields are overridden through
 *  `*_value_json` with the scalar left null, and a card reading only the scalars
 *  would render blank on exactly the conflicts that are hardest to read. */
export interface DossierConflictRow {
  ip: string;
  field: DossierFieldName;
  kind: DossierConflictKind | null;
  first_seen_at: string | null;
  observations: number;
  last_prompted_at: string | null;
  prompt_count: number;
  snoozed_until: string | null;
  operator_value: string | null;
  operator_value_json: unknown;
  inferred_value: string | null;
  inferred_value_json: unknown;
  identity_rebound_at: string | null;
  /** Predates the Hosts screen and points at /entity/{ip}; link to /hosts/:ip. */
  href: string;
}

export interface DossierConflicts {
  /** Open disagreements past the observation threshold — the nudge count, in the
   *  detection-tuning `pending` shape the dashboard already renders. */
  pending: number;
  rows: DossierConflictRow[];
}

/** Network-wide dossier counts — the WHOLE table, never the page on screen.
 *
 * Mirrors DossierSummaryOut in soc_ai/api/webui/routes_dossier.py. It exists as
 * its own request precisely so the host list's KPI strip cannot be computed
 * from `DossierList.rows`: that is one SQL page of up to 5,000 hosts, and a
 * headline count taken off it would describe a fiftieth of the network. */
export interface DossierSummary {
  hosts: number;
  /** No clean build on record: never swept at all, or the last sweep errored. */
  never_built: number;
  /** Hosts whose `hostname` the RESOLVER will assert — an operator's value, or
   *  an inferred one past the confidence floor and inside the staleness window.
   *  A stored name the resolver withholds is not counted, so this agrees with
   *  the Hostname column in the table beneath it. */
  named: number;
  /** Hosts whose inference lane holds a value at the `hostlog` rung: an agent on
   *  the machine reporting about itself. Counts the OBSERVATION, so an operator
   *  override on the field does not hide it. */
  reporting: number;
  /** Open disagreements past the observation gate — the same count
   *  `DossierConflicts.pending` carries, from the same store predicate. */
  conflicts: number;
  /** Hosts per EFFECTIVE role — the operator's declaration first, else an
   *  inferred role the resolver would assert. Hosts with no resolved role join
   *  no bucket, so the values need not sum to `hosts`: the difference is the
   *  unresolved remainder the distribution bar draws in gray. */
  roles: Record<string, number>;
  /** Hosts whose inferred role is fresh but below the confidence gate, with no
   *  operator value. Unscored by role-scoped hunts. The role filter
   *  `__low_confidence__` lists the same set on the server. */
  roles_low_confidence?: number;
  /** Hosts whose inferred role is older than the staleness window, with no
   *  operator value. The role filter `__stale__` lists them. */
  roles_stale?: number;
  /** Hosts with a clean build older than the staleness window. */
  stale_hosts?: number;
  /** Hosts whose agent was reporting at the last build, where that build is
   *  older than the staleness window. Not in `reporting`. */
  reporting_stale?: number;
  /** The staleness window the counts apply, in hours. */
  staleness_hours?: number;
  /** The newest build stamp in the table; null when nothing has ever been swept. */
  last_built_at: string | null;
  /** Whether sweeps run on a schedule. Off by default, in which case these
   *  counts are only as fresh as the last manual Rebuild. */
  schedule_enabled: boolean;
  /** The classifier's closed role vocabulary (soc_ai.dossier.infer.ROLE_VOCABULARY).
   *  The host filter and the declare datalist read it from here so they offer
   *  every role the classifier can emit — not only the ones a host on the
   *  current page carries. Optional so an older server, or a mock, degrades to
   *  the frontend's ROLE_VOCABULARY fallback rather than an empty list. */
  role_vocabulary?: string[];
}

/** Network-sweep run state. `note` reads 'dossier disabled' when the master
 *  switch is off — nothing was started, and that is not an error. */
export interface DossierRefreshStatus {
  running: boolean;
  last_run: string | null;
  last_summary: Record<string, unknown> | null;
  note: string | null;
}

/** The sweep state that each signed-in user reads (GET /dossiers/sweep-health).
 *  It counts the errors and does not hold their text. */
export interface SweepHealth {
  running: boolean;
  degraded: boolean;
  last_run: string | null;
  error_count: number;
}

// ---- Machines (GET /api/v1/hosts) --------------------------------------------
// One row per MACHINE: a set of addresses soc-ai holds to be one device. The
// per-address dossier above stays; a machine sits on top of it. Mirrors the
// machine API contract (docs/dev/specs/2026-10-02-host-identity-design.md).

/** The columns the machine list sorts on. `address` sorts numerically. */
export type MachineSortKey =
  | 'name'
  | 'address'
  | 'role'
  | 'agent'
  | 'events'
  | 'first_seen'
  | 'last_seen'
  | 'findings'
  | 'attention';

export type SortDir = 'asc' | 'desc';

/** Where the machine name came from, strongest first. */
export type MachineNameSource = 'declared' | 'agent' | 'dhcp' | 'dns' | 'ntlm' | 'other';

/** The role state the server resolved. `low_confidence` and `stale` carry the
 *  withheld `guess`; `unknown` carries nothing. */
export type MachineRoleState = 'declared' | 'inferred' | 'low_confidence' | 'stale' | 'unknown';

export interface MachineAgent {
  id: string;
  name: string;
  os: string | null;
  last_report: string | null;
}

export interface MachineRole {
  value: string | null;
  label: string | null;
  confidence: number | null;
  state: MachineRoleState;
  guess: string | null;
  /** For a stale role: the age of the evidence, in hours. */
  stale_hours: number | null;
}

export interface MachineFlags {
  declared: boolean;
  conflict: boolean;
  broken: boolean;
  new: boolean;
  rebound: boolean;
}

export interface MachineName {
  value: string;
  source: string;
}

/** Fields a list row and the machine page share. */
interface MachineBase {
  key: string;
  href: string;
  name: string | null;
  name_source: MachineNameSource | null;
  names: MachineName[];
  primary_ip: string;
  address_count: number;
  container_count: number;
  agent: MachineAgent | null;
  role: MachineRole;
  events: number;
  first_seen: string | null;
  last_seen: string | null;
  flags: MachineFlags;
}

/** One machine in the list. `addresses` holds the first five, primary first. */
export interface MachineRow extends MachineBase {
  addresses: string[];
  /** The sweep error on the primary address of a machine with no clean
   *  build. Absent from an older server. */
  build_error?: string | null;
  /** The Findings column: true positive verdicts on the machine in the last
   *  `days` days, and the open leads that name it. Absent from an older
   *  server. */
  findings?: MachineFindings;
  /** Each count of the attention order with its window. `days` null means
   *  at any age. Absent from an older server. */
  true_positives?: MachineCount;
  open_leads?: MachineCount;
  waiting?: MachineCount;
  /** The open leads that wait on a decision, by the rule of Needs you. A part
   *  of `open_leads`. Absent from an older server. */
  leads_waiting?: MachineCount;
  departures?: MachineCount;
  /** The active campaign where the machine is a party: one that waits on a
   *  decision first, then the newest one. */
  campaign?: MachineCampaign | null;
  /** Where `last_seen` comes from: the grid read of the list, or the sweep. */
  last_seen_from?: 'grid' | 'sweep';
}

export interface MachineCount {
  count: number;
  days: number | null;
}

export interface MachineCampaign {
  id: number;
  title: string;
  href: string;
  decision: string | null;
  /** The party role of the machine in the campaign. An earlier server sends none.
   *  `named` is a machine that is no party, but a true positive investigation
   *  that names it waits on the decision of the campaign (walk 3, objects-x3). */
  role?: 'actor' | 'target' | 'both' | 'named' | null;
}

export interface MachineFindings {
  confirmed: number;
  open_leads: number;
  days: number;
}

/** The newest grid event of each address, read live in one search. An
 *  address with no record in the window is absent. */
export interface MachineLastEvents {
  events: Record<string, string>;
  window: string;
}

export interface MachineList {
  rows: MachineRow[];
  /** Machines that match, not the length of the page. */
  total: number;
  limit: number;
  offset: number;
  sort: MachineSortKey;
  dir: SortDir;
  /** The value the last seen sort read: the newest grid event, or the time
   *  of the last sweep. Null under any other sort, absent from an older
   *  server. */
  last_seen_source?: 'grid' | 'sweep' | null;
  /** The window of the findings, the departures and the new machines, ISO
   *  UTC. Absent on an older server. */
  window_since?: string | null;
  window_until?: string | null;
}

/** The cards above the list. Each count equals the `total` of the list call
 *  with the matching filter and `activity=all`. */
export interface MachineSummary {
  machines: number;
  addresses: number;
  with_agent: number;
  without_agent: number;
  new_7d: number;
  named: number;
  unnamed: number;
  /** Machines per role slug, plus the `unknown`, `low_confidence` and `stale`
   *  buckets. */
  roles: Record<string, number>;
  /** Each role the resolver withheld as a guess, with its machine count. The
   *  list filter `role=guess:<slug>` lists them. Absent on an older server. */
  role_guesses?: Record<string, number>;
  needs_attention: number;
  /** The clean builds older than the staleness window. With `never_built` it
   *  sums to `needs_attention`. Absent from an older server. */
  out_of_date?: number;
  conflicts: number;
  /** The machines with no clean build: never built, or the last build failed. */
  never_built: number;
  /** The part of `never_built` whose last build failed. Absent from an older
   *  server. */
  build_failed?: number;
  last_sweep_at: string | null;
  stale_hours: number | null;
  /** The days of events each sweep counts: the window of the Events column.
   *  Absent from an older server. */
  lookback_days?: number | null;
  /** The machines first seen in the window of the request. `new_7d` keeps
   *  the 7 days to now under any window. Absent on an older server. */
  new_in_window?: number;
  window_since?: string | null;
  window_until?: string | null;
}

export interface MachineResolve {
  key: string;
  primary_ip: string;
  matched: 'address' | 'name' | 'mac' | 'agent';
}

/** How soc-ai tied an address to its machine. */
export type MachineAddressKind = 'agent' | 'dhcp' | 'name' | 'network';

export interface MachineAddress {
  ip: string;
  kind: MachineAddressKind;
  primary: boolean;
  first_seen: string | null;
  last_seen: string | null;
  events: number;
}

export interface MachineContainer {
  ip: string;
  first_seen: string | null;
  last_seen: string | null;
  events: number;
}

/** One machine: every address, the containers, and the dossier of the primary
 *  address. */
export interface MachineDetail extends MachineBase {
  addresses: MachineAddress[];
  containers: MachineContainer[];
  macs: string[];
  merged_from: string[];
  dossier: Dossier;
  /** The active campaigns where the machine is a party, newest last event
   *  first. Absent on an older server. */
  campaigns?: HostCampaign[];
}

// ---- Host activity (live half of the host page) -----------------------------
// What a host is DOING, read off the grid on the request that renders it. The
// dossier above is swept and cached and keeps answering while Security Onion is
// down; this cannot, and the page fetches the two independently so only the half
// that failed degrades. Mirrors HostActivityOut in
// soc_ai/api/webui/routes_dossier.py.

/** The two windows the endpoint accepts. Closed, not the alerts console's free
 *  time picker: the volume histogram's bucket width is derived from it (hourly
 *  for 24h, daily for 7d), so anything else is a 422 rather than a silently
 *  re-bucketed chart. */
export type HostActivityRange = '24h' | '7d';

/** One address this host exchanged traffic with over the window. */
export interface HostPeer {
  ip: string;
  /** The peer's own dossier hostname, when the network knows it. */
  hostname: string | null;
  direction: 'in' | 'out' | 'both';
  ports: number[];
  events: number;
  /** An alert in the window names this peer — the one thing that makes a line on
   *  the peer graph worth following. */
  alerted: boolean;
  /** The key of the machine that holds the address, when the Hosts data
   *  holds it. Absent from an older server. */
  machine_key?: string | null;
}

/** One histogram bucket. The server sets NO extended_bounds, so the series does
 *  not necessarily span the whole window: a host quiet at the edges simply has
 *  fewer points, and nothing may assume a fixed bucket count. */
export interface VolumePoint {
  ts: string;
  events: number;
}

/** One account seen authenticating on this host in the window. */
export interface UserSeen {
  name: string;
  events: number;
  last_seen: string;
}

/** The most recent investigation naming this host. `verdict` is null while a run
 *  is still in flight — a live investigation is worth linking to before it has
 *  concluded anything. */
export interface LatestInvestigation {
  id: string;
  verdict: string | null;
  ts: string;
}

export interface HostActivity {
  /** The start of the window of the request, ISO UTC, and the bucket of the
   *  volume. Absent on an older server. */
  window_start?: string | null;
  interval?: 'hour' | 'day' | 'week' | null;
  peers: HostPeer[];
  volume: VolumePoint[];
  /** NULL, not `[]`, for an address the grid holds no host-log authentication
   *  documents for — and it is WINDOW-scoped, so a host that ships auth logs but
   *  was quiet reads null too. Screens must not turn it into a claim about the
   *  machine's logging that the query never proved. */
  users: UserSeen[] | null;
  alerts_7d: number;
  /** The alerts of the window the page asked for, 24 hours or 7 days. The
   *  Alerts card counts it. Absent from an older server: the card then
   *  reads `alerts_7d` and names 7 days. */
  alerts?: number;
  latest_investigation: LatestInvestigation | null;
  /** The server ranked and CUT the peer list — rows fell off the end. Decided
   *  by the backend from the pre-cut length; screens must not re-infer it from
   *  list lengths against a copied cap constant. */
  peers_truncated: boolean;
  /** Same contract for the account list. Always false when `users` is null:
   *  an absent list is not a cut one. */
  users_truncated: boolean;
  /** The flow datasets that held a connection record for this host, busiest
   *  first. Absent on an older server. */
  conn_datasets?: string[];
  /** The host-log datasets the users list reads. Absent on an older server. */
  auth_datasets?: string[];
  /** The time of the newest connection record in the window. Null when the
   *  window holds none. Absent on an older server. */
  newest_event?: string | null;
  /** The end of the window the server read: the server time of the read. The
   *  window starts 24 hours or 7 days before it. Absent on an older server. */
  window_end?: string | null;
}

// ── Saved list views ────────────────────────────────────────────────────────

/** The four list screens that can hold a saved view (backend:
 *  soc_ai/store/saved_views.SAVED_VIEW_SCREENS). */
export type SavedViewScreen = 'alerts' | 'investigations' | 'hunts' | 'hosts';

/** A screen's filter state, as stored. Opaque to the backend on purpose: the
 *  screen that writes a view is the screen that reads it back. */
export type SavedViewQuery = Record<string, unknown>;

/** One analyst's named filter set for one list screen. Server-held and
 *  per-user, so the view follows them between workstations. */
export interface SavedView {
  id: number;
  screen: SavedViewScreen;
  name: string;
  query: SavedViewQuery;
  created_at: string | null;
}

/** One Dashboard panel's slot on the 12 column grid, as the API carries it.
 *  `x` and `w` count columns, `y` and `h` count grid rows. */
export interface DashboardLayoutPanel {
  id: string;
  x: number;
  y: number;
  w: number;
  h: number;
}

/** GET/PUT /me/dashboard-layout. `panels` is null while the user keeps the
 *  shipped layout. */
export interface DashboardLayoutWire {
  panels: DashboardLayoutPanel[] | null;
  updated_at?: string | null;
}

// ── Preflight (setup-health) ────────────────────────────────────────────────
// Wave 1's doctor checks, minus the expensive fitness probe, cached
// server-side and exposed as a closed non-admin projection plus an
// admin-only detail read — see soc_ai/api/webui/routes_meta.py.

/** Closed projection any authenticated caller may read: GET /health/preflight.
 *  `status` is 'degraded' iff `failing` > 0 — a WARN never flips it. */
export interface PreflightSummary {
  status: 'green' | 'degraded';
  failing: number;
  warned: number;
  checked_at: string;
}

/** One doctor check's row, as the admin detail read returns it. `status` is
 *  the raw doctor grade ('PASS' | 'WARN' | 'FAIL' | 'INFO'), not narrowed to
 *  the summary's two-state projection. */
export interface PreflightRow {
  name: string;
  status: string;
  detail: string;
  hint: string;
}

/** GET /health/preflight/detail (admin, require_admin_api). */
export interface PreflightDetail {
  rows: PreflightRow[];
  checked_at: string;
}

// ── Audit chain verification (admin) ────────────────────────────────────────
// GET /config/audit/verify-chain (soc_ai/api/webui/routes_config.py) re-runs
// the tamper-evident hash chain check (soc_ai.audit.verify.verify_audit_chain,
// soc_ai.audit.chain.verify_chain) against the live ES audit index — the
// Diagnostics panel's "Verify audit chain" control, and what makes the
// Operate hub's "Audit chain" card promise real.
//
// NOT fail-soft like the checks above: an unreachable or partially-read audit
// index makes the backend RAISE (502/503) rather than answer, so a 200
// response's `ok: false` always means TAMPERED, never "could not check" — a
// caller must keep a thrown/rejected call and an `ok: false` result visually
// distinct (never render a request failure as "tampered", and never render
// tampered as success).

/** GET /config/audit/verify-chain (admin, require_admin_api). Mirrors
 *  soc_ai.audit.verify.ChainVerifyResult (+ `checked_at`, stamped by the
 *  route). `first_broken_seq` is non-null iff `ok` is false — that invariant
 *  is enforced server-side by verify_chain's own contract.
 *
 *  `epochs` / `first_broken_epoch_start`: the chain is verified PER EPOCH, cut
 *  at every process-restart boundary (a genesis `seq=0` record never links
 *  back to whatever epoch came before it — see the backend module docstring
 *  for the chain-head recovery bug, fixed 2026-08-17, that made a
 *  134-epoch chain a real prod shape rather than a hypothetical). `ok: true`
 *  with `epochs > 1` means "no tamper found within any restart's own trail" —
 *  a genuinely weaker claim than one unbroken chain, since cross-epoch
 *  linkage can never be checked, so every consumer renders it amber, distinct
 *  from both the single-epoch green success line and the capped-amber line.
 *  `first_broken_epoch_start` is set iff `ok` is false: `first_broken_seq`
 *  alone is ambiguous once more than one epoch exists (it resets to 0 at
 *  every genesis), so this is what actually locates a real break — the
 *  OLDEST one specifically (kept for compat with the single-break era).
 *
 *  `epochs_broken` / `newest_broken_epoch_start` / `latest_epoch_broken`:
 *  EVERY epoch is checked, never just the first broken one found — live prod
 *  (2026-08-21) found a REAL duplicate-seq artifact from the historic
 *  pre-1.2.8 write-side stale-head seq-reuse bug, mid-epoch, on top of the
 *  already-known genesis-reset fragmentation, and stopping at the first break
 *  could not answer "is anything MORE recent also broken" — see the backend
 *  module docstring. `epochs_broken` is the count; `newest_broken_epoch_start`
 *  names the MOST RECENT broken epoch specifically (distinct from
 *  `first_broken_epoch_start`, the oldest); `latest_epoch_broken` is True iff
 *  the temporally last epoch FETCHED was itself broken — computed the same
 *  way regardless of `capped`, but only trustworthy for "is the chain sound
 *  right now" reasoning when `capped` is false (a capped scan cannot vouch
 *  for epochs past its own prefix — the cap always truncates the NEWEST end,
 *  since the fetch is oldest-first). */
export interface AuditChainVerifyResult {
  ok: boolean;
  records_verified: number;
  first_broken_seq: number | null;
  first_seq: number | null;
  last_seq: number | null;
  capped: boolean;
  epochs: number;
  first_broken_epoch_start: string | null;
  epochs_broken: number;
  newest_broken_epoch_start: string | null;
  latest_epoch_broken: boolean;
  // WHAT broke, for the oldest and the newest broken epoch (null iff ok). A
  // position claimed twice by two concurrent writers and a record whose
  // content was edited after the fact are different emergencies, and the
  // verdict used to read the same for both. `*_detail` is one printable
  // sentence; `*_kind` is one of duplicate_seq / missing_seq / orphan_head /
  // relinked / content_altered.
  first_break_kind: string | null;
  first_break_detail: string | null;
  newest_break_kind: string | null;
  newest_break_detail: string | null;
  // The population behind the break rather than its first instance, and the
  // one printable sentence the CLI and the notification bell already render.
  // `blast_radius` is '' iff `ok`. Optional so a response from an older
  // backend still parses.
  duplicate_seqs?: number;
  extra_records?: number;
  max_claimants?: number;
  altered_records?: number;
  missing_seqs?: number;
  oldest_break_at?: string | null;
  newest_break_at?: string | null;
  break_kinds?: string[];
  blast_radius?: string;
  checked_at: string;
}
