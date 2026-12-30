import { NavArrow } from './ui/NavArrow';
import { StateChip as UiStateChip, type StateTone } from './ui/Chip';

import {
  ApiError,
  getAuditVerifySchedule,
  getAutoTriageStatus,
  getConfig,
  getDiscoveryScan,
  getDossierSweepHealth,
  getHuntSchedules,
  getHunts,
  getMaintenance,
  getNeedsYou,
  getQualityEvalStatus,
  getQualityTrend,
  type AuditVerifySchedule,
  type AutoTriageStatus,
  type DiscoveryScanStatus,
  type DossierSweepHealth,
  type HuntScheduleList,
  type Maintenance,
  type NeedsYou,
  type QualityEvalStatus,
  type QualityTrend,
} from '../lib/api';
import { ackPauseWords, openAckPause } from '../lib/ackPause';
import { huntOutcome } from '../lib/labels';
import { agoWords, timeLabel, utcStamp } from '../lib/timeRange';
import type { Config, HuntRow } from '../lib/types';
import { adminRead } from '../lib/adminRead';
import { useDemo } from '../lib/demo';
import { useAsync } from '../lib/useAsync';
import { AUDIT_FAILING } from '../lib/writeWords';
import { Panel, PanelHeader } from './Panel';
import { Freshness, LoadingState } from './States';
import { TimeText } from './TimeText';

// ---------------------------------------------------------------------------
// Scheduled jobs on the Status page (H1-D14, R5-I4).
//
// One row per job that runs with no operator: continuous Auto-Investigate, the
// dossier sweep, the discovery scan, the audit-chain check, the nightly eval
// and the backup. Two rows state a switch: automatic acknowledge, which acts at
// the end of an investigation, and the hunts that start by themselves (panel
// of 1.6.2, M11). The analytic sweep and the profile sweep are NOT here: the
// Analytics panel below owns both, row by row.
//
// Every row reads a route that already exists, except the audit-chain check,
// whose loop kept its state in memory with no route until GET
// /audit/verify-schedule. The switch and the interval of continuous
// Auto-Investigate and of the dossier sweep stand in their status answers, so an
// analyst reads On or Off (decision D-35 of the dogfood of 1.6.2). They come
// from GET /config only for an older server. That route is admin-only, as are
// the discovery, eval and backup reads. An analyst sees no row for those three:
// "Unknown" read as a fault of the job (dogfood 2, E-24). One line under the
// list names them. A read that failed for another reason keeps its row.
//
// The loader never rejects. Each read settles to a value, so a failed read
// turns its row "unknown" on the next poll. A rejecting loader would let
// useAsync keep the last-good rows through a failed background poll, and an
// "on" row would stand over a read that failed.
//
// Polls on the page's 5-minute cadence.
// ---------------------------------------------------------------------------

/** `recent` and `old` state the age of the newest backup archive, and `not
 *  found` states that soc-ai finds none. They are not the state of a job:
 *  soc-ai cannot see what starts the backup. */
export type JobState = 'on' | 'off' | 'running' | 'failed' | 'unknown' | 'recent' | 'old' | 'not found';

export interface JobRow {
  id: 'auto-investigate' | 'auto-ack' | 'auto-hunts' | 'dossier' | 'discovery' | 'audit' | 'eval' | 'backup';
  name: string;
  /** The cadence, shown only when the job is on. The backup row names who
   *  starts it in this place. */
  schedule: string | null;
  state: JobState;
  /** ISO time of the last run. Null: no run on record. Undefined: unknown. */
  lastRun: string | null | undefined;
  /** The row states a switch, so its last run cell is empty: "never" and
   *  "unknown" would both be false. */
  noLastRun?: boolean;
  /** The words of the last run cell in place of a time. */
  lastRunWords?: string;
  /** The last result in one short sentence. */
  result: string;
  /** The raw reason behind a failed result, for the title. */
  resultTitle: string | null;
  to: string;
}

type Settled<T> = { ok: true; data: T } | { ok: false; error: unknown };

export interface JobsRead {
  config: Settled<Config>;
  autoTriage: Settled<AutoTriageStatus>;
  dossier: Settled<DossierSweepHealth>;
  discovery: Settled<DiscoveryScanStatus>;
  audit: Settled<AuditVerifySchedule>;
  quality: Settled<QualityTrend>;
  qualityRun: Settled<QualityEvalStatus>;
  maintenance: Settled<Maintenance>;
  needsYou: Settled<NeedsYou>;
  schedules: Settled<HuntScheduleList>;
  hunts: Settled<HuntRow[]>;
}

/** The window of the hunt read. The route sends the newest 100 hunts, and a
 *  hunt in progress is some minutes old. */
const HUNTS_WINDOW_MS = 24 * 3_600_000;

async function settle<T>(p: Promise<T>): Promise<Settled<T>> {
  try {
    return { ok: true, data: await p };
  } catch (error) {
    return { ok: false, error };
  }
}

/** Every read at once. Never rejects: each failure is a value. */
export async function readJobs(): Promise<JobsRead> {
  const since = new Date(Date.now() - HUNTS_WINDOW_MS).toISOString();
  const [config, autoTriage, dossier, discovery, audit, quality, qualityRun, maintenance, needsYou, schedules, hunts] =
    await Promise.all([
      settle(adminRead(getConfig)),
      settle(getAutoTriageStatus()),
      settle(getDossierSweepHealth()),
      settle(adminRead(getDiscoveryScan)),
      settle(getAuditVerifySchedule()),
      settle(adminRead(getQualityTrend)),
      settle(adminRead(getQualityEvalStatus)),
      settle(adminRead(getMaintenance)),
      settle(getNeedsYou()),
      settle(getHuntSchedules()),
      settle(getHunts({ since })),
    ]);
  return {
    config,
    autoTriage,
    dossier,
    discovery,
    audit,
    quality,
    qualityRun,
    maintenance,
    needsYou,
    schedules,
    hunts,
  };
}

// ---- helpers ---------------------------------------------------------------

const READ_FAILED = 'soc-ai could not read this job.';

/** The result of a job whose read the server refused for the role. The panel
 *  shows no row for it. */
const ADMIN_ONLY = 'Only an admin can read this job.';

/** "Only an admin can read these jobs: A, B, and C." */
function adminOnlyWords(names: string[]): string {
  if (names.length === 1) return `Only an admin can read this job: ${names[0]}.`;
  const last = names[names.length - 1];
  const list = names.length === 2 ? names.join(' and ') : `${names.slice(0, -1).join(', ')}, and ${last}`;
  return `Only an admin can read these jobs: ${list}.`;
}

function readFailure(error: unknown): string {
  // The public demo refuses every admin read, and no visitor can sign in there.
  if (error instanceof ApiError && error.reason === 'demo_mode') {
    return 'The demo does not show this job.';
  }
  return error instanceof ApiError && error.status === 403
    ? ADMIN_ONLY
    : READ_FAILED;
}

function setting(read: Settled<Config>, key: string): boolean | number | string | undefined {
  if (!read.ok) return undefined;
  for (const g of read.data.groups) {
    for (const s of g.items) if (s.key === key) return s.value;
  }
  return undefined;
}

/** True when every switch is on, false when one is off, null when unknown. */
function switches(read: Settled<Config>, keys: string[]): boolean | null {
  let all = true;
  for (const key of keys) {
    const v = setting(read, key);
    if (typeof v !== 'boolean') return null;
    if (!v) all = false;
  }
  return all;
}

function numberSetting(read: Settled<Config>, key: string): number | null {
  const v = setting(read, key);
  return typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : null;
}

/** The switch and the interval that a status answer states. A value that an
 *  older server leaves out is null. */
function stated(enabled: boolean | null | undefined, interval: number | null | undefined) {
  return {
    enabled: typeof enabled === 'boolean' ? enabled : null,
    interval: typeof interval === 'number' && interval > 0 ? interval : null,
  };
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`;

/** "every 5 minutes", "every hour", "every 6 hours", "every day". */
export function everyWords(minutes: number): string {
  if (minutes % 1440 === 0) {
    const d = minutes / 1440;
    return d === 1 ? 'every day' : `every ${d} days`;
  }
  if (minutes % 60 === 0) {
    const h = minutes / 60;
    return h === 1 ? 'every hour' : `every ${h} hours`;
  }
  return minutes === 1 ? 'every minute' : `every ${minutes} minutes`;
}

/** Two intervals with no run: the earliest moment the time alone proves a
 *  missed run. The Analytics panel uses the same rule for its sweep. */
function overdue(lastRun: string | null | undefined, minutes: number | null, now: number): boolean {
  if (!lastRun || minutes === null) return false;
  const t = Date.parse(lastRun);
  return Number.isFinite(t) && now - t > 2 * minutes * 60_000;
}

type Outcome = 'ok' | 'failed' | 'never' | 'unknown';

function stateOf(enabled: boolean | null, running: boolean, outcome: Outcome): JobState {
  if (running) return 'running';
  if (enabled === false) return 'off';
  if (outcome === 'failed') return 'failed';
  if (outcome === 'unknown' || enabled === null) return 'unknown';
  return 'on';
}

interface Facts {
  enabled: boolean | null;
  intervalMinutes: number | null;
  running: boolean;
  lastRun: string | null | undefined;
  outcome: Outcome;
  result: string;
  resultTitle?: string | null;
  schedule?: string | null;
  /** The scheduled runs are paused. An old last run is then no missed run. */
  paused?: boolean;
  /** The moment to measure a missed run from, when it is later than the last run. */
  dueFrom?: string | null;
}

/** The later of two ISO moments. A missing or bad moment loses. */
function later(a: string | null | undefined, b: string | null | undefined): string | null | undefined {
  const tb = b ? Date.parse(b) : NaN;
  if (!Number.isFinite(tb)) return a;
  const ta = a ? Date.parse(a) : NaN;
  return Number.isFinite(ta) && ta >= tb ? a : b;
}

function finish(
  base: Pick<JobRow, 'id' | 'name' | 'to'>,
  f: Facts,
  now: number,
): JobRow {
  let { outcome, result } = f;
  let resultTitle = f.resultTitle ?? null;
  const every = f.intervalMinutes !== null ? everyWords(f.intervalMinutes) : null;
  if (f.enabled === true && !f.running && !f.paused && overdue(later(f.lastRun, f.dueFrom), f.intervalMinutes, now)) {
    outcome = 'failed';
    resultTitle = result;
    result = `The job is overdue. It runs ${every}.`;
  }
  return {
    ...base,
    schedule: f.enabled === true ? (f.schedule ?? every) : null,
    state: stateOf(f.enabled, f.running, outcome),
    lastRun: f.lastRun,
    result,
    resultTitle,
  };
}

// ---- the words of one sweep of Auto-Investigate ---------------------------
//
// A sweep is one pass of Auto-Investigate over the alerts, as in the glossary.
// The console had five names for it (dogfood of 1.6.2, WK-09). Status said
// "The last run found no alert to investigate." and the Dashboard said
// "0 investigated, 139 skipped." for one sweep (usability study 2026-11-22,
// E3). Both panels now read these words. `total` counts the alerts that the
// sweep set out to investigate, and `skipped` the alerts that it checked and
// left, so the two add up to the alerts that it checked.

/** "The last sweep checked 139 alerts. It investigated 0." */
export function lastSweepWords(s: Pick<AutoTriageStatus, 'total' | 'skipped' | 'hunted'>): string {
  return `The last sweep checked ${plural(s.total + s.skipped, 'alert')}. It investigated ${s.hunted}.`;
}

/** A sweep in progress. The Auto-Investigate panel of the same page gives the
 *  count. Each panel makes its own read, so two counts of one sweep stood on
 *  one screen (dogfood 2, WK2-05). */
const SWEEP_IN_PROGRESS = 'A sweep is in progress.';

// ---- one function per job -------------------------------------------------

function autoInvestigate(read: JobsRead, now: number): JobRow {
  const base = { id: 'auto-investigate', name: 'Continuous Auto-Investigate', to: '/config#triage-automation' } as const;
  const r = read.autoTriage;
  const own = r.ok ? stated(r.data.schedule_enabled, r.data.schedule_interval_minutes) : null;
  const enabled = own?.enabled ?? switches(read.config, ['auto_triage_schedule_enabled']);
  const intervalMinutes = own?.interval ?? numberSetting(read.config, 'auto_triage_schedule_interval_minutes');
  if (!r.ok) {
    return finish(base, { enabled, intervalMinutes, running: false, lastRun: undefined, outcome: 'unknown', result: readFailure(r.error) }, now);
  }
  const s = r.data;
  // A pause that ran out holds until a verdict. The next scheduled run comes
  // up to one interval after its end, so a missed run counts from there.
  // During a sweep the row keeps the finish of the last sweep: finished_at is
  // empty then, and the row read "running · never" (E3). An older server
  // sends no last_finished_at.
  const lastRun = s.last_finished_at !== undefined ? s.last_finished_at : s.finished_at;
  const facts = { enabled, intervalMinutes, running: s.active, lastRun, dueFrom: s.pause_ends };
  if (s.active) {
    return finish(base, { ...facts, outcome: 'ok', result: SWEEP_IN_PROGRESS }, now);
  }
  // Five failed investigations in a row pause the scheduled runs
  // (autotriage_health.py). On this row "sweep" is one scheduled pass, so the
  // count of failed alerts says "investigation".
  if (s.paused_until) {
    return finish(
      base,
      {
        ...facts,
        paused: true,
        outcome: 'failed',
        result: `Paused until ${utcStamp(s.paused_until)}. The last ${plural(s.failed_in_a_row ?? 0, 'investigation')} failed.`,
        resultTitle: s.alarm_error ?? null,
      },
      now,
    );
  }
  if (!s.finished_at) {
    return finish(base, { ...facts, outcome: 'never', result: 'No sweep since soc-ai started.' }, now);
  }
  if (s.degraded) {
    return finish(
      base,
      {
        ...facts,
        outcome: 'failed',
        result: 'The last sweep could not read the grid.',
        resultTitle: (s.grid_errors ?? []).join('. ') || null,
      },
      now,
    );
  }
  // Five failed investigations with one error in two hours open an alarm.
  if (s.alarm_error) {
    return finish(
      base,
      {
        ...facts,
        outcome: 'failed',
        result: `${plural(s.alarm_failures ?? 0, 'investigation')} failed with the same error.`,
        resultTitle: s.alarm_error,
      },
      now,
    );
  }
  // Alerts past auto_triage_retry_limit run again once each 6 hours.
  const atLimit = s.skipped_reasons?.retry_limit ?? 0;
  const limitNote = atLimit > 0 ? ` ${plural(atLimit, 'alert')} reached the retry limit.` : '';
  const limitOutcome: Outcome = atLimit > 0 ? 'failed' : 'ok';
  if (s.failed > 0) {
    return finish(
      base,
      {
        ...facts,
        outcome: 'failed',
        result: `${lastSweepWords(s)} ${plural(s.failed, 'investigation')} failed.${limitNote}`,
      },
      now,
    );
  }
  // A failed alert inside its retry limit waits, so the sweep found work it
  // held back. The note says so. "found no alert" would be a false all-clear.
  const waiting = s.skipped_reasons?.retry_wait ?? 0;
  const waitNote = waiting > 0 ? ` ${plural(waiting, 'failed alert')} ${waiting === 1 ? 'waits' : 'wait'} to retry.` : '';
  return finish(base, { ...facts, outcome: limitOutcome, result: `${lastSweepWords(s)}${waitNote}${limitNote}` }, now);
}

/** A row that states a switch: it has no cadence and no last run. */
function switchRow(base: Pick<JobRow, 'id' | 'name' | 'to'>, state: JobState, result: string): JobRow {
  return { ...base, schedule: null, state, lastRun: null, noLastRun: true, result, resultTitle: null };
}

/** Automatic acknowledge: a switch at the end of an investigation. It works
 *  with the scheduled sweeps off, so it has a row of its own. */
function autoAcknowledge(read: JobsRead, now: number): JobRow {
  const base = { id: 'auto-ack', name: 'Automatic acknowledge', to: '/config#triage-automation' } as const;
  const r = read.autoTriage;
  if (!r.ok) return switchRow(base, 'unknown', readFailure(r.error));
  const s = r.data;
  // An older server does not state the switch.
  if (typeof s.auto_ack_enabled !== 'boolean') return switchRow(base, 'unknown', READ_FAILED);
  if (!s.auto_ack_enabled) return switchRow(base, 'off', 'An analyst acknowledges each alert.');
  // An acknowledge that the audit trail refused, or that Security Onion did
  // not accept, pauses every automatic acknowledge (autotriage_health.WritePause).
  // The investigations go on, so this row names the pause and the alerts that
  // wait. A pause whose wait is over, with no alert that waits, pauses nothing.
  // The Auto-Investigate panel and the Alerts page state the same words
  // (lib/ackPause).
  const pause = openAckPause(s, now);
  if (pause) return switchRow(base, 'failed', ackPauseWords(pause));
  const at = typeof s.auto_ack_threshold === 'number' ? ` at confidence ${s.auto_ack_threshold} or higher` : '';
  return switchRow(base, 'on', `soc-ai acknowledges a false positive${at}. Some alerts wait for an analyst.`);
}

/** The alerts that automatic acknowledge leaves, for the fold of the panel. An
 *  analyst cannot read Settings, so Status states the hold that no confidence
 *  lifts (orchestrator._is_high_stakes_alert). A standing rule decision lifts it
 *  for its rule (orchestrator._standing_rule_decision). The list took three
 *  lines of the result cell (dogfood of 1.6.2, SS-22). */
const ACK_HOLDS =
  'Critical, malware and exploit alerts, and most High alerts, wait for an analyst. A standing rule decision removes this hold for its rule. Other checks can also hold an alert.';

/** The accounts of the hunts that start by themselves: AUTO_HUNT_ACTOR,
 *  CAMPAIGN_HUNT_ACTOR and the schedule loop of the server. A lead hunt that an
 *  analyst starts keeps the name of the analyst. */
const LEAD_HUNT_ACTORS = ['auto-hunt', 'campaign-hunt'];
const SCHEDULE_ACTOR = 'scheduler';

function scheduledHuntWords(master: boolean, schedulesOn: number): string {
  if (!master) return 'Scheduled hunts are off.';
  return schedulesOn > 0
    ? `Scheduled hunts are on, with ${plural(schedulesOn, 'schedule')}.`
    : 'Scheduled hunts are on, but no schedule is on.';
}

/** The newest ended hunt of the given accounts, when it failed. The stop of an
 *  analyst and a restart of soc-ai end a hunt too, and neither is a failure. */
function lastHuntFailed(hunts: HuntRow[], actors: string[]): HuntRow | null {
  const ended = hunts.filter(
    (h) => h.status !== 'running' && h.status !== 'investigating' && actors.includes(h.startedBy),
  );
  if (ended.length === 0) return null;
  const last = ended.reduce((a, b) => (Date.parse(b.ts) > Date.parse(a.ts) ? b : a));
  const failed = last.status === 'error' || (last.status === 'complete' && huntOutcome(last) === 'could_not_run');
  return failed ? last : null;
}

/** The hunts that start by themselves: from a lead, from a campaign and on a
 *  schedule. Three reads that an analyst can make give the two switches,
 *  the hunts in progress and a failure of the last one in the window. */
function autoHunts(read: JobsRead, demo: boolean): JobRow {
  const base = { id: 'auto-hunts', name: 'Automatic hunts', to: '/config#hunting' } as const;
  const { needsYou, schedules, hunts } = read;
  if (!needsYou.ok) return switchRow(base, 'unknown', readFailure(needsYou.error));
  if (!schedules.ok) return switchRow(base, 'unknown', readFailure(schedules.error));
  if (!hunts.ok) return switchRow(base, 'unknown', readFailure(hunts.error));
  const leadSwitch = needsYou.data.lead_auto_hunt;
  // An older server does not state the switch.
  if (typeof leadSwitch !== 'boolean') return switchRow(base, 'unknown', READ_FAILED);
  // The lead loop and the campaign loop return at once in the demo
  // (soc_ai/main.py), and the switch still reads on there. The store of the
  // demo holds a seeded lead hunt that stays in progress.
  const leads = leadSwitch && !demo;
  const actors = demo ? [SCHEDULE_ACTOR] : [...LEAD_HUNT_ACTORS, SCHEDULE_ACTOR];
  const running = hunts.data.filter(
    (h) => (h.status === 'running' || h.status === 'investigating') && actors.includes(h.startedBy),
  ).length;
  const master = schedules.data.masterSwitchEnabled;
  const schedulesOn = schedules.data.schedules.filter((x) => x.enabled).length;
  const words = [
    demo ? 'The demo starts no hunt from a lead or a campaign.' : `Lead and campaign hunts are ${leads ? 'on' : 'off'}.`,
    scheduledHuntWords(master, schedulesOn),
  ];
  if (running > 0) {
    words.unshift(`${plural(running, 'automatic hunt')} ${running === 1 ? 'is' : 'are'} in progress.`);
    return switchRow(base, 'running', words.join(' '));
  }
  const scheduled = master && schedulesOn > 0;
  // Only a source that is on now can make the row failed.
  const failed = lastHuntFailed(hunts.data, [...(leads ? LEAD_HUNT_ACTORS : []), ...(scheduled ? [SCHEDULE_ACTOR] : [])]);
  if (failed) {
    words.unshift(`The last automatic hunt failed. It started at ${utcStamp(failed.ts)}.`);
    return switchRow(base, 'failed', words.join(' '));
  }
  return switchRow(base, leads || scheduled ? 'on' : 'off', words.join(' '));
}

function dossier(read: JobsRead, now: number): JobRow {
  const base = { id: 'dossier', name: 'Dossier sweep', to: '/config#host-dossier' } as const;
  const r = read.dossier;
  const own = r.ok ? stated(r.data.schedule_enabled, r.data.schedule_interval_hours) : null;
  const enabled = own?.enabled ?? switches(read.config, ['dossier_enabled', 'dossier_schedule_enabled']);
  const hours = own?.interval ?? numberSetting(read.config, 'dossier_schedule_interval_hours');
  const intervalMinutes = hours !== null ? hours * 60 : null;
  if (!r.ok) {
    return finish(base, { enabled, intervalMinutes, running: false, lastRun: undefined, outcome: 'unknown', result: readFailure(r.error) }, now);
  }
  const s = r.data;
  const facts = { enabled, intervalMinutes, running: s.running, lastRun: s.last_run };
  if (s.running) return finish(base, { ...facts, outcome: 'ok', result: SWEEP_IN_PROGRESS }, now);
  if (!s.last_run) return finish(base, { ...facts, outcome: 'never', result: 'No sweep since soc-ai started.' }, now);
  if (s.degraded) {
    return finish(base, { ...facts, outcome: 'failed', result: `The last sweep recorded ${plural(s.error_count, 'error')}.` }, now);
  }
  return finish(base, { ...facts, outcome: 'ok', result: 'The last sweep finished with no error.' }, now);
}

function discoveryErrors(summary: Record<string, unknown> | null): string[] {
  const errors = summary?.errors;
  return Array.isArray(errors) ? errors.filter((e): e is string => typeof e === 'string') : [];
}

function discovery(read: JobsRead, now: number): JobRow {
  const base = { id: 'discovery', name: 'Discovery scan', to: '/config#discovery' } as const;
  const enabled = switches(read.config, ['discovery_enabled', 'discovery_schedule_enabled']);
  const hours = numberSetting(read.config, 'discovery_schedule_interval_hours');
  const intervalMinutes = hours !== null ? hours * 60 : null;
  const r = read.discovery;
  if (!r.ok) {
    return finish(base, { enabled, intervalMinutes, running: false, lastRun: undefined, outcome: 'unknown', result: readFailure(r.error) }, now);
  }
  const s = r.data;
  const facts = { enabled, intervalMinutes, running: s.running, lastRun: s.last_scan };
  if (s.running) return finish(base, { ...facts, outcome: 'ok', result: 'A scan is in progress.' }, now);
  if (!s.last_scan) return finish(base, { ...facts, outcome: 'never', result: 'No scan since soc-ai started.' }, now);
  const errors = discoveryErrors(s.last_summary);
  if (errors.length > 0) {
    return finish(
      base,
      { ...facts, outcome: 'failed', result: `The last scan recorded ${plural(errors.length, 'error')}.`, resultTitle: errors.join(' ') },
      now,
    );
  }
  return finish(base, { ...facts, outcome: 'ok', result: 'The last scan finished with no error.' }, now);
}

function audit(read: JobsRead, now: number): JobRow {
  const base = { id: 'audit', name: 'Audit chain check', to: '/config#audit-trail' } as const;
  const r = read.audit;
  if (!r.ok) {
    const enabled = switches(read.config, ['audit_verify_schedule_enabled']);
    const hours = numberSetting(read.config, 'audit_verify_schedule_interval_hours');
    return finish(
      base,
      { enabled, intervalMinutes: hours !== null ? hours * 60 : null, running: false, lastRun: undefined, outcome: 'unknown', result: readFailure(r.error) },
      now,
    );
  }
  const s = r.data;
  const facts = { enabled: s.enabled, intervalMinutes: s.interval_hours * 60, running: false, lastRun: s.last_run };
  if (s.broken) {
    return finish(
      base,
      { ...facts, outcome: 'failed', result: 'The last check found a break in the chain.', resultTitle: s.detail },
      now,
    );
  }
  if (!s.last_run) return finish(base, { ...facts, outcome: 'never', result: 'No check since soc-ai started.' }, now);
  if (s.last_outcome === 'not_checked') {
    return finish(
      base,
      { ...facts, outcome: 'unknown', result: 'The last check could not read the audit index.' },
      now,
    );
  }
  if (s.last_outcome === 'writes_failing') {
    return finish(
      base,
      {
        ...facts,
        outcome: 'failed',
        result: `The audit index holds no record for the window. ${AUDIT_FAILING}`,
      },
      now,
    );
  }
  // A window with no record and no failed write proves nothing. The row read
  // "intact" for a day (review 2026-12-12, round 3).
  if (s.last_outcome === 'empty') {
    return finish(
      base,
      { ...facts, outcome: 'unknown', result: 'The audit index holds no record for the window.' },
      now,
    );
  }
  if (s.last_outcome === 'intact') {
    return finish(base, { ...facts, outcome: 'ok', result: 'The last check found the chain intact.' }, now);
  }
  // An older server keeps no outcome. It stamps a check that could not read
  // the index like a clean one, so this row says what is on record.
  return finish(
    base,
    {
      ...facts,
      outcome: 'ok',
      result: 'No break is on record since soc-ai started.',
      resultTitle: 'soc-ai keeps no result for a check that could not read the audit index.',
    },
    now,
  );
}

function nightlyEval(read: JobsRead, now: number): JobRow {
  const base = { id: 'eval', name: 'Nightly quality eval', to: '/config#quality' } as const;
  const enabled = switches(read.config, ['eval_nightly_enabled']);
  const hour = setting(read.config, 'eval_nightly_hour_utc');
  const schedule = typeof hour === 'number' ? `every day at ${String(hour).padStart(2, '0')}:00 UTC` : 'every day';
  const running = read.qualityRun.ok && read.qualityRun.data.running;
  const r = read.quality;
  if (!r.ok) {
    return finish(base, { enabled, intervalMinutes: 1440, running, lastRun: undefined, outcome: 'unknown', result: readFailure(r.error), schedule }, now);
  }
  const f = r.data.freshness;
  const facts = { enabled, intervalMinutes: 1440, running, lastRun: f.last_attempt_at, schedule };
  if (running) return finish(base, { ...facts, outcome: 'ok', result: 'An eval is in progress.' }, now);
  if (!f.last_attempt_at) return finish(base, { ...facts, outcome: 'never', result: 'No eval is on record.' }, now);
  if (f.last_exit_code === 0) {
    const newest = r.data.points[r.data.points.length - 1];
    return finish(
      base,
      {
        ...facts,
        outcome: 'ok',
        result: newest?.alarmed ? 'The last eval raised a quality alarm.' : 'The last eval wrote a trend point.',
      },
      now,
    );
  }
  if (f.last_exit_code === 2) {
    return finish(base, { ...facts, outcome: 'ok', result: 'The last eval found no alert to grade.', resultTitle: f.last_detail }, now);
  }
  return finish(base, { ...facts, outcome: 'failed', result: 'The last eval failed.', resultTitle: f.last_detail }, now);
}

function fmtSize(bytes: number): string {
  if (bytes >= 1 << 30) return `${(bytes / (1 << 30)).toFixed(1)} GiB`;
  if (bytes >= 1 << 20) return `${(bytes / (1 << 20)).toFixed(1)} MiB`;
  if (bytes >= 1 << 10) return `${(bytes / (1 << 10)).toFixed(0)} KiB`;
  return `${bytes} B`;
}

// The limit of the doctor row (soc_ai/doctor.py, _BACKUP_STALE_AFTER), so
// Setup health and this row agree on the same archive.
const BACKUP_OLD_MS = 48 * 3_600_000;

/** The row states what the files prove. A host job or a person starts the
 *  backup, and soc-ai cannot see the schedule of the host. */
function backup(read: JobsRead, now: number): JobRow {
  const row = (state: JobState, lastRun: string | null | undefined, result: string): JobRow => ({
    id: 'backup',
    name: 'Backup',
    schedule: 'started outside soc-ai',
    state,
    lastRun,
    result,
    resultTitle: null,
    to: '/config#maintenance',
  });
  const r = read.maintenance;
  if (!r.ok) return row('unknown', undefined, readFailure(r.error));
  // No archive is no evidence either way: a job can write to another
  // directory. So the time cell says "none", and not "never". "Unknown" is
  // for a read that failed (dogfood 2, SS-22).
  const newest = r.data.backups[0];
  if (!newest) return { ...row('not found', null, 'soc-ai finds no backup archive.'), lastRunWords: 'none' };
  const age = now - Date.parse(newest.modified);
  if (Number.isFinite(age) && age > BACKUP_OLD_MS) {
    return row('old', newest.modified, `The newest archive is ${agoWords(newest.modified).replace(/ ago$/, '')} old.`);
  }
  return row('recent', newest.modified, `The newest archive is ${fmtSize(newest.size_bytes)}.`);
}

/** The rows, in a fixed order. */
export function jobRows(read: JobsRead, demo: boolean, now = Date.now()): JobRow[] {
  return [
    autoInvestigate(read, now),
    autoAcknowledge(read, now),
    autoHunts(read, demo),
    dossier(read, now),
    discovery(read, now),
    audit(read, now),
    nightlyEval(read, now),
    backup(read, now),
  ];
}

// ---- render ----------------------------------------------------------------

/** The tone of each state, under the colour roles of the design system:
 *  green is healthy, amber waits, red is a failure, and the rest is neutral. */
export const JOB_TONE: Record<JobState, StateTone> = {
  on: 'ok',
  running: 'info',
  off: 'neutral',
  failed: 'threat',
  unknown: 'neutral',
  recent: 'ok',
  old: 'waits',
  'not found': 'neutral',
};

function StateChip({ state }: { state: JobState }) {
  return (
    <UiStateChip tone={JOB_TONE[state]} className="w-fit">
      {/* The wire word stays the text. The chip shows it in sentence case. */}
      <span data-testid="job-state" className="inline-block first-letter:uppercase">
        {state}
      </span>
    </UiStateChip>
  );
}

function LastRun({ iso, words }: { iso: string | null | undefined; words?: string }) {
  if (words || iso === undefined) {
    return (
      <span data-testid="job-last-run" className="text-faint">
        {words ?? 'unknown'}
      </span>
    );
  }
  const { text, title } = timeLabel(iso);
  return (
    <span data-testid="job-last-run" className="text-dim" title={title || undefined}>
      {text}
    </span>
  );
}

const GRID = 'md:grid md:grid-cols-[minmax(170px,220px)_88px_84px_1fr_auto] md:items-baseline md:gap-3';

/** `settingsLinks` is false for a known role that cannot open Settings: each
 *  link opened a refusal there (dogfood of 1.6.2, SS-01). */
export function StatusJobsPanel({ settingsLinks = true }: { settingsLinks?: boolean } = {}) {
  const demo = useDemo();
  const read = useAsync(readJobs, [], { refetchInterval: 300_000 });
  const all = read.data ? jobRows(read.data, demo) : null;
  const rows = all?.filter((r) => r.result !== ADMIN_ONLY);
  const adminOnly = (all ?? []).filter((r) => r.result === ADMIN_ONLY).map((r) => r.name);
  const triage = read.data?.autoTriage;
  const ackOn = triage?.ok === true && triage.data.auto_ack_enabled === true;
  return (
    <Panel className="md:col-span-2">
      <PanelHeader
        title="Scheduled jobs"
        right={<Freshness at={read.lastUpdated} />}
      />
      {!rows ? (
        <LoadingState label="Reading the scheduled jobs" />
      ) : (
        <>
          <div
            aria-hidden
            className={`label-caps hidden border-b border-border px-4 py-1.5 ${GRID}`}
          >
            <span>Job</span>
            <span>State</span>
            <span>Last run</span>
            <span>Last result</span>
            <span />
          </div>
          <ul className="divide-y divide-border">
            {rows.map((r) => (
              <li
                key={r.id}
                data-testid="status-job"
                className={`flex flex-col gap-1.5 px-4 py-2.5 text-body ${GRID}`}
              >
                <div className="min-w-0">
                  <div data-part="name" className="font-semibold text-text-2">
                    {r.name}
                  </div>
                  {r.schedule && <div className="text-meta text-faint">{r.schedule}</div>}
                </div>
                <StateChip state={r.state} />
                {/* The empty cell keeps the columns in line. */}
                {r.noLastRun ? <span aria-hidden className="hidden md:block" /> : <LastRun iso={r.lastRun} words={r.lastRunWords} />}
                <div
                  data-testid="job-result"
                  className="min-w-0 break-words text-text-2"
                  title={r.resultTitle ?? undefined}
                >
                  <TimeText text={r.result} />
                </div>
                {settingsLinks && (
                  <NavArrow to={r.to} aria-label={`Open the ${r.name} setting`} className="w-fit">
                    Setting
                  </NavArrow>
                )}
              </li>
            ))}
          </ul>
          {adminOnly.length > 0 && (
            <p data-testid="jobs-admin-only" className="border-t border-border px-4 py-2.5 text-meta text-dim">
              {adminOnlyWords(adminOnly)}
            </p>
          )}
          {/* Closed at the end of the panel (design rule 3, review
              2026-12-05). */}
          <details data-testid="jobs-explainer" className="border-t border-border px-4 py-3">
            <summary className="cursor-pointer text-meta font-medium text-dim hover:text-text">
              About these jobs
            </summary>
            <p className="mt-2 max-w-[80ch] text-meta text-faint">
              soc-ai runs these jobs with no operator, except the backup. A host job or a person
              starts the backup. The Analytics panel shows the analytic sweep and the profile sweep. soc-ai keeps most of these times in memory. A restart clears
              them.
            </p>
            {ackOn && (
              <p data-testid="jobs-ack-holds" className="mt-2 max-w-[80ch] text-meta text-faint">
                {ACK_HOLDS}
              </p>
            )}
          </details>
        </>
      )}
    </Panel>
  );
}
