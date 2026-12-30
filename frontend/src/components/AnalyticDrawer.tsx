import { X } from 'lucide-react';
import { Fragment, useEffect, useState } from 'react';
import { Button } from './ui/Button';
import { firstSentence } from '../lib/text';
import { Link, useNavigate } from 'react-router-dom';

import {
  getAnalytic,
  getHuntCatalog,
  setAnalyticStatus,
  startHuntConsole,
  type AnalyticBreach,
  type AnalyticDailyLimit,
  type AnalyticDetail,
  type AnalyticRow,
  type HuntCatalog,
  type HuntCatalogSpec,
} from '../lib/api';
import { STARTED_HUNT, demoRefusal, isDemoSentence, useDemo } from '../lib/demo';
import { useDemoCopy } from '../lib/demoCopy';
import {
  BLIND_NO_DATA,
  BLIND_RUN_TITLE,
  FAILED_TITLE,
  NO_HUNT_LINE,
  NOT_RUNNING_TITLE,
  type RunState,
  UNMEASURED_TITLE,
  WAITING_TITLE,
  appliesWord,
  blindWords,
  huntCanRun,
  intervalWords,
  methodWord,
  runsInProfileSweep,
  sourceWord,
  specRunState,
  statusLabel,
  statusWord,
} from '../lib/analyticRuns';
import { entityPath } from '../lib/entityPath';
import { plural } from '../lib/plural';
import { windowHitWords } from '../lib/hitCounts';
import { ago, timeTitle } from '../lib/timeRange';
import { AnalyticPins } from './AnalyticPins';
import {
  APPROVE_LIMIT_INVALID,
  CHIP_CANDIDATE,
  CHIP_HELD_BY_SYSTEM,
  CHIP_IN_LEAD,
  CHIP_LIVE,
  CHIP_LOCAL,
  CHIP_NO_BENIGN_BASELINE,
  CHIP_RETIRED,
  CHIP_SHADOW,
  CHIP_SHIPPED,
  CHIP_SHIPPED_IN_SHADOW,
  CHIP_SYSTEM_CHANGE,
  CHIP_VERSION,
  LEDGER_DISMISSED,
  LEDGER_HUNTED_PROMOTED,
  LEDGER_LEADS,
  LEDGER_OBSERVATIONS,
  LEDGER_VERSION,
  approveLargestDayLine,
  approveLimitFieldHint,
  approveLimitLine,
  approveLimitSetByLine,
} from '../lib/tooltips';
import { useAsync } from '../lib/useAsync';
import { Definition } from './Definition';
import { FIXED_WINDOW_SENTENCE } from './FixedWindowNote';
import { Drawer } from './Drawer';
import { GapHoldNote } from './GridGapReview';
import { LoadingInline } from './States';
import { PressError } from './PressError';

// ---------------------------------------------------------------------------
// One analytic, its history and what it earned.
//
// An analytic earns its place if it feeds confirmed leads at a cost the grid
// can afford. The ledger is the evidence for that judgement, so the drawer
// puts it beside the version history: a retirement is taken here, and it is
// taken on both.
//
// The ledger is computed on read and never stored. A stored figure is correct
// on the night the job ran and wrong every night the job is missed, and a
// retirement taken on a stale number retires the wrong analytic.
// ---------------------------------------------------------------------------

/** One sentence for coverage, wherever coverage is read. The drawer said
 *  "prior run" and "plane", and the tab beside it said "profile run" and
 *  "telemetry", for the same two numbers. */
export const COVERAGE_TITLE =
  'The last profile sweep, in entity evaluations. measured means soc-ai scored the entity ' +
  `against its baseline. blind: ${BLIND_NO_DATA} The host has no baseline, no confident ` +
  'role, or no telemetry on the grid that can answer.';

/** The ring of an analytic whose newest run saw nothing, or whose earlier
 *  runs of the day failed: a plain state, in the dim neutral. */
export const UNSEEN_RING = 'rgb(var(--dim))';

/** The dot of an analytic whose newest run failed. */
const FAILED_COLOR = '#f04438';

export const STATUS_COLOR: Record<string, string> = {
  live: '#3fb950',
  shadow: '#d29922',
  candidate: '#4b8bf5',
  retired: '#8b949e',
};

/** One sentence per status, from the tooltip copy. The drawer, the Analytics
 *  tab and the hit card read the same words for one status. */
export const STATUS_TITLE: Record<string, string> = {
  live: CHIP_LIVE,
  shadow: CHIP_SHADOW,
  candidate: CHIP_CANDIDATE,
  retired: CHIP_RETIRED,
};

/** The failed runs of the last 24 h of one analytic. */
export interface FailedRuns {
  failed: number;
  runs: number;
}

/** "22 of 25 sweeps failed in 24 h." */
function failedRunsSentence(f: FailedRuns): string {
  return `${f.failed} of ${plural(f.runs, 'sweep')} failed in 24 h.`;
}

/** The failed runs of the day from the catalog, or null when none failed. */
export function failedRunsOf(sweep: SweepFacts | null): FailedRuns | null {
  const failed = sweep?.spec.failed_24h ?? 0;
  if (!sweep || failed <= 0) return null;
  return { failed, runs: Math.max(failed, sweep.spec.sweeps_24h) };
}

/** The status dot. `running` false means the loop that runs the analytic is
 *  off or has not run: the dot goes grey and the word says so. A green "live"
 *  over an analytic no sweep has run is a false all-clear. */
export function StatusDot({
  status,
  running,
  every,
  failedRuns = null,
}: {
  status: string;
  running?: RunState;
  /** How often the loop runs, as words: "every hour". */
  every?: string;
  /** The failed runs of the day. A newest run that completed after 22
   *  failed runs read as a green "live" (dogfood 2026-10-19, V1-H6). */
  failedRuns?: FailedRuns | null;
}) {
  const live = status === 'live' || status === 'shadow';
  const idle = (running === false || running === 'waiting') && live;
  // A failed, blind or unmeasured newest run. The dot keeps no green: a
  // failed run reads red, and a run that saw nothing reads as a dim ring.
  // Amber marks a wait on the analyst, and a blind run is a state of the
  // grid (review 2026-12-05, hunt-f12). The words say which state.
  const failed = live && running === 'failed';
  const unseen = live && (running === 'blind' || running === 'unmeasured');
  // The newest run completed, and earlier runs of the day failed.
  const dayFailed = live && running === true && failedRuns !== null && failedRuns.failed > 0;
  const title = failed
    ? FAILED_TITLE
    : dayFailed && failedRuns
      ? `The last sweep of this analytic completed. ${failedRunsSentence(failedRuns)} ` +
        'A failed sweep reads no document. A zero here does not show a clean grid.'
    : running === 'blind' && live
      ? BLIND_RUN_TITLE
      : running === 'unmeasured' && live
        ? UNMEASURED_TITLE
        : !idle
          ? STATUS_TITLE[status]
          : running === 'waiting'
            ? WAITING_TITLE
            : NOT_RUNNING_TITLE;
  return (
    // The words wrap under themselves in a narrow column, and the dot stays
    // on the first line (review 2026-12-06, hunt-w11).
    <span
      className="inline-flex items-start gap-1.5"
      title={title}
      data-testid="status-dot"
      data-run={typeof running === 'string' ? running : dayFailed ? 'failed_runs' : undefined}
    >
      <span
        className="mt-1.5 h-[7px] w-[7px] flex-none rounded-full"
        style={
          failed
            ? { background: FAILED_COLOR }
            : unseen || dayFailed
              ? { border: `1.5px solid ${UNSEEN_RING}` }
              : idle
                ? { border: `1.5px solid ${STATUS_COLOR[status]}` }
                : { background: STATUS_COLOR[status] ?? 'rgb(var(--sev-info))' }
        }
      />
      {dayFailed && failedRuns
        ? `${statusWord(status)}, ${failedRuns.failed} of ${plural(failedRuns.runs, 'sweep')} failed`
        : statusLabel(status, running, every)}
    </span>
  );
}

/** One line per breach on a system demotion: the number the hold read and the
 *  budget or the floor it read it against. A rule this console does not know
 *  still prints its numbers, so a newer server never shows an empty line. */
export function breachLine(breach: AnalyticBreach): string {
  if (breach.rule === 'fire_budget') {
    const hours = typeof breach.window_hours === 'number' ? breach.window_hours : 24;
    return `${breach.hits ?? '?'} hits in ${hours} h · daily hit limit ${breach.budget ?? '?'}`;
  }
  if (breach.rule === 'precision_floor') {
    const precision = typeof breach.precision === 'number' ? breach.precision.toFixed(2) : '?';
    const floor = typeof breach.floor === 'number' ? breach.floor.toFixed(2) : '?';
    return (
      `precision ${precision} on ${breach.decided ?? '?'} hunted leads · ` +
      `${breach.reached ?? '?'} reached a finding or an investigation · floor ${floor}`
    );
  }
  const numbers = Object.entries(breach)
    .filter(([, value]) => typeof value === 'number')
    .map(([key, value]) => `${key.replace(/_/g, ' ')} ${value}`);
  return [breach.rule.replace(/_/g, ' '), ...numbers].join(' · ');
}

/** The actor on the version row that the catalog load writes when a shipped
 *  analytic ships in shadow. The backend holds it as CATALOG_ACTOR. */
const CATALOG_ACTOR = 'system:catalog';

const REASON_PLACEHOLDER: Record<string, string> = {
  live: 'Why it goes live',
  retired: 'Why it is retired',
  shadow: 'Why it runs in shadow',
  discard: 'Why you discard it',
};

/** The status each asked action moves to. Discard retires a candidate. */
const ASK_TARGET: Record<string, string> = { discard: 'retired' };

/** The shadow record an approval is taken on. */
export interface ShadowRecord {
  sweeps: number;
  /** The new hits since the shadow began, by the rule of every surface. */
  hits: number;
  /** ISO time the shadow began, or null when none is on record. */
  since?: string | null;
  /** ISO time the shadow week ends, or null when no shadow start is on record. */
  endsAt: string | null;
}

/** The record the server sent on the analytic, or null when it sent none. */
export function shadowRecordOf(a: Partial<AnalyticDetail>): ShadowRecord | null {
  if (a.shadow_sweeps == null && a.shadow_ends_at == null) return null;
  return {
    sweeps: a.shadow_sweeps ?? 0,
    hits: a.shadow_hits ?? 0,
    since: a.shadow_since ?? null,
    endsAt: a.shadow_ends_at ?? null,
  };
}

/** True while the shadow week still runs. */
export function shadowWeekOpen(record: ShadowRecord | null, now = Date.now()): boolean {
  return !!record?.endsAt && Date.parse(record.endsAt) > now;
}

/** "Shadow record: 0 sweeps, 0 new hits since 2026-10-05 UTC. The shadow
 *  week ends on 2026-10-12 UTC." The hits are new hits: first seen since the
 *  shadow began (WI2). */
export function shadowRecordLine(record: ShadowRecord, now = Date.now()): string {
  const since = record.since ? ` since ${record.since.slice(0, 10)} UTC` : '';
  const head = `Shadow record: ${plural(record.sweeps, 'sweep')}, ${plural(record.hits, 'new hit')}${since}.`;
  if (!record.endsAt) return head;
  // The UTC day, with the zone named (round 3 part 2, P1).
  const day = `${record.endsAt.slice(0, 10)} UTC`;
  return shadowWeekOpen(record, now)
    ? `${head} The shadow week ends on ${day}.`
    : `${head} The shadow week ended on ${day}.`;
}

/** The label of the limit field at Approve. */
const APPROVE_LIMIT_LABEL = 'New daily hit limit';

/** The words beside the shadow badge of an analytic that soc-ai moved. The
 *  hits view reads them. */
export const MOVED_BY_SOC_AI = 'Paused by soc-ai';

/** The value the limit field opens with: the largest count of one day in the
 *  last 7 days when it is above the limit in force, and empty otherwise. */
export function limitPrefill(limit: AnalyticDailyLimit | null | undefined): string {
  return limit && limit.largest_day_7d > limit.limit ? String(limit.largest_day_7d) : '';
}

/** The limit an approval sends. `undefined`: the field is empty or holds the
 *  limit in force, and the approval keeps that limit. `null`: the field holds
 *  no whole number of 1 or more. The server refuses a limit under the file. */
export function limitToSend(
  value: string,
  limit: AnalyticDailyLimit | null | undefined,
): number | undefined | null {
  const text = value.trim();
  if (!limit || text === '') return undefined;
  const n = Number(text);
  if (!Number.isInteger(n) || n < 1) return null;
  return n === limit.limit ? undefined : n;
}

/** The daily hit limit at an approval: the count against the limit, and a
 *  field for a new limit. The Approve control and the Approve of the hits
 *  block show the same lines. */
export function ApprovalLimit({
  limit,
  value,
  onValue,
}: {
  limit: AnalyticDailyLimit;
  value: string;
  onValue: (value: string) => void;
}) {
  const invalid = limitToSend(value, limit) === null;
  return (
    <div data-testid="approve-daily-limit" className="flex flex-col gap-1 text-meta text-dim">
      <div data-testid="approve-daily-limit-line">{approveLimitLine(limit.count_24h, limit.limit)}</div>
      {limit.set_by && <div>{approveLimitSetByLine(limit.set_by, limit.file_limit)}</div>}
      {limit.largest_day_7d > limit.limit && <div>{approveLargestDayLine(limit.largest_day_7d)}</div>}
      <label className="flex flex-wrap items-center gap-2">
        <span className="font-semibold text-text-2">{APPROVE_LIMIT_LABEL}</span>
        <input
          data-testid="approve-daily-limit-input"
          type="number"
          inputMode="numeric"
          min={limit.file_limit}
          step={1}
          value={value}
          placeholder={String(limit.limit)}
          onChange={(e) => onValue(e.target.value)}
          className="w-[90px] rounded-control border border-border bg-surface-2 px-2 py-1 tabular-nums"
        />
        <span className="text-faint">{approveLimitFieldHint(limit.limit, limit.file_limit)}</span>
      </label>
      {invalid && (
        <div role="alert" className="text-warn">
          {APPROVE_LIMIT_INVALID}
        </div>
      )}
    </div>
  );
}

/** The analyst actions on one analytic. Shared by the Analytics tab and this
 *  drawer, so one analytic offers one set of actions wherever it is read.
 *
 *  A transition that changes what runs asks for a reason first. The sharpening
 *  loop reads the reason later, and a retirement with no reason is an analytic
 *  that disappeared. */
/** What the analyst does about a hold, in the names of the two controls below it. */
const HELD_NEXT_STEP =
  'Read the evidence under Status changes. Then select Approve or Reject. Approve puts the analytic ' +
  'back to live. Reject retires it. soc-ai does neither.';

/** What Hunt with this starts, in the hover. */
export const HUNT_WITH_THIS_EFFECT =
  'The hunt runs this analytic over the last 30 days and investigates each entity that it returns. It starts at once and takes some minutes. The hunt page opens.';
/** The confirm, short, because it opens in the narrow Actions column. */
export const HUNT_WITH_THIS_CONFIRM = 'The hunt starts at once. It reads the last 30 days.';

/** The demo starts no hunt with an analytic. The demo with no copies opens a
 *  sample hunt on another subject, and the other one has none to open. */
export const DEMO_HUNT_WITH_THIS_SAMPLE = 'The demo starts no new hunt. This button opens a sample hunt.';
export const DEMO_HUNT_WITH_THIS_NONE =
  'The demo has no sample hunt for this analytic. Open the Hunts page and press New hunt to see the questions that have a sample hunt.';

export function AnalyticActions({
  analytic,
  onChanged,
  compact,
  onRefused,
  rowName,
}: {
  analytic: AnalyticRow;
  onChanged?: () => void;
  compact?: boolean;
  /** Takes the sentence of a demo refusal, or null. The row of a table shows
   *  it over its whole width, because the Actions column is narrow. */
  onRefused?: (text: string | null) => void;
  /** The name of the row in a table, for the names of the buttons. */
  rowName?: string;
}) {
  const named = (words: string) => rowName && `${words}: ${rowName}`;
  const demo = useDemo();
  const { mode } = useDemoCopy();
  const noHunt = demo && mode === 'open';
  const effect = !demo ? HUNT_WITH_THIS_EFFECT : noHunt ? DEMO_HUNT_WITH_THIS_NONE : DEMO_HUNT_WITH_THIS_SAMPLE;
  const navigate = useNavigate();
  const [asking, setAsking] = useState<string | null>(null);
  const [why, setWhy] = useState('');
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);
  const refused = onRefused && failed && isDemoSentence(failed) ? failed : null;
  useEffect(() => onRefused?.(refused), [onRefused, refused]);
  // Hunt with this asks first and states what the press starts, as Hunt again
  // does on a lead. The press started a hunt of 3 to 10 minutes at the first
  // click (review 2026-12-06, hunt-x4).
  const [confirmHunt, setConfirmHunt] = useState(false);
  // A hunt runs the analytic with `t_run_analytic`, which runs a `match`
  // analytic only. The control on a profile or a model analytic started a
  // hunt whose first step failed.
  const hunts = huntCanRun(analytic.evaluator);
  // The shadow record: the drawer's analytic carries it, and a list row asks
  // the server for it when the analyst selects Approve.
  const [fetched, setFetched] = useState<ShadowRecord | null>(null);
  const [second, setSecond] = useState(false);
  const record = shadowRecordOf(analytic as Partial<AnalyticDetail>) ?? fetched;
  const early = shadowWeekOpen(record);
  // The daily hit limit: the list row and the drawer both carry it.
  const limit = analytic.daily_limit ?? null;
  const [limitValue, setLimitValue] = useState('');
  const limitSent = asking === 'live' ? limitToSend(limitValue, limit) : undefined;

  const askApprove = () => {
    setAsking('live');
    setSecond(false);
    setLimitValue(limitPrefill(limit));
    if (shadowRecordOf(analytic as Partial<AnalyticDetail>) === null) {
      getAnalytic(analytic.id)
        .then((d) => setFetched(shadowRecordOf(d)))
        .catch(() => undefined);
    }
  };

  const move = async (to: string, reason?: string, dailyLimit?: number) => {
    setBusy(true);
    setFailed(null);
    try {
      if (dailyLimit === undefined) await setAnalyticStatus(analytic.id, to, reason);
      else await setAnalyticStatus(analytic.id, to, reason, dailyLimit);
      setAsking(null);
      setWhy('');
      setSecond(false);
      setLimitValue('');
      onChanged?.();
    } catch (e) {
      setFailed(e instanceof Error ? e.message : 'The status did not change.');
    } finally {
      setBusy(false);
    }
  };

  const hunt = async () => {
    setBusy(true);
    setFailed(null);
    try {
      // The id, because that is what `t_run_analytic` takes. A title is
      // prose the agent has to guess an id from.
      const started = await startHuntConsole(
        `Run the analytic ${analytic.id} over the last 30 days with t_run_analytic and ` +
          'investigate every entity it returns.',
      );
      navigate(`/hunts/${started.hunt_id}`, STARTED_HUNT);
    } catch (e) {
      setFailed(demoRefusal(e) ?? 'The hunt did not start. Try again.');
    } finally {
      setBusy(false);
    }
  };

  // `whitespace-nowrap`: "Run in shadow" wrapped to two lines in the Actions
  // column and pushed the row to twice its height.
  // One quiet control for the way out (Discard, Reject, Retire), so a
  // write that ends an analytic is never the loudest control of the row
  // (review 2026-12-05, hunt-14).
  const btn = 'whitespace-nowrap';

  return (
    <div
      className={compact ? 'flex flex-wrap items-center gap-1.5' : 'flex flex-col gap-2'}
      title={!compact && analytic.status === 'live' && !hunts ? NO_HUNT_LINE : undefined}
    >
      <div className="flex flex-wrap items-center gap-1.5">
        {analytic.status === 'candidate' && (
          <>
            <Button variant="secondary" disabled={busy} className={btn} onClick={() => move('shadow')} aria-label={named('Run in shadow')}>
              Run in shadow
            </Button>
            {/* A draft the analyst will not ship had no way out but shadow
                (W8). Discard retires it with a reason, and the finding can
                be drafted again. */}
            <Button variant="quiet"
              disabled={busy}
              className={btn}
              onClick={() => setAsking('discard')}
              aria-label={named('Discard')}
            >
              Discard
            </Button>
          </>
        )}
        {analytic.status === 'shadow' && (
          <>
            <Button variant="secondary" disabled={busy} className={btn} onClick={askApprove} aria-label={named('Approve')}>
              Approve
            </Button>
            <Button variant="quiet"
              disabled={busy}
              className={btn}
              onClick={() => setAsking('retired')}
              aria-label={named('Reject')}
            >
              Reject
            </Button>
          </>
        )}
        {analytic.status === 'live' && (
          <>
            {hunts && (
              <Button
                variant="secondary"
                disabled={busy || confirmHunt}
                className={btn}
                aria-expanded={confirmHunt}
                onClick={() => {
                  setFailed(null);
                  setAsking(null);
                  // Nothing starts and nothing opens there, so there is
                  // nothing to confirm.
                  if (noHunt) setFailed(DEMO_HUNT_WITH_THIS_NONE);
                  else setConfirmHunt(true);
                }}
                title={effect}
                aria-label={named('Hunt with this')}
              >
                Hunt with this
              </Button>
            )}
            <Button variant="quiet"
              disabled={busy}
              className={btn}
              onClick={() => setAsking('retired')}
              aria-label={named('Retire')}
            >
              Retire
            </Button>
          </>
        )}
        {analytic.status === 'retired' && (
          <Button variant="secondary" disabled={busy} className={btn} onClick={() => setAsking('shadow')} aria-label={named('Reinstate')}>
            Reinstate
          </Button>
        )}
      </div>
      {/* The drawer states why there is no Hunt with this. A list row keeps
          the sentence for a screen reader and in the hover of the cell, and
          the end fold of the table states it once (review 2026-12-06, N11). */}
      {analytic.status === 'live' && !hunts && (
        <div
          data-testid="analytic-no-hunt"
          className={compact ? 'basis-full text-meta text-dim' : 'sr-only'}
        >
          {NO_HUNT_LINE}
        </div>
      )}
      {confirmHunt && (
        <div
          data-testid="analytic-hunt-confirm"
          className="flex basis-full flex-col gap-2"
          onKeyDown={(e) => {
            if (e.key !== 'Escape') return;
            e.stopPropagation();
            setConfirmHunt(false);
          }}
        >
          <span className="max-w-[80ch] text-meta text-dim" title={effect}>
            {demo ? DEMO_HUNT_WITH_THIS_SAMPLE : HUNT_WITH_THIS_CONFIRM}
          </span>
          <span className="flex flex-wrap items-center gap-2">
            <Button
              variant="primary"
              size="sm"
              disabled={busy}
              onClick={() => {
                setConfirmHunt(false);
                void hunt();
              }}
              aria-label={named(demo ? 'Open a sample' : 'Start the hunt')}
            >
              {demo ? 'Open a sample' : 'Start the hunt'}
            </Button>
            {/* The keyboard lands on Cancel, so Enter starts nothing. */}
            <Button variant="quiet" size="sm" autoFocus onClick={() => setConfirmHunt(false)} aria-label={named('Cancel')}>
              Cancel
            </Button>
          </span>
        </div>
      )}
      {asking && (
        <div className="flex flex-col gap-1.5 text-meta">
          {/* The record an approval is taken on (W9). An analytic went live
              after 0 sweeps with a box that asked for a reason and nothing
              else. */}
          {asking === 'live' && record && (
            <div data-testid="approve-shadow-record" className="text-dim">
              {shadowRecordLine(record)}
            </div>
          )}
          {asking === 'live' && limit && (
            <ApprovalLimit limit={limit} value={limitValue} onValue={setLimitValue} />
          )}
          {asking === 'live' && early && second && (
            <div data-testid="approve-early" role="alert" className="text-warn">
              The shadow week is not over. Select Approve anyway to put the analytic live now.
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <input
              value={why}
              onChange={(e) => setWhy(e.target.value)}
              placeholder={REASON_PLACEHOLDER[asking] ?? 'Why'}
              className="min-w-[220px] flex-1 rounded-control border border-border bg-surface-2 px-2 py-1"
            />
            <Button
              variant="primary"
              type="button"
              disabled={!why || busy || limitSent === null}
              onClick={() => {
                // An approval before the shadow week ends asks twice.
                if (asking === 'live' && early && !second) {
                  setSecond(true);
                  return;
                }
                void move(ASK_TARGET[asking] ?? asking, why, limitSent ?? undefined);
              }}
              aria-label={named(asking === 'live' && early && second ? 'Approve anyway' : 'Confirm')}
            >
              {asking === 'live' && early && second ? 'Approve anyway' : 'Confirm'}
            </Button>
            <Button
              variant="quiet"
              onClick={() => {
                setAsking(null);
                setWhy('');
                setSecond(false);
                setLimitValue('');
              }}
              aria-label={named('Cancel')}
            >
              Cancel
            </Button>
          </div>
        </div>
      )}
      {/* A failed write is red, on a line of its own, so the buttons keep
          their place (review 2026-12-06, hunt-x4). */}
      {failed && !refused && (
        <PressError alert text={failed} className="basis-full text-meta text-danger" />
      )}
    </div>
  );
}

/** A text with its markdown code spans set in mono. The catalog text of an
 *  analytic names a field as `source.ip`, and the drawer showed the
 *  backticks raw (review 2026-12-06, hunt-w13). */
export function CodeSpans({ text }: { text: string }) {
  const parts = text.split(/`([^`]+)`/);
  return (
    <>
      {parts.map((part, i) =>
        i % 2 === 1 ? (
          <code key={i} className="rounded-chip bg-surface-3 px-1 font-mono text-meta text-text-2">
            {part}
          </code>
        ) : (
          <Fragment key={i}>{part}</Fragment>
        ),
      )}
    </>
  );
}

/** The description of an analytic: its first sentence, and the rest behind
 *  a quiet toggle. A paragraph of 20 lines came before the outcome ledger
 *  (review 2026-12-06, hunt-w13). */
function Description({ text }: { text: string }) {
  const [open, setOpen] = useState(false);
  const head = firstSentence(text);
  const rest = text.trim().slice(head.length).trim();
  return (
    <div data-testid="analytic-description" className="mt-1.5 max-w-[80ch] text-body text-text-2">
      <CodeSpans text={head} />
      {rest && open && (
        <>
          {' '}
          <CodeSpans text={rest} />
        </>
      )}
      {rest && (
        <div>
          <Button
            variant="quiet"
            size="sm"
            className="-ml-2.5 mt-0.5"
            aria-expanded={open}
            data-testid="analytic-description-toggle"
            onClick={() => setOpen((v) => !v)}
          >
            {open ? 'Hide the rest of the description' : 'Show the whole description'}
          </Button>
        </div>
      )}
    </div>
  );
}

function Cell({
  label,
  value,
  sub,
  title,
  wide = false,
}: {
  label: string;
  value: string;
  sub?: string;
  title?: string;
  /** Two columns of the ledger, for a figure with words. */
  wide?: boolean;
}) {
  return (
    <div
      data-testid={`ledger-${label.toLowerCase().replace(/[^a-z]+/g, '-').replace(/^-|-$/g, '')}`}
      // A cell of the ledger is a figure with its label, with no box: a
      // panel holds dividers and whitespace (spec, one border depth).
      className={`border-l border-border-2 py-1 pl-3${wide ? ' col-span-2' : ''}`}
      title={title}
    >
      <div className="text-meta text-dim">
        {label}
      </div>
      {/* A word in the slot of a figure reads as a dim word, and a figure
          reads in the numeral weight (review 2026-12-06, hunt-w13). */}
      {/* A figure with words, such as "0 new · 0 seen again", reads one size
          smaller, so it holds one line. */}
      <div
        data-kind={/\d/.test(value) ? 'figure' : 'word'}
        className={
          !/\d/.test(value)
            ? 'mt-1 text-meta text-dim'
            : /[a-z]/i.test(value)
              ? 'mt-1 text-body font-semibold tabular-nums'
              : 'mt-1 text-lead font-semibold leading-tight tabular-nums'
        }
      >
        {value}
      </div>
      {sub && <div className="mt-1 text-micro text-dim">{sub}</div>}
    </div>
  );
}

/** Did a lead this analytic fed reach a hunt or an investigation? "yes" is
 *  evidence against a retirement. "no data" is an analytic that observed
 *  nothing, which is a different case from one that observed and led nowhere. */
function fedAHuntedLead(detail: AnalyticDetail): string {
  if (detail.ledger.promoted >= 1 || detail.ledger.hunted >= 1) return 'yes';
  if (detail.ledger.observations > 0) return 'not yet';
  return 'no data';
}

/** The reasons of the dismissals. Nothing for a count of zero. */
function dismissedLine(dismissed: Record<string, number>): string | undefined {
  const parts = Object.entries(dismissed).map(([reason, n]) => `${reason.replace(/_/g, ' ')} ×${n}`);
  return parts.length ? parts.join(' · ') : undefined;
}

function coverageLine(coverage: Record<string, number>, scope: string): string {
  // A query analytic reads no baseline. The cell said a dash (K2).
  if (!Object.keys(coverage).length) return 'not measured';
  return `${coverage.measured ?? 0} measured · ${blindWords(coverage.blind ?? 0, scope)}`;
}

/** The newest run of the drawer's analytic, from GET /hunt-catalog: the
 *  catalog row of the analytic, and when the loop last tried to run it. */
export interface SweepFacts {
  spec: HuntCatalogSpec;
  /** The newest attempt of the loop. A failed profile sweep wrote no trail
   *  row, so the loop's own record dates it. */
  at: string | null;
  catalog: HuntCatalog;
}

/** The newest run of one analytic, from the catalog. Null when the catalog
 *  does not list it. */
export function sweepFactsOf(catalog: HuntCatalog | null | undefined, id: string): SweepFacts | null {
  const spec = catalog?.specs.find((s) => s.id === id);
  if (!catalog || !spec) return null;
  const at = runsInProfileSweep(spec.evaluator)
    ? (catalog.prior_sweep_health?.last_run_at ?? spec.last_swept_at)
    : spec.last_swept_at;
  return { spec, at, catalog };
}

/** What the drawer says when the analytic observed nothing. Whether it ran
 *  is a fact the backend knows, so the drawer never says "it has not run, or
 *  it found nothing".
 *
 *  A run that failed, ran blind or measured no host is no quiet run. The
 *  drawer said "ran 19m ago and observed nothing" over nine analytics whose
 *  every sweep failed (dogfood 2026-10-19 R3-D1). */
export function nothingObserved(detail: AnalyticDetail, sweep: SweepFacts | null = null): string {
  const off = detail.runner_enabled === false ? ' Its sweep is off.' : '';
  const state = sweep ? specRunState(sweep.catalog, sweep.spec) : true;
  const tail = 'The analytic observed nothing in the last 30 days.';
  if (sweep && state === 'failed') {
    const why = sweep.spec.last_error_text ?? 'The application log holds the reason.';
    return `The last sweep of this analytic failed ${ago(sweep.at)}. ${why} ${tail}`;
  }
  if (sweep && state === 'blind') {
    return (
      `The last sweep ${ago(sweep.at)} matched nothing that this analytic reads. ` +
      `The grid holds no event of that type. ${tail}`
    );
  }
  if (sweep && state === 'unmeasured') {
    return `The last profile sweep ${ago(sweep.at)} measured no host. ${tail}`;
  }
  if (detail.last_run_at === null) return `This analytic has not run.${off}`;
  if (detail.last_run_at === undefined) {
    return 'This analytic has observed nothing. soc-ai cannot tell if it ran.';
  }
  // The newest run completed, and earlier runs of the day failed. A failed
  // run reads no document, so the quiet sentence alone was a false
  // all-clear (dogfood 2026-10-19, V1-H6).
  const day = failedRunsOf(sweep);
  const failedTail = day ? ` ${failedRunsSentence(day)} A failed sweep reads no document.` : '';
  return `This analytic ran ${ago(detail.last_run_at)} and observed nothing in the last 30 days.${off}${failedTail}`;
}

/** The cost cell. A profile analytic reads stored baselines: the prior sweep
 *  records no document count and no runtime, so the cell counts its runs. It
 *  read "0 documents · 0 ms · 0 sweeps" on an analytic that ran minutes ago.
 *  A model analytic runs in the same sweep and records the same trail. It
 *  reads no stored baseline, so its sweeps are detector sweeps and the tooltip
 *  says what a detector reads. */
function costCell(detail: AnalyticDetail): { value: string; sub: string; title: string } {
  const ledger = detail.ledger;
  if (detail.evaluator === 'model') {
    const runs = ledger.profile_runs ?? 0;
    return {
      value: String(runs),
      sub: runs === 1 ? 'detector sweep' : 'detector sweeps',
      title:
        'The profile sweeps that ran this learned detector over the window. The detector reads the grid and builds its own baseline. The sweep records no event count and no runtime for it.',
    };
  }
  if (runsInProfileSweep(detail.evaluator)) {
    const runs = ledger.profile_runs ?? 0;
    return {
      value: String(runs),
      sub: runs === 1 ? 'profile sweep' : 'profile sweeps',
      title:
        'The profile sweeps over the window. A profile sweep reads stored baselines. It records no event count and no runtime.',
    };
  }
  return {
    value: ledger.docs_scanned.toLocaleString(),
    sub: `events · ${runtimeLine(ledger.runtime_ms)} · ${plural(ledger.sweeps, 'sweep')}`,
    title: 'Events read and time spent over the window. The sweep record is the source.',
  };
}

function runtimeLine(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(1)} s`;
}

/** The versions, newest first, each carrying the number it was created with.
 *
 *  The server writes the trail in creation order and the drawer listed it in
 *  that order while it numbered the rows backwards. The first transition of
 *  an analytic read v2 and sat above the one that read v1. */
function numberedVersions(
  versions: AnalyticDetail['versions'],
): Array<{ version: AnalyticDetail['versions'][number]; number: number }> {
  return versions
    .map((version, i) => ({ version, number: i + 1 }))
    .reverse();
}

/** The actor of a version row as the console says it. soc-ai writes its own
 *  rows as "system:self-heal" and "system:catalog", and the drawer printed
 *  those words (dogfood 2026-10-19). */
export function actorWord(who: string): string {
  return who.startsWith('system:') || who === 'hunt-catalog' ? 'soc-ai' : who;
}

function Body({
  detail,
  onChanged,
  sweep,
}: {
  detail: AnalyticDetail;
  onChanged?: () => void;
  sweep: SweepFacts | null;
}) {
  const [specOpen, setSpecOpen] = useState(false);
  const ledger = detail.ledger;
  const cost = costCell(detail);
  return (
    <div className="flex flex-col gap-4 p-4">
      <div>
        <div className="text-meta text-dim">
          {/* The words of the filters (C6). "shipped · live · match analytic ·
              scope: host" needed the manual. */}
          <span title={detail.tier === 'local' ? CHIP_LOCAL : CHIP_SHIPPED}>
            {sourceWord(detail.tier)}
          </span>{' '}
          · <span title={STATUS_TITLE[detail.status]}>{statusWord(detail.status)}</span> · method:{' '}
          {methodWord(detail.evaluator)} · {detail.level} · applies to:{' '}
          {appliesWord(detail.scope_kind)}
        </div>
        <Description text={detail.description} />
        {detail.no_benign_baseline && (
          <div className="mt-1.5 text-meta text-dim" title={CHIP_NO_BENIGN_BASELINE}>
            no benign baseline
          </div>
        )}
        {/* The shadow week has an end. The shipped analytic said "an analyst
            approves it to live after the shadow week" and the drawer named
            no date (W9). */}
        {detail.status === 'shadow' && shadowRecordOf(detail) && (
          <div data-testid="analytic-shadow-week" className="mt-1.5 text-meta text-dim">
            {shadowRecordLine(shadowRecordOf(detail) as ShadowRecord)}
          </div>
        )}
        {detail.held_by_system ? (
          <div
            data-testid="analytic-held"
            className="mt-2 rounded-panel border px-3 py-2 text-meta"
            style={{ borderColor: 'rgba(210,153,34,.45)' }}
            title={CHIP_HELD_BY_SYSTEM}
          >
            <div className="font-semibold text-warn">soc-ai moved this analytic to shadow.</div>
            <div className="mt-0.5 text-text-2">{detail.held_by_system}</div>
            {/* The box said "approve it to live or retire it" over the two
                controls "Approve" and "Reject". It names the controls now. */}
            <div className="mt-0.5 text-dim">{HELD_NEXT_STEP}</div>
            {/* The hold came from a grid gap on the range, and nothing here
                said so (dogfood 2026-10-19, R1-I5, R3-I1). */}
            {detail.gap_hold && <GapHoldNote hold={detail.gap_hold} onChanged={onChanged} />}
          </div>
        ) : (
          detail.reason && (
            <div className="mt-1.5 text-meta text-dim">Reason on record: {detail.reason}</div>
          )
        )}
        <AnalyticPins
          pins={detail.pinned}
          label="Specific to one case"
          testId="analytic-drawer-pins"
        />
      </div>

      <AnalyticActions analytic={detail} onChanged={onChanged} compact />

      <div>
        <button
          type="button"
          onClick={() => setSpecOpen((v) => !v)}
          className="text-meta font-semibold text-accent hover:underline"
        >
          {specOpen ? 'Hide definition' : 'Show definition'}
        </button>
        {specOpen && (
          <pre className="mt-1.5 max-h-[280px] overflow-auto rounded-panel border border-border bg-surface-2/40 p-2.5 font-mono text-micro leading-[1.5] text-text-2">
            {detail.spec_text}
          </pre>
        )}
      </div>

      <div>
        {/* The ledger keeps its own window on a page with a time filter, and
            each page that opens the drawer has one (dogfood of 1.6.2, HHC-41). */}
        <div className="mb-2 text-body">
          <span className="font-semibold">Outcome ledger · last 30 days</span>
          <span className="text-meta text-dim">. {FIXED_WINDOW_SENTENCE}</span>
        </div>
        <div className="grid grid-cols-2 gap-x-4 gap-y-3 sm:grid-cols-4">
          {/* The three numbers of every surface (WI2). The heading states
              the window of the ledger. */}
          {/* "0 new · 0 seen again" wrapped in one column of the ledger
              (review 2026-12-06, hunt-w13). The cell takes two columns. */}
          <Cell
            label="Hits"
            wide={typeof ledger.seen_again === 'number'}
            value={
              typeof ledger.seen_again === 'number'
                ? windowHitWords({ new: ledger.observations, seen_again: ledger.seen_again })
                : String(ledger.observations)
            }
            sub={plural(ledger.entities, 'entity', 'entities')}
            title={LEDGER_OBSERVATIONS}
          />
          {/* Each caption follows its number: "0 leads from this analytic"
              (dogfood of 1.6.2, HHC-40). */}
          <Cell
            label="Leads"
            value={String(ledger.leads)}
            sub={`${ledger.leads === 1 ? 'lead' : 'leads'} from this analytic`}
            title={LEDGER_LEADS}
          />
          <Cell
            label="Hunted · promoted"
            value={`${ledger.hunted} · ${ledger.promoted}`}
            sub="of those leads"
            title={LEDGER_HUNTED_PROMOTED}
          />
          <Cell
            label="Dismissed"
            value={String(Object.values(ledger.dismissed).reduce((a, b) => a + b, 0))}
            sub={dismissedLine(ledger.dismissed)}
            title={LEDGER_DISMISSED}
          />
          <Cell label="Cost" value={cost.value} sub={cost.sub} title={cost.title} />
          <Cell
            label="Coverage"
            value={coverageLine(ledger.coverage, detail.scope_kind)}
            sub="entities the last sweep could score"
            title={COVERAGE_TITLE}
          />
          <Cell
            label="Status changes"
            value={String(detail.versions.length)}
            sub="on record"
            title={LEDGER_VERSION}
          />
          <Cell
            label="Fed a hunted lead"
            value={fedAHuntedLead(detail)}
            sub="a lead it fed was hunted or promoted"
            title="Yes if a lead this analytic fed was hunted or promoted. Retire an analytic that observes and never contributes."
          />
        </div>
      </div>

      <div>
        {/* An analytic scoped to user accounts linked every account to the
            host dossier, which is keyed on an address and cannot hold one. */}
        <div className="mb-1.5 text-body font-semibold">Recent hits by entity</div>
        {detail.recent.length === 0 ? (
          <div data-testid="analytic-nothing-observed" className="text-meta text-dim">
            {nothingObserved(detail, sweep)}
          </div>
        ) : (
          <ul className="divide-y divide-border-faint">
            {detail.recent.map((r) => (
              <li key={r.entity} className="flex flex-wrap items-center gap-2 py-1.5 text-body">
                <Link
                  to={entityPath(detail.scope_kind, r.entity)}
                  className="font-mono text-meta font-semibold text-accent hover:underline"
                >
                  {r.entity}
                </Link>
                {/* Hits, the unit of the cell Hits above. The list read
                    "1 observation" for the same record (HHC-39). "seen 7
                    times" counted repeat sightings. */}
                <span
                  className="text-meta text-dim"
                  title="Hits of this analytic on this entity in the last 30 days."
                >
                  {plural(r.count, 'hit')}
                </span>
                <span className="text-meta text-dim" title={timeTitle(r.last)}>
                  · {ago(r.last)}
                </span>
                {r.lead_id !== null && (
                  <Link
                    to={`/leads/${r.lead_id}`}
                    title={CHIP_IN_LEAD}
                    className="rounded-chip border border-border-strong px-1.5 py-px text-micro text-accent hover:underline"
                  >
                    in lead {r.lead_id}
                  </Link>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>

      <div>
        <div className="mb-1.5 text-body font-semibold">Status changes</div>
        {detail.versions.length === 0 ? (
          <div className="text-meta text-dim">
            This analytic has no status change on record. It has always been {detail.status}.
          </div>
        ) : (
          <ul data-testid="analytic-versions" className="divide-y divide-border-faint">
            {numberedVersions(detail.versions).map(({ version: v, number }, i) => (
              <li key={`${v.at}-${i}`} className="flex flex-wrap items-center gap-2 py-1.5 text-meta">
                <span className="font-mono text-meta text-dim" title={timeTitle(v.at)}>
                  {ago(v.at)}
                </span>
                <span className="font-mono text-meta text-faint" title={CHIP_VERSION}>
                  v{number}
                </span>
                <span className="text-text-2">
                  {v.from_status ? statusWord(v.from_status) : 'new'} → {statusWord(v.to_status)}
                </span>
                {/* The ship row is soc-ai's too, and it is no demotion. The
                    amber chip on it read as a move to shadow. */}
                {v.who === CATALOG_ACTOR ? (
                  <span
                    data-testid="version-shipped"
                    className="rounded-chip border border-border-strong px-1.5 py-px text-micro text-dim"
                    title={CHIP_SHIPPED_IN_SHADOW}
                  >
                    shipped in shadow
                  </span>
                ) : (
                  v.system && (
                    <span
                      data-testid="version-system"
                      className="rounded-chip border px-1.5 py-px text-micro text-warn"
                      style={{ borderColor: 'rgba(210,153,34,.45)' }}
                      title={CHIP_SYSTEM_CHANGE}
                    >
                      soc-ai
                    </span>
                  )
                )}
                {/* The chip already says soc-ai on a system row. */}
                {!(v.system && v.who !== CATALOG_ACTOR) && (
                  <span data-testid="version-actor" className="text-meta text-dim">
                    {actorWord(v.who)}
                  </span>
                )}
                {v.why && <span className="text-meta text-dim">"{v.why}"</span>}
                {v.has_receipts && (
                  <span
                    className="rounded-chip border border-border-strong px-1.5 py-px text-micro text-dim"
                    title="This row stores the evidence for this decision."
                  >
                    evidence
                  </span>
                )}
                {(v.evidence?.breaches ?? []).length > 0 && (
                  <div data-testid="version-evidence" className="basis-full pl-1 text-micro text-dim">
                    {(v.evidence?.breaches ?? []).map((breach, j) => (
                      <div key={`${breach.rule}-${j}`}>{breachLine(breach)}</div>
                    ))}
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

/** The run state of the drawer's analytic, from its own trail. The loop is on
 *  and has not run this analytic yet: it waits for the next sweep. A newest
 *  run that failed, ran blind or measured no host says so, from the catalog. */
export function drawerRunState(d: AnalyticDetail, sweep: SweepFacts | null = null): RunState {
  if (d.last_run_at === undefined) return undefined;
  if (d.runner_enabled === false) return false;
  const state = sweep ? specRunState(sweep.catalog, sweep.spec) : true;
  if (state === 'failed') return state;
  if (d.last_run_at === null) return 'waiting';
  return state === 'blind' || state === 'unmeasured' ? state : true;
}

export function AnalyticDrawer({
  analyticId,
  onClose,
  onChanged,
}: {
  analyticId: string | null;
  onClose: () => void;
  onChanged?: () => void;
}) {
  const [reload, setReload] = useState(0);
  const detail = useAsync(
    () => (analyticId ? getAnalytic(analyticId) : Promise.resolve(null)),
    [analyticId, reload],
  );
  const data = detail.data;
  // The newest run of this analytic. The catalog holds the error of a failed
  // run, and the drawer's own record does not.
  const catalog = useAsync(
    () => (analyticId ? getHuntCatalog() : Promise.resolve(null)),
    [analyticId, reload],
  );
  const sweep = analyticId ? sweepFactsOf(catalog.data, analyticId) : null;
  const changed = () => {
    setReload((n) => n + 1);
    onChanged?.();
  };
  return (
    <Drawer
      open={analyticId !== null}
      onClose={onClose}
      header={
        <div className="flex min-w-0 flex-1 items-center gap-2.5">
          {/* The id under the title: two analytics on one subject read the
              same from the title alone, and the id is what an objective and a
              CLI call take. */}
          <span className="min-w-0 flex-1">
            <span className="block break-words text-body font-semibold">
              {data?.title ?? analyticId ?? ''}
            </span>
            <span data-testid="analytic-id" className="block break-all font-mono text-micro text-faint">
              {analyticId ?? ''}
            </span>
          </span>
          {data && (
            <StatusDot
              status={data.status}
              running={drawerRunState(data, sweep)}
              every={intervalWords(data.sweep_interval_minutes)}
              failedRuns={failedRunsOf(sweep)}
            />
          )}
          {/* The drawer closed on Escape and on the scrim only. A visible
              control closes it too (review 2026-12-06, hunt-w13). */}
          <Button
            variant="quiet"
            size="sm"
            aria-label="Close"
            title="Close the analytic"
            data-testid="analytic-drawer-close"
            onClick={onClose}
            icon={<X size={14} />}
            className="-mr-2 flex-none px-1.5"
          />
        </div>
      }
    >
      {!data ? (
        <div className="p-4 text-body text-dim">
          {detail.error ? 'Could not read the analytic.' : <LoadingInline>Reading the analytic</LoadingInline>}
        </div>
      ) : (
        <>
          <Body detail={data} onChanged={changed} sweep={sweep} />
          {/* What an analytic is, at the end of the drawer. The drawer is
              where an analytic is judged, and it never said what one was. The
              sentence came before the analytic itself (review 2026-12-06,
              hunt-14). It renders with the analytic, so the first focus of
              the drawer never lands on its link. */}
          <div className="border-t border-border-2 px-4 py-2.5">
            <Definition of="analytic" className="max-w-[80ch]" terms={false} />
          </div>
        </>
      )}
    </Drawer>
  );
}
