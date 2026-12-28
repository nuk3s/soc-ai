import { useEffect, useState, type ReactNode } from 'react';
import { Link, useLocation } from 'react-router-dom';

import { getAnalyticHits, getHuntCatalog, type HuntCatalog, type HuntCatalogSpec } from '../lib/api';
import {
  BLIND_MEANS_SENTENCE,
  BLIND_NO_DATA,
  FAILED_MEANS,
  evaluations,
  intervalWords,
  loopResultLine,
  runsInProfileSweep,
  sourceWord,
  specRunState,
  windowWords,
} from '../lib/analyticRuns';
import { plural } from '../lib/plural';
import { scrollIntoViewSettled } from '../lib/scrollSettled';
import { useDemo } from '../lib/demo';
import { SEVERITY } from '../lib/tokens';
import { ago, timeTitle } from '../lib/timeRange';
import type { Severity } from '../lib/types';
import { useAsync } from '../lib/useAsync';
import { useSettingsLinks } from '../shell/settingsLinks';
import type { RunState } from '../lib/analyticRuns';
import {
  CHIP_HELD_BY_SYSTEM,
  CHIP_LEVEL,
  CHIP_LOCAL,
  CHIP_NOT_SWEPT,
  CHIP_SHIPPED,
} from '../lib/tooltips';
import { AnalyticDrawer, StatusDot } from './AnalyticDrawer';
import { StateChip } from './ui/Chip';
import { NavArrow } from './ui/NavArrow';
import { Panel, PanelHeader } from './Panel';
import { EmptyState, Freshness, LoadingInline, LoadingState, StaleNotice } from './States';
import { RelTime } from './RelTime';

// ---------------------------------------------------------------------------
// The analytic catalog — every declarative analytic and what its sweep trail
// says about it. The catalog runs unattended (a scheduler sweep, no model
// call), so the one screen an operator opens to check on operations has to say
// whether it is actually running. Four facts a row of zeros cannot carry on
// its own: whether the loop is ON at all (the status line), whether it is
// actually LANDING (the flag can be on with the loop dead; see SweepsTag),
// whether an analytic has EVER been swept ("not yet swept" — its eyesight is
// untested, not clean), whether the last sweep was BLIND (the precondition
// matched nothing, so the telemetry the analytic reads is absent, which is the
// opposite of a clean grid), and whether the last sweep failed to ACCOUNT for
// documents it saw — undecided (an exclusion could not be evaluated),
// unattributed (matched and grouped nowhere) or truncated (scopes the grid
// never returned). The first two zero every counter on the row, so the row is
// otherwise identical to a healthy quiet analytic's; the third leaves the
// counters non-zero and too small, which is worse, because an under-report
// reads as a total.
//
// A click on the title opens the same AnalyticDrawer the Analytics tab opens.
//
// Reads GET /hunt-catalog on a 5-minute cadence, the same as the Dashboard's
// setup-health card: a sweep runs hourly by default, so anything faster would
// be polling a value that cannot have moved.
// ---------------------------------------------------------------------------

// The catalog's level vocabulary is the backend's (`informational`, not
// `info`); everything else is the app's one severity ramp. A level this build
// does not know renders as info rather than throwing — the same rule
// HuntKindBadge follows, for the same reason: one unknown row must not blank
// the list.
const LEVEL_SEVERITY: Record<string, Severity> = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  low: 'low',
  informational: 'info',
  info: 'info',
};

/**
 * The fixed columns of an analytic row. The facts of a row had the width of
 * their words, so the counts and the times of the rows did not line up
 * (review 2026-12-06, shell-w6). Each fact now has a column of its own width,
 * measured on the longest words at 12 px. The facts wrap under the title as
 * one block when the title has less than 320 px beside them, and the columns
 * stay in line.
 */
const COL = {
  level: 'w-[60px]',
  source: 'w-[108px]',
  status: 'w-[150px]',
  counts: 'w-[212px]',
  // 334 px, so the facts of a profile row are as wide as the facts of a
  // swept row (804 px): the level and the status of the two groups start at
  // one x. They started 78 px apart (walk 3, 2026-12-06, shell-x6).
  coverage: 'w-[334px]',
  when: 'w-[112px]',
  // The counts and the two times of a swept row, for "not yet swept".
  sweptSpan: 'w-[456px]',
  // The counts and the time of a profile row, for "not yet run".
  coverageSpan: 'w-[456px]',
} as const;

/** The block of the fixed columns of a row. */
const FACTS = 'flex max-w-full flex-none flex-wrap items-center gap-x-2.5 gap-y-1';

// The tier and the status of one analytic. A shipped analytic with no state
// row is shipped and live, which is the default for the whole catalog and the
// same default the backend applies. Rendered without the status, a retired
// analytic and a quiet live one are the same row of zeros.
function TierStatus({ spec, running }: { spec: HuntCatalogSpec; running: RunState }) {
  return (
    <>
      <span
        className={`${COL.source} flex-none text-meta text-faint`}
        title={(spec.tier ?? 'shipped') === 'local' ? CHIP_LOCAL : CHIP_SHIPPED}
      >
        {sourceWord(spec.tier ?? 'shipped')}
      </span>
      <span className={`${COL.status} flex flex-none flex-wrap items-center gap-1 text-meta text-dim`}>
        <StatusDot status={spec.status ?? 'live'} running={running} />
        {/* A hold by soc-ai reads apart from an analyst's shadow, as it does on
            the Analytics tab. Operate showed both with one "shadow" chip. */}
        {heldBySystem(spec) && (
          <StateChip
            tone="waits"
            testId={`catalog-held-${spec.id}`}
            title={`${CHIP_HELD_BY_SYSTEM} ${spec.held_by_system}`}
          >
            Paused by soc-ai
          </StateChip>
        )}
      </span>
    </>
  );
}

/** True when a system demotion holds this analytic in shadow now. */
function heldBySystem(spec: HuntCatalogSpec): boolean {
  return spec.status === 'shadow' && Boolean(spec.held_by_system);
}

function LevelPill({ level }: { level: string }) {
  const s = SEVERITY[LEVEL_SEVERITY[level] ?? 'info'];
  return (
    // The level as the one severity mark: a 6 px square of the ramp and a
    // neutral word (design system, 2026-12-05, system-8).
    <span className="inline-flex flex-none items-center gap-1.5 text-meta text-text-2" title={CHIP_LEVEL}>
      <span aria-hidden className="h-1.5 w-1.5 flex-none" style={{ background: s.color }} />
      {s.label}
    </span>
  );
}

// Amber, the SyntheticEvalBadge / DevBadge caution tone: "true story, but not
// the one you think". The blind marker and the overdue status tag both wear
// it: neither is a failure of the thing named, both are a fact the operator
// would otherwise read as clean, and each asks the operator to act. Under the
// colour roles of the design system (2026-12-05) that is the `waits` tone of
// a StateChip: a wash, no border, a sentence-case word.
function Marker({
  tone = 'waits',
  title,
  testId,
  children,
}: {
  tone?: 'waits' | 'threat';
  title: string;
  testId?: string;
  children: ReactNode;
}) {
  return (
    <StateChip tone={tone} title={title} testId={testId} className="whitespace-nowrap">
      {children}
    </StateChip>
  );
}

const BLIND_TITLE =
  `Blind: ${BLIND_NO_DATA} ${BLIND_MEANS_SENTENCE} The precondition matched nothing on the last sweep. This is not a clean result.`;

function BlindMarker() {
  return (
    <Marker title={BLIND_TITLE}>Blind</Marker>
  );
}

// Amber again, and for the same reason as blind: not a failure of the spec,
// but a fact the operator would otherwise misread. The hint on the status
// line tells a new install to run `spec-sweep --shadow` first, and a shadow
// sweep counts what it would have surfaced toward fresh and never toward
// fired, so the row then reads "fired 0 · fresh 2", which looks like a spec
// that finds things and refuses to report them. The count is on the chip
// because "2 of 24 sweeps" and "24 of 24" are different situations: the
// first is a hand-run beside a live loop, the second is a shadow week.
const shadowTitle = (n: number) =>
  `${n} of this analytic's sweeps in the last 24 h ${n === 1 ? 'was a shadow sweep' : 'were shadow sweeps'}. ` +
  'A shadow sweep counts a hit toward fresh and never toward fired. ' +
  'Fresh without fired here is the shadow reporting.';

function ShadowMarker({ count }: { count: number }) {
  return (
    <Marker title={shadowTitle(count)}>Shadow ×{count}</Marker>
  );
}

// Amber, the third of the "true story, but not the one you think" family. A
// spec whose exclusion reads a field the grid does not always carry throws
// away every document missing it: those documents satisfied the detection's
// positive clauses, nothing could say whether the exclusion applies to them,
// and the run holding them is not an all-clear. The count is the NEWEST
// sweep's, so the chip goes away by itself when the condition does.
//
// Nothing else on the row can show this. Such a run matches nothing, buckets
// nothing and fires nothing, so it renders "fired 0 · fresh 0 · handled 0 ·
// last sweep 2m ago" — the same row a healthy quiet spec renders, from the
// second sweep onward forever. Measured on a range: 5,240 documents an hour
// behind a row that looked clean.
const undecidedTitle = (n: number) =>
  `The last sweep found ${n} documents that match the positive clauses of this analytic. The sweep ` +
  'could not test them against an exclusion. The documents carry no value for a field that the ' +
  'exclusion reads. The sweep did not match them and did not rule them out. This is not a clean ' +
  'result. Open the hunt of this analytic to see the field. Then pin event.dataset, or declare ' +
  'absent: match on that clause.';

function UndecidedMarker({ count }: { count: number }) {
  return (
    <Marker title={undecidedTitle(count)}>{count} undecided</Marker>
  );
}

// Amber, the fourth of the family, and the sibling failure to undecided: these
// documents DID match the detection and then produced no scope bucket, so they
// are inside the sweep's matched count and inside no candidate. The gate then
// removes the candidates that did surface, and the row settles to "fired 0 ·
// fresh 0" over documents the spec genuinely hit. The executor counts them
// against the full candidate set before gating for exactly that reason, so the
// number here is a real hit nobody was ever told about, not gate arithmetic.
const unattributedTitle = (n: number) =>
  `The last sweep matched ${n} documents that it could not group into a scope. They belong to ` +
  'no candidate and reached no hunt. The analytic found something that this row cannot show. The ' +
  'scope field is usually missing or empty on those documents. Open the hunt of this analytic to ' +
  'see the field. Then pin a scope that the dataset carries, or narrow the detection to that dataset.';

function UnattributedMarker({ count }: { count: number }) {
  return (
    <Marker title={unattributedTitle(count)}>{count} unattributed</Marker>
  );
}

// Amber, and the worst-reading of the four, because it is the only one where
// the counters are NOT zero. The grid stopped returning scope buckets at the
// executor's ceiling and reported the remainder as a lump sum
// (`sum_other_doc_count`), so "fired 3 · fresh 12" is a true count of what came
// back and a false count of what is there. Every other marker on this row says
// "this looks clean and is not"; this one says "this number is smaller than the
// truth", which is the harder thing to notice and the easier thing to act on.
const truncatedTitle = (n: number) =>
  `The last sweep reached its limit of scope buckets. ${n} documents are in scopes that the grid ` +
  'did not return. The counts on this row are minimums. The analytic fires more often than the row ' +
  'shows. Narrow the window or the detection until the grid returns every scope.';

function TruncatedMarker({ count }: { count: number }) {
  return (
    <Marker title={truncatedTitle(count)}>{count} truncated</Marker>
  );
}

// Red, the PipelineErrorChip tone: the newest sweep of this analytic failed.
// The row read "live · fired 0 · last fired never" over 8 runs that could not
// reach their data source (dogfood 2026-10-06), so the chip says when the last
// run failed. The tooltip holds the reason as one sentence. The raw exception
// text stays in the trail and the log (dogfood 2026-10-19 H1-D21).
const FAILED_REASON_DEFAULT = 'The application log holds the reason.';

function FailedRunMarker({
  reason,
  at,
  label = 'Last sweep failed',
}: {
  reason: string | null | undefined;
  at: string | null;
  label?: string;
}) {
  return (
    <Marker tone="threat" testId="last-run-failed" title={reason || FAILED_REASON_DEFAULT}>
      {label} <RelTime iso={at} />
    </Marker>
  );
}

/** "· failed 24 of 25 sweeps" after the counters, when the window holds a
 *  failed run. The counters read zero over a failed run, so a day of failed
 *  sweeps read as a quiet day (R5-D4). */
function failedRuns(spec: HuntCatalogSpec): string {
  const failed = spec.failed_24h ?? 0;
  if (failed <= 0) return '';
  return ` · failed ${failed} of ${plural(spec.sweeps_24h, 'sweep')}`;
}

/** "60m", "61m", "2h", "24h" — minutes as the sweep runs them (the route
 *  reports the clamped window, which is what the trail rows record),
 *  collapsing to hours only past two hours and only on the hour. */
function minutesLabel(m: number): string {
  // "24 h", "60 min" (C6). The panel printed "1440 min" and "24h" for one
  // window on two screens.
  return windowWords(m) || `${m} min`;
}

// "Sweeps on" is the config flag. Whether the loop is ALIVE is a different
// question, and the trail answers it: both backend paths that lose a sweep
// leave the flag true (a spec whose record fails is swallowed per spec, a
// whole sweep that throws is swallowed by the scheduler), so a dead loop and
// a healthy one look identical on the flag alone. The green tag is earned by
// a trail row younger than two intervals. One interval is the normal gap; two
// is a missed beat, the earliest moment the timestamp by itself can prove
// anything. No row at all is the same amber with a different reason.
function sweepOverdue(data: HuntCatalog, now: number): boolean {
  return (
    data.last_sweep_at === null ||
    now - Date.parse(data.last_sweep_at) > 2 * data.sweep_interval_minutes * 60_000
  );
}

// The header of the profile group. The rows under it carry counts, and the
// tooltip said "This panel has no record of the profile sweep" over them
// (dogfood 2026-10-19 R5-D26).
const PROFILE_ROW_TITLE =
  'A stored profile of each host answers these analytics. The profile sweep runs them. The analytic sweep does not run them. The counts come from the last profile sweep.';

const DETECTOR_ROW_TITLE =
  'A learned detector answers these analytics. Each detector reads the grid and builds its own baseline. The profile sweep runs them. The counts come from the last profile sweep.';

// A row the profile sweep has not run yet. A count of zero there would read
// as a sweep that found nothing.
const PROFILE_NOT_RUN_TITLE =
  'The profile sweep has not run this analytic yet. The row shows no count. A zero would read as a sweep that found nothing.';

const DETECTOR_NOT_RUN_TITLE =
  'The profile sweep has not run this learned detector yet. The row shows no count. A zero would read as a sweep that found nothing.';

const MEASURED_NO_HOST_TITLE =
  'The last profile sweep read no host for this analytic. It scored nothing. A row of zeros here does not show a clean network.';

const COVERAGE_TITLE =
  `The last profile sweep, counted in analytic-entity evaluations. measured: soc-ai scored the entity against its baseline. learning: the entity has under 7 days of history. blind hosts: ${BLIND_NO_DATA} The host has no baseline, no confident role, or no telemetry on the grid that can answer. n/a: the host\u2019s role is outside the analytic\u2019s scope. fired: evaluations that produced a departure.`;

const FAILED_TAG_TITLE =
  'The last sweep failed on every analytic. Sweeps are on, and the sweeps run. They read no document.';

const OVERDUE_TITLE =
  'The last sweep is more than two intervals old. Sweeps are on, and no sweep completes. soc-ai logs a failed sweep and continues, so the setting stays on. Check the application log.';
const NO_SWEEP_TITLE =
  'Sweeps are on and the sweep record has no rows. The first interval has not arrived yet, or no sweep has completed.';

function SweepsTag({ data }: { data: HuntCatalog }) {
  if (!data.sweeps_enabled) return <StateChip tone="neutral">Sweeps off</StateChip>;
  // A failed sweep writes a trail row too, so the age of the newest row said
  // nothing about whether it read the grid. The tag read a green "Sweeps on"
  // over nine analytics whose last run failed (dogfood 2026-10-19 R5-D3).
  if (data.sweep_health?.last_outcome === 'failed') {
    return (
      <span title={data.sweep_health.last_error_text || FAILED_TAG_TITLE} data-testid="sweeps-failed">
        <StateChip tone="threat">Sweeps on, last sweep failed</StateChip>
      </span>
    );
  }
  if (!sweepOverdue(data, Date.now())) return <StateChip tone="ok">Sweeps on</StateChip>;
  if (data.last_sweep_at === null) {
    return (
      <span title={NO_SWEEP_TITLE}>
        <StateChip tone="waits">Sweeps on, no sweep recorded yet</StateChip>
      </span>
    );
  }
  return (
    <span title={OVERDUE_TITLE}>
      <StateChip tone="waits">Sweeps on, overdue</StateChip>
    </span>
  );
}

// The tag is the only conditional thing on this line. The interval and the
// look-back are configuration and the last sweep is the trail, and all three
// are true whether or not the scheduler is enabled: `soc-ai spec-sweep`, the
// command the off-branch hint tells the operator to type, writes the same
// trail rows with the same look-back. 1.5.1 built these spans inside the on
// branch only, so an operator sweeping by hand read "Sweeps off" over a row
// that had fired nine minutes earlier and concluded nothing was running.
function SweepsFacts({ data }: { data: HuntCatalog }) {
  const on = data.sweeps_enabled;
  return (
    <>
      {/* Off, the interval is a schedule that is not running; saying
          "every 60m" next to "Sweeps off" would claim a cadence. "once
          enabled" keeps the number (it is what the flag will start) and ties
          it to the hint that follows. */}
      <span className="text-dim">
        · {intervalWords(data.sweep_interval_minutes) || `every ${minutesLabel(data.sweep_interval_minutes)}`}
        {!on && ' once enabled'}
      </span>
      <span className="text-dim">· looks back {minutesLabel(data.sweep_window_minutes)}</span>
      {/* On: the stale timestamp stays on the line when overdue (it is how
          the operator sizes the gap), and with no row the tag has already
          said it. Off: "never" renders, because nothing else on the line
          says the command in the hint has never been run, and running it is
          what makes this span move. */}
      {(data.last_sweep_at !== null || !on) && (
        <span className="text-dim" title={data.last_sweep_at ? timeTitle(data.last_sweep_at) : undefined}>
          · last sweep {ago(data.last_sweep_at)}
        </span>
      )}
    </>
  );
}

/** The result of one loop, under its status line: the newest run, the failed
 *  runs of the day and the first failure (R5-I3). Shown when a run of the
 *  day failed. A healthy day needs no line beside the green tag. */
function LoopResult({
  health,
  testId,
}: {
  health: HuntCatalog['sweep_health'];
  testId: string;
}) {
  if (!health || (health.last_outcome === 'ok' && health.failed_24h <= 0)) return null;
  const line = loopResultLine(health);
  if (!line) return null;
  const tone = health.last_outcome === 'ok' ? 'text-dim' : 'text-danger';
  return (
    <div data-testid={testId} className={`mt-1 text-meta ${tone}`}>
      {line}
    </div>
  );
}

/** The profile sweep is overdue: its newest completed run is older than two
 *  intervals. Two intervals, for the reason the catalog sweep uses two. */
function profileOverdue(data: HuntCatalog, now: number): boolean {
  if (data.prior_sweeps_enabled === false || !data.last_prior_run_at) return false;
  const every = data.prior_sweep_interval_minutes ?? 60;
  return now - Date.parse(data.last_prior_run_at) > 2 * every * 60_000;
}

/** The state of the profile sweep, under the state of the analytic sweep and
 *  outside the fold of the rows. It had no failed state and no overdue state,
 *  so four days of a dead grid read as a quiet sweep (dogfood 2026-10-19
 *  R5-D5). */
function ProfileLoopState({ data }: { data: HuntCatalog }) {
  if (data.prior_sweeps_enabled === false) {
    return (
      <div data-testid="profile-sweep-state" className="border-b border-border-faint px-4 py-1.5 text-meta text-dim">
        The profile sweep is off.
      </div>
    );
  }
  const health = data.prior_sweep_health;
  const failing = health && health.last_outcome !== 'ok';
  const overdue = !failing && profileOverdue(data, Date.now());
  const showHealth = health && (failing || health.failed_24h > 0);
  if (!showHealth && !overdue) return null;
  return (
    <div
      data-testid="profile-sweep-state"
      className="border-b border-border-faint px-4 py-1.5 text-meta"
    >
      {overdue && (
        <span className="text-warn" title={OVERDUE_PROFILE_TITLE}>
          Profile sweep overdue. The last sweep completed {ago(data.last_prior_run_at)}.
        </span>
      )}
      {showHealth && (
        <span className={failing ? 'text-danger' : 'text-dim'}>
          Profile sweep: {loopResultLine(health)}
        </span>
      )}
    </div>
  );
}

const OVERDUE_PROFILE_TITLE =
  'The last profile sweep is more than two intervals old. The sweep is on, and no sweep completes. Check the application log.';

function SweepsLine({ data, demo }: { data: HuntCatalog; demo: boolean }) {
  const settingsLinks = useSettingsLinks();
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2">
      <SweepsTag data={data} />
      <SweepsFacts data={data} />
      {!data.sweeps_enabled &&
        (demo ? (
          // The demo's config console is read-only, so "enable it in Config"
          // would send the reader to a control that will not take the change
          // (QualityCard's hint swaps the same way).
          <span className="text-dim">· the operator turns sweeps on in a live deployment.</span>
        ) : !settingsLinks ? (
          <span className="text-dim">· an admin can turn on Analytic sweeps in Settings.</span>
        ) : (
          <span className="text-dim">
            · run <code className="font-mono text-meta">soc-ai spec-sweep --shadow</code>, then turn them on in{' '}
            <Link to="/config#triage-automation" className="font-semibold text-accent hover:underline">
              Settings → Triage automation
            </Link>
          </span>
        ))}
    </span>
  );
}

// The three counters' definitions. The window they cover is said once, on the
// legend above the list, not here: the 1.5.1 row carried "Last 24h" only in
// this tooltip, so the bare "fired 1 · fresh 2 · handled 1" had no visible
// window at all.
//
// "fresh" is NOT "hits not seen before", which is what this said until a
// live range showed one condition counted fresh twice. A sweep counts a hit
// fresh when no hunt had handled it at the time; a shadow sweep leaves it
// unhandled on purpose (the seed keeps the fire-once budget unspent), so the
// live sweep that follows counts the same condition fresh again. The
// counter is per sweep by design, and the words have to say so.
const COUNTS_TITLE =
  'fired: a live sweep matched and wrote an observation.\n' +
  'fresh: a match no observation had covered.\n' +
  'handled: a match an earlier observation already covered.';

// A `profile` spec is answered from stored behavioural baselines by
// `soc-ai priors`, not by the catalog sweep. Its trail fields describe a loop
// that no longer runs it, so rendering them is worse than rendering nothing:
// nine of them showed "fired 0 · fresh 0 · handled 0" and a 23-hour-old error
// chip under a green "Sweeps on", which reads as nine quiet specs rather than
// nine unswept ones.
//
// This panel cannot see the loop that DOES run them — there is no trail table
// for it yet — so the honest row says exactly that and nothing more. An
// unknown is not a zero.
const UNSCORED_TITLE =
  'The profile sweep read hosts for this analytic and scored none of them. Each host is still learning, blind or outside the scope. A row of zeros here does not show a clean network.';

/** The analytic's title, and the way into its drawer. Operate listed an
 *  analytic and offered no way to read it. The Analytics tab opens the same
 *  drawer from the same click, so the two pages behave alike. */
function RowTitle({
  spec,
  onOpen,
  children,
}: {
  spec: HuntCatalogSpec;
  onOpen: (id: string) => void;
  /** The markers of the row. They sit under the title, so a row with a
   *  marker keeps its facts in the columns of the other rows. */
  children?: ReactNode;
}) {
  return (
    <div className="min-w-0 flex-1 basis-[320px]">
      {/* Two lines below xl rather than a truncate: the tail is what tells
          "Kerberos AS-REQ … (AS-REP roasting)" from the row above it, and a
          truncate keeps the head. At xl+ it fits on one. */}
      <button
        type="button"
        onClick={() => onOpen(spec.id)}
        className="break-words text-left text-text-2 hover:text-accent hover:underline"
        title={spec.title}
      >
        {spec.title}
      </button>
      <div data-testid="row-markers" className="mt-1 flex flex-wrap items-center gap-1.5 empty:hidden">
        {children}
      </div>
    </div>
  );
}

function ProfileSpecRow({
  spec,
  running,
  tried,
  onOpen,
  rowTitle = PROFILE_NOT_RUN_TITLE,
}: {
  spec: HuntCatalogSpec;
  running: RunState;
  /** When the profile sweep last tried to run. A failed run wrote no trail
   *  row, so the loop's own record dates it. */
  tried: string | null;
  onOpen: (id: string) => void;
  /** What answers the analytic, for a row the sweep has not run yet. */
  rowTitle?: string;
}) {
  const c = spec.coverage;
  const failed = Boolean(spec.last_error_text || spec.last_error);
  return (
    <li className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5 px-4 py-3 text-body">
      <RowTitle spec={spec} onOpen={onOpen}>
      {/* The newest run of the loop failed or did not run. The row read live
          and quiet over four days of a dead grid (dogfood 2026-10-19). */}
      {failed && (
        <FailedRunMarker
          reason={spec.last_error_text}
          at={tried}
          label="Could not read the grid"
        />
      )}
      {c !== null && (
        <>
          {spec.status === 'shadow' && !heldBySystem(spec) && (
            // The analytic's status, the one source the Hunts tab reads too.
            // The trail's own flag said shadow on every live prior, so this
            // screen showed "live" and "shadow" on one row. A held analytic
            // wears the "held by soc-ai" chip beside its status.
            <Marker title="Recorded in shadow. soc-ai writes departures as observations and leads. No hunt starts from here until an analyst reads the shadow week.">Shadow</Marker>
          )}
          {/* The status beside the level already says "measured no host"
              in amber for a run that read no host, so the chip shows only
              for a run that read hosts and scored none (review 2026-12-05,
              shell-r3: each row stated its state twice). */}
          {c.measured === 0 && running !== 'unmeasured' && (
            <Marker
              testId="profile-unscored"
              title={evaluations(c) === 0 ? MEASURED_NO_HOST_TITLE : UNSCORED_TITLE}
            >
              {evaluations(c) === 0 ? 'Measured no host' : 'Unscored'}
            </Marker>
          )}
        </>
      )}
      </RowTitle>
      <span data-testid="row-facts" className={FACTS}>
      <span className={`${COL.level} flex-none`}>
        <LevelPill level={spec.level} />
      </span>
      <TierStatus spec={spec} running={running} />
      {c !== null ? (
        <>
          {/* The counts the shadow log prints, on the screen. `measured` is
              the only state a departure can be scored in; when it is zero the
              row says so in amber rather than reading as a quiet spec. */}
          <span data-testid="row-counts" className={`${COL.coverage} flex-none text-meta tabular-nums text-dim`} title={COVERAGE_TITLE}>
            fired {c.fired} · measured {c.measured} · learning {c.learning} · blind hosts {c.blind}
            {c.not_applicable > 0 && ` · n/a ${c.not_applicable}`}
            {/* The totals of a run that reached the recent read's cap count
                the cap, not the estate. */}
            {c.capped && ` · capped at ${c.recent_cap ?? 500}`}
          </span>
          <span className={`${COL.when} flex-none text-meta text-dim`} title={c.last_run_at ? timeTitle(c.last_run_at) : undefined}>
            last sweep {ago(c.last_run_at)}
          </span>
        </>
      ) : (
        <span className={`${COL.coverageSpan} flex-none text-meta text-dim`} title={rowTitle}>
          not yet run · <code className="font-mono text-meta">soc-ai priors</code>
        </span>
      )}
      </span>
    </li>
  );
}

/** The count of the analytics of a group that wait on the operator, in amber
 *  at the end of the line of the group. Nothing when the count is zero. */
function GroupWaits({ count, words }: { count: number; words: string }) {
  if (count === 0) return null;
  return (
    <span data-testid="group-waits" className="text-warn">
      {' · '}
      {count} {words}
    </span>
  );
}

/**
 * The analytics that wait on the operator, for the closed line of the fold.
 *
 * The counts read the fields that the markers of the rows read. The run state
 * (specRunState) reads "off" first, so with the sweeps off it hid the failed
 * and the blind analytics of a sweep by hand. An analytic whose newest run
 * failed counts as failed only: that run measured nothing else.
 */
function rowsThatWait(specs: HuntCatalogSpec[]): string[] {
  const sound = specs.filter((s) => !(s.last_error_text || s.last_error));
  const swept = sound.filter((s) => !runsInProfileSweep(s.evaluator));
  const scoredNone = sound.filter((s) => runsInProfileSweep(s.evaluator) && s.coverage?.measured === 0);
  const noHost = scoredNone.filter((s) => s.coverage && evaluations(s.coverage) === 0).length;
  const counts: [number, string][] = [
    [specs.length - sound.length, 'failed'],
    [swept.filter((s) => s.blind).length, 'blind on the last sweep'],
    [noHost, 'measured no host'],
    [scoredNone.length - noHost, 'scored no host'],
    [
      swept.filter((s) => s.undecided_docs > 0 || s.unattributed_docs > 0 || s.truncated_docs > 0).length,
      'with events that soc-ai could not count',
    ],
  ];
  return counts.filter(([n]) => n > 0).map(([n, words]) => `${n} ${words}`);
}

/**
 * The rows and their words in one closed fold (panel of 1.6.2, O10). The 18
 * rows drowned the state of the automatic work, and the Analytics tab of
 * Hunts holds the same list. The line counts each analytic that waits, because
 * a fold must not hide one.
 */
function RowsFold({ specs, children }: { specs: HuntCatalogSpec[]; children: ReactNode }) {
  // The host page links to #catalog for an analytic that could not score the
  // host. The link opens the fold and brings the panel into view: a client-side
  // link lands at the top of the page.
  const { hash } = useLocation();
  const linked = hash === '#catalog';
  const [open, setOpen] = useState(linked);
  useEffect(() => {
    if (!linked) return;
    setOpen(true);
    return scrollIntoViewSettled('catalog');
  }, [linked]);
  return (
    <details data-testid="catalog-rows" open={open} onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary
        data-testid="catalog-rows-line"
        className="cursor-pointer px-4 py-3 text-body font-medium text-dim hover:text-text"
      >
        {open ? 'Hide' : 'Show'} {plural(specs.length, 'analytic')}
        {rowsThatWait(specs).map((words) => (
          <span key={words} className="text-warn">
            {' · '}
            {words}
          </span>
        ))}
      </summary>
      <div className="border-t border-border-faint">{children}</div>
    </details>
  );
}

function SpecRow({
  spec,
  running,
  onOpen,
  quiet = false,
}: {
  spec: HuntCatalogSpec;
  running: RunState;
  onOpen: (id: string) => void;
  /** Each swept row of the group counts zero. The line of the group states
   *  the zeros once, and the cell keeps its width with no text. Eleven rows
   *  read "fired 0, fresh 0, handled 0 in 24 h" (walk 3, 2026-12-06,
   *  shell-x6). */
  quiet?: boolean;
}) {
  return (
    <li className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5 px-4 py-3 text-body">
      <RowTitle spec={spec} onOpen={onOpen}>
      {spec.shadow_24h > 0 && <ShadowMarker count={spec.shadow_24h} />}
      {/* The three unaccounted-for counts, in the order the executor asks
          them: could not decide, could not group, could not fetch. A sweep
          can carry more than one, and each names a different repair, so they
          stack rather than collapsing into one "not clean" chip. */}
      {spec.undecided_docs > 0 && <UndecidedMarker count={spec.undecided_docs} />}
      {spec.unattributed_docs > 0 && <UnattributedMarker count={spec.unattributed_docs} />}
      {spec.truncated_docs > 0 && <TruncatedMarker count={spec.truncated_docs} />}
      {/* The status beside the level says "blind on the last sweep" in amber
          when the loop runs. The chip shows only where the status cannot
          say it (review 2026-12-05, shell-r3: each row stated its state
          twice, and 15 amber chips stacked down Status). */}
      {spec.blind && running !== 'blind' && <BlindMarker />}
      {(spec.last_error_text || spec.last_error) && (
        <FailedRunMarker reason={spec.last_error_text} at={spec.last_swept_at} />
      )}
      </RowTitle>
      <span data-testid="row-facts" className={FACTS}>
      <span className={`${COL.level} flex-none`}>
        <LevelPill level={spec.level} />
      </span>
      <TierStatus spec={spec} running={running} />
      {spec.last_swept_at === null ? (
        // Null trail: the loop has never reached this spec. Zeros here would
        // read as "swept, saw nothing", which is the confusion the trail
        // exists to end.
        <span className={`${COL.sweptSpan} flex-none text-meta text-dim`} title={CHIP_NOT_SWEPT}>
          not yet swept
        </span>
      ) : (
        <>
          <span data-testid="row-counts" className={`${COL.counts} flex-none text-meta tabular-nums text-dim`} title={COUNTS_TITLE}>
            {/* L5: the count states its window at the count. The Analytics
                tab counts 7 days, and the two read as one number (review
                2026-11-12). */}
            {quiet
              ? failedRuns(spec).replace(/^ · /, '')
              : `fired ${spec.fired_24h} · fresh ${spec.fresh_24h} · handled ${spec.already_handled_24h} in 24 h${failedRuns(spec)}`}
          </span>
          {/* The age, not a boolean: "last fired never" on a critical spec
              means one thing checked two minutes ago and another checked
              last week, and the row is where an operator asks "was anyone
              looking, and when". */}
          {/* A failed last run swept nothing, and "last fired never" over
              it reads as a quiet analytic. The failed-run chip says it. */}
          {/* The two time columns keep their width over a failed run, so
              the columns of the rows below stay in line. */}
          {spec.last_error && (
            <>
              <span aria-hidden className={`${COL.when} flex-none`} />
              <span aria-hidden className={`${COL.when} flex-none`} />
            </>
          )}
          {!spec.last_error && (
            <>
              <span className={`${COL.when} flex-none text-meta text-dim`} title={timeTitle(spec.last_swept_at)}>
                last sweep {ago(spec.last_swept_at)}
              </span>
              <span
                className={`${COL.when} flex-none text-meta text-dim`}
                title={spec.last_fired_at ? timeTitle(spec.last_fired_at) : undefined}
              >
                last fired {ago(spec.last_fired_at)}
              </span>
            </>
          )}
        </>
      )}
      </span>
    </li>
  );
}

/**
 * The analytic hits of the last 7 days, the number the Hunts page counts.
 *
 * This panel counts sweeps over 24 h and the Hunts page counts hits over 7
 * days, on two pages side by side with no shared label (dogfood 2026-10-06).
 * The line states the Hunts number in the Hunts units, so the two pages share
 * one figure. A failed read says so. It is not a zero.
 */
function HitsWeek() {
  const hits = useAsync(() => getAnalyticHits({ days: 7, limit: 1 }), [], { refetchInterval: 300_000 });
  const counts = hits.data?.counts;
  return (
    <div data-testid="hits-week" className="mb-2 text-meta text-dim">
      {counts ? (
        <>
          Analytic hits in the last 7 days:{' '}
          <span className="font-semibold text-text-2">{counts.all.toLocaleString()}</span> ({counts.live.toLocaleString()}{' '}
          live, {counts.shadow.toLocaleString()} shadow). The Hunts page counts the same hits.
        </>
      ) : hits.error ? (
        'Could not read the analytic hits of the last 7 days.'
      ) : (
        <LoadingInline>Reading the analytic hits of the last 7 days</LoadingInline>
      )}
    </div>
  );
}

export function HuntCatalogPanel() {
  const demo = useDemo();
  // The same drawer the Analytics tab opens. Operate listed an analytic and
  // offered no way to read it, so an operator had to change screens to answer
  // "what does this one look for".
  const [openId, setOpenId] = useState<string | null>(null);
  const catalog = useAsync(getHuntCatalog, [], { refetchInterval: 300_000 });
  const data = catalog.data;
  // An unknown evaluator is treated as swept: this panel describes the sweep,
  // and a spec a newer backend adds should appear with its trail rather than
  // being silently reclassified into a group that reports nothing. A `model`
  // spec runs in the profile sweep and leaves the same trail. It reads no
  // stored profile, so it sits in its own group: the list put the learned
  // detectors under "Evaluated against behavioural profiles".
  const specs = data?.specs ?? [];
  const detectors = specs.filter((s) => s.evaluator === 'model');
  const profiled = specs.filter((s) => runsInProfileSweep(s.evaluator) && s.evaluator !== 'model');
  const swept = specs.filter((s) => !runsInProfileSweep(s.evaluator));
  // Each swept row of the query group counts zero: the line of the group
  // states it once. Two rows or more, because one row needs no summary.
  const sweptRows = swept.filter((s) => s.last_swept_at !== null);
  const sweptQuiet =
    sweptRows.length >= 2 &&
    sweptRows.every((s) => s.fired_24h === 0 && s.fresh_24h === 0 && s.already_handled_24h === 0);
  // The count of a method group, with its unit. "Method: query · 13" counted
  // four retired analytics and named no unit (dogfood 2026-10-19 R5-D26).
  const groupCount = (group: HuntCatalogSpec[]) => {
    const retired = group.filter((s) => s.status === 'retired').length;
    return `${plural(group.length, 'analytic')}${retired ? `, ${retired} retired` : ''}`;
  };
  // The analytics that wait on the operator, counted once on the line of
  // their group in amber. Each row says it in its status (shell-r3).
  const countRun = (group: HuntCatalogSpec[], state: 'blind' | 'unmeasured') =>
    data ? group.filter((s) => specRunState(data, s) === state).length : 0;
  // When the profile sweep last tried to run. A failed run wrote no trail
  // row, so the loop's own record dates it.
  const profileTried = data?.prior_sweep_health?.last_run_at ?? null;
  // The three words on the profile sweep rows, each defined once, above the
  // first group that holds such rows. `n/a` had no definition anywhere in the
  // app.
  const legend = (
    <div
      data-testid="profile-legend"
      className="mt-2 text-meta text-faint"
    >
      <div>
        <span className="font-semibold text-dim">measured</span>: soc-ai scored the host
        against its baseline.
      </div>
      <div>
        <span className="font-semibold text-dim">learning</span>: the host has under 7
        days of history.
      </div>
      <div>
        <span className="font-semibold text-dim">blind hosts</span>: {BLIND_NO_DATA} The host has
        no baseline, no confident role or no telemetry on the grid.
      </div>
      <div>
        <span className="font-semibold text-dim">unscored</span>: the sweep read hosts
        for the analytic and scored none of them.
      </div>
      <div>
        <span className="font-semibold text-dim">measured no host</span>: the sweep read
        no host for the analytic.
      </div>
      <div>
        <span className="font-semibold text-dim">n/a</span>: the host&rsquo;s role is
        outside the analytic&rsquo;s scope.
      </div>
      <div>
        <span className="font-semibold text-dim">shadow</span>: the analytic would
        have fired. soc-ai recorded it and raised nothing.
      </div>
    </div>
  );
  return (
    <Panel id="catalog" className="md:col-span-2">
      <PanelHeader
        title="Analytics"
        right={<Freshness at={catalog.lastUpdated} />}
      />
      {!data ? (
        catalog.error ? (
          // A persistently rejecting read must not sit under "Reading…"
          // forever — that looks like a load in flight when the read has
          // failed outright. Quiet, not danger-red: this is "could not tell",
          // not a confirmed bad state. Same rule as the setup-health card.
          <div className="px-4 py-3 text-body text-dim">Could not read the hunt catalog.</div>
        ) : (
          <LoadingState label="Reading the hunt catalog" />
        )
      ) : (
        <>
          {/* Two degraded states, one marker (the Dashboard's counts wear the
              same pair). `error` with data on screen is a refresh the operator
              asked for and did not get: the notice's own button is this
              panel's only foreground refetch, so that click lands with the
              fail count still >= 2, and the stale branch first would render
              the same "retrying" line again, which is what made the failure
              silent. `retrying` is true either way: the 5-minute poll goes on
              underneath and its next success clears both. */}
          {catalog.error ? (
            <StaleNotice
              since={catalog.lastUpdated}
              onRefresh={catalog.refetch}
              reason="refresh-failed"
              retrying
              className="mx-4 mt-3"
            />
          ) : catalog.failCount >= 2 ? (
            <StaleNotice since={catalog.lastUpdated} onRefresh={catalog.refetch} className="mx-4 mt-3" />
          ) : null}
          <div data-tour="status-sweep" className="border-b border-border px-4 py-3 text-body text-text-2">
            <SweepsLine data={data} demo={demo} />
            <LoopResult health={data.sweep_health} testId="catalog-sweep-result" />
          </div>
          {/* Outside the fold: a profile sweep that failed, is overdue or is
              off must stay in view. */}
          {profiled.length + detectors.length > 0 && <ProfileLoopState data={data} />}
          {data.specs.length === 0 ? (
            <EmptyState>No analytics are installed.</EmptyState>
          ) : (
            <RowsFold specs={data.specs}>
              {/* One legend for the list: the window is a fact about every
                  row, so it is said once where the eye lands before the
                  rows. The method word is one of the three the Analytics tab
                  filters on (C6): query, baseline, learned. */}
              <div className="flex items-center justify-between gap-2 border-b border-border-faint px-4 py-1.5 text-meta text-dim">
                <span data-testid="method-query">
                  Method: query · {groupCount(swept)} · run by the analytic sweep
                  <GroupWaits count={countRun(swept, 'blind')} words="blind on the last sweep" />
                </span>
                <span title={COUNTS_TITLE} data-testid="method-query-window">
                  {sweptQuiet
                    ? 'no analytic fired, and none is fresh or handled, in the last 24 h'
                    : 'fired, fresh and handled cover the last 24 h'}
                </span>
              </div>
              <ul className="divide-y divide-border">
                {swept.map((spec) => (
                  <SpecRow
                    key={spec.id}
                    spec={spec}
                    running={specRunState(data, spec)}
                    onOpen={setOpenId}
                    quiet={sweptQuiet}
                  />
                ))}
              </ul>
              {profiled.length > 0 && (
                <>
                  {/* Separated rather than interleaved, because the two
                      classes answer different questions and share no
                      vocabulary: every column on a swept row is a fact about
                      the catalog sweep, and none of them apply here. */}
                  <div className="flex items-center justify-between gap-2 border-y border-border-faint px-4 py-1.5 text-meta text-dim">
                    <span data-testid="method-baseline">
                      Method: baseline · {groupCount(profiled)} · each host against its own
                      baseline
                      <GroupWaits count={countRun(profiled, 'unmeasured')} words="measured no host" />
                    </span>
                    <span title={PROFILE_ROW_TITLE}>
                      {data.prior_sweeps_enabled === false
                        ? 'The profile sweep is off. These analytics do not run.'
                        : 'run by the hourly profile sweep · counts are analytic-host evaluations'}
                    </span>
                  </div>
                  <ul className="divide-y divide-border">
                    {profiled.map((spec) => (
                      <ProfileSpecRow
                        key={spec.id}
                        spec={spec}
                        running={specRunState(data, spec)}
                        tried={profileTried}
                        onOpen={setOpenId}
                      />
                    ))}
                  </ul>
                </>
              )}
              {detectors.length > 0 && (
                <>
                  {/* The learned detectors run in the same sweep and read no
                      stored profile, so they carry their own label. */}
                  <div
                    data-testid="detector-group"
                    className="flex items-center justify-between gap-2 border-y border-border-faint px-4 py-1.5 text-meta text-dim"
                  >
                    <span>
                      Method: learned · {groupCount(detectors)} · learned detectors
                      <GroupWaits count={countRun(detectors, 'unmeasured')} words="measured no host" />
                    </span>
                    <span title={DETECTOR_ROW_TITLE}>
                      {data.prior_sweeps_enabled === false
                        ? 'The profile sweep is off. These detectors do not run.'
                        : 'run by the hourly profile sweep · counts are detector-host evaluations'}
                    </span>
                  </div>
                  <ul className="divide-y divide-border">
                    {detectors.map((spec) => (
                      <ProfileSpecRow
                        key={spec.id}
                        spec={spec}
                        running={specRunState(data, spec)}
                        tried={profileTried}
                        onOpen={setOpenId}
                        rowTitle={DETECTOR_NOT_RUN_TITLE}
                      />
                    ))}
                  </ul>
                </>
              )}
              {/* The words of the rows, defined once in a closed fold under the
                  last row (design rule 3: no explainer before the first row).
                  The tooltip held them, and nobody hovers a legend (dogfood
                  2026-10-06), so the fold keeps them on the page. */}
              <details data-testid="catalog-words" className="border-t border-border px-4 py-3">
                <summary className="cursor-pointer text-meta font-medium text-dim hover:text-text">
                  What the words on the rows mean
                </summary>
                <div className="mt-2">
                {/* The three words, each on its own line. The tooltip held them,
                        and nobody hovers a legend (dogfood 2026-10-06). */}
                    <div
                      data-testid="counts-legend"
                      className="text-meta text-faint"
                    >
                      <div>
                        <span className="font-semibold text-dim">fired</span>: a live sweep matched
                        and wrote an observation.
                      </div>
                      <div>
                        <span className="font-semibold text-dim">fresh</span>: a match no observation
                        had covered.
                      </div>
                      <div>
                        <span className="font-semibold text-dim">handled</span>: a match an earlier
                        observation already covered.
                      </div>
                      <div>
                        <span className="font-semibold text-dim">failed</span>: {FAILED_MEANS}
                      </div>
                      {/* Status showed "blind" on seven rows, and this legend did
                          not define the word (lab round 2026-11-22, AN2). */}
                      <div>
                        <span className="font-semibold text-dim">blind</span>: {BLIND_NO_DATA} {BLIND_MEANS_SENTENCE}
                      </div>
                    </div>
                </div>
                {profiled.length + detectors.length > 0 && legend}
              </details>
            </RowsFold>
          )}
          <div className="border-t border-border px-4 py-3">
            <HitsWeek />
            {/* The sweep writes an observation. An observation from an
                analytic is an analytic hit, and the hits block at the top of
                the Analytics tab holds every one. The panel linked to the hunt
                rows the sweep wrote beside them, which read as agent runs. */}
            <div className="flex flex-wrap items-center gap-4">
              <NavArrow to="/hunts?tab=analytics#analytic-hits">Open analytic hits</NavArrow>
              {/* The analyst half of the same list. This panel says whether an
                  analytic runs and what it can see. The Analytics tab says what
                  it found and lets an analyst change what it does. */}
              <NavArrow to="/hunts?tab=analytics">Open the Analytics tab</NavArrow>
            </div>
          </div>
        </>
      )}
      {/* Mounted only while it is open. `Drawer` registers with the modal
          stack before it renders, so a closed drawer left mounted would put
          Operate inside the shell context. */}
      {openId !== null && (
        <AnalyticDrawer
          analyticId={openId}
          onClose={() => setOpenId(null)}
          onChanged={catalog.refetch}
        />
      )}
    </Panel>
  );
}
