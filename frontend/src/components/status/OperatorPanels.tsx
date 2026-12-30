import { RotateCw } from 'lucide-react';
import { type ReactNode, useEffect, useRef, useState } from 'react';
import { Button } from '../ui/Button';
import { StateChip } from '../ui/Chip';
import { NavArrow } from '../ui/NavArrow';
import { QualityCard } from '../QualityCard';
import { Panel, PanelHeader } from '../Panel';
import { lastSweepWords } from '../StatusJobsPanel';
import { EmptyState, Freshness, LoadingInline, LoadingState } from '../States';
import { ackPauseWords, openAckPause } from '../../lib/ackPause';
import { demoBlocked, useDemo } from '../../lib/demo';
import {
  type AutoTriageStatus,
  type DataSource,
  getAutoTriageStatus,
  getDataSources,
  getDossierConflicts,
  getDetectionTuningSummary,
  getMe,
  getPreflight,
  getPreflightDetail,
  getQualityEvalStatus,
  getQualityTrend,
  listInvestigations,
  refreshPreflight,
  startQualityEval,
} from '../../lib/api';
import { PIPELINE_ERRORS_URL, livePipelineErrors } from '../../lib/investigationFilters';
import { checkName } from '../../lib/doctorFix';
import { formatSkipReasons } from '../../lib/skipReasons';
import { BATCH_PLANS, apartCounts, batchPlans, priorCoveredSentences, processedOf, sweepLeftOutSentences } from '../../lib/sweepLeftOut';
import { emitPreflightChanged } from '../../lib/systemState';
import { absTime, agoWords, localTitle } from '../../lib/timeRange';
import { STATUS_DEFAULT_WINDOW, statusWindowOf } from '../../lib/statusWindow';
import type { Me, PreflightDetail, PreflightRow, PreflightSummary } from '../../lib/types';
import { useAsync } from '../../lib/useAsync';
import { adminRead } from '../../lib/adminRead';
import { TimeText } from '../TimeText';
import { UtcWords } from '../UtcWords';

// ---------------------------------------------------------------------------
// The operator panels of the Status page.
//
// Setup health, Auto-Investigate, Verdict quality, Enrichment posture, the
// detection tuning note and the host dossier note were panels of the
// Dashboard. They filled half of the landing page of the analyst (usability
// study 2026-11-22, A7), and the system state sat on five surfaces (E2). The
// design refresh of 2026-11-22 removed the Dashboard, and Status is the one
// source of system state. Each panel keeps its read, its cadence and its
// words. The situation strip of the home page states the count of warnings
// and links here.
// ---------------------------------------------------------------------------

/**
 * The tuning nudge line. It names both counts that its Review target shows:
 * every nominated rule, and the mute suggestions among them. It used to name
 * the mute count only, "29 mute suggestions pending", over a list of 39 rules
 * (D10). `nominated` is optional: an older backend omits it, and the line then
 * keeps the mute count alone.
 */
function tuningNudgeLine(summary: { pending: number; nominated?: number }): string {
  const mutes = `${summary.pending} mute suggestion${summary.pending === 1 ? '' : 's'}`;
  if (typeof summary.nominated !== 'number') return mutes;
  const rules = `${summary.nominated} nominated rule${summary.nominated === 1 ? '' : 's'}`;
  return `${rules} · ${mutes}`;
}

/** "7d" as "7 days", for a line that names its window. */
function windowWords(range: string): string {
  const m = range.match(/^(\d+)([mhd])$/);
  if (!m) return range;
  const n = Number(m[1]);
  const unit = m[2] === 'm' ? 'minute' : m[2] === 'h' ? 'hour' : 'day';
  return `${n} ${unit}${n === 1 ? '' : 's'}`;
}

/** "7d" as "last 7 days": the scope words of a part that has a window. */
function lastWords(range: string): string {
  return `last ${windowWords(range)}`;
}

/** A sweep that could not read the grid, said plainly.
 *
 * The failure this exists to prevent: with the sensor blind, planning read
 * nothing, so this tile rendered "Last batch · 0 investigated", an outage shown
 * to the analyst as a fully-drained queue, indistinguishable from a calm night,
 * for as long as the grid stayed down. Key off `degraded`, never off a zero:
 * "found nothing" and "could not look" are the same numbers. */
function AutoTriageDegradedNote({ s }: { s: AutoTriageStatus }) {
  const n = s.grid_errors?.length ?? 0;
  // The note dates the sweep it describes. It stood with no time from 10:18
  // until a manual run at 10:41, and read as a state of now (R1-D11).
  // A batch that still plans holds the mark and the finish of the last sweep.
  const when = s.finished_at;
  return (
    <div data-testid="autotriage-degraded" className="mb-2">
      <StateChip tone="waits">Sweep degraded</StateChip>
      <div className="mt-1 text-body leading-[1.5] text-dim">
        {when ? (
          <>
            The sweep of{' '}
            <time dateTime={when} title={`${agoWords(when)}. ${localTitle(when)}`} data-testid="autotriage-degraded-time">
              <UtcWords text={absTime(when)} />
            </time>{' '}
            could not read the grid
          </>
        ) : (
          'This sweep cannot read the grid'
        )}
        {n ? ` for ${n} of its queries` : ''}. The backlog is unknown.
      </div>
    </div>
  );
}

/** The open pause of automatic acknowledge, in the words of the jobs row.
 *  The panel read no pause field, and stated a calm last batch beside a jobs
 *  row that said "Failed" (walk 2026-12-12, state D). The chip takes the
 *  colour of that row: a pause is a fault of the audit trail or of Security
 *  Onion. */
function AckPauseNote({ s }: { s: AutoTriageStatus }) {
  const pause = openAckPause(s);
  if (!pause) return null;
  return (
    <div data-testid="autotriage-ack-paused" className="mb-2">
      <StateChip tone="threat">Automatic acknowledge paused</StateChip>
      <div className="mt-1 text-body leading-[1.5] text-dim"><TimeText text={ackPauseWords(pause)} /></div>
    </div>
  );
}

/** "1 of 8 alerts investigated · 2 from earlier verdicts": the count of the band
 *  on Alerts. The skip reasons have their own line, so the count of the skipped
 *  alerts stands here only when the server gives no reason (dogfood 2, WK2-04). */
function sweepCountWords(s: AutoTriageStatus, reasons: string | null): string {
  const alerts = (n: number) => `${n.toLocaleString('en-US')} ${n === 1 ? 'alert' : 'alerts'}`;
  if (s.total === 0) return `It checked ${alerts(s.skipped)}. It investigates none.`;
  const parts = [`${s.hunted} of ${alerts(s.total)} investigated`, ...apartCounts(reasons ? { ...s, skipped: 0 } : s)];
  if (s.failed) parts.push(`${s.failed} failed`);
  return parts.join(' · ');
}

function AutoTriagePanel({ s, loading }: { s: AutoTriageStatus | null; loading: boolean }) {
  if (!s) return loading ? <LoadingState label="Checking" /> : <EmptyState>No investigation activity.</EmptyState>;
  const done = processedOf(s);
  const leftOut = [...priorCoveredSentences(s), ...sweepLeftOutSentences(s)];
  const pct = s.total ? Math.round((done / s.total) * 100) : 0;
  if (s.active) {
    const plans = batchPlans(s);
    // While a sweep plans, the reasons are not final.
    const reasons = !plans && s.skipped > 0 ? formatSkipReasons(s.skipped_reasons) : null;
    return (
      <div className="px-4 py-3.5">
        <AckPauseNote s={s} />
        {s.degraded && <AutoTriageDegradedNote s={s} />}
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
          <StateChip tone="info" pulse>
            Running
          </StateChip>
          {/* Each number has its label (walk 3, 2026-12-06, shell-x6). */}
          <span data-testid="autotriage-progress" className="text-meta tabular-nums text-dim">
            {plans ? BATCH_PLANS : sweepCountWords(s, reasons)}
          </span>
        </div>
        {!plans && s.total > 0 && (
          <div className="mt-2.5 h-2 w-full overflow-hidden rounded-chip bg-surface-3">
            <div className="h-full rounded-chip bg-accent transition-[width] duration-500" style={{ width: `${pct}%` }} />
          </div>
        )}
        {reasons && (
          <div data-testid="autotriage-skipped" className="mt-2 text-meta text-faint">
            {reasons}
          </div>
        )}
        {!plans && s.current && (
          <div data-testid="autotriage-now" className="mt-1 break-words text-meta text-dim">
            Now: {s.current}
          </div>
        )}
      </div>
    );
  }
  // Read nothing at all: the note IS the whole answer, and "0 investigated"
  // underneath it would only re-offer the false all-clear in smaller type.
  if (s.degraded && s.total === 0) {
    return (
      <div className="px-4 py-3.5">
        <AckPauseNote s={s} />
        <AutoTriageDegradedNote s={s} />
      </div>
    );
  }
  return (
    <div data-testid="autotriage-summary" className="px-4 py-3.5 text-body leading-[1.5] text-dim">
      {/* Half-blind but productive: the sweep really did investigate what it
          could reach, so the note goes ABOVE that record rather than erasing
          it, under-claiming real work is its own kind of wrong report. */}
      <AckPauseNote s={s} />
      {s.degraded && <AutoTriageDegradedNote s={s} />}
      {s.finished_at ? (
        <>
          {/* The sentence of the jobs row for the same sweep (SH3). */}
          <span data-testid="autotriage-last-batch">
            {lastSweepWords(s)}
            {s.failed ? ` ${s.failed} ${s.failed === 1 ? 'investigation' : 'investigations'} failed.` : ''}
          </span>{' '}
          It finished at{' '}
          <time
            dateTime={s.finished_at}
            title={`${agoWords(s.finished_at)}. ${localTitle(s.finished_at)}`}
            data-testid="autotriage-last-batch-time"
          >
            <UtcWords text={absTime(s.finished_at)} />
          </time>
          .
          {/* WHY were they skipped, the bare count told the analyst nothing. */}
          {s.skipped > 0 && formatSkipReasons(s.skipped_reasons) && (
            <div className="mt-1 text-meta text-faint">
              {formatSkipReasons(s.skipped_reasons)}
            </div>
          )}
          {/* What the plan left out (review 3, Q11). */}
          {leftOut.length > 0 && (
            <div data-testid="autotriage-left-out" className="mt-1 text-meta text-faint">
              {leftOut.join(' ')}
            </div>
          )}
        </>
      ) : (
        'No sweep since soc-ai started.'
      )}
    </div>
  );
}

/** The short names of the local feeds that the server knows. */
const FEED_NAMES: Record<string, string> = {
  blocklists: 'blocklists',
  maxmind: 'GeoIP',
  cloud_prefixes: 'cloud prefixes',
};

/** A data source with the state that the server judged. An older server sends
 *  no state, and the row then reads `present` alone. */
type FeedRow = DataSource & { state?: string };

/** "1 of 3 present. Missing: GeoIP, cloud prefixes. Partial: blocklists." The
 *  count alone did not say which feed to copy (dogfood of 1.6.2, SS-24). A
 *  partial or an old feed is present, and Data sources names its state
 *  (dogfood 2, SS2-12). */
function localFeedWords(local: FeedRow[]): string {
  const names = (rows: FeedRow[]) => rows.map((s) => FEED_NAMES[s.id] ?? s.name).join(', ');
  // The files can be on the disk while soc-ai loaded none of them. The server
  // then says "missing".
  const present = local.filter((s) => s.present && s.state !== 'missing');
  const parts = [
    ['Missing', local.filter((s) => !present.includes(s))],
    ['Partial', present.filter((s) => s.state === 'partial')],
    ['Stale', present.filter((s) => s.state === 'stale')],
  ] as const;
  const count = `${present.length} of ${local.length} present`;
  const faults = parts.filter(([, rows]) => rows.length > 0).map(([word, rows]) => `${word}: ${names(rows)}.`);
  return faults.length > 0 ? `${count}. ${faults.join(' ')}` : count;
}

/** True when a feed is present and has no fault. */
const feedSound = (s: FeedRow) => s.present && (s.state ?? 'active') === 'active';

function EnrichmentPanel({
  sources,
  error,
  loading,
  demo = false,
}: {
  sources: DataSource[];
  error: Error | null;
  loading: boolean;
  /** True on the public demo, where admin reads are 403 by design, degrade to a
   * neutral line rather than an admin-login prompt that can't be followed. */
  demo?: boolean;
}) {
  if (error) {
    return (
      <div className="px-4 py-3.5 text-meta leading-[1.5] text-faint">
        {demo
          ? 'Enrichment posture is an admin-only view. The demo does not show it.'
          : 'Sign in as an admin to view enrichment posture.'}
      </div>
    );
  }
  if (!sources.length) {
    return loading ? <LoadingState label="Loading" /> : <EmptyState>No data sources.</EmptyState>;
  }
  const local = sources.filter((s) => s.category === 'Local feed');
  const online = sources.filter((s) => s.category === 'Online lookup');
  const onlineOn = online.filter((s) => s.enabled).length;

  // Green is healthy only, amber waits on the operator, and every other
  // value is neutral text (design system colour roles).
  const Row = ({ label, value, tone }: { label: string; value: string; tone: string }) => (
    <div className="flex items-baseline justify-between gap-4 border-b border-border-2 px-4 py-2.5">
      <span className="flex-none text-body text-dim">{label}</span>
      <span className={`min-w-0 text-right text-body font-medium ${tone}`}>{value}</span>
    </div>
  );

  return (
    <div>
      <Row
        label="Local feeds"
        value={localFeedWords(local)}
        tone={local.every(feedSound) ? 'text-success' : 'text-warn'}
      />
      <Row
        label="Online enrichment"
        value={onlineOn > 0 ? `${onlineOn} enabled` : 'Off. No lookup leaves the network.'}
        tone={onlineOn > 0 ? 'text-text-2' : 'text-dim'}
      />
      <div className="px-4 py-3">
        <NavArrow to="/config#data-sources">Manage data sources</NavArrow>
      </div>
    </div>
  );
}

/**
 * Setup health, Wave 1's doctor checks (minus the ~130s fitness probe),
 * server-cached and polled every 5 min. Unlike every other panel in this
 * rail, this one is PERSISTENT: it renders in every state (loading, green,
 * degraded) rather than hiding itself when there's nothing to review, so a
 * broken integration is visible on arrival instead of discovered when a
 * triage run silently comes up empty.
 *
 * The failing/warned counts are safe for any role (the closed
 * `GET /health/preflight` projection). Per-check names, detail strings and
 * remediation hints are NOT, they come from the admin-only detail read, so
 * an analyst sees only the counts and a pointer to Config → Diagnostics,
 * never the rows themselves. `detailLoading` covers the brief window between
 * "degraded, admin" being known and the detail read landing.
 *
 * Three states share the `!summary` slot: loading (no error yet), errored
 * (a persistently rejecting `getPreflight`), and, once a summary lands ,
 * green or degraded. The errored state is distinct so a dead read reads as
 * "could not tell", not as a "Checking" that never resolves.
 *
 * "Green" means BOTH counts are zero, not `status === 'green'`. The summary's
 * status is FAIL-driven server-side (the same exit_code semantics the CLI
 * doctor uses), so a grid whose only problems are WARNs reports green with a
 * non-zero `warned`, and this card printed "All checks passing." over the
 * top of it. Measured on a live deployment on 2026-09-06:
 * {"status":"green","failing":0,"warned":2}, one of those two warning that 34
 * alerts never reach the triage queue.
 */
function SetupHealthCard({
  summary,
  error,
  detailRows,
  detailLoading,
  isAdmin,
  rechecking,
  recheckFailed,
  onRecheck,
}: {
  summary: PreflightSummary | null;
  error: Error | null;
  detailRows: PreflightRow[];
  detailLoading: boolean;
  isAdmin: boolean;
  rechecking: boolean;
  recheckFailed: boolean;
  onRecheck: () => void;
}) {
  // checked_at is the SERVER's cache time, not this client's fetch time, with
  // a 600s TTL behind a 300s poll, that gap is exactly what the freshness
  // marker (and the Re-check affordance below) exist to make visible.
  const checkedAtMs = summary ? new Date(summary.checked_at).getTime() : null;
  const failing = summary?.failing ?? 0;
  const warned = summary?.warned ?? 0;
  const clean = failing === 0 && warned === 0;
  // The failing checks lead, and each row carries the chip of its state. The
  // card printed FAIL and WARN rows in one style and in the order of the
  // server, under "2 checks failing · 6 warning" (walk 2026-12-12, state C).
  // The order of the server holds inside each state.
  const failingRows = [
    ...detailRows.filter((r) => r.status === 'FAIL'),
    ...detailRows.filter((r) => r.status === 'WARN'),
  ];
  return (
    <Panel>
      <PanelHeader
        title="Setup health"
        right={<Freshness at={checkedAtMs} />}
      />
      {!summary ? (
        error ? (
          // A persistently rejecting getPreflight (500 / proxy 504 / an old
          // backend without this route) must not sit under "Checking setup
          // health" forever, that reads as still-in-progress when the read
          // has, in fact, failed outright. Same honesty rationale as
          // `recheckFailed` below: say what isn't known rather than look
          // calm. Quiet styling (not danger-red), same as "Checking", this
          // is "could not tell", not a confirmed degraded state.
          <div className="px-4 py-3 text-body text-dim">The setup health read failed. The result is unknown.</div>
        ) : (
          <div className="px-4 py-3 text-body text-dim"><LoadingInline>Checking setup health</LoadingInline></div>
        )
      ) : clean ? (
        <div className="px-4 py-3 text-body text-text-2">All checks pass.</div>
      ) : isAdmin ? (
        <div className="px-4 py-3">
          <div className="text-body text-text-2">
            {failing > 0 && (
              <span className="font-semibold text-danger">
                {failing} check{failing === 1 ? '' : 's'} failing
              </span>
            )}
            {warned > 0 && (
              // Amber, not the failing red and not the dim aside it used to
              // be: a WARN is neither a crisis nor a footnote. Said in FAIL's
              // words it gets discounted; said in grey it gets skipped.
              <span className="font-semibold text-warn">
                {failing > 0 ? ` · ${warned} warning` : `${warned} check${warned === 1 ? '' : 's'} warning`}
              </span>
            )}
          </div>
          {detailLoading && !detailRows.length ? (
            <div className="mt-2 text-meta text-faint"><LoadingInline>Loading details</LoadingInline></div>
          ) : (
            // Prose holds to 80 characters a line (finding system-11). On a
            // wide window the checks sit in two columns, so the measure does
            // not leave half of the card empty and push the panels under it
            // below the first screen (review 2026-12-05, R3).
            // Columns, not a grid: a short check does not leave a hole beside
            // a long one.
            <div data-testid="setup-health-checks" className="gap-x-8 xl:columns-2">
              {failingRows.map((r) => (
                <div
                  key={r.name}
                  data-testid="setup-health-row"
                  data-status={r.status}
                  className="max-w-[80ch] break-inside-avoid pt-2.5 text-body"
                >
                  <StateChip tone={r.status === 'FAIL' ? 'threat' : 'waits'} className="mr-1.5 align-middle">
                    {r.status === 'FAIL' ? 'Failing' : 'Warning'}
                  </StateChip>
                  <span data-part="name" className="font-semibold text-text-2">{checkName(r.name)}</span>
                  <span className="text-dim">: {withCode(r.detail)}</span>
                  {/* The repair holds long command lines, so it is closed
                      under its check: the card reads as a list of checks
                      first (review 2026-12-05, Status). */}
                  {r.hint && (
                    <details data-testid="setup-health-hint" className="mt-1">
                      <summary className="cursor-pointer text-meta font-medium text-dim hover:text-text">
                        How to fix
                      </summary>
                      <div className="mt-1 text-faint">{withCode(r.hint)}</div>
                    </details>
                  )}
                </div>
              ))}
            </div>
          )}
          <div className="mt-3 flex items-center gap-3">
            <NavArrow to="/config#diagnostics">Open Diagnostics</NavArrow>
            <Button
              variant="quiet"
              onClick={onRecheck}
              loading={rechecking}
              title="Re-check runs the checks now and ignores the 10 min cache. Use it if the problem is already fixed."
              icon={<RotateCw size={12} />}
            >
              Re-check
            </Button>
            {recheckFailed && !rechecking && (
              <span className="text-meta text-faint">The re-check failed. Try again.</span>
            )}
          </div>
        </div>
      ) : (
        <div className="px-4 py-3 text-body text-text-2">
          {checkCountLabel(failing, warned)}. An admin can see the details in Settings →
          Diagnostics.
        </div>
      )}
    </Panel>
  );
}

/** Text with each `backtick` span as code. The doctor writes a command in
 *  backticks, and the card showed the raw backticks (R1-D21). A time in the
 *  other text has the local time in its tooltip. */
function withCode(text: string): ReactNode {
  const parts = text.split(/`([^`]+)`/);
  return parts.map((part, i) =>
    i % 2 === 1 ? (
      // A command is data: neutral mono on the raised surface (system-8).
      <code key={i} className="rounded-chip bg-surface-3 px-1 py-px font-mono text-meta text-text-2">
        {part}
      </code>
    ) : (
      <TimeText key={i} text={part} />
    ),
  );
}

/** "1 check failing", "2 checks warning", "1 check failing, 2 warning".
 *
 * The analyst-side phrasing, where the two counts share one sentence and
 * cannot be told apart by color. Warnings are named rather than folded into
 * the failing count: an analyst who reads "3 checks failing" and finds one
 * genuine failure in Diagnostics stops believing the number. */
function checkCountLabel(failing: number, warned: number): string {
  const parts: string[] = [];
  if (failing > 0) parts.push(`${failing} check${failing === 1 ? '' : 's'} failing`);
  if (warned > 0) {
    parts.push(failing > 0 ? `${warned} warning` : `${warned} check${warned === 1 ? '' : 's'} warning`);
  }
  return parts.join(', ');
}

/** The window of the failed investigations: a fixed 30 days, which the line
 *  states. The time filter of the escalations does not change it (decision D-34
 *  of the dogfood of 1.6.2). */
const FAILED_WINDOW = statusWindowOf(STATUS_DEFAULT_WINDOW);

/** Each read of the Status page repeats on one cadence: 5 minutes. */
const STATUS_POLL_MS = 300_000;

/**
 * The six panels, each with its own read. `Setup health` leads: a failing
 * check is the first fact an operator needs. `adminPanels` is false for a known
 * role with no admin controls: Verdict quality and Enrichment posture held only
 * a prompt to sign in as an admin (dogfood of 1.6.2, SS-01).
 */
export function OperatorPanels({ adminPanels = true }: { adminPanels?: boolean } = {}) {
  const demo = useDemo(); // read-only demo: the eval shows a note and sends no POST

  // Setup health: the doctor checks. The role read is the only source of the
  // role. A failed read leaves `me` null, and the card then shows the summary
  // alone.
  const [me, setMe] = useState<Me | null>(null);
  useEffect(() => {
    getMe()
      .then(setMe)
      .catch(() => {
        /* unknown role: the card still shows the summary */
      });
  }, []);
  const isAdmin = me?.role === 'admin';
  const preflight = useAsync(getPreflight, [], { refetchInterval: STATUS_POLL_MS });
  // The summary status is FAIL-driven on the server, so a check that warns
  // leaves it green. The counts decide whether the rows are read.
  const preflightNeedsReview = (preflight.data?.failing ?? 0) + (preflight.data?.warned ?? 0) > 0;
  // The detail read is admin-only on the server. A session that is no admin
  // never sends it: the gate is in the loader, because `pauseWhen` holds only
  // the background poll.
  const preflightDetail = useAsync<PreflightDetail | null>(
    () => (preflightNeedsReview && isAdmin ? getPreflightDetail() : Promise.resolve(null)),
    [preflightNeedsReview, isAdmin],
  );
  const [rechecking, setRechecking] = useState(false);
  // A rejected re-check must not read as a re-check that found nothing new.
  const [recheckFailed, setRecheckFailed] = useState(false);
  useEffect(() => {
    if (preflight.lastUpdated) setRecheckFailed(false);
  }, [preflight.lastUpdated]);
  const handleRecheck = () => {
    if (rechecking) return;
    setRechecking(true);
    // The server runs the checks again past its 600 s cache. Both reads run
    // again: a partial fix leaves the summary count unchanged and changes
    // the rows.
    refreshPreflight()
      .then(() => setRecheckFailed(false))
      .catch(() => setRecheckFailed(true))
      .finally(() => {
        setRechecking(false);
        preflight.refetch();
        preflightDetail.refetch();
        // The Operator mark and the situation strip read the same summary.
        emitPreflightChanged();
      });
  };

  // Auto-Investigate. The Alerts page shows the progress of an active
  // sweep. This panel states the last sweep, on the cadence of the page.
  const triage = useAsync(getAutoTriageStatus, [], { refetchInterval: STATUS_POLL_MS });
  // The failed investigations of the last 30 days: the query of the list
  // that the link opens, so the count and the list state one number
  // (dogfood 2026-09-07, D2). A failed investigation is a fact of the
  // system and no threat (usability study 2026-11-22, B9). The read takes
  // the bounds at each call, so a poll moves the window with the clock.
  const pipeErr = useAsync(
    () =>
      listInvestigations({
        verdict: ['pipeline_error'],
        errorState: 'live',
        clock: 'investigated',
        ...FAILED_WINDOW.query(),
        limit: 500,
      }),
    [],
    { refetchInterval: STATUS_POLL_MS },
  );
  const pipelineErrorRows = pipeErr.data?.rows ?? [];
  const pipelineErrors = livePipelineErrors(pipelineErrorRows).length;
  // The count is a floor when the page or the server cut the set.
  const pipelineErrorsTruncated =
    pipeErr.data?.partial === true || (pipeErr.data?.total ?? 0) > pipelineErrorRows.length;

  // Verdict quality: one point for each nightly eval.
  const [qualityReload, setQualityReload] = useState(0);
  const quality = useAsync(() => adminRead(getQualityTrend), [qualityReload], { refetchInterval: STATUS_POLL_MS });
  const [evalRunning, setEvalRunning] = useState(false);
  const [evalNote, setEvalNote] = useState<string | null>(null);
  // False after the page unmounts. The poll of the eval stops then.
  const evalAliveRef = useRef(true);
  useEffect(() => {
    evalAliveRef.current = true;
    return () => {
      evalAliveRef.current = false;
    };
  }, []);
  const runEvalNow = () => {
    if (evalRunning) return;
    const blocked = demoBlocked(demo);
    if (blocked) {
      setEvalNote(blocked);
      return;
    }
    setEvalRunning(true);
    setEvalNote(null);
    startQualityEval()
      .then(async () => {
        // The eval runs real investigations, one at a time. The poll waits
        // at most 30 minutes.
        for (let i = 0; i < 360; i++) {
          await new Promise((r) => setTimeout(r, 5_000));
          if (!evalAliveRef.current) return;
          const s = await getQualityEvalStatus().catch(() => null);
          if (s && !s.running) {
            if (s.last_exit_code !== 0 && s.last_detail) setEvalNote(s.last_detail);
            break;
          }
        }
        if (!evalAliveRef.current) return;
        setQualityReload((k) => k + 1);
      })
      .catch((e) => {
        if (evalAliveRef.current) setEvalNote(e instanceof Error ? e.message : 'could not start the eval');
      })
      .finally(() => {
        if (evalAliveRef.current) setEvalRunning(false);
      });
  };

  const sources = useAsync(() => adminRead(getDataSources), [], { refetchInterval: STATUS_POLL_MS });
  // The two notes read admin routes. A 403 and a count of zero hide the note.
  const tuning = useAsync(() => adminRead(getDetectionTuningSummary), [], { refetchInterval: STATUS_POLL_MS });
  const dossier = useAsync(() => getDossierConflicts(1), [], { refetchInterval: STATUS_POLL_MS });
  const dossierPending = dossier.data?.pending ?? 0;

  // The half panels fill whole rows. Enrichment posture stood alone beside
  // an empty half (walk 3, 2026-12-06, shell-x6). With an odd count of half
  // panels, Auto-Investigate takes the full width: its progress bar reads
  // well wide.
  const halfPanels = (adminPanels ? 3 : 1) + ((tuning.data?.pending ?? 0) > 0 ? 1 : 0) + (dossierPending > 0 ? 1 : 0);
  const autoFull = halfPanels % 2 === 1;

  return (
    <div data-testid="operator-panels" className="grid gap-6 md:col-span-2 md:grid-cols-2">
      <div data-tour="status-setup-health" data-testid="status-setup-health" className="md:col-span-2">
        <SetupHealthCard
          summary={preflight.data}
          error={preflight.error}
          detailRows={preflightDetail.data?.rows ?? []}
          detailLoading={preflightDetail.loading}
          isAdmin={isAdmin}
          rechecking={rechecking}
          recheckFailed={recheckFailed}
          onRecheck={handleRecheck}
        />
      </div>

      <Panel className={autoFull ? 'md:col-span-2' : undefined}>
        <PanelHeader title="Auto-Investigate" />
        {pipelineErrors > 0 && (
          <div data-testid="kpi-failed-investigations" className="px-4 pt-2.5 text-body text-text-2">
            <NavArrow
              to={`${PIPELINE_ERRORS_URL}&${FAILED_WINDOW.linkParams}`}
              size="body"
              title={
                pipelineErrorsTruncated
                  ? `At least ${pipelineErrors.toLocaleString()} investigations need a retry. Open the list for the full set.`
                  : 'The Investigations list holds these investigations. Open one to see the error and dismiss it.'
              }
            >
              {pipelineErrors.toLocaleString()}
              {pipelineErrorsTruncated ? '+' : ''} failed investigation
              {pipelineErrors === 1 && !pipelineErrorsTruncated ? '' : 's'}
            </NavArrow>
            <span data-testid="kpi-failed-investigations-window" className="text-faint"> · {FAILED_WINDOW.window.label}</span>
          </div>
        )}
        <AutoTriagePanel s={triage.data} loading={triage.loading && !triage.data} />
      </Panel>

      {adminPanels && (
        <>
          <Panel>
            <PanelHeader
              title="Verdict quality"
              right={
                // The eval route is admin-only, as the trend is. A failed trend
                // read hides the control.
                !quality.error ? (
                  <Button
                    onClick={runEvalNow}
                    loading={evalRunning}
                    title="Run the quality eval now. The eval runs real investigations. It takes several minutes."
                  >
                    Run now
                  </Button>
                ) : undefined
              }
            />
            <QualityCard
              points={quality.data?.points ?? []}
              freshness={quality.data?.freshness ?? null}
              error={quality.error}
              loading={quality.loading && !quality.data}
              demo={demo}
            />
            {evalNote && (
              <div className="px-4 pb-2.5 text-meta text-warn">{evalNote}</div>
            )}
          </Panel>

          <Panel>
            <PanelHeader title="Enrichment posture" />
            <EnrichmentPanel
              sources={sources.data?.sources ?? []}
              error={sources.error}
              loading={sources.loading && !sources.data}
              demo={demo}
            />
          </Panel>
        </>
      )}

      {/* The mute recommendations that wait. A noisy rule with no true
          positive takes investigations (dogfood 2026-07-15). */}
      {(tuning.data?.pending ?? 0) > 0 && (
        <Panel>
          <PanelHeader title="Detection tuning" />
          <div className="flex items-center justify-between gap-3 px-4 py-3">
            <div className="text-body text-text-2">
              <span className="font-semibold text-warn" data-testid="tuning-nudge-count">
                {tuningNudgeLine(tuning.data!)}
              </span>
              . Noisy rules with zero true positives consume investigations.
              <div data-testid="tuning-nudge-scope" className="mt-0.5 text-meta text-faint">
                Alert counts cover the {lastWords(tuning.data!.volume_window ?? '7d')}. Verdict counts cover all
                investigations.
              </div>
            </div>
            <NavArrow to="/config#detection-tuning" className="flex-none">
              Review
            </NavArrow>
          </div>
        </Panel>
      )}

      {/* The sweep observes something different from the declaration of the
          operator, and only the operator can decide. The link opens the
          queue of the disagreements. */}
      {dossierPending > 0 && (
        <Panel>
          <PanelHeader title="Host dossier" />
          <div data-testid="dossier-nudge" className="flex items-center justify-between gap-3 px-4 py-3">
            <div className="text-body text-text-2">
              <span className="font-semibold text-warn">
                {dossierPending} disagreement{dossierPending === 1 ? '' : 's'}
              </span>{' '}
              need{dossierPending === 1 ? 's' : ''} review. The sweep observes something different from the operator
              declaration.
            </div>
            <NavArrow to="/hosts?conflicts=1" className="flex-none">
              Review
            </NavArrow>
          </div>
        </Panel>
      )}
    </div>
  );
}
