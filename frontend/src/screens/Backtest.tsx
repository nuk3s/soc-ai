import { AlertTriangle, ArrowRight, Check, Loader2, Play, Square, X } from 'lucide-react';
import { Button } from '../components/ui/Button';
import { StateChip, stateTone } from '../components/ui/Chip';
import { PageHeader } from '../components/ui/PageHeader';
import { RowButton } from '../components/ui/RowButton';
import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { Panel, PanelHeader } from '../components/Panel';
import { ErrorState } from '../components/States';
import {
  type BacktestRunList,
  type Health,
  type HealthComponent,
  cancelBacktest,
  getBacktest,
  getBacktestById,
  getBacktestRuns,
  getHealth,
  startBacktest,
} from '../lib/api';
import { verdictLabel, verdictMeta } from '../lib/labels';
import { absTime, utcStamp } from '../lib/timeRange';
import { UtcTime } from '../components/UtcTime';
import { useAsync } from '../lib/useAsync';
import { usePageWindow } from '../lib/usePageWindow';
import { TimeRangeFilter } from '../components/TimeRangeFilter';
import type {
  Backtest as BacktestData,
  BacktestConfusion,
  BacktestRow,
  BacktestRunSummary,
  HumanDisposition,
  SocVerdict,
} from '../lib/types';
import { RelTime } from '../components/RelTime';
import { pageFrame } from '../components/ui/PageFrame';
import { usePageScroll } from '../lib/pageScroll';
import { TimeText } from '../components/TimeText';
import { PressError } from '../components/PressError';

// ---------------------------------------------------------------------------
// Backtest — "prove it on my last N days". Point soc-ai at a historical window
// of alerts an analyst ALREADY dispositioned in Security Onion, replay its
// triage over a diverse sample, and report how its verdicts compare to the
// human's REAL disposition. The single most convincing adoption artifact: not
// marketing numbers — the operator's own alerts. Read-only.
// ---------------------------------------------------------------------------

const WINDOWS = [
  { label: '7 days', days: 7 },
  { label: '14 days', days: 14 },
  { label: '30 days', days: 30 },
];
const SAMPLES = [10, 20, 30, 50];
const SEVERITIES = [
  { label: 'Any severity', value: '' },
  { label: 'High and above', value: 'high' },
  { label: 'Critical only', value: 'critical' },
];

// The words and colours of a verdict come from lib/labels.ts, the map every
// screen reads. This page said "Needs info" where the others said "Needs more
// info". `no_verdict` is this page's own bucket and reads as "No verdict".
const VERDICT_LABEL: Record<SocVerdict, string> = {
  true_positive: verdictLabel('true_positive'),
  false_positive: verdictLabel('false_positive'),
  needs_more_info: verdictLabel('needs_more_info'),
  inconclusive: verdictLabel('inconclusive'),
  no_verdict: 'No verdict',
};
/** The chip tone of each verdict, from the one label table (lib/labels). */
const VERDICT_TONE: Record<SocVerdict, ReturnType<typeof stateTone>> = {
  true_positive: stateTone(verdictMeta('true_positive').tone),
  false_positive: stateTone(verdictMeta('false_positive').tone),
  needs_more_info: stateTone(verdictMeta('needs_more_info').tone),
  inconclusive: stateTone(verdictMeta('inconclusive').tone),
  no_verdict: 'neutral',
};
const DISPOSITION_LABEL: Record<HumanDisposition, string> = {
  true_positive: 'Escalated (TP)',
  false_positive: 'Acknowledged (FP)',
};

const SOC_ORDER: SocVerdict[] = [
  'true_positive',
  'false_positive',
  'needs_more_info',
  'inconclusive',
  'no_verdict',
];

function pct(x: number): string {
  return `${Math.round(x * 100)}%`;
}

/** The share of acknowledged alerts soc-ai called a false positive. An older
 *  server sends it under its old name only. */
function fpAgreement(m: { fp_agreement_rate?: number; fp_reduction: number }): number {
  return m.fp_agreement_rate ?? m.fp_reduction;
}

// The probe's own state. The type in lib/api.ts predates the field.
type ProbedComponent = HealthComponent & { state?: string };

/** True when the probe says the dependency cannot serve a backtest. A slow
 *  answer still serves one. A probe that ran out of its budget is treated as
 *  down, as the probe itself says. An older server sends no state. */
function isDown(c: ProbedComponent | null | undefined): boolean {
  if (!c) return false;
  if (c.state) return c.state === 'down' || c.kind === 'timeout';
  return !c.ok;
}

/** Why a backtest cannot run now, or null. Each replay reads the grid and
 *  asks the model, so a run against a dead dependency only records failures
 *  (dogfood 2026-10-19, H1-D13). An unknown state does not block. */
function backtestBlockedReason(h: Health | null): string | null {
  if (!h) return null;
  const grid = isDown(h.es as ProbedComponent);
  const model = isDown(h.llm as ProbedComponent);
  if (!grid && !model) return null;
  const which =
    grid && model
      ? 'Elasticsearch and the model gateway are down.'
      : grid
        ? 'Elasticsearch is down.'
        : 'The model gateway is down.';
  return `${which} A backtest needs Elasticsearch and the model gateway.`;
}

/** The cost of the next run, in the words of the confirm (R5-I9). The server
 *  caps the sample, and a window can hold fewer alerts, so the count is a
 *  ceiling. The time is the count times the median replay time. A running
 *  backtest has a Cancel control, so the confirm no longer warns of none. */
function backtestCostText(
  sampleSize: number,
  maxSample: number | null | undefined,
  secondsPerAlert: number | null | undefined,
): string {
  const n = maxSample ? Math.min(sampleSize, maxSample) : sampleSize;
  const parts = [
    `This backtest runs up to ${n} investigation${n === 1 ? '' : 's'} by the model.`,
  ];
  if (secondsPerAlert && secondsPerAlert > 0) {
    const minutes = Math.max(1, Math.round((n * secondsPerAlert) / 60));
    parts.push(`It takes about ${minutes} minute${minutes === 1 ? '' : 's'}.`);
  }
  return parts.join(' ');
}

// ---------------------------------------------------------------------------

export function Backtest() {
  const [windowDays, setWindowDays] = useState(30);
  const [sampleSize, setSampleSize] = useState(20);
  const [minSeverity, setMinSeverity] = useState('');
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  // Poll the current/last backtest ONLY while a run is active; when it settles
  // the same shape carries the stored results and there's nothing to poll for.
  // useAsync captures pauseWhen at setup, so consult a ref that tracks `active`.
  const activeRef = useRef(false);
  const { data, loading, error } = useAsync<BacktestData>(getBacktest, [reloadKey], {
    refetchInterval: 2500,
    pauseWhen: () => !activeRef.current,
  });

  const running = !!data?.active;
  activeRef.current = running;
  // The place of the page on Back, as on the other pages (seams Y6).
  const pageScrollRef = usePageScroll(!loading || !!data);

  // The grid and the model gateway, as the header pill reads them. A run
  // against a dead dependency records one failure per alert, so the page
  // refuses to start one (H1-D13).
  const health = useAsync<Health>(getHealth, [], { refetchInterval: 30_000 });
  const blocked = backtestBlockedReason(health.data);
  // The cost confirm is open (R5-I9).
  const [confirming, setConfirming] = useState(false);
  // The focus opens on Cancel: Enter on "Start backtest" started a run of
  // about 42 minutes (verify 2026-10-20, V3-N6). Cancel and Escape return
  // the focus to "Run backtest". The page body held it.
  const runButton = useRef<HTMLButtonElement>(null);
  const confirmCancel = useRef<HTMLButtonElement>(null);
  const focusRun = useRef(false);
  const closeConfirm = () => {
    focusRun.current = true;
    setConfirming(false);
  };
  useEffect(() => {
    if (confirming) {
      confirmCancel.current?.focus();
    } else if (focusRun.current) {
      focusRun.current = false;
      runButton.current?.focus();
    }
  }, [confirming]);
  // The stored runs. Read again when a run starts or ends (R5-I10).
  // The time filter of the list of runs: every age by default (bulk plan,
  // decision 45). The window lives in the address.
  const page = usePageWindow('all', { allTime: true });
  const runs = useAsync(() => getBacktestRuns(RUNS_READ, page.query()), [reloadKey, running, page.window.key]);
  // An older run the operator opened from the list. Null shows the latest.
  const [viewId, setViewId] = useState<string | null>(null);
  const viewed = useAsync<BacktestData | null>(
    () => (viewId ? getBacktestById(viewId) : Promise.resolve(null)),
    [viewId],
  );
  const viewing = viewId !== null && viewId !== data?.backtest_id;
  // The cancel of the running backtest (R5-I9). The server holds the request,
  // so `data.cancel_requested` is what says a stop is pending.
  const [cancelOpen, setCancelOpen] = useState(false);
  const [cancelSending, setCancelSending] = useState(false);
  const [cancelError, setCancelError] = useState<string | null>(null);
  useEffect(() => {
    // A new run replaces whatever older run was open.
    if (running) setViewId(null);
    // A cancel confirm or refusal belongs to the run it was about.
    setCancelOpen(false);
    setCancelError(null);
  }, [running]);
  const finishedSoFar = (data?.replayed ?? 0) + (data?.failed ?? 0);
  const sendCancel = () => {
    const id = data?.backtest_id;
    if (!id || cancelSending) return;
    setCancelOpen(false);
    setCancelSending(true);
    setCancelError(null);
    cancelBacktest(id)
      .then(() => setReloadKey((k) => k + 1))
      .catch((e: unknown) =>
        setCancelError(e instanceof Error ? e.message : 'The request to cancel the backtest failed.'),
      )
      .finally(() => setCancelSending(false));
  };

  // A run is `active` from the moment the sampling query goes out — before a
  // backtest row exists and before there is anything to replay. Rendering that
  // as "Replaying 0 dispositioned alerts… / 0 / 0 replayed" states a finished
  // replay of nothing, which is the shape of a clean empty result; against a
  // grid that answered nothing it read as "there was nothing to compare" rather
  // than "we were blind". Nothing here can tell those apart, so it claims
  // neither: it names the phase the run is actually in, and the sampling read's
  // own outcome (a 503, or the note below) is what says whether the grid
  // answered.
  const sampling = running && !data?.backtest_id;

  // What the screen renders below: a stored run (a score, or one that was cut
  // short), or the empty panel. It matters here because the empty panel is where
  // the status note used to be shown — and it is the one branch that does NOT
  // render once the console has history, which is every console after its first
  // backtest. A run that failed in its sampling read has no results of its own,
  // so without this its note landed under a completed run's score and was never
  // drawn: the failure was invisible behind last week's number.
  const storedRun =
    !!data &&
    ((!!data.results && data.status === 'complete') ||
      data.status === 'error' ||
      data.status === 'cancelled');

  // The report on screen is the newest backtest. Under a window, the list
  // of the window can leave it out: the page then states so above it.
  const outsideWindow =
    page.range !== 'all' &&
    !viewing &&
    !running &&
    storedRun &&
    !!data?.backtest_id &&
    !!runs.data &&
    !runs.data.runs.some((r) => r.backtest_id === data.backtest_id);

  const launch = () => {
    if (starting || running || blocked) return;
    setConfirming(false);
    setViewId(null);
    setStarting(true);
    setStartError(null);
    startBacktest({ windowDays, sampleSize, minSeverity: minSeverity || undefined })
      .then((s) => {
        // A refused attempt comes back on GET /backtest too, beside the stored
        // run, so a reload draws it in its own panel. Any other non-active
        // status (already running) carries only the POST's note.
        if (s.refused) setReloadKey((k) => k + 1);
        else if (!s.active) setStartError(s.note ?? 'The backtest did not start.');
        else setReloadKey((k) => k + 1);
      })
      .catch((e: unknown) =>
        setStartError(e instanceof Error ? e.message : 'The request to start the backtest failed.'),
      )
      .finally(() => setStarting(false));
  };

  return (
    // The frame of every list page (PageFrame): the h1 stands at the y of
    // the other list pages and of the skeleton of the page (review
    // 2026-12-06, shell-w2). It stood 4 px lower.
    <div ref={pageScrollRef} className={pageFrame('list')}>
      {/* One sentence under the title. The explainer of how a backtest
          counts is in the fold at the end of the page, because no paragraph
          comes before the first content (review 2026-12-05, design rule 3). */}
      <PageHeader
        title="Backtest"
        tour="backtest-header"
        testId="backtest-header"
        // Line 2 states a fact: the count of the stored backtests and the
        // time of the newest. The explainer is in the fold at the end of the
        // page (walk 4, 2026-12-07, shell-y8).
        sentence={backtestsSentence(runs.data?.runs ?? null, {
          total: runsTotal(runs.data),
          windowWords: page.range === 'all' ? null : page.window.label,
        })}
      />

      {/* run form */}
      <Panel className="mb-6">
        <PanelHeader title="New backtest" />
        <div className="p-4">
        <div data-tour="backtest-form" className="flex flex-wrap items-end gap-4">
          <Field label="Window">
            <select
              value={windowDays}
              onChange={(e) => setWindowDays(Number(e.target.value))}
              disabled={running}
              className="h-8 rounded-control border border-border-input bg-bg px-3 text-body font-medium text-text outline-none focus:border-accent disabled:opacity-50"
            >
              {WINDOWS.map((w) => (
                <option key={w.days} value={w.days}>
                  Last {w.label}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Sample size">
            <select
              value={sampleSize}
              onChange={(e) => setSampleSize(Number(e.target.value))}
              disabled={running}
              className="h-8 rounded-control border border-border-input bg-bg px-3 text-body font-medium text-text outline-none focus:border-accent disabled:opacity-50"
            >
              {SAMPLES.map((n) => (
                <option key={n} value={n}>
                  {n} alerts
                </option>
              ))}
            </select>
          </Field>
          <Field label="Minimum severity">
            <select
              value={minSeverity}
              onChange={(e) => setMinSeverity(e.target.value)}
              disabled={running}
              className="h-8 rounded-control border border-border-input bg-bg px-3 text-body font-medium text-text outline-none focus:border-accent disabled:opacity-50"
            >
              {SEVERITIES.map((s) => (
                <option key={s.value} value={s.value}>
                  {s.label}
                </option>
              ))}
            </select>
          </Field>
          <Button
            variant="primary"
            size="md"
            ref={runButton}
            onClick={() => setConfirming(true)}
            disabled={starting || running || !!blocked || confirming}
            title={blocked ?? undefined}
            icon={starting || running ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />}
          >
            {running ? 'Running' : starting ? 'Starting' : 'Run backtest'}
          </Button>
        </div>
        {blocked && !running && (
          <div role="status" className="mt-2.5 text-meta text-warn">
            {blocked}
          </div>
        )}
        {confirming && !running && (
          <div
            data-testid="backtest-confirm"
            role="group"
            aria-label="Confirm the backtest"
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                e.stopPropagation();
                closeConfirm();
              }
            }}
            className="mt-3 flex flex-wrap items-center gap-2.5 rounded-control bg-surface-3 px-3 py-2.5"
          >
            <span className="min-w-[240px] flex-1 text-body text-text-2">
              {backtestCostText(sampleSize, data?.max_sample, data?.estimate?.seconds_per_alert)}
            </span>
            <Button
              variant="primary"
              onClick={launch}
              disabled={starting || !!blocked}
            >
              Start backtest
            </Button>
            <Button variant="quiet" ref={confirmCancel} onClick={closeConfirm}>
              Cancel
            </Button>
          </div>
        )}
        <div className="mt-2.5 text-meta text-faint">
          {[
            'Each sampled alert is one investigation by the model.',
            data?.max_sample
              ? `The server caps the sample at ${data.max_sample} alerts.`
              : 'The server caps the sample size.',
            'soc-ai samples only the alerts that your analysts closed.',
          ].join(' ')}
        </div>
        {startError && <PressError text={startError} className="mt-2 text-meta text-danger" />}
        </div>
      </Panel>

      {/* live progress */}
      {running && data && (
        <Panel className="mb-6 p-4">
          {sampling ? (
            <div data-testid="backtest-sampling">
              <div className="mb-1 flex items-center gap-2 text-body font-medium text-text">
                <Loader2 size={15} className="animate-spin" />
                soc-ai reads Security Onion for the alerts your analysts closed
              </div>
              <div className="text-meta text-dim">
                soc-ai has replayed no alert yet. soc-ai still samples the window.
              </div>
            </div>
          ) : (
            <>
              <div className="mb-2 flex items-center gap-2 text-body font-medium text-text">
                <Loader2 size={15} className="animate-spin" />
                soc-ai replays {data.total} closed alert{data.total === 1 ? '' : 's'}
              </div>
              <ProgressBar done={data.replayed + data.failed} total={data.total} />
              <div className="mt-2 text-meta text-dim">
                {data.replayed + data.failed} / {data.total} replayed
                {data.current && (
                  <span className="text-faint">
                    {' '}
                    · soc-ai investigates <span className="text-text-2">{data.current}</span>
                  </span>
                )}
                {data.failed > 0 && (
                  <span className="text-warn"> · {data.failed} failed</span>
                )}
              </div>
              <CancelControl
                pending={!!data.cancel_requested}
                open={cancelOpen}
                sending={cancelSending}
                finished={finishedSoFar}
                error={cancelError}
                onOpen={() => {
                  setCancelError(null);
                  setCancelOpen(true);
                }}
                onConfirm={sendCancel}
                onKeep={() => setCancelOpen(false)}
              />
            </>
          )}
        </Panel>
      )}

      {/* The newest attempt, when it started no run. Drawn on its own, above
          the older run, so the old score is not read as today's answer. */}
      {!running && data?.refused && (
        <div
          data-testid="backtest-refused"
          role="status"
          className="mb-4 text-meta"
        >
          <div className="mb-1 flex items-center gap-1.5 font-semibold text-warn">
            <AlertTriangle size={13} aria-hidden /> The last backtest attempt did not run
          </div>
          <div className="text-text-2">{data.refused.hint}</div>
          {storedRun && (
            <div className="mt-1 text-faint">The result below is from an earlier run.</div>
          )}
        </div>
      )}

      {/* The newest attempt's outcome, when what follows is an OLDER run. */}
      {!running && storedRun && data?.note && (
        <div
          data-testid="backtest-note"
          className="mb-4 text-meta text-text-2"
        >
          {data.note}
        </div>
      )}

      {/* the stored runs, when there is more than the one on screen */}
      <div data-testid="backtest-window" className="mb-2 flex flex-wrap items-center gap-2">
        <TimeRangeFilter {...page.filterProps} />
        <span className="text-meta text-faint">
          {page.range === 'all'
            ? 'The list holds the backtests of every age.'
            : `The list holds the backtests of the ${page.window.label}.`}
        </span>
      </div>
      {runs.data && runs.data.runs.length > 1 && (
        <PastRuns
          runs={runs.data.runs}
          shownId={viewing ? viewId : (data?.backtest_id ?? null)}
          onOpen={(id) => setViewId(id === data?.backtest_id ? null : id)}
        />
      )}

      {/* The report of the newest backtest under a window that does not hold
          it. The header said that the window holds no backtest, and the
          report stayed with no word on its time (dogfood 2026-12-15). */}
      {outsideWindow && (
        <div data-testid="backtest-outside-window" className="mb-4 text-meta text-text-2">
          <TimeText text={`The report below is outside the window. It is the newest backtest, from ${utcStamp(data?.finished_at)}.`} />
        </div>
      )}

      {/* results / errors / empty */}
      {viewing ? (
        <div data-testid="backtest-viewed">
          <div className="mb-4 flex flex-wrap items-center gap-2.5 text-meta text-text-2">
            <span className="flex-1">
              This is an earlier backtest.{' '}
              <TimeText text={viewed.data?.finished_at
                ? `It finished at ${absTime(viewed.data.finished_at)}.`
                : ''} />
            </span>
            <Button onClick={() => setViewId(null)}>Show the latest backtest</Button>
          </div>
          {viewed.error ? (
            <ErrorState error={viewed.error} onRetry={viewed.refetch} />
          ) : viewed.data?.results && viewed.data.status === 'complete' ? (
            <Results data={viewed.data} />
          ) : viewed.data?.status === 'error' ? (
            <InterruptedRun data={viewed.data} />
          ) : viewed.data?.status === 'cancelled' ? (
            <CancelledRun data={viewed.data} />
          ) : viewed.data ? (
            <Panel className="p-6 text-center text-body text-faint">
              This run has no result yet.
            </Panel>
          ) : null}
        </div>
      ) : error && !data ? (
        <ErrorState error={error} onRetry={() => setReloadKey((k) => k + 1)} />
      ) : data?.results && data.status === 'complete' ? (
        <Results data={data} />
      ) : data?.status === 'error' ? (
        <InterruptedRun data={data} />
      ) : data?.status === 'cancelled' && !running ? (
        <CancelledRun data={data} />
      ) : !running && !loading ? (
        <div data-testid="backtest-empty">
          <Panel className="p-8 text-center text-body text-faint">
            {data?.refused
              ? 'soc-ai has no earlier backtest result.'
              : data?.note
              ? data.note
              : 'No backtest yet. Select a window above and run a backtest. The report compares the verdicts of soc-ai with the dispositions of your analysts.'}
          </Panel>
        </div>
      ) : null}

      {/* The explainer, closed, at the end of the page (design rule 3). */}
      <details data-testid="backtest-explainer" className="mt-6 text-body text-dim">
        <summary className="cursor-pointer text-meta font-medium text-dim hover:text-text">
          How a backtest measures soc-ai
        </summary>
        <p className="mt-2 max-w-[80ch]">
          Measure soc-ai on your own alerts. soc-ai replays its triage over a sample of alerts that
          your analysts already closed in Security Onion. soc-ai then compares its verdicts with
          the verdicts of your analysts. An escalated alert counts as a true positive. An
          acknowledged alert counts as a false positive. soc-ai reads Security Onion and writes
          nothing back.
        </p>
      </details>
    </div>
  );
}

// ---------------------------------------------------------------------------

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="flex flex-col gap-1">
      <span className="text-meta font-medium text-dim">{label}</span>
      {children}
    </label>
  );
}

/** A backtest that did not finish measuring.
 *
 * The report an owner uses to decide whether to adopt the product must never
 * price an outage as a model regression. A run that lost the grid mid-replay
 * used to finalize `complete` with every unreadable replay counted as a
 * disagreement — "soc-ai disagrees with human analysts 90% of the time" when the
 * truth was the sensor was blind for 18 of 20 replays. Those runs now land as
 * `error` and stop here: the coverage is stated, the score is not. */
/** The number of stored backtests that the page reads at most. */
const RUNS_READ = 20;

/** Line 2 of the header: the count of the stored backtests. The read holds
 *  the newest 20 at most, and `total` is the count of the server with no
 *  limit. The time of the newest is in the report line and in Past runs, so
 *  the header does not state it a third time. Before a read that succeeded,
 *  the line names the page.
 *
 *  `windowWords` is the window of the list, "last 24 hours", or none for a
 *  list at any age. The sentence then states that window. A window with no
 *  backtest read "No backtest yet." above the report of a stored backtest
 *  (review of lane D, finding 8). */
export function backtestsSentence(
  runs: BacktestRunSummary[] | null,
  opts: { total?: number | null; windowWords?: string | null } = {},
): string {
  if (!runs) return 'soc-ai compares its verdicts with the verdicts of your analysts.';
  const total = typeof opts.total === 'number' ? opts.total : null;
  const n = total ?? runs.length;
  const within = opts.windowWords ? ` in the ${opts.windowWords}` : '';
  if (n === 0) return within ? `No backtest${within}.` : 'No backtest yet.';
  const count = total === null && runs.length >= RUNS_READ ? `${RUNS_READ} or more` : n.toLocaleString('en-US');
  const noun = n === 1 ? 'backtest' : 'backtests';
  return within ? `${count} ${noun}${within}.` : `${count} stored ${noun}.`;
}

/** The count of the server with no limit, `total` of GET /backtests. An older
 *  server sends none. */
function runsTotal(data: BacktestRunList | null | undefined): number | null {
  const total = data?.total;
  return typeof total === 'number' ? total : null;
}

/** The stored runs, newest first (R5-I10). Each row opens its report. */
function PastRuns({
  runs,
  shownId,
  onOpen,
}: {
  runs: BacktestRunSummary[];
  shownId: string | null;
  onOpen: (id: string) => void;
}) {
  return (
    <Panel className="mb-6">
      <PanelHeader title="Past backtests" count={runs.length} />
      <ul data-testid="backtest-runs" data-tour="backtest-runs" className="max-h-[260px] overflow-y-auto">
        {runs.map((r) => {
          const shown = r.backtest_id === shownId;
          const when = r.finished_at ?? r.started_at;
          return (
            // The whole row opens its run, and the run on screen wears the
            // selection tint. A bare "Open" or "Shown" at the far right had
            // no look of a control (review 2026-12-06, shell-w15).
            <li key={r.backtest_id} className="border-b border-border-2 last:border-0">
              <RowButton
                data-testid="backtest-run-row"
                onClick={() => onOpen(r.backtest_id)}
                current={shown}
                className="flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2 text-meta"
              >
                {when ? <UtcTime className="min-w-[150px] text-text-2" iso={when} /> : <span className="min-w-[150px] text-text-2">No date</span>}
                <span className="text-dim">
                  {r.listed ? 'Listed alerts' : r.window_days ? `${r.window_days}-day window` : ''}
                </span>
                <span className="text-dim">
                  {r.sampled ?? 0} alert{r.sampled === 1 ? '' : 's'}
                </span>
                <span className="flex-1 font-medium text-text-2">{runScore(r)}</span>
                {shown ? (
                  <span className="text-dim">Shown</span>
                ) : (
                  <span className="inline-flex items-center gap-1 font-medium text-accent group-hover:underline">
                    Open
                    <ArrowRight size={12} aria-hidden className="flex-none" />
                  </span>
                )}
              </RowButton>
            </li>
          );
        })}
      </ul>
    </Panel>
  );
}

/** The headline of one stored run. A run that did not complete has no score,
 *  and a run with no escalated alert has no agreement to measure. */
function runScore(r: BacktestRunSummary): string {
  if (r.status === 'running') return 'Running';
  if (r.status === 'cancelled') return 'Cancelled';
  if (r.status !== 'complete' || r.agreement_rate === null) return 'No score';
  if (r.human_tp === 0) return 'Agreement not measurable';
  return `${pct(r.agreement_rate)} agreement`;
}

/** The Cancel control of a running backtest (R5-I9). The stop is
 *  cooperative: the alert in flight finishes, and no new alert starts. */
function CancelControl({
  pending,
  open,
  sending,
  finished,
  error,
  onOpen,
  onConfirm,
  onKeep,
}: {
  pending: boolean;
  open: boolean;
  sending: boolean;
  finished: number;
  error: string | null;
  onOpen: () => void;
  onConfirm: () => void;
  onKeep: () => void;
}) {
  if (pending) {
    return (
      <div role="status" className="mt-2.5 flex items-center gap-1.5 text-meta text-dim">
        <Loader2 size={13} className="animate-spin" />
        soc-ai stops the backtest after the current alert.
      </div>
    );
  }
  return (
    <div data-tour="backtest-cancel" className="mt-2.5">
      {open ? (
        <div
          data-testid="backtest-cancel-confirm"
          role="group"
          aria-label="Confirm the cancel"
          onKeyDown={(e) => {
            if (e.key === 'Escape') {
              e.stopPropagation();
              onKeep();
            }
          }}
          className="flex flex-wrap items-center gap-2.5 rounded-control bg-surface-3 px-3 py-2.5"
        >
          <span className="min-w-[240px] flex-1 text-body text-text-2">
            Stop the backtest after the current alert. soc-ai keeps the {finished} result
            {finished === 1 ? '' : 's'} so far.
          </span>
          <Button autoFocus onClick={onConfirm} loading={sending}>
            Stop the backtest
          </Button>
          <Button variant="quiet" onClick={onKeep}>
            Keep running
          </Button>
        </div>
      ) : (
        <Button onClick={onOpen} disabled={sending} icon={<Square size={12} />}>
          Cancel backtest
        </Button>
      )}
      {error && (
        <PressError alert text={error} className="mt-1.5 text-meta text-danger" />
      )}
    </div>
  );
}

/** A run an operator cancelled (R5-I9). It keeps the results of the alerts
 *  it finished, and states where it stopped before the score. */
function CancelledRun({ data }: { data: BacktestData }) {
  const r = data.results;
  const after = r?.cancel?.after ?? data.sampled ?? 0;
  const of = r?.cancel?.of ?? data.total;
  const decided = r?.completion?.decided ?? r?.metrics.counts.decided ?? r?.rows.length ?? 0;
  const scored = !!r && r.rows.length > 0 && decided > 0 && !r.completion?.degraded;
  return (
    <div data-testid="backtest-cancelled">
      <div className="mb-4 flex items-center gap-1.5 text-meta font-medium text-text-2">
        <Square size={12} aria-hidden className="text-dim" />
        Cancelled after {after} of {of} alerts.
      </div>
      {scored ? (
        <Results data={data} />
      ) : (
        <Panel className="p-6 text-center text-body text-faint">
          {after === 0
            ? 'There is no score to report. No alert finished before the cancel.'
            : `There is no score to report. Only ${decided} of ${after} finished replays produced a verdict.`}
        </Panel>
      )}
    </div>
  );
}

function InterruptedRun({ data }: { data: BacktestData }) {
  const c = data.results?.completion;
  return (
    <div data-testid="backtest-interrupted">
      <Panel className="p-6 text-center text-body text-danger">
        {c
          ? `This backtest stopped early. Only ${c.decided} of ${c.total} replays produced a verdict.`
          : 'The last backtest did not finish. Check the service logs. Run the backtest again.'}
        {c && (
          <div className="mt-1.5 text-meta text-faint">
            soc-ai could not replay the remaining {c.no_verdict}. There is no score to report.
            This is an infrastructure result. Check the grid. Run the backtest again.
          </div>
        )}
      </Panel>
    </div>
  );
}

function ProgressBar({ done, total }: { done: number; total: number }) {
  const p = total ? Math.min(100, Math.round((100 * done) / total)) : 0;
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-3">
      <div
        className="h-full rounded-full bg-accent transition-[width] duration-300"
        style={{ width: `${p}%` }}
      />
    </div>
  );
}

function Results({ data }: { data: BacktestData }) {
  const r = data.results!;
  const m = r.metrics;
  const missed = m.missed_tp;
  // With no escalated alert in the sample there is no true positive to agree
  // on or to miss. "100%" and "none missed" over zero incidents was a false
  // all-clear (fleet 2026-10-01, H6).
  const noEscalated = m.counts.human_tp === 0;

  return (
    <>
      {/* When this backtest actually ran — without it the results read as
          current no matter how stale they are (dogfood 2026-07-15). */}
      {data.finished_at && (
        <div className="mb-3 text-meta text-faint" data-testid="backtest-ran-at">
          Ran <RelTime iso={data.finished_at} />, at <UtcTime iso={data.finished_at} />
        </div>
      )}
      {/* Coverage before score. A rate over rows soc-ai never judged is not a
          statement about soc-ai, so say how many it judged first. */}
      {r.completion && r.completion.no_verdict > 0 && (
        <div
          data-testid="backtest-partial-coverage"
          className="mb-4 max-w-[80ch] text-meta text-text-2"
        >
          soc-ai replayed {r.completion.decided} of {r.completion.total} sampled alerts. The
          other {r.completion.no_verdict} produced no verdict. The rates below exclude them. They
          are missing coverage.
        </div>
      )}

      {/* headline metric cards */}
      <div data-tour="backtest-figures" className="mb-6 grid grid-cols-1 gap-6 md:grid-cols-3">
        {noEscalated ? (
          <MetricCard
            label="Agreement with analysts"
            value="Not measurable"
            sub="No escalated alert in the window. Agreement is not measurable."
            small
          />
        ) : (
          <MetricCard
            label="Agreement with analysts"
            value={pct(m.agreement_rate)}
            sub={`${m.counts.agreements} of ${m.counts.decided ?? m.counts.total} replayed verdicts matched the analyst verdict`}
          />
        )}
        {/* An agreement figure. Auto-acknowledge also needs the confidence
            threshold, a retrieval, a resolved citation and a low-stakes
            alert, and a replay records none of those, so this is not what
            auto-acknowledge would clear (R5-D13). */}
        <MetricCard
          label="False-positive agreement"
          value={pct(fpAgreement(m))}
          sub={`soc-ai called ${m.counts.fp_cleared} of ${m.counts.human_fp_decided ?? m.counts.human_fp} acknowledged alerts a false positive.`}
        />
        <MissedTpCard missed={missed} humanTp={m.counts.human_tp} rows={r.missed_tp_rows} />
      </div>

      {/* confusion matrix */}
      <Panel className="mb-6">
        <PanelHeader title="Confusion matrix" />
        <div className="p-4">
          <ConfusionTable confusion={r.confusion} />
          {m.n_needs_more_info > 0 && (
            <div className="mt-2 text-meta text-faint">
              soc-ai returned {VERDICT_LABEL.needs_more_info} on {m.n_needs_more_info} alert
              {m.n_needs_more_info === 1 ? '' : 's'}. Each one counts as a non-match.
            </div>
          )}
        </div>
      </Panel>

      {/* per-alert table */}
      <Panel className="mb-4">
        <PanelHeader
          title="Per-alert comparison"
          note={
            <>
              {data.requested != null && data.requested !== data.sampled ? `${data.requested} requested · ` : ''}
              {data.sampled} replayed · window {data.params?.window_days}d
              {data.params?.min_severity ? ` · ≥ ${data.params.min_severity}` : ''}
            </>
          }
          // The reason of a skip sits under the head, above the divider.
          divider={!data.skipped_reason}
        />
        {data.skipped_reason && (
          <div data-testid="backtest-skipped" className="-mt-1 border-b border-border px-4 pb-2.5 text-meta text-faint">
            {data.skipped_reason}
          </div>
        )}
        <RowsTable rows={r.rows} />
      </Panel>

      {/* proxy caveat */}
      <p className="max-w-[80ch] text-meta text-faint">
        <span className="font-medium text-dim">How soc-ai derives ground truth:</span> {r.caveat}
      </p>
    </>
  );
}

/** One figure of the report: a label in sentence case, the number in mono,
 *  and one dim sentence. A plain number is neutral (design system colour
 *  roles). A figure that cannot be measured is dim words. */
function MetricCard({
  label,
  value,
  sub,
  small = false,
}: {
  label: string;
  value: string;
  sub: string;
  small?: boolean;
}) {
  return (
    <Panel className="px-4 py-4">
      <div className="text-meta font-medium text-dim">{label}</div>
      <div
        className={`mt-1 font-semibold ${small ? 'text-title text-dim' : 'font-mono text-numeral tabular-nums text-text'}`}
      >
        {value}
      </div>
      <div className="mt-1 text-meta text-faint">{sub}</div>
    </Panel>
  );
}

/** The number a skeptic cares about most: real incidents soc-ai would have
 * called benign. Red when > 0, green "0 missed" when none. */
function MissedTpCard({
  missed,
  humanTp,
  rows,
}: {
  missed: number;
  humanTp: number;
  rows: BacktestRow[];
}) {
  if (humanTp === 0) {
    return (
      <MetricCard
        label="Missed true positives"
        value="Not measurable"
        sub="No escalated alert in the window. soc-ai had no true positive to miss."
        small
      />
    );
  }
  // The one figure with a state: a missed true positive is a threat that
  // soc-ai would have closed, so the number is red and a threat chip names
  // it. A zero states its fact twice at most: the numeral and the sentence
  // (review 2026-12-05, shell-r4: a green "None missed" chip made three). The
  // card keeps the frame of the other two (one border depth).
  const safe = missed === 0;
  return (
    <Panel className="px-4 py-4">
      <div className="flex items-center gap-1.5 text-meta font-medium text-dim">Missed true positives</div>
      <div className="mt-1 flex items-center gap-2">
        <div
          data-testid="missed-tp-count"
          className={`font-mono text-numeral font-semibold tabular-nums ${safe ? 'text-text' : 'text-danger'}`}
        >
          {missed}
        </div>
        {!safe && <StateChip tone="threat">Threat missed</StateChip>}
      </div>
      <div className={`mt-1 text-meta ${safe ? 'text-faint' : 'text-text-2'}`}>
        {safe
          ? humanTp === 1
            ? 'soc-ai did not call the one escalated alert a false positive.'
            : `soc-ai called none of the ${humanTp} escalated alerts a false positive.`
          : `soc-ai called ${missed} escalated alert${missed === 1 ? '' : 's'} a false positive. A missed true positive is the most serious error.`}
      </div>
      {!safe && rows.length > 0 && (
        <ul className="mt-2 space-y-0.5 text-meta text-text-2">
          {rows.slice(0, 4).map((row) => (
            <li key={row.alert_id} className="break-words" title={row.rule_name || row.alert_id}>
              • {row.rule_name || row.alert_id}
            </li>
          ))}
          {rows.length > 4 && <li className="text-faint">+ {rows.length - 4} more</li>}
        </ul>
      )}
    </Panel>
  );
}

function ConfusionTable({ confusion }: { confusion: BacktestConfusion }) {
  const dispositions: HumanDisposition[] = ['true_positive', 'false_positive'];
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[520px] border-collapse text-body">
        <thead>
          {/* A column head is a caps label, as in the table of the alerts
              below (review 2026-12-06, shell S2). */}
          <tr>
            <th className="label-caps px-2 py-1.5 text-left">Analyst ↓ / soc-ai →</th>
            {SOC_ORDER.map((v) => (
              <th key={v} className="label-caps px-2 py-1.5 text-right">
                {VERDICT_LABEL[v]}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {dispositions.map((disp) => (
            <tr key={disp} className="border-t border-border-2">
              <td className="px-2 py-1.5 font-medium text-text-2">{DISPOSITION_LABEL[disp]}</td>
              {SOC_ORDER.map((v) => {
                const n = confusion[disp]?.[v] ?? 0;
                // The diagonal (agreement) cells are the ones we want to be big.
                const agree = disp === v;
                return (
                  <td
                    key={v}
                    className={`px-2 py-1.5 text-right font-mono tabular-nums ${
                      n === 0 ? 'text-faint' : agree ? 'font-semibold text-text' : 'text-text-2'
                    }`}
                  >
                    {n}
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function RowsTable({ rows }: { rows: BacktestRow[] }) {
  if (rows.length === 0) {
    return <div className="px-4 py-8 text-center text-body text-faint">The table has no rows.</div>;
  }
  return (
    <div data-tour="backtest-table" className="overflow-x-auto">
      <table className="w-full min-w-[640px] border-collapse text-body">
        <thead>
          <tr className="border-b border-border-2">
            <th className="label-caps px-4 py-2 text-left">Rule</th>
            <th className="label-caps px-4 py-2 text-left">Analyst disposition</th>
            <th className="label-caps px-4 py-2 text-left">soc-ai verdict</th>
            <th className="label-caps px-4 py-2 text-right">Match</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => {
            const verdict: SocVerdict = row.soc_ai_verdict ?? 'no_verdict';
            return (
              <tr key={row.alert_id} className="border-b border-border-2 last:border-0">
                <td className="max-w-[280px] break-words px-4 py-2 text-text" title={row.rule_name}>
                  {/* The replay behind the verdict (R5-I10). */}
                  {row.investigation_id ? (
                    <Link
                      to={`/investigation/${encodeURIComponent(row.investigation_id)}`}
                      className="text-text transition-colors duration-120 ease-out hover:text-accent hover:underline"
                    >
                      {row.rule_name || row.alert_id}
                    </Link>
                  ) : (
                    row.rule_name || row.alert_id
                  )}
                </td>
                <td className="px-4 py-2">
                  <StateChip tone={VERDICT_TONE[row.human_disposition]}>
                    {DISPOSITION_LABEL[row.human_disposition]}
                  </StateChip>
                </td>
                <td className="px-4 py-2">
                  <StateChip tone={VERDICT_TONE[verdict]}>{VERDICT_LABEL[verdict]}</StateChip>
                </td>
                <td className="px-4 py-2 text-right">
                  {row.match ? (
                    // A match is quiet. A mismatch is the fact to read, so it
                    // is the stronger mark. Neither is a threat or a health
                    // state, so neither is red or green (colour roles).
                    <Check
                      size={15}
                      role="img"
                      aria-label="Match"
                      className="ml-auto text-faint"
                    />
                  ) : (
                    <X
                      size={15}
                      strokeWidth={2.5}
                      role="img"
                      aria-label="No match"
                      className="ml-auto text-text"
                    />
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
