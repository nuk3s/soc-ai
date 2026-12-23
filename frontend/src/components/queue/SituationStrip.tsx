import { AlertTriangle, CheckCircle2 } from 'lucide-react';
import { useMemo, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { getAlerts } from '../../lib/api';
import { alertEventsDestination, computeAlertMetrics, VERDICT_ORDER, verdictDestination } from '../../lib/alertMetrics';
import { downDeps, systemStateSentence, systemWarningCount, useSystemState } from '../../lib/systemState';
import { VERDICT } from '../../lib/tokens';
import { useAsync } from '../../lib/useAsync';
import { NavArrow } from '../ui/NavArrow';

// ---------------------------------------------------------------------------
// The situation strip of the home page: the last 24 hours in one line.
//
// The Dashboard held these facts in tiles and panels until the design refresh
// of 2026-11-22. The queue below the strip holds each decision at any age. The
// strip has a fixed window, and each cell states that window (owner rule: a
// surface with a different window states the window). Three cells:
//
//   1. the alert groups and the alert events of the window, a link to Alerts;
//   2. the verdicts on those groups, each count a link to the same list;
//   3. the system state in one sentence, a link to Status.
//
// The alert counts leave out the acknowledged and escalated alerts, as the
// Alerts page and the sidebar badge do. Each link opens the Alerts list with
// its default filter, so the list holds the number. The strip counted the
// acknowledged alerts, and read 18 groups beside 16 on Alerts (review N1,
// review 2 E4).
// ---------------------------------------------------------------------------

/** The window of the strip. */
export const SITUATION_RANGE = '24h';
export const SITUATION_WINDOW = 'last 24 hours';
/** The note of a read that stopped at the group limit of the grid. */
export const SITUATION_FLOOR = 'The grid stopped at its group limit. Each count is a minimum.';
/** The scope of the alert counts, on screen in the label of the alert cell. */
export const SITUATION_ACKED_SHORT = 'acknowledged hidden';
/** The scope of the alert counts: the hover text of the alert cell. */
export const SITUATION_ACKED = 'Acknowledged and escalated alerts are hidden, as on the Alerts page.';

const label = 'text-meta text-dim';

/** A count that the read has not given yet: a dim bar of fixed width, so
 *  nothing moves when the count lands. The word "counting" stood in for six
 *  numbers (finding system-15). */
function Counting() {
  return <span role="img" aria-label="counting" className="inline-block h-2.5 w-5 rounded-chip bg-surface-3 align-middle" />;
}

/** The words of the verdict bar: the share of the groups for each verdict. */
export function verdictShareWords(m: { groups: number; verdict: Record<string, number> }): string {
  const parts = VERDICT_ORDER.filter((v) => m.verdict[v] > 0).map(
    (v) => `${m.verdict[v].toLocaleString()} ${v === 'untriaged' ? 'no verdict' : VERDICT[v].label.toLowerCase()}`,
  );
  const of = `${m.groups.toLocaleString()} ${m.groups === 1 ? 'group' : 'groups'}`;
  return parts.length > 0 ? `Share of the ${of} by verdict: ${parts.join(', ')}.` : `Share of the ${of} by verdict.`;
}

export function SituationStrip() {
  const alerts = useAsync(() => getAlerts({ range: SITUATION_RANGE, hideAcked: true }), [], { refetchInterval: 60_000 });
  const m = useMemo(() => computeAlertMetrics(alerts.data?.groups ?? []), [alerts.data]);
  const system = useSystemState();
  const warnings = systemWarningCount(system);
  const deps = downDeps(system.health);
  // A failed read is not a zero. A count that the console did not get reads
  // "?", and the cell says so.
  const failed = Boolean(alerts.error) && !alerts.data;
  // The grid stopped at its group limit: each count is a floor, with the
  // mark "+" of the chart of the Alerts page (review 2026-11-23, N1).
  const floor = alerts.data?.truncated === true;
  const n = (value: number): ReactNode =>
    alerts.data ? `${value.toLocaleString()}${floor ? '+' : ''}` : failed ? '?' : <Counting />;
  // One group as a floor is "1+ alert groups".
  const one = (value: number) => value === 1 && !!alerts.data && !floor;
  // Two failed polls in a row: the numbers on screen are old.
  const stale = alerts.failCount >= 2 && !!alerts.data;
  const systemOk = warnings === 0;
  // A dependency that is down is a fault: the mark is red, in the form of the
  // health pill. A degraded dependency and a check that warns are amber. The
  // strip showed a failing audit trail with the amber triangle of six setup
  // warnings, beside a red pill (walk 2026-12-12, state C).
  const systemDown = deps.some((d) => d.tone === 'danger');

  return (
    <section
      aria-label={`Situation, ${SITUATION_WINDOW}`}
      data-testid="situation-strip"
      data-tour="queue-situation"
      // Two lines for each cell: the label and the value. The strip sits
      // above the list, so it holds its height low: the first row of the
      // list starts near 300 px (finding system-4). Three columns need the
      // width of an xl screen. Below it the alerts and the system share the
      // first line and the verdicts take the second line. At 1100 px the
      // three columns wrapped each cell to two or three lines (walk 2
      // 2026-12-06, decide-w12).
      className="grid overflow-hidden rounded-panel border border-border bg-surface-1 md:grid-cols-2 xl:grid-cols-[minmax(0,3fr)_minmax(0,5fr)_minmax(0,4fr)]"
    >
      <div data-testid="situation-alerts" title={SITUATION_ACKED} className="px-4 py-2">
        <div className={label}>
          Alerts · {SITUATION_WINDOW} · <span data-testid="situation-acked">{SITUATION_ACKED_SHORT}</span>
        </div>
        <div className="mt-1 text-body text-text-2">
          <Link
            to={alertEventsDestination(SITUATION_RANGE, null, true)}
            className="font-semibold text-text hover:text-accent hover:underline"
          >
            <span data-testid="situation-groups" className="font-mono tabular-nums">
              {n(m.groups)}
            </span>{' '}
            alert {one(m.groups) ? 'group' : 'groups'}
          </Link>
          <span className="text-dim">
            {' '}
            from <span className="font-mono tabular-nums">{n(m.events)}</span> alert {one(m.events) ? 'event' : 'events'}
          </span>
        </div>
        {/* A condition of the read shows. The scope of the counts is the
            hover text of the cell. */}
        {(failed || stale || floor) && (
          <div className="mt-0.5 text-meta text-faint">
            {failed
              ? 'The console could not read the alerts.'
              : stale
                ? 'The console could not read the alerts again. The counts are old.'
                : `${SITUATION_ACKED} ${SITUATION_FLOOR}`}
          </div>
        )}
      </div>

      <div
        data-testid="situation-verdicts"
        className="border-t border-border-2 px-4 py-2 md:order-last md:col-span-2 xl:order-none xl:col-span-1 xl:border-l xl:border-t-0"
      >
        {/* The label and the bar of the verdicts on one line. */}
        <div className="flex items-center gap-3">
          <span className={`${label} flex-none`}>Verdicts on those groups · {SITUATION_WINDOW}</span>
          {alerts.data && m.groups > 0 && (
            // The bar states the share of each verdict. With no label it
            // read as a loading bar (decide-w12).
            <span
              role="img"
              aria-label={verdictShareWords(m)}
              title={verdictShareWords(m)}
              data-testid="situation-verdict-bar"
              className="flex h-1.5 min-w-8 max-w-48 flex-1 overflow-hidden rounded-chip bg-surface-3"
            >
              {VERDICT_ORDER.map((v) =>
                m.verdict[v] ? (
                  <span key={v} style={{ width: `${(m.verdict[v] / m.groups) * 100}%`, background: VERDICT[v].color }} />
                ) : null,
              )}
            </span>
          )}
        </div>
        <div className="mt-1 flex flex-wrap gap-x-3.5 gap-y-0.5 text-meta">
          {VERDICT_ORDER.filter((v) => v !== 'inconclusive' || m.verdict[v] > 0).map((v) => (
            <Link
              key={v}
              to={verdictDestination(v, SITUATION_RANGE, null, true)}
              data-testid={`situation-verdict-${v}`}
              className="inline-flex items-center gap-1.5 text-text-2 hover:text-text hover:underline"
            >
              <span className="h-[7px] w-[7px] flex-none rounded-full" style={{ background: VERDICT[v].color }} />
              <span className="font-mono font-semibold tabular-nums text-text">{n(m.verdict[v])}</span>{' '}
              {v === 'untriaged' ? 'no verdict' : VERDICT[v].label.toLowerCase()}
            </Link>
          ))}
        </div>
        {/* A group with no investigation in the window counts under an
            older verdict, and the cell states how many groups do (owner
            rule, 2026-10-14). The chart of the Alerts page states the same
            sentence. */}
        {alerts.data && m.inherited > 0 && (
          <div
            data-testid="situation-inherited"
            title="These groups have no investigation in this window. Each one counts under the verdict of its newest earlier investigation."
            className="mt-0.5 text-meta text-faint"
          >
            {n(m.inherited)} of {n(m.groups)} {one(m.groups) ? 'group' : 'groups'}: verdict
            inherited from an investigation before this window.
          </div>
        )}
      </div>

      <div data-testid="situation-system" className="border-t border-border-2 px-4 py-2 md:border-l md:border-t-0">
        <div className="flex items-baseline justify-between gap-3">
          <span className={label}>System · now</span>
          <NavArrow to="/operate">Open Status</NavArrow>
        </div>
        <div className="mt-1 flex items-start gap-1.5 text-body text-text-2">
          {warnings !== null &&
            (systemOk ? (
              <CheckCircle2 data-testid="situation-system-mark" size={13} aria-hidden className="mt-0.5 flex-none text-success" />
            ) : (
              <AlertTriangle
                data-testid="situation-system-mark"
                size={13}
                aria-hidden
                className={`mt-0.5 flex-none ${systemDown ? 'text-danger' : 'text-warn'}`}
              />
            ))}
          <span data-testid="situation-system-sentence" data-state={warnings === null ? 'unknown' : systemOk ? 'ok' : systemDown ? 'down' : 'warn'}>
            {systemStateSentence(system)}
          </span>
        </div>
      </div>
    </section>
  );
}
