import { ChevronDown } from 'lucide-react';
import { useMemo, useState } from 'react';
import { outcomeOf } from '../lib/alertFilters';
import { computeAlertMetrics, SEV_META, SEV_ORDER, VERDICT_ORDER } from '../lib/alertMetrics';
import { utcStamp, withLocalTime } from '../lib/timeRange';
import { VERDICT } from '../lib/tokens';
import type { AlertGroup, Severity, Verdict } from '../lib/types';
import { VerdictPill } from './Badges';
import { Panel, PanelHeader } from './Panel';
import { Button } from './ui/Button';
import { UtcTime } from './UtcTime';
import { useConsoleTimeZone } from '../lib/clock';

// ---------------------------------------------------------------------------
// The picture of the window on the Alerts page: the volume on a time axis, and
// the alert groups by verdict and by severity.
//
// The outcome chart was a panel of the Dashboard. The design refresh of
// 2026-11-22 removed the Dashboard. Alerts is a work list, so the panel
// starts folded to its title and a share bar (panel of 1.6.2, O1). The chart
// counts the alert groups that the page read for its window, so the time
// filter of the page scopes each number here. A press on a verdict or on a
// severity sets that filter on the page.
//
// The grid can stop at its group limit. The page then holds a part of the
// window, and each count here is a floor with the mark "+", as in the header
// of the page. The panel stated the same counts as totals under that header
// (review 2026-11-23, R42).
// ---------------------------------------------------------------------------

/** How many bars the volume chart draws across the window. */
export const VOLUME_BUCKETS = 36;

export interface VolumeBucket {
  from: number;
  to: number;
  total: number;
  verdict: Partial<Record<Verdict, number>>;
}

/** The alert groups on a time axis. A group sits at the time of its newest
 *  alert, and counts under the verdict that the list shows for it. A group
 *  with no time and a group outside the window are in no bar. */
export function volumeBuckets(
  groups: readonly AlertGroup[],
  from: number,
  to: number,
  buckets = VOLUME_BUCKETS,
): VolumeBucket[] {
  const span = Math.max(1, to - from);
  const width = span / buckets;
  const out: VolumeBucket[] = Array.from({ length: buckets }, (_, i) => ({
    from: from + i * width,
    to: from + (i + 1) * width,
    total: 0,
    verdict: {},
  }));
  for (const g of groups) {
    const t = g.latestTs ? Date.parse(g.latestTs) : NaN;
    if (!Number.isFinite(t) || t < from || t > to) continue;
    const i = Math.min(buckets - 1, Math.floor((t - from) / width));
    const v = outcomeOf(g).verdict ?? 'untriaged';
    out[i].total += 1;
    out[i].verdict[v] = (out[i].verdict[v] ?? 0) + 1;
  }
  return out;
}

/** A count, with the mark of a floor when the grid stopped at its group limit. */
const countWord = (n: number, floor: boolean) => `${n.toLocaleString()}${floor ? '+' : ''}`;

/** The hover of one part of a share bar: "Untriaged: 40+". */
const verdictCount = (v: Verdict, n: number, floor: boolean) => `${VERDICT[v].label}: ${countWord(n, floor)}`;

const groupsWord = (n: number, floor = false) =>
  `${countWord(n, floor)} alert ${n === 1 && !floor ? 'group' : 'groups'}`;

function VolumeChart({
  groups,
  from,
  to,
  floor,
  inherited,
  total,
}: {
  groups: readonly AlertGroup[];
  from: number;
  to: number;
  floor: boolean;
  /** Groups with no investigation in the window, counted under an older verdict. */
  inherited: number;
  total: number;
}) {
  const timeZone = useConsoleTimeZone();
  const bars = useMemo(() => volumeBuckets(groups, from, to), [groups, from, to]);
  const highest = Math.max(0, ...bars.map((b) => b.total));
  const peak = Math.max(1, highest);
  return (
    // The chart takes the height that the verdict and severity columns leave
    // it, so the panel stays at about 180 px (review round 3, T7). The
    // sentence "Alert groups by the time of the newest alert" sat above the
    // chart. It is now the hover of the panel heading, and the axis states UTC.
    <div data-testid="alert-volume" className="flex min-h-0 flex-col px-4 py-1.5">
      {/* The chart has no count axis, so its highest bar states its count
          (AL-21). A chart with no bar states none. */}
      {highest > 0 && (
        <div data-testid="alert-volume-peak" className="mb-1 flex h-4 flex-none items-center text-micro text-faint">
          Highest bar: {groupsWord(highest, floor)}
        </div>
      )}
      <div
        role="img"
        aria-label={`Volume chart. ${groupsWord(bars.reduce((s, b) => s + b.total, 0), floor)} in the window.`}
        className="flex h-16 items-end gap-0.5 border-b border-border-strong lg:h-auto lg:min-h-12 lg:flex-1"
      >
        {bars.map((b) => (
          <div
            key={b.from}
            data-testid="alert-volume-bar"
            data-total={b.total}
            title={withLocalTime(`${utcStamp(new Date(b.from).toISOString())} to ${utcStamp(new Date(b.to).toISOString())}: ${groupsWord(b.total, floor)}`, { timeZone })}
            className="flex min-w-0 flex-1 flex-col-reverse"
            style={{ height: b.total ? `${Math.max(8, (b.total / peak) * 100)}%` : 0 }}
          >
            {/* Each part names its verdict and its count on the hover. The
                bar named the total only (review 2, G4). */}
            {VERDICT_ORDER.map((v) =>
              b.verdict[v] ? (
                <div
                  key={v}
                  data-testid="alert-volume-part"
                  data-verdict={v}
                  title={`${VERDICT[v].label}: ${groupsWord(b.verdict[v], floor)}`}
                  style={{ flexGrow: b.verdict[v], background: verdictFill(v) }}
                />
              ) : null,
            )}
          </div>
        ))}
      </div>
      <div className="mt-1 flex h-4 flex-none justify-between font-mono text-micro text-faint">
        <span><UtcTime iso={new Date(from).toISOString()} seconds={false} /></span>
        <span><UtcTime iso={new Date(to).toISOString()} seconds={false} /></span>
      </div>
      {/* Investigations inside the window decide each count. A group with
          none in the window counts under an older verdict, and this line
          states how many groups do (owner rule, 2026-10-14). It sits under
          the chart, so the verdict column keeps its rhythm of 20 px rows. */}
      {inherited > 0 && (
        <div
          data-testid="outcome-inherited"
          // The investigation can come after a past window, so the line
          // names an event outside the window. "before this window" was false
          // for a past custom window (review 2026-12-06, triage-y9).
          title="These groups have no investigation in this window. Each one counts under the verdict of an investigation of an event outside this window."
          className="mt-1 flex-none text-meta text-dim"
        >
          {countWord(inherited, floor)} of {countWord(total, floor)} {total === 1 && !floor ? 'group' : 'groups'}: verdict inherited
          from an investigation of an event outside this window.
        </div>
      )}
    </div>
  );
}

/** The fill of a verdict on the charts of this panel. Untriaged is a hatch
 *  of its grey. A false positive is a solid grey, and the two greys differ by
 *  1.2 to 1 only, so the bars told them apart by colour alone (review 2, G4).
 *  The legend rows show the same fill, so each mark of the chart is in the
 *  legend.
 *
 *  Inconclusive is a pattern of upright grey bars (decision D-02). Its gold
 *  was almost equal to the amber of needs_more_info. Amber states a wait on
 *  the analyst, and Inconclusive asks the analyst for nothing. Its chip is
 *  grey for the same reason. */
export function verdictFill(v: Verdict): string {
  const color = VERDICT[v].color;
  if (v === 'inconclusive') {
    return `repeating-linear-gradient(90deg, ${VERDICT.false_positive.color} 0 1px, transparent 1px 3px)`;
  }
  return v === 'untriaged' ? `repeating-linear-gradient(135deg, ${color} 0 2px, transparent 2px 4px)` : color;
}

function VerdictBreakdown({
  verdict,
  total,
  floor,
  onSelect,
}: {
  verdict: Record<Verdict, number>;
  total: number;
  floor: boolean;
  onSelect: (v: Verdict) => void;
}) {
  return (
    // Six rows of 20 px: the share bar and one row for each verdict. The
    // severity column beside it has the same rhythm, so the panel is about
    // 180 px tall at 1440 and at 1100 px (review round 3, T7).
    <div data-testid="outcome-verdicts" className="px-4 py-1.5">
      <div className="flex h-5 items-center">
        <div className="flex h-1.5 w-full overflow-hidden rounded-chip bg-surface-3">
          {VERDICT_ORDER.map((v) =>
            verdict[v] ? (
              <div
                key={v}
                title={verdictCount(v, verdict[v], floor)}
                data-testid="outcome-share-part"
                data-verdict={v}
                style={{ width: `${(verdict[v] / total) * 100}%`, background: verdictFill(v) }}
              />
            ) : null,
          )}
        </div>
      </div>
      <div className="flex flex-col">
        {VERDICT_ORDER.map((v) => (
          <button
            key={v}
            type="button"
            data-testid={`outcome-${v}`}
            onClick={() => onSelect(v)}
            title={
              v === 'untriaged'
                ? 'Show the alert groups with no verdict in the list below.'
                : `Show the ${VERDICT[v].label} alert groups in the list below.`
            }
            className="flex h-5 items-center justify-between gap-2 rounded-chip text-left transition-colors hover:bg-surface-2"
          >
            <span className="flex items-center gap-1.5">
              {/* The fill of the verdict on the two charts above. */}
              <span
                aria-hidden
                data-testid={`outcome-swatch-${v}`}
                className="h-2.5 w-2.5 flex-none rounded-chip"
                style={{ background: verdictFill(v) }}
              />
              <VerdictPill verdict={v} showConf={false} />
            </span>
            {/* The chip carries the colour of the verdict. A count of
                decisions is no threat and no wait, so it is neutral. */}
            <span data-testid={`outcome-count-${v}`} className="pr-1 font-mono text-body font-medium tabular-nums text-text">
              {countWord(verdict[v] || 0, floor)}
            </span>
          </button>
        ))}
      </div>
    </div>
  );
}

function SeverityBreakdown({
  sev,
  total,
  floor,
  onSelect,
}: {
  sev: Record<Severity, number>;
  total: number;
  floor: boolean;
  onSelect: (s: Severity) => void;
}) {
  return (
    <div data-testid="outcome-severities" className="px-4 py-1.5">
      <div className="flex h-5 items-center text-meta text-dim">By severity</div>
      <div className="flex flex-col">
        {SEV_ORDER.map((s) => {
          const n = sev[s] || 0;
          const meta = SEV_META[s];
          return (
            <button
              key={s}
              type="button"
              data-testid={`severity-${s}`}
              onClick={() => onSelect(s)}
              title={`Show the ${meta.label} alert groups in the list below.`}
              className="flex h-5 items-center gap-3 rounded-chip text-left transition-colors hover:bg-surface-2"
            >
              {/* Severity keeps its ramp as a 6 px square beside a neutral
                  word, the rule of the severity tag. */}
              <span className="flex w-[70px] flex-none items-center gap-1.5 text-meta font-medium text-text-2">
                <span className="h-1.5 w-1.5 flex-none rounded-none" style={{ background: meta.color }} />
                {meta.label}
              </span>
              <div className="h-1.5 flex-1 overflow-hidden rounded-chip bg-surface-3">
                <div className="h-full rounded-chip" style={{ width: total ? `${(n / total) * 100}%` : 0, background: meta.color }} />
              </div>
              <span className="w-7 flex-none text-right font-mono text-meta tabular-nums text-dim">{countWord(n, floor)}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

/** Where the fold of the panel keeps its state. */
export const OUTCOMES_OPEN_KEY = 'soc-ai.alertOutcomes.open';

/** The panel starts folded, and a press of the fold keeps its state. The open
 *  charts left five rows of the list on a 1440 by 900 window (panel of 1.6.2,
 *  O1). */
function readOpen(): boolean {
  try {
    return localStorage.getItem(OUTCOMES_OPEN_KEY) === 'true';
  } catch {
    return false;
  }
}

/** The share bar of the verdicts: one line, for the closed fold. */
function ShareBar({ verdict, total, floor }: { verdict: Record<Verdict, number>; total: number; floor: boolean }) {
  const counts = VERDICT_ORDER.filter((v) => verdict[v]).map((v) => ` ${verdictCount(v, verdict[v], floor)}.`);
  return (
    <div
      role="img"
      aria-label={`Alert groups by verdict.${counts.join('')}`}
      data-testid="alert-outcomes-bar"
      className="flex h-1.5 w-full overflow-hidden rounded-chip bg-surface-3"
    >
      {VERDICT_ORDER.map((v) =>
        verdict[v] && total ? (
          <div
            key={v}
            title={verdictCount(v, verdict[v], floor)}
            style={{ width: `${(verdict[v] / total) * 100}%`, background: verdictFill(v) }}
          />
        ) : null,
      )}
    </div>
  );
}

export function AlertOutcomes({
  groups,
  from,
  to,
  windowLabel,
  truncated = false,
  wholeWindow = false,
  onVerdict,
  onSeverity,
  showCount = true,
  pending = false,
}: {
  /** The alert groups that the page read for its window. */
  groups: readonly AlertGroup[];
  /** The bounds of the page window, in epoch ms. */
  from: number;
  to: number;
  /** The window in words: "last 24 hours". */
  windowLabel: string;
  /** The grid stopped at its group limit: each count is a floor. */
  truncated?: boolean;
  /** A view, a severity or a verdict narrows the list and not the chart, which
   *  sets these filters. The title then says so (AL2-12). */
  wholeWindow?: boolean;
  onVerdict: (v: Verdict) => void;
  onSeverity: (s: Severity) => void;
  /** The counts in the header of the panel. The Alerts page states them in
   *  its header sentence right above, so it turns them off (triage-13). */
  showCount?: boolean;
  /** The page reads another window. The panel stays in place with its old
   *  picture dimmed, so the list under it does not move. */
  pending?: boolean;
}) {
  const m = useMemo(() => computeAlertMetrics(groups), [groups]);
  // A window with no alert group folds the panel to its head line. The list
  // under it states the empty window in one sentence, with the way forward.
  // A panel of 132 px with "No detection in this window." stated the zero a
  // second time (review 2026-12-06, shell-y6, triage-y8). While the page
  // reads another window, the panel keeps its old picture (triage-w4).
  const empty = m.groups === 0;
  // The fold of the panel, closed by default, kept in the browser. Closed, the
  // panel is the title and the share bar on one line. At 1100 by 800 the
  // panel and the bands above the list took 430 px, and the first screen
  // held two rows (review 2026-12-06, triage-x8).
  const [open, setOpen] = useState(readOpen);
  const toggle = () =>
    setOpen((o) => {
      const next = !o;
      try {
        localStorage.setItem(OUTCOMES_OPEN_KEY, String(next));
      } catch {
        // A browser with no storage keeps the fold for this page only.
      }
      return next;
    });
  return (
    <Panel className="mb-3.5">
      <div
        data-testid="alert-outcomes"
        data-tour="alerts-outcomes"
        data-empty={empty || undefined}
        aria-busy={pending || undefined}
        className={pending ? 'opacity-50 transition-opacity duration-150' : 'transition-opacity duration-150'}
      >
        <PanelHeader
          divider={open && !empty}
          title={
            <span className="flex min-w-0 items-center gap-1">
              {!empty && (
              <Button
                variant="quiet"
                size="sm"
                data-testid="alert-outcomes-fold"
                aria-expanded={open}
                aria-label={open ? 'Fold the chart' : 'Show the chart'}
                onClick={toggle}
                icon={<ChevronDown size={13} style={{ transform: open ? 'none' : 'rotate(-90deg)' }} />}
                className="-ml-2 px-1.5"
              />
              )}
              <span data-testid="alert-outcomes-title" title="Alert groups by the time of the newest alert. Times are in UTC.">
                {`Volume and outcomes · ${windowLabel}${wholeWindow ? ' · every view, severity, and verdict' : ''}`}
              </span>
            </span>
          }
          right={
            <span className="flex items-center gap-3">
              {!open && !empty && (
                <span className="w-40">
                  <ShareBar verdict={m.verdict} total={m.groups} floor={truncated} />
                </span>
              )}
              {showCount && (
                <span data-testid="alert-outcomes-count" className="text-meta text-faint">
                  {groupsWord(m.groups, truncated)} · {countWord(m.events, truncated)} alert{' '}
                  {m.events === 1 && !truncated ? 'event' : 'events'}
                </span>
              )}
            </span>
          }
        />
        {!open || empty ? null : (
        <div className="grid gap-x-2 lg:grid-cols-[minmax(0,5fr)_minmax(0,4fr)_minmax(0,3fr)]">
          <VolumeChart groups={groups} from={from} to={to} floor={truncated} inherited={m.inherited} total={m.groups} />
          <VerdictBreakdown
            verdict={m.verdict}
            total={m.groups}
            floor={truncated}
            onSelect={onVerdict}
          />
          <SeverityBreakdown sev={m.sev} total={m.groups} floor={truncated} onSelect={onSeverity} />
        </div>
        )}
      </div>
    </Panel>
  );
}
