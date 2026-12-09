import { AlertTriangle, Link2, ListTree } from 'lucide-react';
import { Link } from 'react-router-dom';

import { getInvestigationSiblings, type InvestigationSiblings } from '../lib/api';
import { plural } from '../lib/plural';
import type { AlertSibling, Verdict } from '../lib/types';
import { useAsync } from '../lib/useAsync';
import { VerdictPill } from './Badges';
import { NavArrow } from './ui/NavArrow';
import { AboutFold } from './AboutFold';
import { Panel } from './Panel';
import { PARTIAL_NOTE, oppositeVerdictSentence, shareSentence, signalWords } from './SameFlowChip';

const MINUTE_MS = 60_000;

/** A datetime-local value in the browser zone, the shape the Alerts custom
 *  window reads: "2026-10-01T11:37". */
function localInput(ms: number): string {
  const d = new Date(ms);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

/**
 * The Alerts list on the row of one sibling: the window of the read, with
 * acknowledged alerts in, and `show` naming the row to open.
 *
 * The read covers an hour either side of the alert, so each sibling has an
 * alert in that window. The bounds round outward to the minute, the step of
 * the custom window. An older server sends no window, and the 30 day list is
 * then the widest the page reads.
 */
export function siblingRowHref(s: AlertSibling, windowFrom: string | null | undefined, windowTo: string | null | undefined): string {
  const p = new URLSearchParams();
  const lo = windowFrom ? Date.parse(windowFrom) : NaN;
  const hi = windowTo ? Date.parse(windowTo) : NaN;
  if (Number.isFinite(lo) && Number.isFinite(hi)) {
    p.set('range', 'custom');
    p.set('from', localInput(Math.floor(lo / MINUTE_MS) * MINUTE_MS));
    p.set('to', localInput(Math.ceil(hi / MINUTE_MS) * MINUTE_MS));
  } else {
    p.set('range', '30d');
  }
  p.set('hide_acked', 'false');
  p.set('show', `${s.kind}:${s.name}`);
  return `/alerts?${p}`;
}

/**
 * The same-flow block of a report (dogfood 2026-10-19, R2-D9).
 *
 * The NTLMv1 report, a false positive, and the WMIExec report, a true
 * positive, covered one attack step 2.6 s apart between the same two hosts.
 * Neither report named the other. This block names the other detections on
 * the flow of the alert, with their verdicts, and links each report. Show
 * opens the Alerts row of a sibling, so an untriaged sibling is one press
 * away too. In the Alerts drawer the screen takes Show through `onShow`. The
 * block draws nothing when the flow holds no other detection, when the run
 * investigated no alert, and when the grid did not answer.
 */
export function SameFlowPanel({
  invId,
  ...block
}: {
  invId: string;
  verdict: Verdict | string | null | undefined;
  className?: string;
  /** Show a sibling on the screen around the report. Without it, Show is a
   *  link to the Alerts list. */
  onShow?: (sibling: AlertSibling) => void;
}) {
  return <SameFlowBlock read={useSameFlowRead(invId)} {...block} />;
}

/**
 * The one read of the same-flow block of a report. A null id reads nothing.
 *
 * Read once per report. A failure of any kind gives no answer, and the block
 * draws nothing: the block is an aid, and the report stands without it. The
 * answer belongs to its investigation. The read keeps its last answer while
 * the next one is on its way, and the drawer showed the block of A on B.
 */
export function useSameFlowRead(invId: string | null): InvestigationSiblings | null {
  const { data } = useAsync(
    () =>
      invId
        ? Promise.resolve()
            .then(() => getInvestigationSiblings(invId))
            .then((read) => ({ invId, read }))
        : Promise.resolve(null),
    [invId],
  );
  return data && data.invId === invId ? data.read : null;
}

/** True when the block states that a true positive shares the flow of a
 *  false positive. The drawer then shows the block before the decision: the
 *  group acknowledge of the false positive stood above that line (review of
 *  the design refresh, N2). */
export function flowHoldsTruePositive(
  verdict: Verdict | string | null | undefined,
  read: InvestigationSiblings | null,
): boolean {
  return verdict === 'false_positive' && oppositeVerdictSentence(verdict, read?.siblings ?? []) !== null;
}

/** The same-flow block, drawn from a read that the caller makes. */
export function SameFlowBlock({
  read: data,
  verdict,
  className,
  onShow,
}: {
  read: InvestigationSiblings | null;
  verdict: Verdict | string | null | undefined;
  className?: string;
  onShow?: (sibling: AlertSibling) => void;
}) {
  const siblings = data?.siblings ?? [];
  const count = data?.siblingCount ?? siblings.length;
  if (!siblings.length || count <= 0) return null;
  const partial = !!data?.partial;
  const opposite = oppositeVerdictSentence(verdict, siblings);
  const more = count - siblings.length;
  const showCls = 'inline-flex flex-none items-center gap-1 text-meta text-accent transition-colors duration-120 ease-out hover:underline';
  return (
    <Panel className={className}>
      <div data-testid="same-flow-panel" data-tone={opposite ? 'warning' : 'neutral'} className="flex flex-col gap-2 px-4 py-3">
        <div className="flex items-center gap-2">
          <span className={`flex ${opposite ? 'text-warn' : 'text-dim'}`}>
            {opposite ? <AlertTriangle size={15} /> : <Link2 size={15} />}
          </span>
          <div className="text-body font-semibold">Same flow</div>
          <span className="font-mono text-meta text-faint">
            {count}
            {partial ? '+' : ''}
          </span>
        </div>
        <div className="text-meta text-dim">{shareSentence(count, partial, 'the flow of this alert')}</div>
        {opposite && <div className="text-meta font-semibold text-warn">{opposite}</div>}
        {/* Dividers between the detections, and no box around each: one
            border depth (system-13). */}
        <ul className="flex flex-col divide-y divide-border-2">
          {siblings.map((s) => (
            <li
              key={`${s.kind}:${s.name}`}
              data-testid="same-flow-sibling"
              className="flex flex-col gap-1 py-2"
            >
              <div className="flex min-w-0 items-center gap-2">
                {s.verdict ? (
                  <VerdictPill verdict={s.verdict as Verdict} conf={s.conf} inherited={false} showConf={false} showInherited={false} />
                ) : (
                  <span className="flex-none text-meta text-dim">Failed</span>
                )}
                <span className="min-w-0 break-words text-meta font-medium text-text">{s.name}</span>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-meta text-dim">
                <span className="min-w-0">{signalWords(s.signals)}</span>
                <span className="flex flex-none flex-wrap items-center gap-3">
                  {onShow ? (
                    <button type="button" aria-label={`Show ${s.name} in Alerts`} onClick={() => onShow(s)} className={showCls}>
                      Show in Alerts
                      <ListTree size={11} />
                    </button>
                  ) : (
                    <Link
                      to={siblingRowHref(s, data?.windowFrom, data?.windowTo)}
                      aria-label={`Show ${s.name} in Alerts`}
                      className={showCls}
                    >
                      Show in Alerts
                      <ListTree size={11} />
                    </Link>
                  )}
                  {s.invId && (
                    <NavArrow to={`/investigation/${s.invId}`} aria-label={`Open the investigation of ${s.name}`}>
                      Open investigation
                    </NavArrow>
                  )}
                </span>
              </div>
            </li>
          ))}
        </ul>
        {more > 0 && (
          <div className="text-meta text-faint">
            {plural(more, 'more detection')} {more === 1 ? 'shares' : 'share'} this flow.
          </div>
        )}
        {partial && <div className="text-meta text-faint">{PARTIAL_NOTE}</div>}
        <AboutFold testId="same-flow-about">
          Another detection shares this flow when one of its alerts has the same community ID within 1 hour of
          this alert. It also shares it when one of its alerts runs between the same two hosts within 5 minutes of
          this alert. soc-ai changes no verdict because of it.
        </AboutFold>
      </div>
    </Panel>
  );
}
