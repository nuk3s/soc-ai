import { type RefObject, useCallback, useEffect, useRef, useState } from 'react';
import { X } from 'lucide-react';
import { Link, useLocation, useSearchParams } from 'react-router-dom';

import { cn } from '../lib/cn';
import {
  DEFINE_ALERT,
  DEFINE_ANALYTIC,
  DEFINE_CAMPAIGN,
  DEFINE_CAMPAIGN_DECISION,
  DEFINE_HIT,
  DEFINE_HUNT,
  DEFINE_INVESTIGATION,
  DEFINE_LEAD,
  DEFINE_NEEDS_YOU,
  DEFINE_TWO_VERBS,
  DEFINE_VERDICT,
  OVERVIEW_FLOW,
} from '../lib/tooltips';
import { Drawer } from './Drawer';
import { Button } from './ui/Button';

// ---------------------------------------------------------------------------
// How this flows: the chart behind every definition line.
//
// The Hunts page reads as the pipeline and never drew it: an analytic finds a
// hit, hits on one entity form a lead, soc-ai hunts the lead, and the hunt
// investigates its threat findings. The chart draws the alert path under the
// sweep path, because both end in an investigation and a verdict (owner,
// 2026-10-07). A confirmed attack starts or joins a campaign, and the analyst
// decides once on the campaign in Needs you (owner, 2026-11-16: "Update the
// flow chart with our new update."). Each box states one thing and names the
// screen that holds it. The longer sentences live under the chart.
//
// The drawer carries the address parameter `?flow=1`, the way the composer
// carries `?new=1`: a reload keeps it open, closing takes the parameter out,
// and a tab change clears it. The chart is 1600px across, so this drawer is the
// wide one.
//
// The drawer opens over the page that holds the link, and Close returns to
// that page with its filters (review 2026-12-05, system-9 and queue-18). The
// shell mounts it once (ShellFlowDrawer). The Hunts page still mounts its own
// copy, so the shell copy stays off on that page.
//
// The chart is drawn inline, not through an img element. An SVG in an img
// cannot use the fonts of the page, so the chart fell back to a third face.
// Inline, it draws in IBM Plex Sans. Its marker ids get a prefix, so they
// cannot clash with another inline SVG on the page.
// ---------------------------------------------------------------------------

/** The address parameter that opens the drawer. */
export const FLOW_PARAM = 'flow';

/** The words on the link. One phrase, so the link reads the same in the header
 *  and at the end of every definition line. */
export const FLOW_LINK_LABEL = 'How this flows';

/** The chart for a reader who cannot see it. A chart of boxes and their
 *  arrows says nothing as "hunting-flow.svg". */
export const FLOW_ALT =
  'The flow from the grid to your decision, in three rows. On the sweep path an analytic ' +
  'finds a hit, and hits on one entity form a lead. soc-ai hunts the lead, and the hunt ' +
  'returns findings. A clean lead hunt closes the lead. Another hunt that reads a lead or a ' +
  'campaign closes nothing: it writes its answer on the lead or the campaign. ' +
  'soc-ai investigates each threat finding that names an entity. On the ' +
  'alert path soc-ai investigates one alert of each group. The investigation ends in a ' +
  'verdict. A confirmed attack starts or joins a campaign. A true positive or needs more info ' +
  'verdict of an alert writes an observation that can form a lead. Needs you lists the work ' +
  'that waits on you. A rule with open false positives waits there for one decision. You ' +
  'decide once on a campaign, and soc-ai writes the action to Security Onion.';

/** The sentences under the chart: the flow in one line, then one definition
 *  for each box in the order the chart reads, then the two verbs. */
export const FLOW_SENTENCES = [
  OVERVIEW_FLOW,
  DEFINE_ANALYTIC,
  DEFINE_HIT,
  DEFINE_LEAD,
  DEFINE_HUNT,
  DEFINE_ALERT,
  DEFINE_INVESTIGATION,
  DEFINE_VERDICT,
  DEFINE_CAMPAIGN,
  DEFINE_CAMPAIGN_DECISION,
  DEFINE_NEEDS_YOU,
  DEFINE_TWO_VERBS,
] as const;

/** The narrowest width at which the chart draws (the class min-w-[1340px]).
 *  The chart is 1600 units across, and its smallest text is 13.5 units, so
 *  at 1340 px the text is 11.3 px, the floor of the type scale (review
 *  2026-12-05, shell-r2). At 1440 px the drawer holds the chart whole. Below
 *  that the chart scrolls sideways. At 1100 px the chart drew its text at
 *  about 8 px. */
export const FLOW_CHART_MIN_PX = 1340;

/** The smallest font size in the chart, in units of the chart. */
export const FLOW_CHART_MIN_FONT = 13.5;

/** The chart, inline: the bundled file with the face of the console and with
 *  ids that no other SVG on the page uses. The source is a static asset of
 *  the build and holds no data, so it is safe to set as markup. */
export function flowChartSvg(raw: string): string {
  return raw
    .replace(/font-family="[^"]*"/, 'font-family="IBM Plex Sans, sans-serif"')
    .replace(/<svg ([^>]*?)width="\d+" height="\d+"/, '<svg $1role="presentation" style="display:block;width:100%;height:auto"')
    .replace(/id="([^"]+)"/g, 'id="hflow-$1"')
    .replace(/url\(#([^)]+)\)/g, 'url(#hflow-$1)');
}

/** The height of the chart over its width, from its view box (1600 by 1074).
 *  The frame holds this shape while the chart loads, so nothing moves. */
export const FLOW_CHART_ASPECT = '1600 / 1074';

/** The chart after the first load, for the next open of the drawer. */
let loadedChart: string | null = null;

/**
 * The chart text, loaded when a drawer opens. The text is 18.6 KB, and a
 * static import put it in the entry chunk of every page, because the shell
 * mounts the drawer (review 2026-12-06, perf-r3). Now it is a chunk of its
 * own that the browser reads on the first open.
 */
export function loadFlowChart(): Promise<string> {
  if (loadedChart !== null) return Promise.resolve(loadedChart);
  return import('../assets/hunting-flow.svg?raw').then((m) => {
    loadedChart = flowChartSvg(m.default);
    return loadedChart;
  });
}

/** The chart text, or null until it loads. */
function useFlowChart(): string | null {
  const [svg, setSvg] = useState<string | null>(loadedChart);
  useEffect(() => {
    if (svg !== null) return;
    let alive = true;
    loadFlowChart()
      .then((text) => {
        if (alive) setSvg(text);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [svg]);
  return svg;
}

/**
 * The link that opens the chart. It keeps the address the analyst is reading
 * and adds the parameter, so the page and its filters stay under the drawer
 * and Close returns to them.
 */
export function FlowLink({ className }: { className?: string }) {
  const [params] = useSearchParams();
  const next = new URLSearchParams(params);
  next.set(FLOW_PARAM, '1');
  return (
    <Link to={{ search: `?${next.toString()}` }} className={cn('text-accent hover:underline', className)}>
      {FLOW_LINK_LABEL}
    </Link>
  );
}

/** The page that mounts its own drawer. The shell copy stays off there. */
const HUNTS_PATH = '/hunts';

/**
 * The drawer at the shell level. It opens from `?flow=1` on any page and
 * closes by taking the parameter out of the address, with no new history
 * entry, so the page under it keeps its place.
 */
export function ShellFlowDrawer() {
  const [params, setParams] = useSearchParams();
  const { pathname } = useLocation();
  const open = params.get(FLOW_PARAM) === '1' && pathname !== HUNTS_PATH;
  const close = useCallback(() => {
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.delete(FLOW_PARAM);
        return next;
      },
      { replace: true },
    );
  }, [setParams]);
  if (!open) return null;
  return <HowThisFlowsDrawer open onClose={close} />;
}

/** The sentence above the chart when the box is narrower than the chart. */
export const FLOW_SCROLL_HINT = 'The chart is wider than the window. Scroll it sideways.';

/** True when the box is narrower than its content. It reads again when the
 *  box changes size and when the chart loads. */
function useOverflowsX(ref: RefObject<HTMLElement | null>, deps: unknown): boolean {
  const [over, setOver] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const read = () => setOver(el.scrollWidth > el.clientWidth + 1);
    read();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(read);
    ro.observe(el);
    return () => ro.disconnect();
  }, [ref, deps]);
  return over;
}

export function HowThisFlowsDrawer({ open, onClose }: { open: boolean; onClose: () => void }) {
  const svg = useFlowChart();
  const scrollRef = useRef<HTMLDivElement>(null);
  // At 1100 px the chart is 1340 px wide in a box of 1023 px, and the scroll
  // bar of the box is below the first screen. Nothing showed that the box
  // scrolls, and the Hunt box, the Campaign box and the legend read as cut
  // (walk 3, 2026-12-06, decide-x7 and hunt-x14). A sentence above the chart
  // says so, and the box takes the focus, so the arrow keys scroll it.
  const overflows = useOverflowsX(scrollRef, svg);
  return (
    <Drawer
      open={open}
      onClose={onClose}
      size="wide"
      header={
        <div className="flex min-w-0 flex-1 items-center justify-between gap-2.5">
          <span className="text-lead font-semibold">{FLOW_LINK_LABEL}</span>
          {/* The close control of a dialog: a quiet X. A bordered Close
              button was a second recipe (walk 3, 2026-12-06, shell-x11). */}
          <Button variant="quiet" onClick={onClose} className="w-7 px-0" aria-label="Close" title="Close">
            <X size={16} aria-hidden />
          </Button>
        </div>
      }
    >
      <div className="p-4">
        {/* The chart fits the drawer down to FLOW_CHART_MIN_PX and scrolls
            sideways below that, so its text never draws under 11 px. */}
        {overflows && (
          <p data-testid="hunting-flow-scroll-hint" className="mb-2 text-meta text-dim">
            {FLOW_SCROLL_HINT}
          </p>
        )}
        <div
          ref={scrollRef}
          data-testid="hunting-flow-scroll"
          tabIndex={overflows ? 0 : undefined}
          role={overflows ? 'region' : undefined}
          aria-label={overflows ? 'The flow chart. Scroll it sideways.' : undefined}
          className="overflow-x-auto rounded-panel"
        >
          <div
            data-testid="hunting-flow-chart"
            data-loaded={svg !== null ? 'true' : undefined}
            role="img"
            aria-label={FLOW_ALT}
            className="w-full min-w-[1340px]"
            // The frame keeps the shape of the chart while it loads.
            style={svg === null ? { aspectRatio: FLOW_CHART_ASPECT } : undefined}
            dangerouslySetInnerHTML={{ __html: svg ?? '' }}
          />
        </div>
        {/* The flow line and the definition of each box. A reader
            who cannot see the chart still gets the words, and a reader who can
            gets them twice, which is how a definition is learned. */}
        <ul
          data-testid="flow-definitions"
          className="mt-4 flex max-w-[80ch] flex-col gap-2 text-body text-text-2"
        >
          {FLOW_SENTENCES.map((sentence) => (
            <li key={sentence}>{sentence}</li>
          ))}
        </ul>
      </div>
    </Drawer>
  );
}
