import { AlertTriangle, ChevronRight, Link2 } from 'lucide-react';
import { useEffect, useLayoutEffect, useRef, useState } from 'react';

import { plural } from '../lib/plural';
import type { AlertSibling, Verdict } from '../lib/types';
import { VerdictPill } from './Badges';

// ---------------------------------------------------------------------------
// The same-flow chip of an Alerts row (dogfood 2026-10-19, R2-I9, R2-D9).
//
// On the range an SQL injection alert and a Geoserver alert shared one flow
// and showed as two unrelated rows. The NTLMv1 group, a false positive, and
// the WMIExec group, a true positive, fired 2.6 s apart between the same two
// hosts, and neither row named the other. The chip names how many other
// detections share the flow of the row. It opens a list of them with their
// verdicts. When one of them holds the opposite verdict, the chip takes the
// warning tone and says so.
//
// The analyst reads "Same two machines" (dogfood of 1.6.2, CI-15). The chip
// also counts groups that share no connection, so "Same flow" was false for
// them. "Connection" is the word for one community id. The identifiers and
// the keys of the API keep the old name.
//
// The server decides what a shared flow is (soc_ai/webui/alert_siblings.py):
// an alert of each group with the same network.community_id within 1 hour of
// the other, or an alert of each group between the same two hosts within 5
// minutes of the other. So two rows of one pair of machines can count
// different groups, and each sentence states the time limit (AL2-02). The box
// gives the exact limits. A community id repeats across days for fixed-port
// traffic such as NTP, so the flow signal has a time bound too. The first rule compared the spans
// of the two groups, and 50 of 64 rows of a 90 day window carried a chip
// (V3-N5). When a size limit of the read cut data, the count is a floor and
// the chip says so (V3-N1).
// ---------------------------------------------------------------------------

/** The sentence of a partial list, after the note. */
export const PARTIAL_NOTE = 'The read of the grid stopped at a size limit. The list can be partial.';

/** The two machines, as the box of a row names them. */
const THE_PAIR = 'the same two machines';

/** The time limit of each count, at the end of each sentence (E-02). */
const NEAR = 'at about the same time';

/** The sentence for the opposite verdicts between the two machines, or null.
 *
 * Opposite means one true positive and one false positive. Any other pair of
 * verdicts gives no sentence. The sentence counts the opposite verdicts of
 * the list (CI-37): it said "A false positive" above two of them. With
 * `floor`, the list is not whole, so a number above one is "At least". */
export function oppositeVerdictSentence(
  verdict: Verdict | string | null | undefined,
  siblings: AlertSibling[],
  floor = false,
): string | null {
  const opposite =
    verdict === 'false_positive' ? 'true_positive' : verdict === 'true_positive' ? 'false_positive' : null;
  const n = opposite ? siblings.filter((s) => s.verdict === opposite).length : 0;
  if (n === 0) return null;
  const word = opposite === 'true_positive' ? 'true positive' : 'false positive';
  if (n === 1) return `A ${word} is between ${THE_PAIR} ${NEAR}.`;
  return `${floor ? 'At least ' : ''}${plural(n, word)} are between ${THE_PAIR} ${NEAR}.`;
}

/** The count with its noun: "2 other alert groups". */
function othersWords(count: number, partial: boolean, atLeast = 'At least'): string {
  return `${partial ? `${atLeast} ` : ''}${plural(count, 'other alert group')}`;
}

/** "2 other alert groups are between the same two machines at about the same
 *  time.", with "At least" before it when the read was cut and the count is a
 *  floor. */
export function shareSentence(count: number, partial: boolean, pair = THE_PAIR): string {
  return `${othersWords(count, partial)} ${count === 1 ? 'is' : 'are'} between ${pair} ${NEAR}.`;
}

/** The groups that the list leaves out: "3 more alert groups are between the
 *  same two machines at about the same time." */
export function moreSentence(more: number): string {
  return `${plural(more, 'more alert group')} ${more === 1 ? 'is' : 'are'} between ${THE_PAIR} ${NEAR}.`;
}

/** How the server linked a sibling, in words. */
export function signalWords(signals: AlertSibling['signals']): string {
  return signals.includes('flow') ? 'Same connection within 1 hour' : 'Same two machines within 5 minutes';
}

// No border: a quiet tag on the raised surface (B2). A flow that holds the
// opposite verdict is a step that waits on the analyst, so it is amber text.
const NEUTRAL_CLS = 'bg-surface-3 text-text-2';
const WARNING_CLS = 'bg-warn/[0.12] text-warn';

/** The space between the chip and its box. */
const GAP = 6;
/** The space between the box and the edge of the window. */
const MARGIN = 8;

export interface SameFlowChipProps {
  /** The verdict the row shows. */
  verdict: Verdict | string | null | undefined;
  siblings: AlertSibling[];
  /** How many siblings there are. The list can hold fewer. */
  count: number;
  /** True when the read was cut, so `count` is a floor. */
  partial?: boolean;
  /** Show the row of a sibling on the page. */
  onShow: (sibling: AlertSibling) => void;
  /** Open the report of a sibling. */
  onOpen: (invId: string) => void;
}

export function SameFlowChip({ verdict, siblings, count, partial = false, onShow, onOpen }: SameFlowChipProps) {
  const [open, setOpen] = useState(false);
  const chip = useRef<HTMLButtonElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const [at, setAt] = useState<{ left: number; top: number } | null>(null);
  // The box has a place in the window, not in the row. The table cuts what
  // leaves it, and the box of a low row opened under the edge of the window
  // (AL-10). The box opens above its chip when the room below is too small,
  // and it stays whole in the window when neither side has the room. It keeps
  // its place in the page, so the tab order and the keys of the row stay.
  // No dependency list: the content sets the height of the box.
  useLayoutEffect(() => {
    if (!open) return;
    const place = () => {
      const from = chip.current?.getBoundingClientRect();
      if (!from || !box.current) return;
      const view = document.documentElement;
      const { offsetWidth: width, offsetHeight: height } = box.current;
      const lowest = view.clientHeight - height - MARGIN;
      const below = from.bottom + GAP;
      const above = from.top - GAP - height;
      const top = Math.max(MARGIN, below <= lowest || above < MARGIN ? Math.min(below, lowest) : above);
      const left = Math.max(MARGIN, Math.min(from.left, view.clientWidth - width - MARGIN));
      setAt((prev) => (prev && prev.left === left && prev.top === top ? prev : { left, top }));
    };
    place();
    window.addEventListener('scroll', place, true);
    window.addEventListener('resize', place);
    return () => {
      window.removeEventListener('scroll', place, true);
      window.removeEventListener('resize', place);
    };
  });
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      e.stopPropagation();
      setOpen(false);
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [open]);
  if (count <= 0 || siblings.length === 0) return null;
  const more = count - siblings.length;
  const opposite = oppositeVerdictSentence(verdict, siblings, partial || more > 0);
  const share = shareSentence(count, partial);
  return (
    <span className="relative inline-flex min-w-0 max-w-full" onClick={(e) => e.stopPropagation()}>
      <button
        ref={chip}
        type="button"
        data-testid="same-flow-chip"
        // The anchor of the same-flow step of the Alerts tour. Only the
        // Alerts screen renders this chip. The tour points at the first one.
        data-tour="alerts-same-flow"
        data-tone={opposite ? 'warning' : 'neutral'}
        aria-label={`${opposite ? `${opposite} ` : ''}${share} ${count === 1 && !partial ? 'Show it.' : 'Show them.'}`}
        aria-expanded={open}
        title={`${opposite ? `${opposite} ` : ''}${share}`}
        onClick={() => setOpen((o) => !o)}
        // The text wraps in a narrow cell (WK-14). The icon stays on the first
        // line. On a phone the chip is 28 px high for a finger (WK-35).
        className={`inline-flex min-w-0 max-w-full items-start gap-1 rounded-chip px-1.5 text-left font-sans max-sm:min-h-7 max-sm:py-1 text-meta transition-colors duration-120 ease-out hover:text-text ${
          opposite ? WARNING_CLS : NEUTRAL_CLS
        }`}
      >
        <span className="flex h-[18px] flex-none items-center">
          {opposite ? <AlertTriangle size={11} aria-hidden /> : <Link2 size={11} aria-hidden />}
        </span>
        {opposite ? (
          // The opposite verdicts alone (E-02). The hover and the box state
          // the count of the other alert groups.
          <span>{opposite}</span>
        ) : (
          // The count has its noun and the time limit (AL-20, E-02).
          <span>Same two machines, about the same time: {othersWords(count, partial, 'at least')}</span>
        )}
      </button>
      {open && (
        <>
          <span className="fixed inset-0 z-[39]" onClick={() => setOpen(false)} />
          {/* The height is capped and the list scrolls inside it. At
              1280x800 the popover of 16 siblings was 1149 px tall, and the
              note sat below the screen (V3-N7). */}
          <div
            ref={box}
            role="dialog"
            aria-label="Alert groups between the same two machines"
            data-testid="same-flow-popover"
            style={{ left: at?.left ?? 0, top: at?.top ?? 0 }}
            className="fixed z-40 flex max-h-[min(440px,60vh)] w-[440px] max-w-[calc(100vw-48px)] animate-fadeUp flex-col whitespace-normal rounded-panel border border-border-2 bg-surface-1 p-3 font-sans text-meta text-text-2 shadow-[0_12px_40px_rgba(0,0,0,.5)]"
          >
            <div className="mb-2 flex-none text-text">{share}</div>
            {opposite && <div className="mb-2 flex-none font-semibold text-warn">{opposite}</div>}
            <ul data-testid="same-flow-list" className="flex min-h-0 flex-1 flex-col divide-y divide-border-2 overflow-y-auto pr-1">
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
                    <button
                      type="button"
                      aria-label={`Show ${s.name}`}
                      onClick={() => {
                        setOpen(false);
                        onShow(s);
                      }}
                      className="min-w-0 break-words text-left text-meta font-medium text-text hover:text-accent hover:underline"
                    >
                      {s.name}
                    </button>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-meta text-dim">
                    <span className="min-w-0">{signalWords(s.signals)}</span>
                    {s.invId && (
                      <button
                        type="button"
                        aria-label={`Open the investigation of ${s.name}`}
                        onClick={() => {
                          setOpen(false);
                          onOpen(s.invId as string);
                        }}
                        className="inline-flex flex-none items-center gap-1 text-meta font-medium text-accent hover:underline"
                      >
                        Open investigation
                        <ChevronRight size={12} aria-hidden />
                      </button>
                    )}
                  </div>
                </li>
              ))}
            </ul>
            {more > 0 && <div className="mt-2 flex-none text-faint">{moreSentence(more)}</div>}
            <div data-testid="same-flow-note" className="mt-2 flex-none text-meta text-faint">
              soc-ai counts each alert group with an alert on the same connection, within 1 hour of an alert of this
              group. It also counts each alert group with an alert between the same two machines, within 5 minutes
              of an alert of this group. soc-ai changes no verdict because of the count.
              {partial && ` ${PARTIAL_NOTE}`}
            </div>
          </div>
        </>
      )}
    </span>
  );
}
