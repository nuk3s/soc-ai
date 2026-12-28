import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from 'react';

/** The scroll box of a chart of the campaign page: the timeline and the
 *  attack graph. A chart that is wider than its room scrolls sideways. A line
 *  above it states that, and a fade marks each edge where the chart goes on.
 *  A keyboard reaches the box and moves it with the arrow keys. A chart that
 *  fits has no line, no fade and no tab stop.
 *
 *  The caller measures the room on `boxRef`: the chart itself can be wider
 *  than the room, so its own width is no measure. */
export function ChartScroll({
  boxRef,
  scrolls,
  name,
  cue,
  testId,
  boxTestId,
  startAt = 0,
  leftEdge = 0,
  children,
}: {
  boxRef: RefObject<HTMLDivElement>;
  /** True when the chart is wider than the box. */
  scrolls: boolean;
  /** The name of the chart, for the scroll region: "Timeline". */
  name: string;
  /** The line above a chart that scrolls. */
  cue: string;
  /** The start of the test ids of the line and of the fade. */
  testId: string;
  boxTestId: string;
  /** The first scroll place. The box takes it one time, so a later read of
   *  the data does not move the chart under the analyst. */
  startAt?: number;
  /** The width of a column that keeps its place at the left. The left fade
   *  starts beside it. */
  leftEdge?: number;
  children: ReactNode;
}) {
  // True while a part of the chart lies past the right edge of its box.
  const [moreRight, setMoreRight] = useState(true);
  // True while a part lies past the left edge. The first view of a timeline
  // cut the name of a hunt mark with no sign (dogfood 1.6.3, WK-11, review 1).
  const [moreLeft, setMoreLeft] = useState(false);
  const read = useCallback(() => {
    const box = boxRef.current;
    if (!box) return;
    setMoreRight(box.scrollLeft + box.clientWidth < box.scrollWidth - 2);
    setMoreLeft(box.scrollLeft > 2);
  }, [boxRef]);
  const placed = useRef(false);
  useLayoutEffect(() => {
    if (!scrolls || placed.current || !boxRef.current) return;
    placed.current = true;
    boxRef.current.scrollLeft = startAt;
  }, [scrolls, startAt, boxRef]);
  // After each draw: a new width of the window moves an edge with no scroll.
  useEffect(() => {
    if (scrolls) read();
  });
  return (
    <>
      {scrolls && (
        <p data-testid={`${testId}-scroll-cue`} className="mb-1.5 text-micro text-dim">
          {cue}
        </p>
      )}
      <div className="relative">
        {/* The fade at the right edge: the chart goes on there. */}
        {scrolls && moreRight && (
          <span
            aria-hidden
            data-testid={`${testId}-scroll-fade`}
            className="pointer-events-none absolute inset-y-0 right-0 z-20 w-10"
            style={{ background: 'linear-gradient(to left, rgb(var(--surface-1)), rgb(var(--surface-1) / 0))' }}
          />
        )}
        {/* The fade at the left edge, beside the column of the names. */}
        {scrolls && moreLeft && (
          <span
            aria-hidden
            data-testid={`${testId}-scroll-fade-left`}
            className="pointer-events-none absolute inset-y-0 z-20 w-6"
            style={{
              left: leftEdge,
              background: 'linear-gradient(to right, rgb(var(--surface-1)), rgb(var(--surface-1) / 0))',
            }}
          />
        )}
        <div
          ref={boxRef}
          data-testid={boxTestId}
          tabIndex={scrolls ? 0 : undefined}
          role={scrolls ? 'region' : undefined}
          aria-label={scrolls ? `${name}. Scroll the chart sideways.` : undefined}
          className={scrolls ? 'overflow-x-auto' : undefined}
          onScroll={read}
        >
          {children}
        </div>
      </div>
    </>
  );
}
