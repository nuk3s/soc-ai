import { useRef, type ReactNode } from 'react';
import { cn } from '../../lib/cn';
import { useOverflowsX } from '../../lib/useOverflowsX';

/** The line above a table that is wider than its panel. */
export const TABLE_SCROLL_CUE = 'The table is wider than this panel. Scroll it sideways to read the rest.';

/**
 * The scroll box of a table inside a `Panel`. The panel clips what runs past
 * its edge, so a wide table lost its last columns on a phone (final review
 * R55, R56). Here the table scrolls inside the panel, and a line above it
 * states that. A table that fits shows no line.
 *
 * The box is `relative`: an `sr-only` text is absolute, and with no positioned
 * parent it left the panel and made the whole page scroll sideways. The box is
 * a size container, so a child can take its width with `100cqw`.
 */
export function SidewaysScroll({
  label,
  testId,
  sizeContainer = true,
  children,
}: {
  /** The name of the table, for the scroll region: "Addresses". */
  label: string;
  testId?: string;
  /** False for a table with a child that is fixed to the window: a browser can
   *  place and clip that child in a size container. */
  sizeContainer?: boolean;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const over = useOverflowsX(ref);
  return (
    <>
      {over && (
        <p data-testid={testId && `${testId}-cue`} className="border-b border-border-faint px-4 py-1.5 text-micro text-dim">
          {TABLE_SCROLL_CUE}
        </p>
      )}
      <div
        ref={ref}
        data-testid={testId}
        // A keyboard scrolls the box with the arrow keys when it has the focus.
        tabIndex={over ? 0 : undefined}
        role={over ? 'region' : undefined}
        aria-label={over ? `${label}. Scroll the table sideways.` : undefined}
        className={cn('relative overflow-x-auto', sizeContainer && '[container-type:inline-size]')}
      >
        {children}
      </div>
    </>
  );
}
