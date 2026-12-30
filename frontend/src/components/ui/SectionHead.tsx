import { ChevronRight } from 'lucide-react';
import type { ReactNode } from 'react';
import { cn } from '../../lib/cn';
import { CountBadge } from './Chip';

/**
 * The head of a section: one recipe for every section under the brief of an
 * object page and for the head of a panel on a list page (review
 * 2026-12-06, round 4, fC). The walk measured four recipes: a 15 px title
 * outside a frame, a 13 px title with an accent icon inside a frame, a 15 px
 * title with an icon inside a frame, and a one-line strip with the count in
 * the title text.
 *
 * Use it in place of a hand-made title row. `PanelHeader` renders it.
 *
 * - The title is an `h2` in the lead role, weight 600, with no icon.
 * - `count` shows as a `CountBadge` after the title. Null holds the place
 *   of a count that soc-ai does not know yet.
 * - `note` is the window or the scope of the section, such as "Last 24
 *   hours", in dim `text-meta` sans.
 * - `actions` sit at the right.
 * - `framed` is the head of a `Panel`: the padding of a panel and a divider
 *   under it. Without it the head stands over its block with a 12 px gap.
 * - `open` and `onToggle` make the title the button of a fold. The chevron
 *   sits before the title and turns when the fold opens. `summary` is the
 *   line under the head while the fold is closed.
 *
 * The count, the note and the actions stay outside the `h2`, so the name of
 * the heading is the title alone.
 */
export interface SectionHeadProps {
  title: ReactNode;
  count?: number | null;
  /** The tone of the count. Neutral by default. */
  countTone?: 'neutral' | 'waits' | 'threat';
  /** The hover text of the count. */
  countTitle?: string;
  countTestId?: string;
  /** The window or the scope of the section, in one short phrase. */
  note?: ReactNode;
  noteTestId?: string;
  actions?: ReactNode;
  framed?: boolean;
  /** A framed head draws the divider under it. False when the block under
   *  the head draws its own top line. */
  divider?: boolean;
  /** An unframed head inside a block that sets its own gap: no margin under it. */
  flush?: boolean;
  /** The fold is open. With `onToggle`, the title is the button of the fold. */
  open?: boolean;
  onToggle?: () => void;
  /** The id of the block that the fold shows and hides. */
  controls?: string;
  /** The line under the head while the fold is closed. */
  summary?: ReactNode;
  /** The name of the fold button when the title alone does not name the
   *  section, such as "Host context: workstation 10.20.30.5". The name holds
   *  no "Expand", "Collapse" or "Toggle", because aria-expanded gives the
   *  state (A.L13). */
  toggleLabel?: string;
  /** The level of the heading. A head inside a section of h2 is an h3. */
  level?: 2 | 3;
  id?: string;
  testId?: string;
  /** The id of the heading, for an `aria-labelledby` of the section. */
  titleId?: string;
  titleTestId?: string;
  /** The `data-tour` anchor of the section, for the page tour. */
  tour?: string;
  className?: string;
}

/** The classes of the title: the lead role at weight 600. */
export const SECTION_TITLE = 'text-lead font-semibold text-text';

export function SectionHead({
  title,
  count,
  countTone = 'neutral',
  countTitle,
  countTestId,
  note,
  noteTestId,
  actions,
  framed = false,
  divider = true,
  flush = false,
  open,
  onToggle,
  controls,
  summary,
  toggleLabel,
  level = 2,
  id,
  testId,
  titleId,
  titleTestId,
  tour,
  className,
}: SectionHeadProps) {
  const H = level === 3 ? 'h3' : 'h2';
  const fold = onToggle != null;
  const closed = fold && open === false;
  return (
    <div
      id={id}
      data-testid={testId}
      data-tour={tour}
      data-section-head=""
      className={cn(
        framed ? 'px-4 py-2.5' : !flush && 'mb-3',
        // A closed fold in a panel draws no divider: the frame of the panel
        // is the line under it.
        framed && divider && !closed && 'border-b border-border',
        className,
      )}
    >
      <div className="flex min-h-7 flex-wrap items-center gap-x-3 gap-y-1">
        {/* A fold heading is a flex box: an inline button in a block line
            added a strut, and the head stood 3 px taller. */}
        <H
          id={titleId}
          data-testid={titleTestId}
          className={cn('m-0 min-w-0 break-words', fold && 'flex items-center', SECTION_TITLE)}
        >
          {fold ? (
            <button
              type="button"
              onClick={onToggle}
              aria-expanded={open !== false}
              aria-controls={controls}
              aria-label={toggleLabel}
              className="group inline-flex max-w-full items-center gap-1.5 rounded-control text-left transition-colors duration-120 ease-out hover:text-text-2"
            >
              <ChevronRight
                size={15}
                aria-hidden
                className={cn(
                  'flex-none text-faint transition-transform duration-120 ease-out group-hover:text-text-2',
                  !closed && 'rotate-90',
                )}
              />
              <span className="min-w-0 break-words">{title}</span>
            </button>
          ) : (
            title
          )}
        </H>
        {count !== undefined && <CountBadge count={count} tone={countTone} title={countTitle} testId={countTestId} />}
        {note != null && (
          <span data-testid={noteTestId} className="min-w-0 break-words text-meta text-faint">
            {note}
          </span>
        )}
        {actions != null && <div className="ml-auto flex min-w-0 flex-wrap items-center justify-end gap-2">{actions}</div>}
      </div>
      {closed && summary != null && (
        <div className={cn('mt-1 max-w-[80ch] break-words text-meta text-dim', fold && 'pl-5')}>{summary}</div>
      )}
    </div>
  );
}
