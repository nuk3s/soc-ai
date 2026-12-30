import { ChevronRight } from 'lucide-react';
import type { ReactNode } from 'react';
import { cn } from '../lib/cn';
import { SectionHead } from './ui/SectionHead';
import { COLLAPSE_SECTION, EXPAND_SECTION } from '../lib/tooltips';

/**
 * Collapse chevron toggle — the shared fold/unfold affordance for a section
 * header. Rotates 90° when expanded (mirrors the settings-group headers on the
 * Config page). Renders as a button so it's independently clickable when it sits
 * inside a panel header that isn't itself a toggle.
 *
 * `order-first` puts the chevron at the left end of its flex row, also where a
 * header writes it after the title. The arrow had three places on the Settings
 * page (SS-28 of the 1.6.2 dogfood).
 */
export function CollapseChevron({
  collapsed,
  onToggle,
  label,
  section,
  controls,
  children,
  className,
}: {
  collapsed: boolean;
  onToggle: () => void;
  label?: string;
  /** The name of the section, which is the name of the button. A page with four
   *  chevrons on it needs each one to say which section it folds. The name
   *  holds no "Expand" or "Collapse", because aria-expanded gives the state
   *  (panel of 1.6.2, A.L13). */
  section?: string;
  /** The id of the block this chevron folds. */
  controls?: string;
  /** What the button holds after the chevron. A fold header passes its title
   *  and its count, so the whole header row is the one button. */
  children?: ReactNode;
  className?: string;
}) {
  return (
    <button
      type="button"
      onClick={onToggle}
      aria-expanded={!collapsed}
      aria-controls={controls}
      aria-label={label ?? section ?? 'Section'}
      title={section ? (collapsed ? EXPAND_SECTION : COLLAPSE_SECTION) : undefined}
      className={cn('group order-first flex-none text-faint hover:text-text-2', className)}
    >
      <ChevronRight
        size={15}
        className="flex-none transition-transform"
        style={{ transform: collapsed ? 'none' : 'rotate(90deg)' }}
      />
      {children}
    </button>
  );
}

interface PanelProps {
  children: ReactNode;
  className?: string;
  /** An anchor for a link that jumps to this block. */
  id?: string;
}

/** Bordered card/panel surface used across screens. */
export function Panel({ children, className, id }: PanelProps) {
  return (
    <div
      id={id}
      className={cn('overflow-hidden rounded-panel border border-border bg-surface-1', className)}
    >
      {children}
    </div>
  );
}

interface PanelHeaderProps {
  title: ReactNode;
  /** The count of the panel, as a CountBadge after the title. */
  count?: number | null;
  /** The window or the scope of the panel, in dim meta text. */
  note?: ReactNode;
  right?: ReactNode;
  /** False when the block under the head draws its own top line. */
  divider?: boolean;
  className?: string;
  testId?: string;
}

/** The title row of a Panel: the framed `SectionHead`, so a panel head and a
 *  section head under a brief are one recipe (review 2026-12-06, round 4,
 *  fC). The head carries no icon: the walk measured an icon on some heads
 *  and none on others, in two colours. */
export function PanelHeader({ title, count, note, right, divider, className, testId }: PanelHeaderProps) {
  return (
    <SectionHead
      framed
      divider={divider}
      title={title}
      count={count}
      note={note}
      actions={right}
      className={className}
      testId={testId}
    />
  );
}

/** A section title row in sentence case (`text-lead`, weight 600), with a
 *  hairline rule and an optional right slot. Caps are for a column head and
 *  a brief section label only, through `.label-caps`. */
export function SectionTitle({
  children,
  right,
}: {
  children: ReactNode;
  right?: ReactNode;
}) {
  return (
    // mb-2: the title line grew from 21 to 24 px, and the row keeps its old
    // height of 32 px with the margin (review 2026-12-05, R6).
    <div className="mb-2 flex items-center gap-2">
      <div className="text-lead font-semibold">{children}</div>
      <div className="h-px flex-1 bg-border" />
      {right}
    </div>
  );
}
