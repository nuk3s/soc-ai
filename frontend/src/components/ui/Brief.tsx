import type { CSSProperties, ReactNode } from 'react';
import { cn } from '../../lib/cn';

/**
 * The framed block at the top of an object page: a hunt, a lead, an
 * investigation, a campaign or a host. Extracted from the hunt brief
 * (components/hunt/HuntBrief.tsx, design of 2026-11-24).
 *
 * One frame with a 2 px state rail at the left. The head holds the title
 * once, the meta line under it, and the chips and the toolbar at the right.
 * The main column holds labeled sections (`BriefSection`): why the object
 * exists and the answer. The aside holds what waits on the analyst. The
 * footer holds the trail (`FlowStrip`).
 *
 * The rail states the state of the object:
 * - `threat`: red, the object holds a threat.
 * - `waits`: amber, a decision of the analyst waits.
 * - `neutral`: every other state.
 *
 * The aside is the one tinted frame of the page when `asideWaits` is set: an
 * amber wash with no border. Otherwise it sits behind a divider. The frame
 * holds dividers and whitespace, never a bordered box.
 *
 * A page has one `Brief`, and its title is the one `h1` of the page.
 */
export type BriefTone = 'threat' | 'waits' | 'neutral';

const RAIL: Record<BriefTone, string> = {
  threat: 'border-l-danger',
  waits: 'border-l-warn',
  neutral: 'border-l-border-strong',
};

/** A title longer than this steps down to the lead role, so that a
 *  paragraph-length title reads as text and not as a wall of headline type. */
export const LONG_TITLE_CHARS = 140;

export interface BriefProps {
  tone: BriefTone;
  /** The one heading of the page. */
  title: ReactNode;
  /** The hover text of the title, such as the whole objective of a hunt. */
  titleHint?: string;
  /** The element of the title. A skeleton (components/States.tsx) draws
   *  the title as a `div` with the geometry of the h1, so the page has no
   *  heading until it has its title. */
  titleTag?: 'h1' | 'div';
  titleTestId?: string;
  /** The meta line under the title: the type, the start, the actor. */
  meta?: ReactNode;
  metaTestId?: string;
  /** The state chips at the right of the head. */
  chips?: ReactNode;
  /** The actions at the right of the head. At most one primary. */
  toolbar?: ReactNode;
  /** The sections of the main column, as `BriefSection` elements. */
  children: ReactNode;
  /** The block of what waits on the analyst. */
  aside?: ReactNode;
  /** The caps label of the aside: "What waits on you". */
  asideLabel?: ReactNode;
  asideTestId?: string;
  /** The aside waits on the analyst: it wears the one amber wash of the page. */
  asideWaits?: boolean;
  /** A block at the full width of the frame, under the columns and over the
   *  footer, behind a divider. The investigation page puts what waits on the
   *  analyst here, because its action cards need the width. */
  below?: ReactNode;
  belowTestId?: string;
  /** One column at every width: the aside goes under the main column. A
   *  drawer is narrow at any width of the window. */
  stack?: boolean;
  /** The trail at the foot of the frame. */
  footer?: ReactNode;
  /** A job runs: a thin bar sweeps the top edge of the frame. */
  busy?: boolean;
  testId?: string;
  tour?: string;
  ariaLabel?: string;
  className?: string;
}

const SWEEP: CSSProperties = {
  background: 'linear-gradient(90deg, transparent, rgb(var(--accent)), transparent)',
};

export function Brief({
  tone,
  title,
  titleHint,
  titleTag: TitleTag = 'h1',
  titleTestId,
  meta,
  metaTestId,
  chips,
  toolbar,
  children,
  aside,
  asideLabel,
  asideTestId,
  asideWaits = false,
  below,
  belowTestId,
  stack = false,
  footer,
  busy = false,
  testId,
  tour,
  ariaLabel,
  className,
}: BriefProps) {
  const long = typeof title === 'string' && title.length > LONG_TITLE_CHARS;
  // An aside that does not wait, such as the confidence and the evidence of
  // an investigation, gives way to the block below when the columns stack.
  // At 1100 px the stacked aside stood between the verdict and the decision,
  // and the decision needed a scroll (review 2026-12-05, shell-f12). The block
  // below then joins the grid at the full width: second when the columns
  // stack, and under both columns at xl, as before.
  const belowFirst = below != null && aside != null && !asideWaits;
  return (
    <section
      data-testid={testId}
      data-tour={tour}
      data-tone={tone}
      aria-label={ariaLabel}
      className={cn(
        'relative rounded-panel border border-l-2 border-border bg-surface-1 px-6 pb-4 pt-5',
        RAIL[tone] ?? RAIL.neutral,
        className,
      )}
    >
      {busy && (
        <div className="pointer-events-none absolute inset-x-0 top-0 h-0.5 overflow-hidden rounded-t-panel">
          <div className="h-full w-[35%] animate-scanline-slow" style={SWEEP} />
        </div>
      )}
      {/* The head: the one heading of the page and its meta line, then the
          chips and the toolbar. */}
      <div className="flex flex-wrap items-start gap-x-6 gap-y-3">
        <div className="min-w-0 flex-1 basis-[420px]">
          <TitleTag
            data-testid={titleTestId}
            className={cn('break-words font-semibold text-text', long ? 'text-lead' : 'text-title')}
            style={{ textWrap: 'pretty' } as CSSProperties}
            title={titleHint}
          >
            {title}
          </TitleTag>
          {meta != null && (
            <p data-testid={metaTestId} className="mt-1 text-meta text-dim">
              {meta}
            </p>
          )}
        </div>
        {(chips != null || toolbar != null) && (
          // The group keeps its width on a wide head, and at most the width
          // of the head on a narrow window, where its buttons wrap. At 390 px
          // "Re-run investigation" ran past the window (recheck of round 2,
          // RC-CON-11).
          <div className="flex max-w-full flex-none flex-wrap items-center justify-end gap-2">
            {chips}
            {toolbar}
          </div>
        )}
      </div>

      <div
        className={cn(
          'mt-5 grid grid-cols-1 items-start gap-x-8 gap-y-5',
          aside != null && !stack && 'xl:grid-cols-[minmax(0,1fr)_36%]',
        )}
      >
        <div className="order-1 flex min-w-0 flex-col gap-5">{children}</div>
        {belowFirst && (
          <div
            data-testid={belowTestId}
            className={cn('order-2 col-span-full min-w-0 border-t border-border-2 pt-4', !stack && 'xl:order-3')}
          >
            {below}
          </div>
        )}
        {aside != null && (
          <aside
            data-testid={asideTestId}
            data-waits={asideWaits}
            className={cn(
              'min-w-0',
              // The main column holds order-1, so the aside needs an order of
              // its own: with none it took order 0 and stood at the left, in
              // the wide column, on every brief with no block below.
              belowFirst ? (stack ? 'order-3' : 'order-3 xl:order-2') : 'order-2',
              asideWaits
                ? 'rounded-control bg-warn/[0.06] px-4 py-3'
                : stack
                  ? 'border-t border-border-2 pt-4'
                  : 'border-t border-border-2 pt-4 xl:border-l xl:border-t-0 xl:pl-6 xl:pt-0',
            )}
          >
            {asideLabel != null && <h2 className="label-caps mb-1.5">{asideLabel}</h2>}
            {aside}
          </aside>
        )}
      </div>

      {below != null && !belowFirst && (
        <div data-testid={belowTestId} className="mt-5 border-t border-border-2 pt-4">
          {below}
        </div>
      )}

      {footer != null && <div className="mt-5 border-t border-border-2 pt-3">{footer}</div>}
    </section>
  );
}

export interface BriefSectionProps {
  /** The caps label of the section: "Why soc-ai hunted". */
  label: ReactNode;
  /** The label is a heading under the h1 of the page. A skeleton draws a bar
   *  in its place and passes `div`. */
  labelTag?: 'h2' | 'div';
  children: ReactNode;
  testId?: string;
  className?: string;
}

/** A labeled section of a brief or of its aside. The label is the one caps
 *  label recipe, `.label-caps`. Prose in it holds to 80 characters. */
export function BriefSection({ label, labelTag: LabelTag = 'h2', children, testId, className }: BriefSectionProps) {
  return (
    <div data-testid={testId} className={cn('min-w-0 [&_p]:max-w-[80ch]', className)}>
      <LabelTag className="label-caps mb-1.5">{label}</LabelTag>
      {children}
    </div>
  );
}
