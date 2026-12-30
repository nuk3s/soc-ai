import { useId, type ReactNode, type Ref } from 'react';
import { AlertTriangle } from 'lucide-react';
import { SectionHead } from '../ui/SectionHead';
import { TimeText } from '../TimeText';

/** One table of the campaign page under the graphics, as one section of the
 *  panel of the folds (review 2026-12-05, objects-8): the folds read as one
 *  panel with dividers, not as seven panels of equal weight. The parent
 *  draws the panel and the dividers (`FoldPanel`).
 *
 *  The head is the framed SectionHead: the chevron and the title are the
 *  button, then the count, the counts in words, and the words of what waits
 *  on the analyst in the fold, in amber. The content
 *  renders only when the fold is open. The page decides when a fold has
 *  nothing to show and does not render it. */
export function Fold({
  title,
  count,
  detail,
  waits,
  open,
  onToggle,
  testId,
  foldRef,
  tone,
  tour,
  children,
}: {
  title: string;
  /** The count after the title. Null shows no count. */
  count: number | null;
  /** The counts in words after the title, for a fold of two lists: "2 leads, 3 hunts". */
  detail?: string;
  /** What in the fold waits on the analyst, in words: "2 open leads wait". */
  waits?: string | null;
  open: boolean;
  onToggle: () => void;
  testId: string;
  foldRef?: Ref<HTMLDivElement>;
  /** `danger`: the fold is an alarm. Its title wears the danger tone. */
  tone?: 'danger';
  /** The `data-tour` anchor of the fold, for the page tour. */
  tour?: string;
  children: ReactNode;
}) {
  const bodyId = useId();
  const danger = tone === 'danger';
  return (
    <div
      ref={foldRef}
      data-testid={testId}
      data-open={open}
      data-tone={tone}
      data-waits={waits ? true : undefined}
      data-tour={tour}
      // A write on a row can move the row to another fold. The fold stays, so it
      // takes the focus of the form.
      tabIndex={-1}
      className="border-t border-border-2 outline-none first:border-t-0"
    >
      {/* The head is the framed SectionHead with a fold: one section recipe
          on every object page (review 2026-12-06, round 4, fC). The name of
          the button is the title, and aria-expanded gives the state. The name
          "Expand Members" said the state a second time (panel of 1.6.2,
          A.L13). The shared tooltip says a fold stays closed on this browser,
          and these folds do not, so the button has no tooltip. */}
      <SectionHead
        framed
        title={
          danger ? (
            <span className="inline-flex items-center gap-1.5 text-danger">
              <AlertTriangle size={14} aria-hidden className="flex-none" />
              {title}
            </span>
          ) : (
            title
          )
        }
        open={open}
        onToggle={onToggle}
        controls={open ? bodyId : undefined}
        count={count === null ? undefined : count}
        countTestId={`${testId}-count`}
        note={detail ? <TimeText text={detail} /> : undefined}
        noteTestId={`${testId}-detail`}
        actions={
          waits ? (
            <span data-testid={`${testId}-waits`} className="text-meta font-medium text-warn">
              {waits}
            </span>
          ) : undefined
        }
      />
      {open && <div id={bodyId}>{children}</div>}
    </div>
  );
}

/** The one panel that holds the folds of the campaign page. */
export function FoldPanel({ children, testId }: { children: ReactNode; testId?: string }) {
  return (
    <section
      data-testid={testId}
      className="overflow-hidden rounded-panel border border-border bg-surface-1 empty:hidden"
    >
      {children}
    </section>
  );
}
