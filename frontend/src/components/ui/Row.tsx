import type { HTMLAttributes, ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { cn } from '../../lib/cn';

/**
 * The one row of a list: Needs you, the leads of Hunts, Alerts,
 * Investigations, Campaigns and Hosts. One object type has one row on every
 * page, so the eye goes down one column to compare state and age.
 *
 * The grid: a state column of 96 px, the body, and a right column of 140 px.
 *
 * - The state column holds the state chip (`StateChip`).
 * - Line 1 is the headline. It is the link to the object (`to`): the row has
 *   no separate open button.
 * - Line 2 holds the data tokens (`DataToken`) and one dim sentence.
 * - Line 3 shows only when a decision is possible: one primary `Button`, the
 *   secondary actions and one consequence sentence. No box frames it.
 * - The right column holds the wait age and the event time in mono. The wait
 *   age is amber only when the item is old (`waitOld`).
 *
 * `active` is the keyboard position: a 2 px accent rail at the left and a
 * frame of 1 px, as on Alerts.
 *
 * `select` is the checkbox of a list with bulk actions: the leads of Hunts
 * and the Investigations list. It takes a column of 24 px before the state
 * column. `selected` gives the row a light accent wash.
 *
 * `onOpen` is for a row whose object opens in a drawer on this page, such as
 * an alert group: the headline is then a button with the look of the link.
 * `to` wins when both are set.
 *
 * `stateWidth="wide"` makes the state column 128 px: for a list whose state
 * column holds the widest chips, such as "Needs more info" or "Attack
 * attempted" on Needs you, or "Earlier threat" on the lead list. Each chip
 * there is 95 to 121 px wide, and a 96 px column let it run under the
 * headline or wrap to two lines.
 *
 * `lines="two"` is the row of Needs you (plan 1.7.0-rc2, P-07): line 1 holds
 * the headline, the data tokens, the wait age and the event time, and line 2
 * holds the reason with the decision at its right. It has no right column.
 * `notes` are whole lines under them, and `toggle` ends line 2.
 *
 * `decided` is the state after a decision of the analyst on this page. The
 * row stays in place, dims, and shows the `receipt` in place of line 3. A
 * decided row shows no `state`, no wait age and no decision. The caller
 * gives a `sentence` that states no wait. `decidedState` is a fact that the
 * decision does not change, such as the verdict of an investigation (D-26).
 */
export interface RowProps extends Omit<HTMLAttributes<HTMLElement>, 'title'> {
  /** The element of the row: `li` in a list, `div` elsewhere. */
  as?: 'li' | 'div';
  /** The state chip of the state column. */
  state?: ReactNode;
  /** Line 1: the headline, in sentence case. */
  headline: ReactNode;
  /** The route of the object. The headline is the link. */
  to?: string;
  /** The router state of the link, such as `{ from: '/needs-you' }`. */
  linkState?: unknown;
  /** Open the object in place, such as a drawer. The headline is a button. */
  onOpen?: () => void;
  /** The hover text of the headline link or button. */
  headlineTitle?: string;
  /** The checkbox of a bulk selection. It takes a column before the state. */
  select?: ReactNode;
  /** The row is in the bulk selection. */
  selected?: boolean;
  headlineTestId?: string;
  /** Extra classes of the headline link or button, for a headline whose
   *  plain text is a dim label beside a styled datum. Optional. */
  headlineClassName?: string;
  /** Line 2: the data tokens. */
  data?: ReactNode;
  /** Line 2: one dim sentence. */
  sentence?: ReactNode;
  /** Line 3: the primary and the secondary actions. */
  decision?: ReactNode;
  /** The accessible name of the group of line 3: "Actions for <title>". */
  decisionLabel?: string;
  /** Line 3: one sentence that states what the primary writes. */
  consequence?: ReactNode;
  /** The wait age, such as "Waits for 3 days". */
  waitAge?: ReactNode;
  /** The wait is old: the age shows in amber. */
  waitOld?: boolean;
  /** The hover text of the wait age. */
  waitTitle?: string;
  /** The event time, in mono. */
  eventTime?: ReactNode;
  /** More content of the right column, under the time. */
  right?: ReactNode;
  /** The keyboard position. */
  active?: boolean;
  /** The analyst decided on this row on this page. */
  decided?: boolean;
  /** The state column of a decided row, in a calm tone. None by default. */
  decidedState?: ReactNode;
  /** The `Receipt` of the decision. It shows in place of line 3. */
  receipt?: ReactNode;
  /** The width of the state column: 96 px by default. `wide` is 128 px, and
   *  192 px in the layout of two lines, where two marks share a line. */
  stateWidth?: 'default' | 'wide';
  /** `two` puts the wait on line 1 and the decision on line 2. */
  lines?: 'three' | 'two';
  /** Whole lines under line 2, in the layout of two lines. */
  notes?: ReactNode;
  /** The control that opens the detail, in the layout of two lines. */
  toggle?: ReactNode;
  /** Content under the grid, such as an expanded detail. */
  children?: ReactNode;
}

// Whole literal strings: Tailwind reads this file to build its CSS.
const GRID: Record<string, string> = {
  'three-default-plain': 'grid-cols-1 md:grid-cols-[96px_minmax(0,1fr)_140px]',
  'three-wide-plain': 'grid-cols-1 md:grid-cols-[128px_minmax(0,1fr)_140px]',
  'three-default-select': 'grid-cols-[24px_minmax(0,1fr)] md:grid-cols-[24px_96px_minmax(0,1fr)_140px]',
  'three-wide-select': 'grid-cols-[24px_minmax(0,1fr)] md:grid-cols-[24px_128px_minmax(0,1fr)_140px]',
  'two-default-plain': 'grid-cols-1 md:grid-cols-[96px_minmax(0,1fr)]',
  'two-wide-plain': 'grid-cols-1 md:grid-cols-[192px_minmax(0,1fr)]',
  'two-default-select': 'grid-cols-[24px_minmax(0,1fr)] md:grid-cols-[24px_96px_minmax(0,1fr)]',
  'two-wide-select': 'grid-cols-[24px_minmax(0,1fr)] md:grid-cols-[24px_192px_minmax(0,1fr)]',
};
/** Each confirm and each form of a row has a button "Cancel: <row>". The parts
 *  around it take the whole line while it is open. */
export const FORM_WIDE = "has-[button[aria-label^='Cancel:']]:basis-full";

export function Row({
  as: Tag = 'li',
  state,
  headline,
  to,
  linkState,
  onOpen,
  headlineTitle,
  select,
  selected = false,
  headlineTestId,
  headlineClassName,
  data,
  sentence,
  decision,
  decisionLabel,
  consequence,
  waitAge,
  waitTitle,
  waitOld = false,
  eventTime,
  right,
  active = false,
  decided = false,
  decidedState,
  receipt,
  stateWidth = 'default',
  lines = 'three',
  notes,
  toggle,
  children,
  className,
  ...rest
}: RowProps) {
  const headCls = cn('rounded-chip transition-colors duration-120 ease-out hover:text-accent hover:underline', headlineClassName);
  const head = to ? (
    <Link to={to} state={linkState} title={headlineTitle} className={headCls}>
      {headline}
    </Link>
  ) : onOpen ? (
    <button type="button" onClick={onOpen} title={headlineTitle} className={cn(headCls, 'text-left')}>
      {headline}
    </button>
  ) : (
    headline
  );
  const showDecision = !decided && (decision != null || consequence != null);
  // Under the md width the row is one column. With a checkbox, the checkbox
  // keeps its column and the three columns stack in the second.
  const col = select != null ? 'col-start-2 md:col-start-auto' : '';
  const two = lines === 'two';
  // The wait age wraps inside the column of 140 px: "Waits for less than a
  // minute" is wider (review 2026-12-06, decide-f15).
  const wait = !decided && waitAge != null && (
    <span title={waitTitle} className={cn('text-meta font-medium', waitOld ? 'text-warn' : 'text-text-2')}>
      {waitAge}
    </span>
  );
  const headBox = (
    <div
      data-testid={headlineTestId}
      className={cn('max-w-[80ch] break-words text-body font-medium', decided ? 'text-dim' : 'text-text')}
    >
      {head}
    </div>
  );
  return (
    <Tag
      data-active={active || undefined}
      data-decided={decided || undefined}
      data-selected={selected || undefined}
      className={cn(
        'relative border-t border-border-2 first:border-t-0 transition-colors duration-120 ease-out',
        selected ? 'bg-accent/[0.06]' : 'hover:bg-surface-3/40',
        // The frame and the rail of the highlighted row, as on Alerts (WK-15).
        active && 'ring-1 ring-inset ring-accent',
        className,
      )}
      {...rest}
    >
      {active && <span aria-hidden data-testid="row-rail" className="absolute inset-y-0 left-0 w-0.5 bg-accent" />}
      <div
        className={cn(
          'grid gap-y-2 px-4 py-3',
          two ? 'gap-x-3' : 'gap-x-4',
          GRID[`${lines}-${stateWidth}-${select != null ? 'select' : 'plain'}`],
        )}
      >
        {select != null && <div className="row-span-3 flex items-start pt-0.5 md:row-span-1">{select}</div>}
        <div className={cn('flex min-w-0 flex-col items-start gap-1.5', col)}>{decided ? decidedState : state}</div>

        {two ? (
          <div className={cn('flex min-w-0 flex-col gap-1.5', col)}>
            <div data-testid="row-line-1" className="flex min-w-0 flex-wrap items-start gap-x-3 gap-y-1">
              <div className="flex min-w-0 flex-[1_1_24rem] flex-wrap items-center gap-x-2 gap-y-1">
                {headBox}
                {data}
              </div>
              <div className="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5 md:ml-auto">
                {wait}
                {eventTime != null && <span className="whitespace-nowrap font-mono text-meta text-faint">{eventTime}</span>}
                {right}
              </div>
            </div>
            {(sentence != null || showDecision || toggle != null || (decided && receipt != null)) && (
              <div data-testid="row-line-2" className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-1.5">
                {sentence != null && !decided && (
                  <div className="min-w-0 max-w-[80ch] flex-[1_1_20rem] break-words text-body text-text-2">{sentence}</div>
                )}
                {decided && receipt != null && <div className="min-w-0 flex-[1_1_20rem]">{receipt}</div>}
                {/* An open confirm or form takes the whole line. */}
                <div className={cn('flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1.5 md:ml-auto', FORM_WIDE)}>
                  {showDecision && (
                    <div
                      role="group"
                      aria-label={decisionLabel}
                      className={cn('flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1.5', FORM_WIDE)}
                    >
                      {decision}
                      {consequence}
                    </div>
                  )}
                  {toggle}
                </div>
              </div>
            )}
            {notes}
          </div>
        ) : (
        <div className={cn('flex min-w-0 flex-col gap-1', col)}>
          {headBox}
          {(data != null || sentence != null) && (
            // No fade on a decided row: dim text at 70 percent fell to 3.6
            // to 1 on the page. The dim headline marks the row as decided
            // (review 2026-12-06, shell-r4).
            <div data-testid="row-line-2" className="flex flex-wrap items-center gap-x-2 gap-y-1">
              {data}
              {sentence != null && <span className="min-w-0 max-w-[80ch] break-words text-meta text-dim">{sentence}</span>}
            </div>
          )}
          {showDecision && (
            <div
              role="group"
              aria-label={decisionLabel}
              className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1.5"
            >
              {decision}
              {consequence != null && (
                <span className="min-w-0 max-w-[80ch] flex-[1_1_16rem] break-words text-meta text-dim">{consequence}</span>
              )}
            </div>
          )}
          {decided && receipt}
        </div>
        )}

        {/* One layout at each width: one digit of the wait put the time
            beside it or under it (dogfood 2026-12-25, NY-26). */}
        {!two && (
          <div className={cn('flex min-w-0 flex-col items-start gap-1 md:items-end md:text-right', col)}>
            {wait}
            {eventTime != null && <span className="whitespace-nowrap font-mono text-meta text-faint">{eventTime}</span>}
            {right}
          </div>
        )}
      </div>
      {children}
    </Tag>
  );
}
