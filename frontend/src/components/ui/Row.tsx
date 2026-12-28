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
 * - The right column holds the wait age in amber and the event time in mono.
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
  /** The wait age, such as "Waits 3 days". It shows in amber. */
  waitAge?: ReactNode;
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
  /** The width of the state column: 96 px by default, 128 px for `wide`. */
  stateWidth?: 'default' | 'wide';
  /** Content under the grid, such as an expanded detail. */
  children?: ReactNode;
}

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
  eventTime,
  right,
  active = false,
  decided = false,
  decidedState,
  receipt,
  stateWidth = 'default',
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
          'grid gap-x-4 gap-y-2 px-4 py-3',
          select != null
            ? stateWidth === 'wide'
              ? 'grid-cols-[24px_minmax(0,1fr)] md:grid-cols-[24px_128px_minmax(0,1fr)_140px]'
              : 'grid-cols-[24px_minmax(0,1fr)] md:grid-cols-[24px_96px_minmax(0,1fr)_140px]'
            : stateWidth === 'wide'
              ? 'grid-cols-1 md:grid-cols-[128px_minmax(0,1fr)_140px]'
              : 'grid-cols-1 md:grid-cols-[96px_minmax(0,1fr)_140px]',
        )}
      >
        {select != null && <div className="row-span-3 flex items-start pt-0.5 md:row-span-1">{select}</div>}
        <div className={cn('flex min-w-0 flex-col items-start gap-1.5', col)}>{decided ? decidedState : state}</div>

        <div className={cn('flex min-w-0 flex-col gap-1', col)}>
          <div
            data-testid={headlineTestId}
            className={cn('max-w-[80ch] break-words text-body font-medium', decided ? 'text-dim' : 'text-text')}
          >
            {head}
          </div>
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

        {/* One layout at each width: one digit of the wait put the time
            beside it or under it (dogfood 2026-12-25, NY-26). */}
        <div className={cn('flex min-w-0 flex-col items-start gap-1 md:items-end md:text-right', col)}>
          {/* The wait age wraps inside the column: "Waits for less than a
              minute" is wider than 140 px (review 2026-12-06, decide-f15). */}
          {!decided && waitAge != null && (
            <span title={waitTitle} className="text-meta font-medium text-warn">
              {waitAge}
            </span>
          )}
          {eventTime != null && <span className="whitespace-nowrap font-mono text-meta text-faint">{eventTime}</span>}
          {right}
        </div>
      </div>
      {children}
    </Tag>
  );
}
