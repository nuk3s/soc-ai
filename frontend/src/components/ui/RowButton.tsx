import { forwardRef, type ButtonHTMLAttributes } from 'react';
import { cn } from '../../lib/cn';

/**
 * A whole list row that is one control: a press anywhere on the row opens
 * the thing of the row inside the page, such as an earlier backtest run.
 *
 * Use it for a row that shows a record in place, where a router link does
 * not fit. A row that opens another page is a `Row` with a link. The row
 * holds its own content; the caller lays out the columns. A `current` row is
 * the one on screen: it wears the selection tint and takes no press.
 */
export interface RowButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  /** The row is the one on screen. */
  current?: boolean;
}

export const RowButton = forwardRef<HTMLButtonElement, RowButtonProps>(function RowButton(
  { current = false, className, type = 'button', disabled, children, ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      disabled={disabled || current}
      aria-current={current ? 'true' : undefined}
      data-current={current ? 'true' : undefined}
      className={cn(
        'group flex w-full text-left transition-colors duration-120 ease-out',
        current ? 'cursor-default bg-accent/[0.08]' : 'hover:bg-surface-3',
        className,
      )}
      {...rest}
    >
      {children}
    </button>
  );
});
