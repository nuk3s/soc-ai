import { Loader2 } from 'lucide-react';
import { forwardRef, type ButtonHTMLAttributes, type ReactNode } from 'react';
import { Link, type LinkProps } from 'react-router-dom';
import { cn } from '../../lib/cn';

/**
 * The one button of the console (design system "calm instrument", 2026-12-05).
 *
 * Use it for every control that writes, opens a form or toggles a view. Use
 * `ButtonLink` for the rare navigation that must look like a button, and
 * `NavArrow` for a plain link to another page of the console.
 *
 * Variants:
 * - `primary`: the one main action of a row or a header. Solid `accent-deep`
 *   fill with white text: 5.7 to 1. White on `accent` is 3.3 to 1 and fails.
 *   Hover mixes in 20 percent of `accent` (5.1 to 1). A press mixes in 20
 *   percent of the page fill.
 *   ONE primary for each row and each header.
 * - `secondary`: the other actions. Raised surface with the control border.
 * - `quiet`: a minor action, an undo, a toggle of a fold. No border.
 * - `danger`: a write with no undo, such as Delete. Never a write that has an
 *   undo, and never a dismissal.
 *   One exception: an escalate, although it has no undo. "Escalate to cases"
 *   in the bulk bar of Alerts is `secondary` (visual dogfood, decision D-01),
 *   and the last button of each escalate question is `primary`. The question
 *   of an acknowledge keeps the red button.
 * - `quiet-danger`: the same write as a minor action of a form, with no
 *   border: Delete beside Save in an editor. The confirm step that follows
 *   uses `danger`.
 *
 * Sizes: `sm` is 28 px with `text-meta`, for a row and a toolbar. `md` is
 * 32 px with `text-body`, for a page header and a dialog.
 *
 * `loading` shows the spinner over the label, keeps the width and disables
 * the press. The label stays in the accessible name.
 */
export type ButtonVariant = 'primary' | 'secondary' | 'quiet' | 'danger' | 'quiet-danger';
export type ButtonSize = 'sm' | 'md';

const BASE =
  'relative inline-flex flex-none items-center justify-center gap-1.5 whitespace-nowrap rounded-control font-medium ' +
  'transition-colors duration-120 ease-out disabled:cursor-not-allowed disabled:opacity-50';

const SIZE: Record<ButtonSize, string> = {
  sm: 'h-7 px-2.5 text-meta',
  md: 'h-8 px-3 text-body',
};

// Whole literal strings: Tailwind reads this file to build its CSS.
//
// Each variant changes its fill under the pointer and on a press, so the
// eye sees both states. The primary had a brightness filter on hover only,
// and the walk measured the same fill under the pointer (review 2026-12-06,
// round 4, decide-w14). Hover lifts the fill and a press sinks it. A
// disabled button keeps its resting look: each `disabled:` state below
// outranks the hover and the press. A link has no disabled state, so the
// same classes serve `ButtonLink` and a plain `<a>`.
const VARIANT: Record<ButtonVariant, string> = {
  primary:
    'border border-accent-deep bg-accent-deep text-white ' +
    'hover:border-accent-hover hover:bg-accent-hover active:border-accent-press active:bg-accent-press ' +
    'disabled:hover:border-accent-deep disabled:hover:bg-accent-deep disabled:active:border-accent-deep disabled:active:bg-accent-deep',
  // A toggle (aria-pressed) that is on wears the accent border and text: the
  // one on state of a toggle in a filter row (review 2026-12-06, shell-x3).
  secondary:
    'border border-border-strong bg-surface-3 text-text-2 ' +
    'aria-pressed:border-accent aria-pressed:text-accent ' +
    'hover:border-faint hover:bg-control-hover hover:text-text active:bg-surface-1 ' +
    'disabled:hover:border-border-strong disabled:hover:bg-surface-3 disabled:hover:text-text-2 disabled:active:bg-surface-3',
  quiet:
    'border border-transparent text-text-2 ' +
    'hover:bg-surface-3 hover:text-text active:bg-control-hover ' +
    'disabled:hover:bg-transparent disabled:hover:text-text-2 disabled:active:bg-transparent',
  // Red text on a red wash: the wash stays under the 8 percent that holds
  // 4.5 to 1 (Chip.test.tsx). The press sinks to the page fill.
  danger:
    'border border-border-strong bg-surface-3 text-danger ' +
    'hover:border-danger hover:bg-danger/[0.06] active:bg-bg ' +
    'disabled:hover:border-border-strong disabled:hover:bg-surface-3 disabled:active:bg-surface-3',
  'quiet-danger':
    'border border-transparent text-danger ' +
    'hover:bg-danger/[0.06] active:bg-bg ' +
    'disabled:hover:bg-transparent disabled:active:bg-transparent',
};

/** The classes of a button of `variant` and `size`. For a control that cannot
 *  be a `Button` or a `ButtonLink`, such as an `<a>` to another host. */
export function buttonClasses({
  variant = 'secondary',
  size = 'sm',
  className,
}: {
  variant?: ButtonVariant;
  size?: ButtonSize;
  className?: string;
} = {}): string {
  // The base is `relative`, so the spinner can cover the label. A caller that
  // places the button itself, such as the close X at the top right of a
  // dialog, passes `absolute`. Both classes on one element let `relative`
  // win by the order of the CSS, and the X of the campaign dialogs sat at
  // the top left over the title (review 2026-12-06, round 3, O6). A placed
  // button is a containing block too, so the spinner still fits.
  const base = className && POSITION.test(className) ? BASE.replace(/^relative /, '') : BASE;
  return cn(base, SIZE[size], VARIANT[variant], className);
}

/** A position class of the caller that replaces the `relative` of the base. */
const POSITION = /(^|\s)(absolute|fixed|sticky)(\s|$)/;

const ICON_SIZE: Record<ButtonSize, number> = { sm: 13, md: 14 };

function Inner({
  icon,
  loading,
  size,
  children,
}: {
  icon?: ReactNode;
  loading?: boolean;
  size: ButtonSize;
  children?: ReactNode;
}) {
  return (
    <>
      {/* Opacity, not visibility: the label keeps the width and stays in the
          accessible name while the spinner shows. */}
      <span className={cn('inline-flex items-center gap-1.5', loading && 'opacity-0')}>
        {icon && (
          <span aria-hidden className="flex flex-none">
            {icon}
          </span>
        )}
        {children}
      </span>
      {loading && (
        <span aria-hidden data-testid="button-spinner" className="absolute inset-0 flex items-center justify-center">
          <Loader2 size={ICON_SIZE[size]} className="animate-spin" />
        </span>
      )}
    </>
  );
}

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  /** An icon before the label, such as `<Check size={13} />`. */
  icon?: ReactNode;
  /** The write is in work: the spinner shows and the press is off. */
  loading?: boolean;
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = 'secondary', size = 'sm', icon, loading = false, className, type = 'button', disabled, children, ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      data-variant={variant}
      data-size={size}
      className={buttonClasses({ variant, size, className })}
      {...rest}
    >
      <Inner icon={icon} loading={loading} size={size}>
        {children}
      </Inner>
    </button>
  );
});

export interface ButtonLinkProps extends LinkProps {
  variant?: ButtonVariant;
  size?: ButtonSize;
  icon?: ReactNode;
}

/** A router link with the look of a button. Use it only for a navigation that
 *  is the main step of a block, such as "Open the case" in an empty state.
 *  A link in a row or a sentence is a `NavArrow`. */
export const ButtonLink = forwardRef<HTMLAnchorElement, ButtonLinkProps>(function ButtonLink(
  { variant = 'secondary', size = 'sm', icon, className, children, ...rest },
  ref,
) {
  return (
    <Link ref={ref} data-variant={variant} data-size={size} className={buttonClasses({ variant, size, className })} {...rest}>
      <Inner icon={icon} size={size}>
        {children}
      </Inner>
    </Link>
  );
});
