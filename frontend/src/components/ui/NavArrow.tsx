import { ArrowRight } from 'lucide-react';
import { forwardRef } from 'react';
import { Link, type LinkProps } from 'react-router-dom';
import { cn } from '../../lib/cn';

/**
 * A text link to another place in the console: the label and a right arrow.
 * It opens in the same tab.
 *
 * Use it for "Open the investigation", "Open the lead" and every other
 * navigation inside the console that a row, a brief or a sentence offers. It
 * replaces the outline button that looked like a write. The external-link
 * icon is only for a link that opens a new tab or another host.
 *
 * `size="meta"` (12 px) is for a row and a meta line, `size="body"` (13 px)
 * for a brief and a panel.
 */
/** The one look of a link inside a sentence: accent text, weight 500, and an
 *  underline on hover. No arrow, because the link is part of the sentence.
 *  The investigation page set it in review round 3 (T6), and the hunt page
 *  reads the same class (seam X3). */
export const INLINE_LINK = 'font-medium text-accent hover:underline';

export interface NavArrowProps extends LinkProps {
  size?: 'meta' | 'body';
  /** `quiet`: dim text that turns to the text color with an underline on
   *  hover. For a rare navigation beside the main action of a row, such as
   *  Tune rule: the accent made the least used action the strongest line
   *  of the Alerts list (review 2026-12-06, triage-x9). */
  tone?: 'accent' | 'quiet';
}

export const NavArrow = forwardRef<HTMLAnchorElement, NavArrowProps>(function NavArrow(
  { size = 'meta', tone = 'accent', className, children, ...rest },
  ref,
) {
  return (
    <Link
      ref={ref}
      data-tone={tone}
      className={cn(
        'inline-flex items-center gap-1 font-medium transition-colors duration-120 ease-out hover:underline',
        tone === 'quiet' ? 'text-dim hover:text-text' : 'text-accent',
        size === 'meta' ? 'text-meta' : 'text-body',
        className,
      )}
      {...rest}
    >
      <span className="break-words">{children}</span>
      <ArrowRight size={size === 'meta' ? 12 : 13} aria-hidden className="flex-none" />
    </Link>
  );
});
