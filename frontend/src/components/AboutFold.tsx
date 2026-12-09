import type { ReactNode } from 'react';
import { cn } from '../lib/cn';

/**
 * The fixed explainer of a section, closed, at the end of the section.
 *
 * A section of the investigation page opened with a paragraph that was the
 * same on every investigation (triage-8). The analyst read it once. The text
 * stays one press away: a visible "About this list" line, so a keyboard and a
 * touch screen reach it too. A title attribute alone hid it from both.
 */
export function AboutFold({
  label = 'About this list',
  children,
  testId,
  className,
}: {
  label?: string;
  children: ReactNode;
  testId?: string;
  className?: string;
}) {
  return (
    <details data-testid={testId} className={cn('group text-meta text-faint', className)}>
      {/* The fold recipe of index.css draws the one chevron before the
          words. An info mark here was a second fold mark of another form
          (review 2026-12-06, round 5 seam, folds). */}
      <summary className="inline-flex cursor-pointer items-center rounded-control text-faint transition-colors duration-120 ease-out hover:text-text-2">
        {label}
      </summary>
      <div className="mt-1 max-w-[80ch] text-dim">{children}</div>
    </details>
  );
}
