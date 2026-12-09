import type { ReactNode } from 'react';
import { cn } from '../../lib/cn';

/**
 * The header of a list page: Needs you, Alerts, Investigations, Hosts,
 * Campaigns, Hunts, Notifications and Status.
 *
 * Line 1 holds the title, the one `h1` of the page, and the actions at the
 * right: at most one primary `Button` and the other actions as secondary or
 * quiet buttons or an overflow menu.
 *
 * Line 2 holds one sentence that states the count and its window, such as
 * "37 machines in the last 7 days.", and the freshness note at the right in
 * dim sans text.
 *
 * An object page (a hunt, a lead, an investigation, a campaign, a host)
 * uses `Brief` and not this header.
 */
export interface PageHeaderProps {
  title: ReactNode;
  /** One sentence: the count and its window. */
  sentence?: ReactNode;
  /** The actions at the right of line 1. At most one primary. */
  actions?: ReactNode;
  /** The freshness note at the right of line 2, such as "Updated 28 s ago". */
  note?: ReactNode;
  /** A row under the two lines, such as the filter chips of the page. */
  children?: ReactNode;
  testId?: string;
  /** The `data-tour` anchor of the page tour. */
  tour?: string;
  className?: string;
}

export function PageHeader({ title, sentence, actions, note, children, testId, tour, className }: PageHeaderProps) {
  return (
    <header data-testid={testId} data-tour={tour} className={cn('mb-6 flex flex-col gap-1', className)}>
      {/* Line 1 is as tall as a button with or without actions, so the h1
          stands at one y on every list page: Alerts, with actions, set its
          h1 2 px lower than Hosts. The skeleton of a page (ListSkeleton)
          draws no actions and keeps the y of the loaded page (review
          2026-12-06, shell-w2). */}
      <div className="flex min-h-8 flex-wrap items-center gap-x-4 gap-y-2">
        <h1 className="min-w-0 flex-1 break-words text-title font-semibold text-text">{title}</h1>
        {actions != null && <div className="flex flex-none flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {(sentence != null || note != null) && (
        <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
          {sentence != null && (
            <p data-testid={testId ? `${testId}-sentence` : undefined} className="min-w-0 max-w-[80ch] flex-1 break-words text-body text-dim">
              {sentence}
            </p>
          )}
          {note != null && <span className="ml-auto flex-none text-meta text-faint">{note}</span>}
        </div>
      )}
      {children != null && <div className="mt-3">{children}</div>}
    </header>
  );
}
