import type { ReactNode } from 'react';

/** One part of the fact line of a brief, with the separator before it.
 *
 *  The separator stands in a gap of 16 px at the left of the part, so the two
 *  wrap together. A line of parts sits in MetaLine, which clips the gap at the
 *  start of each line. So no line starts or ends with a separator (dogfood
 *  2026-12-25, HHC-52). */
export function MetaPart({ children }: { children: ReactNode }) {
  return (
    <span className="inline-flex min-w-0 max-w-full items-baseline">
      {/* The spaces take no room in a flex item. They keep the words apart in
          a copied line. */}
      <span className="w-4 flex-none text-center text-ghost">{' · '}</span>
      <span className="min-w-0">{children}</span>
    </span>
  );
}

/** The first part of the line. It has the gap of a separator and no separator. */
export function MetaLead({ children, testId }: { children: ReactNode; testId?: string }) {
  return (
    <span data-testid={testId} className="pl-4">
      {children}
    </span>
  );
}

/** The line of the parts. The box clips the gap at the start of each line. */
export function MetaLine({ children, tour }: { children: ReactNode; tour?: string }) {
  return (
    <span className="block overflow-x-clip">
      <span className="-ml-4 flex flex-wrap items-baseline gap-y-0.5" data-tour={tour}>
        {children}
      </span>
    </span>
  );
}
