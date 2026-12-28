import { Suspense, useRef, useState, type ReactNode } from 'react';
import { cn } from '../lib/cn';
import { lazyWithReload } from '../lib/lazyWithReload';
import { Button } from './ui/Button';

// ---------------------------------------------------------------------------
// The way from a word of the console to the glossary.
//
// The glossary sat in the Help menu alone, and testers looked up lead, hunt,
// campaign, housekeeping and grid with no way to their meaning (panel of
// 1.6.2, U4). A Term is the word itself, as a button. The header of Needs you,
// Hunts and Campaigns holds one button for the whole glossary, because a chip
// inside a row link cannot hold a button.
// ---------------------------------------------------------------------------

const GlossaryDrawer = lazyWithReload(() =>
  import('../tours/GlossaryDrawer').then((m) => ({ default: m.GlossaryDrawer })),
);

/** The words on the button of a page header. */
export const GLOSSARY_BUTTON_LABEL = 'What the words mean';

function GlossaryOpener({
  term,
  title,
  className,
  children,
}: {
  term?: string;
  title: string;
  className?: string;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLButtonElement>(null);
  return (
    <>
      {/* `word-button` (index.css) takes the box of the button away, so the
          word keeps the size and the line of the text around it. */}
      <Button
        ref={ref}
        variant="quiet"
        aria-haspopup="dialog"
        title={title}
        onClick={() => setOpen(true)}
        className={cn('word-button', className)}
      >
        {children}
      </Button>
      {open && (
        <Suspense fallback={null}>
          <GlossaryDrawer open initialTerm={term} onClose={() => setOpen(false)} returnFocusRef={ref} />
        </Suspense>
      )}
    </>
  );
}

/** A word that opens the glossary at its own entry. `term` is the term of
 *  lib/glossary.ts. Not for a word inside a link or in a drawer. */
export function Term({ term, children }: { term: string; children: ReactNode }) {
  return (
    <GlossaryOpener term={term} title="Open the glossary at this term.">
      {children}
    </GlossaryOpener>
  );
}

/** The button of a page header that opens the whole glossary. `word-button`
 *  inherits its font and wins over a text class, so `className` stands on a
 *  wrapper: the button then has the size and the weight of the link beside it. */
export function GlossaryButton({ className }: { className?: string }) {
  return (
    <span className={className}>
      <GlossaryOpener title="Open the glossary." className="word-button-link">
        {GLOSSARY_BUTTON_LABEL}
      </GlossaryOpener>
    </span>
  );
}
