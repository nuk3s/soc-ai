import { X } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { RefObject } from 'react';
import { createPortal } from 'react-dom';
import { Drawer } from '../components/Drawer';
import { Button } from '../components/ui/Button';
import { GLOSSARY } from '../lib/glossary';

/** The words of the glossary that a filter keeps: a match in the term or in
 *  its sentence, with no regard to case. The exact term comes first: "lead"
 *  matches five entries, and the reader asked for one. */
export function filterGlossary(q: string) {
  const query = q.trim().toLowerCase();
  if (!query) return GLOSSARY;
  const found = GLOSSARY.filter(
    (e) => e.term.toLowerCase().includes(query) || e.definition.toLowerCase().includes(query),
  );
  const exact = (e: (typeof GLOSSARY)[number]) => e.term.toLowerCase() === query;
  return [...found.filter(exact), ...found.filter((e) => !exact(e))];
}

/**
 * The glossary of the console, from the Help menu (review 1 F3, review 2 E5
 * and finding 12) and from a word on a page (components/Term). One plain sentence for each product term, from the guide
 * where the guide defines the term.
 *
 * The drawer renders in a portal on the body: the top bar holds the Help
 * menu, and its backdrop filter would hold a fixed child inside the bar.
 */
export function GlossaryDrawer({
  open,
  onClose,
  returnFocusRef,
  initialTerm = '',
}: {
  open: boolean;
  onClose: () => void;
  returnFocusRef?: RefObject<HTMLElement | null>;
  /** The term that the drawer opens at: it fills the filter. */
  initialTerm?: string;
}) {
  const [q, setQ] = useState(initialTerm);
  const shown = useMemo(() => filterGlossary(q), [q]);
  if (!open) return null;
  return createPortal(
    <Drawer
      open={open}
      onClose={onClose}
      ariaLabel="Glossary"
      returnFocusRef={returnFocusRef}
      header={
        <>
          <h2 className="flex-1 text-body font-semibold text-text">Glossary</h2>
          <Button variant="quiet" size="sm" aria-label="Close the glossary" icon={<X size={14} />} onClick={onClose} />
        </>
      }
    >
      <div className="px-4 py-3">
        <p className="text-body text-dim">
          Each term of the console in one plain sentence. The guide has the full rules.
        </p>
        <label className="mt-3 block">
          <span className="sr-only">Filter the terms</span>
          <input
            data-testid="glossary-filter"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Filter the terms"
            className="input-base"
          />
        </label>
        {shown.length === 0 ? (
          <p data-testid="glossary-empty" className="mt-4 text-body text-dim">
            No term matches the filter.
          </p>
        ) : (
          <dl data-testid="glossary-list" className="mt-3 flex flex-col divide-y divide-border-2">
            {shown.map((e) => (
              <div key={e.term} data-testid="glossary-entry" className="py-2.5">
                <dt className="text-body font-semibold text-text">{e.term}</dt>
                <dd className="mt-0.5 text-body leading-[1.6] text-text-2">{e.definition}</dd>
              </div>
            ))}
          </dl>
        )}
      </div>
    </Drawer>,
    document.body,
  );
}
