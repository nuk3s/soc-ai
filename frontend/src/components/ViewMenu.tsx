import { ChevronDown } from 'lucide-react';
import { useId, useRef, useState, type ReactNode } from 'react';
import { cn } from '../lib/cn';
import { hasFocus } from '../lib/useInlineConfirmFocus';
import { Button } from './ui/Button';

/** The width of the panel. A trigger with less room at its left opens the
 *  panel to the right. */
const PANEL_WIDTH = 280;
const EDGE = 8;

/**
 * The "View" menu of a list toolbar (P-14): the choices of how the list looks,
 * and Save view. The density, the sort and Save view stood in the row of the
 * views on every visit, and few people change them.
 *
 * A disclosure, so each control in it keeps its own keys. Tab goes from the
 * trigger into the panel. Escape closes the panel and gives the focus back to
 * the trigger. The panel also closes when the focus leaves it.
 */
export function ViewMenu({ children }: { children: (close: () => void) => ReactNode }) {
  const [open, setOpen] = useState(false);
  const [toRight, setToRight] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const root = useRef<HTMLDivElement>(null);
  const panelId = useId();

  const close = () => {
    // A save can end after the person went to another control.
    if (hasFocus(root.current)) trigger.current?.focus();
    setOpen(false);
  };
  const toggle = () => {
    const right = trigger.current?.getBoundingClientRect().right ?? PANEL_WIDTH + EDGE;
    setToRight(right - PANEL_WIDTH < EDGE);
    setOpen(!open);
  };

  return (
    <div
      ref={root}
      className="relative flex-none"
      onKeyDown={(e) => {
        // A control of the panel can use this Escape itself.
        if (e.key !== 'Escape' || !open || e.defaultPrevented) return;
        // The bulk bar reads this mark and keeps the selection.
        e.preventDefault();
        close();
      }}
      onBlur={(e) => {
        const to = e.relatedTarget;
        if (to instanceof Node && !root.current?.contains(to)) setOpen(false);
      }}
    >
      <Button
        ref={trigger}
        size="md"
        data-testid="view-menu-trigger"
        aria-expanded={open}
        aria-controls={open ? panelId : undefined}
        title="The density, the sort order and the saved views of this list."
        onClick={toggle}
      >
        View
        <ChevronDown size={12} aria-hidden />
      </Button>
      {open && (
        <>
          <div className="fixed inset-0 z-[39]" onClick={() => setOpen(false)} />
          <div
            id={panelId}
            role="dialog"
            tabIndex={-1}
            aria-label="View"
            data-testid="view-menu"
            style={{ width: PANEL_WIDTH }}
            className={cn(
              'absolute top-[calc(100%+6px)] z-40 flex max-w-[calc(100vw-16px)] animate-fadeUp flex-col gap-3 rounded-panel outline-none border border-border-2 bg-surface-1 p-3 shadow-dropdown',
              toRight ? 'left-0' : 'right-0',
            )}
          >
            {children(close)}
          </div>
        </>
      )}
    </div>
  );
}
