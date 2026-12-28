import { useEffect } from 'react';
import type { RefObject } from 'react';
import { useOptionalShell } from '../shell/ShellContext';

// Focusable descendants for the initial focus + Tab focus-trap. Excludes
// tabindex="-1" (programmatic-only) targets.
const FOCUSABLE =
  'a[href],button:not([disabled]),textarea:not([disabled]),input:not([disabled]),select:not([disabled]),[tabindex]:not([tabindex="-1"])';

interface ModalSurfaceOptions {
  open: boolean;
  onClose: () => void;
  /** The dialog element. Focus is trapped inside it while open. */
  containerRef: RefObject<HTMLElement | null>;
  /** Focus this on open instead of the first focusable descendant. */
  initialFocusRef?: RefObject<HTMLElement | null>;
  /**
   * Restore focus here on close, instead of whatever held focus when the dialog
   * opened. Needed whenever the opener unmounts in the same commit that opens
   * the dialog (a menu item that closes its own menu): by the time the open
   * effect runs, `document.activeElement` is already BODY, so the captured
   * "opener" is nothing. Point this at a surface that outlives the dialog.
   */
  returnFocusRef?: RefObject<HTMLElement | null>;
}

/**
 * The behaviour `aria-modal="true"` promises, in one place.
 *
 * A dialog that declares the rest of the page inert has to make that true:
 * count into the shared modal stack (so keyboard layers disarm), lock body
 * scroll, move focus in, keep Tab inside, close on Escape, and hand focus back
 * on the way out: to the opener, or to the nearest container around it that
 * takes the focus when the opener is gone or disabled. Written three times across this app before it was extracted —
 * and the third copy shipped without the trap or the scroll lock, so four Tabs
 * from inside the change-password dialog landed in the sidebar nav BEHIND the
 * scrim, where a keyboard user could type a password into a field they cannot
 * see.
 *
 * Callers still own the markup (`role`, `aria-modal`, the scrim) and the
 * open/close state; this owns only the focus and keyboard contract.
 */
export function useModalSurface({
  open,
  onClose,
  containerRef,
  initialFocusRef,
  returnFocusRef,
}: ModalSurfaceOptions): void {
  // The optional shell: a test can mount a dialog with no shell, and the
  // dialog still keeps its focus and Escape contract.
  const shell = useOptionalShell();
  const paletteOpen = shell?.paletteOpen ?? false;
  const pushModal = shell?.pushModal;
  const popModal = shell?.popModal;

  useEffect(() => {
    if (!open) return;
    pushModal?.();
    const opener = document.activeElement as HTMLElement | null;
    // The containers around the opener, the nearest first. They are read now,
    // because an opener that leaves the page has no parent at the close.
    const containers: HTMLElement[] = [];
    for (let el = opener?.parentElement; el; el = el.parentElement) {
      if (el.getAttribute('tabindex') === '-1') containers.push(el);
    }
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const t = window.setTimeout(() => {
      const node = containerRef.current;
      if (!node) return;
      const target =
        initialFocusRef?.current ?? node.querySelector<HTMLElement>(FOCUSABLE) ?? node;
      target.focus();
    }, 0);
    return () => {
      window.clearTimeout(t);
      document.body.style.overflow = prevOverflow;
      popModal?.();
      (returnFocusRef?.current ?? opener)?.focus?.();
      // A write can remove or disable its opener: "Open one case" leaves the
      // page when the campaign has a case. The focus then fell on the body.
      for (const el of containers) {
        if (document.activeElement && document.activeElement !== document.body) break;
        el.focus({ preventScroll: true });
      }
    };
  }, [open, pushModal, popModal, containerRef, initialFocusRef, returnFocusRef]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      // The command palette layers ABOVE any dialog and owns Escape while it is
      // open — closing the palette must not also tear down the dialog beneath it
      // (which would discard the analyst's open report, or their half-typed
      // credential). Same shared precondition the Alerts key layer uses.
      if (e.key === 'Escape' && !paletteOpen) {
        // Mark the key as taken. The focus moves into the dialog one task
        // after it opens. An Escape before that has the page as its target,
        // and the selection bar then cleared the selection too.
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key === 'Tab') {
        const node = containerRef.current;
        if (!node) return;
        const items = Array.from(node.querySelectorAll<HTMLElement>(FOCUSABLE));
        if (items.length === 0) {
          e.preventDefault();
          node.focus();
          return;
        }
        const first = items[0];
        const last = items[items.length - 1];
        const active = document.activeElement;
        // The dialog element itself can hold the focus on open. It is before
        // the first item, so Shift+Tab from it would leave the dialog.
        if (e.shiftKey && (active === first || active === node || !node.contains(active))) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && (active === last || !node.contains(active))) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose, paletteOpen, containerRef]);
}
