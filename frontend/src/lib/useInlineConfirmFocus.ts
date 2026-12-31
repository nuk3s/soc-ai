import { useEffect, useRef, type KeyboardEvent as ReactKeyboardEvent, type RefObject } from 'react';
import { useOptionalShell } from '../shell/ShellContext';

// The focus of a confirm (panel 1.6.2, M4). A confirm that takes the place of
// its button removes the focused element, and the browser then drops the
// focus on the body: the next Tab started at the top of the drawer, and the
// next letter was a shortcut of the page. The dialogs of the console use
// lib/useModalSurface. This file holds the two smaller cases, and only lazy
// screens import it: the entry chunk does not hold it.

/** Focus the nearest container that takes the focus: a row, a card, the
 *  drawer. A write button is never the target, so Enter writes nothing. */
export function focusContainer(from: Element | null | undefined): void {
  from?.closest<HTMLElement>('[tabindex="-1"]')?.focus({ preventScroll: true });
}

/** Whether the focus is inside `root` or on no control. A write that ends late
 *  then takes the focus from no other control. */
export function hasFocus(root: Element | null | undefined): boolean {
  const active = document.activeElement;
  return !active || active === document.body || !!root?.contains(active);
}

/** Whether a key belongs to `root`: the focus is inside it, or on no control. */
function keyIsFor(root: Element | null, target: EventTarget | null): boolean {
  if (target === document.body || target === document.documentElement) return true;
  return !!root && target instanceof Node && root.contains(target);
}

/**
 * The focus of a confirm that takes the place of its button in a card.
 *
 * Put `rootRef` on the card with `tabIndex={-1}`, `cancelRef` on Cancel, and
 * `data-confirm-opener="<name>"` on the button that opens the confirm
 * `<name>`. `open` is the name of the open confirm, or null.
 *
 * - Open: the focus goes to Cancel, the button that writes nothing.
 * - `cancel()` and Escape: the confirm closes and the focus goes back to the
 *   opener. Escape stops there, so the drawer around the card stays open.
 * - `holdFocus()`: a press that removes its own button moves the focus to the
 *   card, which stays through the write and its receipt.
 * - `noteOpener()`: a control outside the card opens the confirm. The focus
 *   goes back to that control.
 */
export function useInlineConfirmFocus(open: string | null, close: () => void) {
  const rootRef = useRef<HTMLDivElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  const closeRef = useRef(close);
  closeRef.current = close;
  const outside = useRef<{ el: Element | null; still: boolean } | null>(null);
  const last = useRef<string | null>(null);
  const goBack = useRef(false);

  const cancel = () => {
    goBack.current = true;
    closeRef.current();
  };
  const cancelLatest = useRef(cancel);
  cancelLatest.current = cancel;

  useEffect(() => {
    const root = rootRef.current;
    if (open) {
      last.current = open;
      goBack.current = false;
      // The page scrolls a card that another control opened into view.
      cancelRef.current?.focus({ preventScroll: outside.current?.still ?? false });
      const onKey = (e: KeyboardEvent) => {
        if (e.key !== 'Escape' || !keyIsFor(root, e.target)) return;
        e.preventDefault();
        e.stopPropagation();
        cancelLatest.current();
      };
      // The drawer listens on the window. The capture phase comes first.
      document.addEventListener('keydown', onKey, true);
      return () => document.removeEventListener('keydown', onKey, true);
    }
    const from = outside.current?.el;
    outside.current = null;
    if (!goBack.current) return;
    goBack.current = false;
    const opener =
      from instanceof HTMLElement && from.isConnected && from !== document.body
        ? from
        : root?.querySelector<HTMLElement>(`[data-confirm-opener="${last.current}"]`);
    opener?.focus({ preventScroll: true });
    // The opener left the page or is off.
    if (!opener || document.activeElement !== opener) root?.focus({ preventScroll: true });
  }, [open]);

  return {
    rootRef,
    cancelRef,
    cancel,
    holdFocus: () => rootRef.current?.focus({ preventScroll: true }),
    /** `still`: the caller scrolls the card into view itself. */
    noteOpener: (still = false) => {
      outside.current = { el: document.activeElement, still };
    },
  };
}

/** What a form in place of its button takes from {@link useFormInPlace}. */
export interface FormInPlace {
  openerRef: RefObject<HTMLButtonElement>;
  formRef: RefObject<HTMLDivElement>;
  onKeyDown: (e: ReactKeyboardEvent) => void;
  /** Close the form and give the focus back to its button. */
  cancel: () => void;
  /** Call before the state that removes the form after a write. The focus goes
   *  to the container around the form, which stays. */
  landed: () => void;
  /** Call when the press was refused. The press was off during the write, and a
   *  browser drops the focus of a button that goes off. */
  refused: () => void;
}

/**
 * The focus of a form that takes the place of its button on a page (panel
 * 1.6.2, M6). With the focus on the body, each letter of a reason was a
 * shortcut of the page: "c" opened Ask soc-ai, and "g" then "a" left the page.
 *
 * Put `openerRef` on the button, and `formRef` and `onKeyDown` on the form. The
 * focus goes to the first field, or to the button with `data-form-cancel` when
 * the form has no field. Escape and `cancel()` close the form and give the focus
 * back to the button. A write in progress (`busy`) keeps the form.
 */
export function useFormInPlace(open: boolean, close: () => void, busy = false): FormInPlace {
  const openerRef = useRef<HTMLButtonElement>(null);
  const formRef = useRef<HTMLDivElement>(null);
  const goBack = useRef(false);
  const enter = () =>
    (
      formRef.current?.querySelector<HTMLElement>('input:not([disabled]),textarea:not([disabled]),select:not([disabled])') ??
      formRef.current?.querySelector<HTMLElement>('[data-form-cancel]')
    )?.focus();
  // Cancel is off until React renders the end of the write, and a frame can
  // come before that render. The focus then goes in at a later frame. It stops
  // when the form is gone or when another control has the focus.
  const enterWhenOn = () => {
    requestAnimationFrame(() => {
      const form = formRef.current;
      if (!form || !hasFocus(form)) return;
      enter();
      const active = document.activeElement;
      const cancelOff = form.querySelector<HTMLButtonElement>('[data-form-cancel]')?.disabled;
      if (cancelOff && (!active || active === document.body || active.matches(':disabled'))) enterWhenOn();
    });
  };
  const cancel = () => {
    goBack.current = true;
    close();
  };
  useEffect(() => {
    if (open) {
      goBack.current = false;
      enter();
    } else if (goBack.current) {
      goBack.current = false;
      openerRef.current?.focus({ preventScroll: true });
    }
  }, [open]);
  return {
    openerRef,
    formRef,
    cancel,
    onKeyDown: (e) => {
      if (e.key !== 'Escape') return;
      // One press closes one layer: a drawer around the form stays open.
      e.preventDefault();
      e.stopPropagation();
      if (!busy) cancel();
    },
    landed: () => {
      if (hasFocus(formRef.current)) focusContainer(formRef.current);
    },
    refused: enterWhenOn,
  };
}

/** The delete control of the row `id`. The page can hold two lists. */
function control(name: 'deleteOpener' | 'deleteCancel', id: string | null): HTMLElement | undefined {
  return Array.from(document.querySelectorAll<HTMLElement>('[data-delete-opener],[data-delete-cancel]')).find(
    (el) => el.dataset[name] === id,
  );
}

/**
 * The focus of a delete confirm in a row of a list. One row asks at a time:
 * `pending` is its id, or null.
 *
 * Put `data-delete-opener={id}` on each Delete button, and
 * `data-delete-cancel={id}` on Cancel. The focus goes to Cancel, which writes nothing. `cancel()` gives it
 * back to the Delete button of the row, and `onKeyDown` does so on Escape.
 *
 * A list that puts `data-delete-row` and `tabIndex={-1}` on its rows, and
 * `tabIndex={-1}` on the block around them, can also use:
 * - `deleted(id)`: call it before the state that closes the confirm. The focus
 *   goes to the next row, else to the row before, else to the block. A row
 *   takes the focus and no button in it, so Enter writes nothing.
 * - `refused(id)`: it closes the confirm, and the focus goes back to Delete.
 * Both take the focus from no other control.
 */
export function useDeleteFocus(pending: string | number | null, close: () => void) {
  const last = useRef<string | null>(null);
  const goBack = useRef(false);
  const cancel = () => {
    goBack.current = true;
    close();
  };
  useEffect(() => {
    if (pending !== null) {
      last.current = String(pending);
      goBack.current = false;
      control('deleteCancel', last.current)?.focus();
    } else if (goBack.current) {
      goBack.current = false;
      control('deleteOpener', last.current)?.focus();
    }
  }, [pending]);
  /** The row that asks, when the focus is in its confirm or on no control. */
  const askingRow = (id: string | number): HTMLElement | null => {
    const button = control('deleteCancel', String(id));
    return button && hasFocus(button.parentElement) ? button.closest<HTMLElement>('[data-delete-row]') : null;
  };
  return {
    cancel,
    deleted: (id: string | number) => {
      const row = askingRow(id);
      if (!row) return;
      const near = [row.nextElementSibling, row.previousElementSibling].find(
        (el): el is HTMLElement => el instanceof HTMLElement && el.dataset.deleteRow !== undefined,
      );
      if (near) near.focus();
      else focusContainer(row.parentElement);
    },
    refused: (id: string | number) => {
      if (askingRow(id)) cancel();
      else close();
    },
    onKeyDown: (e: ReactKeyboardEvent) => {
      if (e.key !== 'Escape') return;
      e.preventDefault();
      e.stopPropagation();
      cancel();
    },
  };
}

/**
 * The keyboard contract of a dialog that can stand over a drawer: the focus
 * goes in and comes back, Tab stays inside, Escape closes the dialog and not
 * the drawer, and the key layers of the shell are off.
 *
 * `useModalSurface` listens on the window, as the drawer does, so both act on
 * one key. This handler takes the capture phase and stops the keys it uses.
 */
export function useDialogOverDrawer(
  open: boolean,
  close: () => void,
  boxRef: RefObject<HTMLElement | null>,
  initialRef: RefObject<HTMLElement | null>,
): void {
  const shell = useOptionalShell();
  const pushModal = shell?.pushModal;
  const popModal = shell?.popModal;
  const paletteOpen = useRef(false);
  paletteOpen.current = !!shell?.paletteOpen;
  const closeRef = useRef(close);
  closeRef.current = close;

  useEffect(() => {
    if (!open) return;
    const opener = document.activeElement as HTMLElement | null;
    pushModal?.();
    initialRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      // The command palette stands above each dialog and owns its keys.
      if (paletteOpen.current) return;
      if (e.key === 'Escape') {
        e.stopPropagation();
        closeRef.current();
        return;
      }
      const node = boxRef.current;
      if (e.key !== 'Tab' || !node) return;
      e.stopPropagation();
      const items = Array.from(
        node.querySelectorAll<HTMLElement>('a[href],button:not([disabled]),select:not([disabled]),textarea:not([disabled])'),
      );
      if (items.length === 0) return;
      const first = items[0];
      const end = items[items.length - 1];
      const active = document.activeElement;
      if (e.shiftKey ? active === first || !node.contains(active) : active === end || !node.contains(active)) {
        e.preventDefault();
        (e.shiftKey ? end : first).focus();
      }
    };
    document.addEventListener('keydown', onKey, true);
    return () => {
      document.removeEventListener('keydown', onKey, true);
      popModal?.();
      if (!opener?.isConnected) return;
      opener.focus();
      // The press of the dialog can turn its opener off.
      if (document.activeElement !== opener) focusContainer(opener);
    };
  }, [open, pushModal, popModal, boxRef, initialRef]);
}
