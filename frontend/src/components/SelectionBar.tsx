// The one bulk bar at the bottom of the window (bulk-chat round 2, lane 4).
//
// A list with a selection showed a strip and a bulk bar above its rows. On
// Investigations and Alerts the strip took its own row, so the first tick
// moved each row down about 115 px and the next check box was no longer
// under the pointer. On Hunts the strip lay over the head row, and under
// 1024 px it wrapped over the first row and its check box (recheck
// 2026-12-16, finding 15). Each fix of one fault made the other.
//
// The shell now holds one slot at the end of the column of the page, under
// the scrolling content (AppShell). The bar of a page goes to that slot
// through a portal. The slot is in the flow of the column, so the page ends
// above the bar: a tick adds no row to the page, the last row scrolls clear
// of the bar, and the bar covers no row. A Tab after the last control of the
// page reaches the bar. The toast reads the height of the slot and sits
// above the bar.
//
// A page outside the shell, such as a component in a unit test, has no slot.
// The bar then renders in place.

import {
  Component,
  createContext,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type MutableRefObject,
  type ReactNode,
  type RefObject,
} from 'react';
import { createPortal } from 'react-dom';
import { useLocation } from 'react-router-dom';
import { useChat } from '../lib/chatScope';
import { useToast } from '../lib/toast';
import { useOptionalShell } from '../shell/ShellContext';

/** The id of the scrolling content of the shell (AppShell MAIN_CONTENT_ID).
 *  The focus goes there when the bar closes under it. */
export const PAGE_ID = 'main-content';

interface SlotState {
  slot: HTMLElement | null;
  height: number;
  setSlot: (el: HTMLElement | null) => void;
  setHeight: (px: number) => void;
  /** The space at the end of the page (SelectionBarReserve). */
  reserve: MutableRefObject<HTMLDivElement | null>;
}

const SlotCtx = createContext<SlotState | null>(null);

/** Holds the slot of the bar and its height. The shell wraps the column of
 *  the page with it, inside the toast provider. */
export function SelectionBarProvider({ children }: { children: ReactNode }) {
  const [slot, setSlot] = useState<HTMLElement | null>(null);
  const [height, setHeight] = useState(0);
  const reserve = useRef<HTMLDivElement | null>(null);
  const { reserveBottom } = useToast();
  useEffect(() => {
    reserveBottom(height);
  }, [height, reserveBottom]);
  const value = useMemo(() => ({ slot, height, setSlot, setHeight, reserve }), [slot, height]);
  return <SlotCtx.Provider value={value}>{children}</SlotCtx.Provider>;
}

/** The slot at the end of the column of the page. It has no height while
 *  no bar is open. While the Ask soc-ai panel is open and lies over the
 *  page, the slot ends at the left edge of the panel (the rules
 *  .selection-bar-slot[data-beside-ask] of index.css), so each control of
 *  the bar takes a click. */
export function SelectionBarSlot() {
  const ctx = useContext(SlotCtx);
  const askOpen = useChat()?.open ?? false;
  const navCollapsed = useOptionalShell()?.collapsed ?? false;
  const [el, setEl] = useState<HTMLDivElement | null>(null);
  const setSlot = ctx?.setSlot;
  const setHeight = ctx?.setHeight;
  useEffect(() => {
    setSlot?.(el);
    return () => setSlot?.(null);
  }, [el, setSlot]);
  // The height follows the bar: a bar that opens, a wrap at another width,
  // a line that comes or goes.
  useLayoutEffect(() => {
    if (!el || !setHeight) return;
    const read = () => setHeight(el.offsetHeight);
    read();
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(read);
    observer.observe(el);
    return () => {
      observer.disconnect();
      setHeight(0);
    };
  }, [el, setHeight]);
  return (
    <div
      ref={setEl}
      data-testid="selection-bar-slot"
      data-beside-ask={askOpen ? '' : undefined}
      data-nav-collapsed={navCollapsed ? '' : undefined}
      // The slot lies over the full-window layer of an open filter menu
      // (z 39), so the first click on the bar acts. That click only closed
      // the menu (dogfood round 2, R2-BAR-05). A drawer and its dim (z 40)
      // and the Ask panel (z 45) still lie over the bar.
      className="selection-bar-slot relative z-[39] flex-none"
    />
  );
}

/**
 * The space at the end of the scrolling page that keeps each row in place
 * when the bar closes or shrinks.
 *
 * The page ends above the bar, so with the bar open the page scrolls further
 * by the height of the bar. At the end of a list the bar closed, the page
 * grew by that height, the browser lowered the scroll position, and each
 * row moved down by the height of the bar (review of the bar 2026-12-19,
 * finding 5). The bar now grows this space by the height that the scroll
 * position needs, in the same layout as its own change. The space shrinks
 * as the page scrolls up, so it never adds room under the last row. A new
 * page starts with none.
 */
export function SelectionBarReserve() {
  const ctx = useContext(SlotCtx);
  const ref = useRef<HTMLDivElement>(null);
  const { pathname } = useLocation();
  useLayoutEffect(() => {
    if (!ctx) return;
    ctx.reserve.current = ref.current;
    return () => {
      ctx.reserve.current = null;
    };
  }, [ctx]);
  useLayoutEffect(() => {
    if (ref.current) ref.current.style.height = '0px';
  }, [pathname]);
  useEffect(() => {
    const main = document.getElementById(PAGE_ID);
    const el = ref.current;
    if (!main || !el) return;
    const onScroll = () => {
      const have = el.offsetHeight;
      if (have === 0) return;
      const need = Math.max(0, Math.ceil(main.scrollTop + main.clientHeight - (main.scrollHeight - have)));
      if (need < have) el.style.height = `${need}px`;
    };
    main.addEventListener('scroll', onScroll, { passive: true });
    return () => main.removeEventListener('scroll', onScroll);
  }, []);
  return <div ref={ref} data-testid="selection-bar-reserve" aria-hidden="true" />;
}

/** The scroll position of the page, read before the bar changes. */
function pageTop(): number | null {
  const main = document.getElementById(PAGE_ID);
  return main ? main.scrollTop : null;
}

/** Grow the reserve by `px`. */
function growReserve(reserve: HTMLDivElement, px: number): void {
  reserve.style.height = `${reserve.offsetHeight + Math.ceil(px)}px`;
}

/** Scrolls the page to `top`, also when the page is too short for that place:
 *  the reserve grows by the height that is missing (components/LateNotice). */
export function useScrollPageTo(): (top: number) => void {
  const reserve = useContext(SlotCtx)?.reserve;
  return useCallback(
    (top: number) => {
      const main = document.getElementById(PAGE_ID);
      if (!main) return;
      const el = reserve?.current;
      if (el) {
        // The scroll height of a page that is shorter than the window is the
        // height of the window, so the end of the content comes from the
        // reserve, the last element of the page.
        const end =
          el.getBoundingClientRect().bottom -
          main.getBoundingClientRect().top +
          main.scrollTop +
          parseFloat(getComputedStyle(main).paddingBottom || '0');
        const missing = top + main.clientHeight - end;
        if (missing > 0) growReserve(el, missing);
      }
      main.scrollTop = top;
    },
    [reserve],
  );
}

interface KeepPlaceProps {
  frame: RefObject<HTMLElement>;
  reserve: MutableRefObject<HTMLDivElement | null> | null;
  children: ReactNode;
}

/**
 * Keeps the scroll position of the page while the bar changes. A class,
 * because only a class reads the page before React changes the DOM
 * (getSnapshotBeforeUpdate). When the bar closes, it grows the reserve
 * before React removes the bar. When the bar shrinks, it gives back the
 * scroll position that the browser took, before the browser paints.
 */
class KeepRowsInPlace extends Component<KeepPlaceProps> {
  getSnapshotBeforeUpdate(): number | null {
    return pageTop();
  }

  componentDidUpdate(_props: KeepPlaceProps, _state: unknown, top: number | null): void {
    const main = document.getElementById(PAGE_ID);
    const reserve = this.props.reserve?.current;
    if (top === null || !main || !reserve) return;
    const lost = top - main.scrollTop;
    if (lost <= 0.5) return;
    growReserve(reserve, lost);
    main.scrollTop = top;
  }

  componentWillUnmount(): void {
    const main = document.getElementById(PAGE_ID);
    const reserve = this.props.reserve?.current;
    const frame = this.props.frame.current;
    if (!main || !reserve || !frame) return;
    // The page grows by the height of the bar. The room under the view must
    // hold that height, or the browser lowers the scroll position.
    const room = main.scrollHeight - main.clientHeight - main.scrollTop;
    const need = frame.offsetHeight - room;
    if (need > 0) growReserve(reserve, need);
  }

  render(): ReactNode {
    return this.props.children;
  }
}

/** The height of the open bar in px, or 0. A control that floats at the
 *  bottom of the window, such as the notice of an update, sits above it. */
export function useSelectionBarHeight(): number {
  return useContext(SlotCtx)?.height ?? 0;
}

/** True for a control that uses Escape itself: a text field, a select, an
 *  editable region. A check box does not use it. */
function takesEscape(el: Element | null): boolean {
  if (!el) return false;
  if (el instanceof HTMLElement && el.isContentEditable) return true;
  if (el.tagName === 'TEXTAREA' || el.tagName === 'SELECT') return true;
  if (el.tagName !== 'INPUT') return false;
  const type = (el as HTMLInputElement).type;
  return !['checkbox', 'radio', 'button', 'submit', 'reset'].includes(type);
}

/** The key that moves the focus to the open bar. The
 *  bar follows the list in the tab order, and a keyboard operator pressed Tab
 *  153 times from a ticked row on Investigations (dogfood round 2,
 *  R2-BAR-07). The shortcut sheet lists it (components/KeyHelpOverlay).
 *
 *  The focus goes to the bar itself. It went to the first control that was not
 *  off, and Acknowledge is off until the plan arrives, so Enter after b
 *  started one of two writes (visual dogfood, WK2-16, decision E-09). The next
 *  Tab goes to the first control. */
export const BAR_KEY = 'b';

/** The keys that write, or open a page, on the highlighted row of a list. The
 *  bar itself keeps them, as a button of the bar does: with the focus on the
 *  bar, "a" would acknowledge the highlighted row of Alerts. */
const ROW_KEYS = ['Enter', 'a', 'd', 'e', 'h', 'u'];

/** The control that had the focus when the key b moved it into the bar. Null
 *  once the focus left the bar. One bar is open at a time. */
let cameFrom: HTMLElement | null = null;

function inBar(el: EventTarget | null): boolean {
  return el instanceof Element && !!el.closest('[data-selection-bar]');
}

/** Give the focus to the page element. The next Tab starts there. */
function focusPage(): void {
  document.getElementById(PAGE_ID)?.focus({ preventScroll: true });
}

/** Move the focus to the page when it is in the bar, before the bar closes.
 *  After the key b it goes back to the control that had it, such as a row of
 *  the list, while that control is on the page (visual dogfood,
 *  widths-themes-keys:obs-9). In each other case it goes to the page element. */
export function focusPageFromBar(): void {
  if (!inBar(document.activeElement)) return;
  const back = cameFrom;
  cameFrom = null;
  if (back?.isConnected) back.focus({ preventScroll: true });
  if (inBar(document.activeElement)) focusPage();
}

/** Give the focus to the page after a press. The press turns its button off,
 *  the browser drops the focus on the body, and the next Tab started at the
 *  top of the page (visual dogfood, needs-you:obs-1). `closes` says that the
 *  bar closes, so a control in it loses the focus too. A control of the page
 *  keeps the focus: a press can end long after it started. */
export function focusPageAfterPress(closes: boolean): void {
  const active = document.activeElement;
  if (!active || active === document.body || (closes && inBar(active))) focusPage();
}

/**
 * The frame of the bar: a band at the bottom of the window, in the slot of
 * the shell. With `onEscape`, the key Escape from the page, from the bar or
 * from no control calls it. A field, a dialog, a menu, the shortcut sheet
 * and a control that took the key keep it. A layer takes the key with
 * `preventDefault`, before or after this listener.
 */
export function SelectionBarFrame({
  testId,
  onEscape,
  children,
}: {
  testId: string;
  onEscape?: () => void;
  children: ReactNode;
}) {
  const ctx = useContext(SlotCtx);
  const ref = useRef<HTMLElement>(null);
  const shell = useOptionalShell();
  const blocked = (shell?.modalOpen ?? false) || (shell?.paletteOpen ?? false) || (shell?.shortcutsOpen ?? false);
  const state = useRef({ onEscape, blocked });
  state.current = { onEscape, blocked };
  const listening = !!onEscape;
  const onKey = useCallback((e: KeyboardEvent) => {
    const { onEscape: clear, blocked: off } = state.current;
    if (e.key !== 'Escape' || e.defaultPrevented || off || !clear) return;
    const target = e.target instanceof Element ? e.target : null;
    if (takesEscape(target)) return;
    if (target?.closest('[role="dialog"], [role="menu"], [role="listbox"], [aria-modal="true"]')) return;
    const nowhere = !target || target === document.body || target === document.documentElement;
    const inThisBar = !!target && !!ref.current?.contains(target);
    const inPage = !!target && !!document.getElementById(PAGE_ID)?.contains(target);
    if (!nowhere && !inThisBar && !inPage) return;
    // A listener of the page on the window can run after this one, such as
    // the shortcut sheet of Alerts: the page adds it again when the sheet
    // opens. One Escape closed the sheet and cleared the selection too
    // (review of the bar 2026-12-19, finding 4). The bar acts after the
    // whole dispatch, and only when no listener took the key.
    setTimeout(() => {
      if (e.defaultPrevented) return;
      focusPageFromBar();
      clear();
    }, 0);
  }, []);
  // The window hears a key after each listener of the page and of the
  // document, so a confirm that closes on Escape takes the key first.
  useEffect(() => {
    if (!listening) return;
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [listening, onKey]);
  // The key b moves the focus from the page to the bar.
  // A field keeps the letter, and a modifier, a dialog, a menu or a layer of
  // the shell keeps the key.
  useEffect(() => {
    if (!listening) return;
    const onBarKey = (e: KeyboardEvent) => {
      if (e.key !== BAR_KEY || e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) return;
      if (state.current.blocked) return;
      const target = e.target instanceof Element ? e.target : null;
      if (takesEscape(target)) return;
      if (target?.closest('[role="dialog"], [role="menu"], [role="listbox"], [aria-modal="true"]')) return;
      const bar = ref.current;
      if (!bar) return;
      e.preventDefault();
      const from = document.activeElement;
      // A second b in the bar keeps the control of the page.
      if (!inBar(from)) cameFrom = from instanceof HTMLElement && from !== document.body ? from : null;
      bar.focus();
    };
    window.addEventListener('keydown', onBarKey);
    return () => window.removeEventListener('keydown', onBarKey);
  }, [listening]);

  // The mark of a bar that holds more text below its visible part. On a phone
  // the bar ended at "the verdict of a rule," with no sign of the lines below
  // (visual dogfood, NY2-02). The rule [data-more] of index.css draws a shade
  // above the fixed row.
  const slot = ctx?.slot;
  useLayoutEffect(() => {
    const bar = ref.current;
    if (!bar) return;
    const read = () =>
      bar.toggleAttribute('data-more', bar.scrollTop + bar.clientHeight < bar.scrollHeight - 1);
    read();
    bar.addEventListener('scroll', read, { passive: true });
    const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(read);
    observer?.observe(bar);
    for (const child of bar.children) observer?.observe(child);
    return () => {
      bar.removeEventListener('scroll', read);
      observer?.disconnect();
    };
  }, [slot]);

  useEffect(
    () => () => {
      cameFrom = null;
    },
    [],
  );

  const frame = (
    <section
      ref={ref}
      aria-label="The selection"
      data-testid={testId}
      data-selection-bar=""
      tabIndex={-1}
      onKeyDown={(e) => {
        if (e.target !== e.currentTarget || e.metaKey || e.ctrlKey || e.altKey) return;
        // The lists listen on the window, and the Leads tab takes a key that
        // another layer handled too, so the key ends here.
        if (ROW_KEYS.includes(e.key)) e.stopPropagation();
      }}
      onBlur={(e) => {
        if (!inBar(e.relatedTarget)) cameFrom = null;
      }}
      // The bar takes at most 40 percent of the height of the window, and
      // scrolls inside that height. On a window of 390 x 664 it took 547 px,
      // and its last line lay under the window (dogfood round 2, R2-BAR-01).
      // The padding of the scroll keeps a control with the focus clear of the
      // fixed row of Clear (recheck of round 2, RC-CON-04).
      className="max-h-[40vh] scroll-pb-12 overflow-y-auto border-t border-accent-deep bg-surface-3 px-6 py-2 max-sm:pr-3"
    >
      {children}
    </section>
  );
  return (
    <KeepRowsInPlace frame={ref} reserve={ctx?.reserve ?? null}>
      {ctx?.slot ? createPortal(frame, ctx.slot) : frame}
    </KeepRowsInPlace>
  );
}
