import { useLayoutEffect, useRef } from 'react';
import { useLocation, useNavigationType } from 'react-router-dom';

// ---------------------------------------------------------------------------
// The scroll place of a page on Back (review 2026-12-06, round 4, fA).
//
// The analyst scrolled a page, opened a link and pressed Back. Needs you, the
// Hosts list and the campaign page came back at the place. Every other page
// came back at the top, so the analyst lost the row. The three pages had
// three hooks of their own. This is the one hook of every page.
//
// - The page stores its scroll place in the session, by its address, while
//   the analyst scrolls.
// - Each page starts at the top. The shell puts the box there at each new
//   path (usePageStartsAtTop). The height of a loading state plays no part.
// - Only a Back or a Forward (a POP) then puts the place back. A fresh open
//   from a link or the sidebar stays at the top.
// - The page puts the place back once its content is on screen (`ready`).
//   The store starts with the content, so the start at the top writes no 0
//   over the place.
// - A panel that loads late makes the page longer after the first try. The
//   hook tries again as the page grows, for a few seconds.
// - The analyst wins: a wheel, a touch, a key or a press on the page before
//   the place is back stops the restore.
// ---------------------------------------------------------------------------

/** Where a page keeps its place. `id` names the place: a new id is a new
 *  place, so a page with a new address decides again. */
export interface ScrollPlace {
  id: string;
  read(): number | null;
  write(top: number): void;
}

/** A place in the session under one key. */
export function sessionPlace(key: string): ScrollPlace {
  return {
    id: key,
    read() {
      try {
        const raw = sessionStorage.getItem(key);
        if (raw == null) return null;
        const top = Number(raw);
        return Number.isFinite(top) ? top : null;
      } catch {
        return null;
      }
    },
    write(top: number) {
      try {
        sessionStorage.setItem(key, String(Math.round(top)));
      } catch {
        /* no storage: the page starts at the top on Back */
      }
    },
  };
}

// A notice that lands after the rows scrolls the page by its height, so the
// rows stay (components/LateNotice). That height is no move of the analyst. The
// stored place leaves it out, and a restore adds it. The restore wrote the old
// place over that scroll, and the rows moved after Back (pipeline repair
// 2026-12-27, review 1). One page with late notices is on screen at a time.
let noticeShift = 0;

/** The notices above the rows grew by `by` px after the rows were shown. */
export function shiftForNotice(by: number): void {
  noticeShift = Math.max(0, noticeShift + by);
}

/** No late notice is on the page. */
export function clearNoticeShift(): void {
  noticeShift = 0;
}

/** The scroll place of the page without its late notices. */
const placeOf = (box: HTMLElement): number => Math.max(0, box.scrollTop - noticeShift);

/** The key of the place of a page: its path and its query. A filter of a
 *  list is in the query, so each filter keeps a place of its own. A query
 *  key in `ignore` is no filter: a drawer that opens over the list keeps the
 *  place of the list. */
export function pageScrollKey(pathname: string, search: string, ignore: readonly string[] = []): string {
  if (ignore.length === 0) return `soc-ai.scroll:${pathname}${search}`;
  const params = new URLSearchParams(search);
  for (const name of ignore) params.delete(name);
  const rest = params.toString();
  return `soc-ai.scroll:${pathname}${rest ? `?${rest}` : ''}`;
}

/** How long a restore keeps its place while the page grows. The host page
 *  reads its panels after its Brief, so its page grows for a second or two. */
export const RESTORE_WINDOW_MS = 5000;
/** The second try for a page that was too short at the first try. */
export const SECOND_TRY_MS = 200;

/** The element that scrolls the page: the element itself when it scrolls (a
 *  pane of a page that scrolls inside), the content pane of the shell, or
 *  the document when the page is mounted outside the shell. */
export function scrollBoxOf(el: Element | null): HTMLElement | null {
  let node = el instanceof HTMLElement ? el : null;
  while (node) {
    if (node.classList.contains('overflow-y-auto') || node.classList.contains('overflow-auto')) return node;
    const style = typeof getComputedStyle === 'function' ? getComputedStyle(node) : null;
    const overflowY = style?.overflowY ?? '';
    if (overflowY === 'auto' || overflowY === 'scroll') return node;
    node = node.parentElement;
  }
  if (!el) return null;
  return (document.scrollingElement as HTMLElement | null) ?? null;
}

/**
 * End a scroll of the box that is still in progress.
 *
 * Space, PageDown and End move the box in small steps for about 200 ms. A write
 * to scrollTop does not end these steps: Chromium adds the rest of them to the
 * new place. A page that opened during the steps stood up to one screen down
 * (lab pipeline 4428). A box that does not scroll has no steps, so the box
 * stops to scroll for one layout. The browser paints nothing of it. A smooth
 * scroll of a script, or `hidden`, left the steps in a real browser.
 */
function endScroll(box: HTMLElement): void {
  const before = box.style.overflow;
  box.style.overflow = 'visible';
  void box.offsetHeight; // the layout
  box.style.overflow = before;
}

/** Put the box at `top` now, and let no scroll in progress add to it. */
export function jumpTo(box: HTMLElement, top: number): void {
  endScroll(box);
  box.scrollTop = top;
}

/**
 * Each new path starts at the top of the box of the shell, also on a Back: the
 * page then puts its own place back. Call it in a component that stands before
 * the page inside the box. React runs the layout effects of siblings in their
 * order, so the page has the last word: a restore, or a jump to an anchor.
 */
export function usePageStartsAtTop(boxId: string): void {
  const { pathname } = useLocation();
  useLayoutEffect(() => {
    const box = document.getElementById(boxId);
    if (box) jumpTo(box, 0);
  }, [boxId, pathname]);
}

/** The target of the scroll events of a box: the window for the document. */
const eventTarget = (box: HTMLElement): HTMLElement | Window =>
  box === document.scrollingElement ? window : box;

/** A restore in flight. Call it to stop. `keep` writes the place on screen
 *  as the place of the page: the analyst moved, or the time is up. */
type Restore = (keep: boolean) => void;

/** Put `top` back now, again on the next frame, after SECOND_TRY_MS, and on
 *  each growth of the page, until RESTORE_WINDOW_MS. */
function startRestore(
  box: HTMLElement,
  root: Element | null,
  top: number,
  place: ScrollPlace,
  onStop: () => void,
): Restore {
  let done = false;
  const timers: number[] = [];
  let frame = 0;
  let observer: ResizeObserver | null = null;
  const put = () => {
    if (done) return;
    const at = top + noticeShift;
    if (Math.abs(box.scrollTop - at) > 1) box.scrollTop = at;
  };
  const stop = (keep: boolean) => {
    if (done) return;
    done = true;
    timers.forEach((t) => window.clearTimeout(t));
    if (frame) cancelAnimationFrame(frame);
    observer?.disconnect();
    onStop();
    // The place on screen is the place now: the page can be shorter than
    // it was. An unmount keeps the stored place: the page can leave before
    // it is long enough, and a clamp is no place.
    if (keep) place.write(placeOf(box));
  };
  endScroll(box); // of the page before
  put();
  frame = requestAnimationFrame(put);
  timers.push(window.setTimeout(put, SECOND_TRY_MS));
  if (typeof ResizeObserver === 'function' && root) {
    observer = new ResizeObserver(put);
    observer.observe(root);
  }
  timers.push(window.setTimeout(() => stop(true), RESTORE_WINDOW_MS));
  return stop;
}

/** Input of the analyst that moves the page. */
const ANALYST_INPUT = ['wheel', 'touchstart', 'keydown', 'pointerdown'] as const;

/**
 * Keep and restore the scroll place of a page. Put the returned ref on an
 * element of the page inside the scroll box. `place` is a session key or a
 * ScrollPlace. The default is the key of the address of the page.
 *
 * `ready` is true once the content of the page is on screen. Before it the
 * page is too short to hold the old place.
 *
 * A hash in the address is an anchor: the page scrolls to it, so the hook
 * puts no place back. `hashIsPlace` says that the hash names a part of the
 * page that the page shows in place of the others, such as a section of
 * Config. The hash is then part of the place and no anchor.
 */
export function usePageScroll<T extends HTMLElement = HTMLDivElement>(
  ready: boolean,
  place?: string | ScrollPlace,
  opts: { hashIsPlace?: boolean } = {},
) {
  const rootRef = useRef<T>(null);
  const location = useLocation();
  // A back link of a page carries the state { back: true }. It is a PUSH, but
  // it means Back, so it puts the place back as a POP does. The page link
  // "Investigations" opened the list at the top (review 2026-12-06,
  // triage-x4). Only that explicit state counts.
  const backLink = (location.state as { back?: unknown } | null)?.back === true;
  const routerNavigation = useNavigationType();
  const navigation = backLink ? 'POP' : routerNavigation;
  const resolved: ScrollPlace =
    typeof place === 'object'
      ? place
      : sessionPlace(place ?? pageScrollKey(location.pathname, location.search));
  const id = resolved.id;
  const hash = opts.hashIsPlace ? '' : location.hash;

  // The place object is new on each render. The effects read the latest one
  // when their id changes.
  const placeRef = useRef(resolved);
  placeRef.current = resolved;
  // How the page opened and its place then. The page can write its own
  // filters into the address before its content is ready: that write is a
  // REPLACE, and it must not undo the restore of a Back.
  const opened = useRef<{ navigation: string; place: ScrollPlace } | null>(null);
  if (opened.current === null) opened.current = { navigation, place: resolved };
  const navigationRef = useRef(navigation);
  navigationRef.current = navigation;

  // The analyst moved the page. Set by an input event, read at a decision.
  const analystMoved = useRef(false);
  // The restore in flight, or null.
  const restoring = useRef<Restore | null>(null);
  // The place that the hook decided for: restored, or left alone.
  const decided = useRef<string | null>(null);
  // Write the place on screen now. Set while the store listens.
  const storeNow = useRef<(() => void) | null>(null);
  // The scroll place that the store saw last.
  const seenTop = useRef(0);

  // Mount: watch for the analyst, and start a fresh open at the top.
  useLayoutEffect(() => {
    // A press of the analyst writes the place too. A click can scroll its
    // link into view and open it in one task, before the scroll event of
    // that move comes.
    const moved = () => {
      analystMoved.current = true;
      if (restoring.current) restoring.current(true);
      else storeNow.current?.();
    };
    for (const type of ANALYST_INPUT) window.addEventListener(type, moved, { capture: true, passive: true });
    // A click can come with no press before it: a screen reader or a script
    // opens a link that way. The click writes a move whose scroll event did
    // not come yet. It is no move itself, so a restore in flight goes on.
    const clicked = () => {
      const box = scrollBoxOf(rootRef.current);
      if (box && box.scrollTop !== seenTop.current) storeNow.current?.();
    };
    window.addEventListener('click', clicked, { capture: true, passive: true });
    // A page that shows again opens again. The router hides a page while
    // the page of a link loads, and a Back before that load shows the old
    // page again with no new render of its first state.
    if (opened.current === null) opened.current = { navigation: navigationRef.current, place: placeRef.current };
    const box = scrollBoxOf(rootRef.current);
    if (box && opened.current?.navigation === 'PUSH' && !hash) {
      // The box can be another one than the box of the shell.
      jumpTo(box, 0);
    }
    return () => {
      for (const type of ANALYST_INPUT) window.removeEventListener(type, moved, { capture: true });
      window.removeEventListener('click', clicked, { capture: true });
      restoring.current?.(false);
      // A mount again decides again. React mounts a page twice in its strict
      // mode, and the second mount must restore too.
      decided.current = null;
      opened.current = null;
    };
    // The open of the page only.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // A link or a Back is a new start: an input before it moved the page
  // before. A REPLACE is the page itself, which writes its filters into the
  // address while it loads, so an input before it still counts.
  const entry = location.key;
  useLayoutEffect(() => {
    if (navigation !== 'REPLACE') analystMoved.current = false;
  }, [entry, navigation]);

  useLayoutEffect(() => {
    const box = scrollBoxOf(rootRef.current);
    if (!box || !ready) return;
    const current = placeRef.current;
    if (decided.current !== id) {
      const first = decided.current === null;
      decided.current = id;
      const how = first ? (opened.current?.navigation ?? navigation) : navigation;
      const from = first ? (opened.current?.place ?? current) : current;
      const top = how === 'POP' && !hash && !analystMoved.current ? (from.read() ?? 0) : 0;
      if (top > 0) {
        restoring.current?.(false);
        restoring.current = startRestore(box, rootRef.current, top, current, () => {
          restoring.current = null;
        });
      } else if (how !== 'POP') {
        // A fresh open: the old place of this address is gone.
        current.write(placeOf(box));
      }
    }
    seenTop.current = box.scrollTop;
    const store = () => {
      seenTop.current = box.scrollTop;
      // A restore is in flight: the scroll is the restore, or a clamp of a
      // page that is still short. The browser fires the event of a clamp a
      // frame later, when the page can be long again, so the place on screen
      // says nothing. The input of the analyst ends the restore.
      if (restoring.current) return;
      current.write(placeOf(box));
    };
    const target = eventTarget(box);
    target.addEventListener('scroll', store, { passive: true });
    storeNow.current = store;
    return () => {
      target.removeEventListener('scroll', store);
      if (storeNow.current === store) storeNow.current = null;
    };
    // `hash` and `navigation` are read at the decision for a new id.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ready, id, navigation]);

  return rootRef;
}
