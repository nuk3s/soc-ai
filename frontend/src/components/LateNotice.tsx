// A notice above a list that lands after the rows (pipeline repair
// 2026-12-27).
//
// The line of a system fault and the strip of the grid gaps each wait for
// their own read. When that read landed after the rows, the notice pushed
// each row down by its height: 53.5 px on Needs you at 1280 px. A press that
// the analyst aimed at one row then hit the row above it. A notice of a rare
// state can reserve no space, because a healthy page would show a hole.
//
// The list waits for the notices, with a limit (lib/noticeWait), so both show
// together. This component covers the rest: a notice past the limit, and a
// fault that starts while the page is open.
//
// The page then scrolls by the height of the notice, in the same frame, and
// each row keeps its place on the screen. The browser does the same by itself
// (scroll anchoring), but never at the top of a page, and a list opens there.
// The part of the page above the notice moves up by that height.

import { useLayoutEffect, useRef, type ReactNode } from 'react';
import { clearNoticeShift, shiftForNotice } from '../lib/pageScroll';
import { PAGE_ID, useScrollPageTo } from './SelectionBar';

interface Props {
  /** True while the list below shows the rows of the window of the page. Before
   *  that, a notice moves no row to press, and the page stays at its place. */
  rowsShown: boolean;
  children: ReactNode;
}

/** The space between the elements before and after the notices. It holds the
 *  notices and their margins, and no other change of the page is part of it. */
function spaceOf(el: HTMLElement): number | null {
  const next = el.nextElementSibling;
  if (!next) return null;
  const prev = el.previousElementSibling;
  const start = prev ? prev.getBoundingClientRect().bottom : (el.parentElement?.getBoundingClientRect().top ?? 0);
  return next.getBoundingClientRect().top - start;
}

/** Holds the notices between the head of a page and its list, one element for
 *  each notice. It must have the list, or a part of the page above the list,
 *  as its next sibling. */
export function LateNotice({ rowsShown, children }: Props) {
  const ref = useRef<HTMLDivElement>(null);
  const scrollPageTo = useScrollPageTo();
  // The layout of the last painted frame that showed the rows, or null. Rows
  // and a notice of one frame come together, and nothing on the screen moves.
  const last = useRef<{ count: number; space: number; top: number } | null>(null);

  useLayoutEffect(() => clearNoticeShift, []);

  useLayoutEffect(() => {
    const el = ref.current;
    const main = document.getElementById(PAGE_ID);
    if (!rowsShown || !el || !main || typeof ResizeObserver === 'undefined') return;
    if (el.childElementCount === 0) clearNoticeShift();
    const measure = () => {
      const space = spaceOf(el);
      return space === null ? null : { count: el.childElementCount, space, top: main.scrollTop };
    };
    const onScroll = () => {
      if (last.current) last.current.top = main.scrollTop;
    };
    let timer = 0;
    const frame = requestAnimationFrame(() => {
      timer = window.setTimeout(() => {
        last.current = measure();
      }, 0);
    });
    // The observer runs after the layout and before the paint, so no frame
    // shows the rows at another place.
    const observer = new ResizeObserver(() => {
      const [old, now] = [last.current, measure()];
      if (!old || !now) return;
      last.current = now;
      // A notice that opens at a press, "Show the gaps", grows in place.
      if (now.count === old.count) return;
      shiftForNotice(now.space - old.space);
      // The browser can have moved the page already, by its own anchoring.
      const need = now.space - old.space - (now.top - old.top);
      if (Math.abs(need) < 0.5) return;
      scrollPageTo(Math.max(0, now.top + need));
      now.top = main.scrollTop;
    });
    observer.observe(el);
    main.addEventListener('scroll', onScroll, { passive: true });
    return () => {
      cancelAnimationFrame(frame);
      window.clearTimeout(timer);
      observer.disconnect();
      main.removeEventListener('scroll', onScroll);
      last.current = null;
    };
  }, [rowsShown, scrollPageTo]);

  return <div ref={ref}>{children}</div>;
}
