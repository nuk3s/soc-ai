import { type RefObject, useEffect, useLayoutEffect, useRef, useState } from 'react';

/** The most lines that the name of a page may use in the top bar. The bar is
 *  52 px tall and a line of the name is 20 px, so a third line left the bar
 *  at its top and its bottom (review 2026-12-06, shell S1). */
export const CRUMB_NAME_LINES = 2;

/** True when the text of `el` uses more than `max` lines. False when the
 *  runtime gives no line height or no box, as jsdom does. */
export function usesMoreLines(el: HTMLElement, max: number): boolean {
  const lineHeight = parseFloat(getComputedStyle(el).lineHeight);
  if (!Number.isFinite(lineHeight) || lineHeight <= 0) return false;
  return el.getBoundingClientRect().height > max * lineHeight + 1;
}

/**
 * Whether the name of the page fits in the top bar on two lines at most.
 *
 * The room of the name depends on the width of the bar, the second clock,
 * the health label and the font, so a count of characters cannot state it:
 * at 1100 px with the longest second clock a rule name of 56 characters used
 * three lines, and at 1440 px a name of 92 characters used two. The bar
 * shows the name, measures it before the paint and shows the short form of
 * the page when the name uses a third line. A change of the width of the bar
 * or of the font measures the name again.
 *
 * `name` is the name that the page set, or null. `deps` are the other facts
 * that change the room of the name, such as the second clock.
 * Returns the ref for the element of the name and true when the name fits.
 */
export function useCrumbNameFits(
  barRef: RefObject<HTMLElement | null>,
  name: string | null,
  deps: readonly unknown[],
): [RefObject<HTMLSpanElement>, boolean] {
  const nameRef = useRef<HTMLSpanElement>(null);
  const [barWidth, setBarWidth] = useState(0);
  const [fontsReady, setFontsReady] = useState(false);
  useEffect(() => {
    const el = barRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const read = () => setBarWidth(Math.round(el.getBoundingClientRect().width));
    read();
    const observer = new ResizeObserver(read);
    observer.observe(el);
    return () => observer.disconnect();
  }, [barRef]);
  useEffect(() => {
    let alive = true;
    document.fonts?.ready.then(() => alive && setFontsReady(true)).catch(() => {});
    return () => {
      alive = false;
    };
  }, []);
  const key = name === null ? null : JSON.stringify([name, barWidth, fontsReady, ...deps]);
  // The key of the last layout where the name used more lines than it may.
  const [overflowKey, setOverflowKey] = useState<string | null>(null);
  const fits = key !== null && overflowKey !== key;
  useLayoutEffect(() => {
    if (!fits || key === null || !nameRef.current) return;
    if (usesMoreLines(nameRef.current, CRUMB_NAME_LINES)) setOverflowKey(key);
  }, [fits, key]);
  return [nameRef, fits];
}
