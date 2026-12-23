import { useEffect, useState, type RefObject } from 'react';

/** True when the box is narrower than its content. It reads again when the
 *  box or its content changes size and when `deps` changes. */
export function useOverflowsX(ref: RefObject<HTMLElement | null>, deps?: unknown): boolean {
  const [over, setOver] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const read = () => setOver(el.scrollWidth > el.clientWidth + 1);
    read();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(read);
    ro.observe(el);
    if (el.firstElementChild) ro.observe(el.firstElementChild);
    return () => ro.disconnect();
  }, [ref, deps]);
  return over;
}
