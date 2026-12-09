import { useCallback, useEffect, useRef, useState } from 'react';

/**
 * A reload key that a write can wait on.
 *
 * `reload()` starts a new read and returns a promise. The promise settles
 * when the screen calls `landed(key)` with the key of a read that came back,
 * or after `timeoutMs`. The investigation page uses it so that the receipt of
 * an override shows in the same render as the new verdict (review N6). The
 * receipt read "set the verdict to true positive" for a second over the old
 * chip and the old headline.
 */
export function useAwaitableReload(timeoutMs = 5000): {
  key: number;
  reload: () => Promise<void>;
  landed: (key: number) => void;
} {
  const [key, setKey] = useState(0);
  const last = useRef(0);
  const waiters = useRef<{ key: number; done: () => void }[]>([]);
  const landed = useCallback((k: number) => {
    const ready = waiters.current.filter((w) => w.key <= k);
    waiters.current = waiters.current.filter((w) => w.key > k);
    ready.forEach((w) => w.done());
  }, []);
  const reload = useCallback(
    () =>
      new Promise<void>((resolve) => {
        last.current += 1;
        const k = last.current;
        let timer = 0;
        const w = {
          key: k,
          done: () => {
            window.clearTimeout(timer);
            resolve();
          },
        };
        waiters.current.push(w);
        timer = window.setTimeout(() => {
          waiters.current = waiters.current.filter((x) => x !== w);
          resolve();
        }, timeoutMs);
        setKey(k);
      }),
    [timeoutMs],
  );
  // A waiter never outlives the screen.
  useEffect(
    () => () => {
      waiters.current.forEach((w) => w.done());
      waiters.current = [];
    },
    [],
  );
  return { key, reload, landed };
}
