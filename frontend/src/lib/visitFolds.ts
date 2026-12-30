import { useCallback, useReducer, useRef } from 'react';

// The folds of one investigation page that start closed (P-14).
//
// A fold that the analyst opened stays open for the visit: also after a new
// read of the page, and after a link and Back. The choice lives in memory, by
// investigation, so a reload of the console starts again with the defaults.

const choices = new Map<string, boolean>();

/** Forget each choice. For a test. */
export function forgetFolds(): void {
  choices.clear();
}

/** The state of one fold and its setter. `initial` counts at the first draw of
 *  the key only: a timeline that is open while the investigation is in progress
 *  does not close under the reader at the end. */
export function useVisitFold(key: string, initial: boolean): [boolean, (open: boolean) => void] {
  const [, redraw] = useReducer((n: number) => n + 1, 0);
  const first = useRef({ key, open: initial });
  if (first.current.key !== key) first.current = { key, open: initial };
  const setOpen = useCallback(
    (open: boolean) => {
      choices.set(key, open);
      redraw();
    },
    [key],
  );
  return [choices.get(key) ?? first.current.open, setOpen];
}
