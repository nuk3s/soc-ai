import { createElement, lazy } from 'react';
import type { ComponentType, LazyExoticComponent, ReactNode } from 'react';
import { PartNotLoaded } from '../components/ErrorBoundary';
import { notePageError } from './lastError';

// The time of the last reload that this module started in this tab. A chunk
// that loads does not clear it: one page asks for many chunks, so a chunk that
// loaded beside a refused one cleared the mark and the page reloaded without
// end. The mark expires by time only.
const RELOAD_MARK = 'socai-chunk-reload';

// Five minutes. The busy public demo refuses a file after a wait of 30 s, and
// a page asks for its document, its scripts and its chunks one after the
// other. After 60 s a slow page could still reach its next refusal.
export const RELOAD_WAIT_MS = 300_000;

// True from the reload to the end of this page. A second chunk that fails in
// between must not show its state for a moment.
let leaving = false;

/** Reload the page and hold the time. False, with no reload, when the storage
 *  does not work: with no mark nothing stops a loop. */
function reload(): boolean {
  try {
    sessionStorage.setItem(RELOAD_MARK, `${Date.now()}`);
  } catch {
    return false;
  }
  leaving = true;
  window.location.reload();
  return true;
}

/** True when the last reload is too recent for one more. */
function reloadedLately(): boolean {
  try {
    // abs: a clock that moved back must not hold the mark for longer.
    return Math.abs(Date.now() - Number(sessionStorage.getItem(RELOAD_MARK))) < RELOAD_WAIT_MS;
  } catch {
    return true;
  }
}

/** True when the server refused a script or a style of this page because it is
 *  busy. The error of a failed import holds no status, but the resource timing
 *  of the page does. It also names a refused file that the chunk imports. A
 *  browser with no `responseStatus`, or a full timing buffer (250 files),
 *  gives false here, and the time rule still stops a loop. */
function serverIsBusy(): boolean {
  return performance
    .getEntriesByType('resource')
    .some((e) => /\.(js|css)$/.test(e.name) && /429|503/.test(`${(e as { responseStatus?: number }).responseStatus}`));
}

/** The place of a part that did not load. The press loads the whole page: a
 *  browser keeps a failed import, so a second import of the same file sends no
 *  request, and after a deploy only a new page names the new files. The press
 *  sets the mark too, so no reload of this module follows it. A part whose
 *  child is its text (Markdown) keeps the text readable. */
function Failed({ children }: { children?: ReactNode }) {
  return createElement(PartNotLoaded, { onLoad: () => reload() || window.location.reload() }, children);
}

/**
 * `React.lazy` that repairs a stale page. A deploy replaces the content-hashed
 * chunk files, so an open tab that goes to a screen for the first time asks
 * for a file that is gone. One reload repairs that, because the new index.html
 * names the new files. The module therefore reloads the page at most one time
 * in RELOAD_WAIT_MS, and not at all when the server says that it is busy. In
 * each other case the part shows its failure in its own place, and the rest of
 * the console stays.
 *
 * Drop-in for `lazy()`: keep the named-export `.then` shim in the importer.
 *
 * The bound matches React's own `lazy` (`ComponentType<any>`) so it accepts a
 * no-prop route AND a props-taking component like Markdown/HuntVisuals, while
 * `T` still infers each component's exact props for the return type. `<unknown>`
 * would reject any component that requires props; `<never>` collides with
 * React's internal `lazy` signature.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- generic bound only, never a value
export function lazyWithReload<T extends ComponentType<any>>(
  importer: () => Promise<{ default: T }>,
): LazyExoticComponent<T> {
  return lazy(() =>
    importer().catch((err: Error) => {
      // While a reload is in flight, never resolve: React keeps the Suspense
      // fallback (a spinner) and nothing stale shows.
      if (leaving || (!reloadedLately() && !serverIsBusy() && reload())) return new Promise<never>(() => {});
      console.error(err);
      notePageError(err);
      return { default: Failed as unknown as T };
    }),
  );
}
