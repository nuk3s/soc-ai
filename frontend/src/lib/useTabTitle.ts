// ---------------------------------------------------------------------------
// The browser tab title of a page.
//
// Every page read the one title of index.html. An
// analyst with three hunt tabs and two lead tabs could not tell them apart
// (R3-D15). A page names itself, and the old title comes back when the page
// unmounts.
//
// The shell and the page each hold a title. The mounted titles are a list, and
// the last one with a name shows. A cleanup removes its own entry only, so the
// result does not depend on the order in which React unmounts the two. Before,
// each cleanup wrote back the title it had saved. After a sign-out from Hunts,
// the page wrote the title of the shell back after the shell had restored the
// default, and the sign-in page read "Hunts · soc-ai".
// ---------------------------------------------------------------------------

import { useEffect, useRef } from 'react';

/** The product name the tab title ends with. */
export const TAB_TITLE_SUFFIX = 'soc-ai';

/** "Lead 5 · soc-ai". An empty name leaves the title as it is. */
export function tabTitle(name: string): string {
  const trimmed = name.trim();
  return trimmed ? `${trimmed} · ${TAB_TITLE_SUFFIX}` : '';
}

interface TitleEntry {
  title: string;
}

/** The titles of the mounted components, in the order of their mount. */
const entries: TitleEntry[] = [];
/** The title of the document before the first entry: the one of index.html. */
let defaultTitle = '';

function showTitle(): void {
  const named = entries.filter((e) => e.title);
  document.title = named.length > 0 ? named[named.length - 1].title : defaultTitle;
}

/** Set the tab title to `name` while the page is mounted. */
export function useTabTitle(name: string | null | undefined): void {
  const title = tabTitle(name ?? '');
  const entry = useRef<TitleEntry>({ title: '' });
  // The place in the list is the place of the mount. A new name of the shell
  // does not move it in front of the name of the page.
  useEffect(() => {
    const own = entry.current;
    if (entries.length === 0) defaultTitle = document.title;
    entries.push(own);
    return () => {
      entries.splice(entries.indexOf(own), 1);
      showTitle();
    };
  }, []);
  useEffect(() => {
    entry.current.title = title;
    showTitle();
  }, [title]);
}
