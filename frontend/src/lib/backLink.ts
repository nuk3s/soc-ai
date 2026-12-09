import { useRef, type MouseEvent } from 'react';
import { useLocation, useNavigate, useNavigationType } from 'react-router-dom';

// ---------------------------------------------------------------------------
// The back link of an object page (review 2026-12-06, hunt-x12).
//
// The link "Hunts" on a lead page or a hunt page opened the list with its
// filter, at the top: the link is a PUSH, and the list puts its scroll place
// back only on a POP (lib/pageScroll.ts). Browser Back kept the place.
//
// When the analyst came to this page from the page that the link names, by
// a link (a PUSH), the page before in the history is that page. The press
// then goes one step back in the history, so the list opens at its place.
// A page that opened first in the tab, or by Back or Forward, keeps the plain
// link: the step back could leave the console or land on another page.
// ---------------------------------------------------------------------------

/** The entries of the history that belong to the page on screen. */
type PageEntries = { path: string; pushed: boolean; keys: string[] };

/** The click handler of a back link. `fromPrevious` is true when the link
 *  names the page that the analyst came from. */
export function useBackLinkClick(fromPrevious: boolean): (e: MouseEvent<HTMLAnchorElement>) => void {
  const navigate = useNavigate();
  const type = useNavigationType();
  const location = useLocation();
  // A link inside the page, such as the link of a finding, adds an entry for
  // the same page with a hash. One step back then stayed on the page, and the
  // analyst pressed the link two times (release 1.6.1, navigation check). The
  // page counts its own entries, and the press goes back past all of them.
  const entries = useRef<PageEntries | null>(null);
  const cur = entries.current;
  if (!cur || cur.path !== location.pathname) {
    // A PUSH to this page means the entry before it is the page it came from.
    entries.current = { path: location.pathname, pushed: type === 'PUSH', keys: [location.key] };
  } else if (cur.keys[cur.keys.length - 1] !== location.key) {
    const at = cur.keys.indexOf(location.key);
    if (type === 'REPLACE') cur.keys[cur.keys.length - 1] = location.key;
    else if (type === 'POP' && at >= 0) cur.keys.length = at + 1;
    else cur.keys.push(location.key);
  }
  return (e) => {
    const page = entries.current;
    if (!fromPrevious || !page || !page.pushed) return;
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    navigate(-page.keys.length);
  };
}
