import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';

const NAV_KEY = 'soc-ai:navCollapsed';
/** Below this width the sidebar is a drawer over the page: closed at the
 *  start, opened by the menu button of the top bar. At 390 px the open
 *  sidebar left the page 178 px, and the rail of 64 px still left the page
 *  326 px (dogfood 2026-12-15, review M1). The stored choice of the operator
 *  does not apply here. */
export const DRAWER_SCREEN = '(max-width: 639px)';
/** Below this width, and with no choice of the operator, the sidebar starts
 *  as the rail of 64 px. At 768 px the open sidebar took 212 px of the
 *  window (review G3). */
export const RAIL_SCREEN = '(max-width: 899px)';

/** The id of the sidebar, the target of the menu button of the top bar. */
export const SIDEBAR_ID = 'shell-sidebar';

function mediaMatches(query: string): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  return window.matchMedia(query).matches;
}

/** Whether a media query matches, kept current as the window changes. With
 *  no matchMedia, as in a test, nothing matches. */
function useScreen(query: string): boolean {
  const [on, setOn] = useState(() => mediaMatches(query));
  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const list = window.matchMedia(query);
    const update = () => setOn(list.matches);
    update();
    // An old engine has addListener only.
    if (typeof list.addEventListener === 'function') {
      list.addEventListener('change', update);
      return () => list.removeEventListener('change', update);
    }
    list.addListener?.(update);
    return () => list.removeListener?.(update);
  }, [query]);
  return on;
}

function readStoredNav(): '1' | '0' | null {
  try {
    const stored = localStorage.getItem(NAV_KEY);
    return stored === '1' || stored === '0' ? stored : null;
  } catch {
    return null;
  }
}

interface ShellState {
  /** The sidebar shows as the rail of 64 px. Always false in drawer mode:
   *  the drawer holds the whole sidebar. */
  collapsed: boolean;
  /** The rail toggles between 64 and 212 px. In drawer mode the press opens
   *  or closes the drawer, and the store keeps no choice. */
  toggleNav: () => void;
  /** True below 640 px: the sidebar is a drawer over the page, and it takes
   *  no room in the row of the shell. */
  drawer: boolean;
  /** The drawer is open. Always false out of drawer mode. */
  drawerOpen: boolean;
  openDrawer: () => void;
  closeDrawer: () => void;
  paletteOpen: boolean;
  openPalette: () => void;
  closePalette: () => void;
  togglePalette: () => void;
  /** True when ANY modal surface is open (drawer(s) or the palette). Generalizes
   * `paletteOpen` so keyboard layers can disarm on any modal. */
  modalOpen: boolean;
  /** How many modal surfaces are open. The Ask soc-ai panel compares it with
   *  the count at its own open, so Escape goes to the newest layer. */
  modalCount: number;
  /** Increment/decrement the open-modal count. Drawers + palette call these on
   * open/close so `modalOpen` reflects the whole modal stack. */
  pushModal: () => void;
  popModal: () => void;
  ws: string;
  setWs: (w: string) => void;
  /** triggered by command palette / bulk bar to kick the alerts auto-triage strip */
  triageNonce: number;
  requestTriage: () => void;
  /** The name a person reads for the record a page shows, keyed by the route
   *  key. The top bar shows the name in place of the key. A machine page set
   *  it, because the top bar read "agent:<uuid>" over a page titled with the
   *  machine name. */
  crumbName: CrumbName | null;
  setCrumbName: (value: CrumbName | null) => void;
  /** True while an object page shows its skeleton (`useHoldCrumb`). The
   *  top bar then shows a dim bar in place of the record, because the page
   *  has not reported its name yet. The bar read the raw id and then the
   *  name a moment later (review 2026-12-06, shell-w2). */
  crumbHeld: boolean;
  /** Add one hold (+1) or take one away (-1). */
  holdCrumb: (delta: 1 | -1) => void;
  /** The in-shell page the analyst was on before this one, with its search,
   *  or null on the first page of a visit. A back link reads it: the
   *  investigation page said "Back to Alerts" to an analyst who came from
   *  Investigations. Pages that open a record default to their own list
   *  when it is null. */
  previousPage: PreviousPage | null;
  setPreviousPage: (value: PreviousPage | null) => void;
  /** The keyboard shortcut sheet, opened from the command palette. */
  shortcutsOpen: boolean;
  openShortcuts: () => void;
  closeShortcuts: () => void;
}

/** The page before this one: where a back link goes, and the words on it. */
export interface PreviousPage {
  /** The path with its search, e.g. "/alerts?range=30d". */
  path: string;
  /** The page name for the link, e.g. "Alerts", "Hunt", "Lead 18". */
  label: string;
}

/** A route key and the name to show for it. */
export interface CrumbName {
  key: string;
  name: string;
  /** The name of the page, when the route alone does not tell it. The entity
   *  route serves an external address, a user and a domain. */
  page?: string;
  /** The whole text of a name that the page cut, for the hover of the top
   *  bar. The hunt page cuts a long title (O13). */
  title?: string;
}

const Ctx = createContext<ShellState | null>(null);

export function ShellProvider({ children }: { children: ReactNode }) {
  const [stored, setStored] = useState<'1' | '0' | null>(readStoredNav);
  const drawer = useScreen(DRAWER_SCREEN);
  const railDefault = useScreen(RAIL_SCREEN);
  const [drawerOpenRaw, setDrawerOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [modalCount, setModalCount] = useState(0);
  const [ws, setWs] = useState('');
  const [triageNonce, setTriageNonce] = useState(0);
  const [crumbName, setCrumbName] = useState<CrumbName | null>(null);
  const [crumbHolds, setCrumbHolds] = useState(0);
  const [previousPage, setPreviousPage] = useState<PreviousPage | null>(null);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);

  // The form of the sidebar. In drawer mode the drawer holds the whole
  // sidebar, so it is never the rail. Else the choice of the operator wins,
  // and with no choice a window under 900 px starts with the rail. The
  // default goes to no store, and a resize moves the default only.
  const collapsed = drawer ? false : stored !== null ? stored === '1' : railDefault;
  const drawerOpen = drawer && drawerOpenRaw;
  // A window that grows out of drawer mode forgets the open drawer, so a
  // later narrow window starts with the drawer closed.
  useEffect(() => {
    if (!drawer) setDrawerOpen(false);
  }, [drawer]);
  const openDrawer = useCallback(() => setDrawerOpen(true), []);
  const closeDrawer = useCallback(() => setDrawerOpen(false), []);

  const toggleNav = useCallback(() => {
    if (drawer) {
      setDrawerOpen((o) => !o);
      return;
    }
    const next = collapsed ? '0' : '1';
    setStored(next);
    try {
      localStorage.setItem(NAV_KEY, next);
    } catch {
      /* ignore */
    }
  }, [drawer, collapsed]);

  const openPalette = useCallback(() => setPaletteOpen(true), []);
  const closePalette = useCallback(() => setPaletteOpen(false), []);
  const togglePalette = useCallback(() => setPaletteOpen((o) => !o), []);
  const requestTriage = useCallback(() => setTriageNonce((n) => n + 1), []);
  const pushModal = useCallback(() => setModalCount((n) => n + 1), []);
  const popModal = useCallback(() => setModalCount((n) => Math.max(0, n - 1)), []);
  const openShortcuts = useCallback(() => setShortcutsOpen(true), []);
  const holdCrumb = useCallback((delta: 1 | -1) => setCrumbHolds((n) => Math.max(0, n + delta)), []);
  const crumbHeld = crumbHolds > 0;
  const closeShortcuts = useCallback(() => setShortcutsOpen(false), []);
  // Palette is tracked by its own flag; OR it in so an empty modal count with the
  // palette open still reads as "a modal is open".
  const modalOpen = modalCount > 0 || paletteOpen;

  const value = useMemo<ShellState>(
    () => ({
      collapsed,
      toggleNav,
      drawer,
      drawerOpen,
      openDrawer,
      closeDrawer,
      paletteOpen,
      openPalette,
      closePalette,
      togglePalette,
      modalOpen,
      modalCount,
      pushModal,
      popModal,
      ws,
      setWs,
      triageNonce,
      requestTriage,
      crumbName,
      setCrumbName,
      crumbHeld,
      holdCrumb,
      previousPage,
      setPreviousPage,
      shortcutsOpen,
      openShortcuts,
      closeShortcuts,
    }),
    [
      crumbName,
      crumbHeld,
      holdCrumb,
      previousPage,
      shortcutsOpen,
      openShortcuts,
      closeShortcuts,
      collapsed,
      toggleNav,
      drawer,
      drawerOpen,
      openDrawer,
      closeDrawer,
      paletteOpen,
      openPalette,
      closePalette,
      togglePalette,
      modalOpen,
      modalCount,
      pushModal,
      popModal,
      ws,
      triageNonce,
      requestTriage,
    ]
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useShell(): ShellState {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error('useShell must be used within ShellProvider');
  return ctx;
}

/** The shell, or null outside one. A page that only reports to the shell, and
 *  that tests mount without it, reads this one. */
export function useOptionalShell(): ShellState | null {
  return useContext(Ctx);
}

/**
 * Hold the record of the top bar crumb while `active`: the top bar shows a
 * dim bar of fixed width until the page reports its name. The skeleton of
 * an object page calls it, so the hold ends when the page shows its record,
 * its not-found answer or its error.
 *
 * The hold starts before the paint, so the raw id never shows for a frame.
 * It ends in a passive effect, the same flush as the `setCrumbName` of the
 * page that replaces the skeleton, so the name and the end of the hold land
 * in one render and the raw id does not show between them.
 */
export function useHoldCrumb(active = true): void {
  const hold = useContext(Ctx)?.holdCrumb;
  useLayoutEffect(() => {
    if (hold && active) hold(1);
  }, [hold, active]);
  useEffect(() => {
    if (!hold || !active) return;
    return () => hold(-1);
  }, [hold, active]);
}
