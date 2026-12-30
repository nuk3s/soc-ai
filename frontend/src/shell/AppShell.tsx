import { Suspense, lazy, useEffect, useRef, useState, type ReactNode } from 'react';
import { RefreshCw, X } from 'lucide-react';
import { Outlet, useLocation } from 'react-router-dom';
import { ErrorBoundary } from '../components/ErrorBoundary';
import { ShellFlowDrawer } from '../components/ShellFlowDrawer';
import {
  SelectionBarProvider,
  SelectionBarReserve,
  SelectionBarSlot,
  useSelectionBarHeight,
} from '../components/SelectionBar';
import { RouteFallback } from '../components/States';
import { ChatProvider, useChat } from '../lib/chatScope';
import { DemoBanner, DemoProvider, useDemoStatus } from '../lib/demo';
import { NeedsYouProvider } from '../lib/needsYou';
import { SystemStateProvider } from '../lib/systemState';
import { ToastProvider, ToastReserve } from '../lib/toast';
import { isMachineKey } from '../lib/machineKey';
import { usePageStartsAtTop } from '../lib/pageScroll';
import { useTabTitle } from '../lib/useTabTitle';
import { useUpdateCheck } from '../lib/useUpdateCheck';
import { TourProvider } from '../tours/TourProvider';
import { GeneratedPasswordBanner } from './GeneratedPasswordBanner';
import { crumbFor } from './pages';
import { useGoKeys } from './pageKeys';
import { PreviousPageTracker } from './PreviousPageTracker';
import { ShortcutSheet } from './ShortcutSheet';
import { SessionProvider, useSession } from './Session';
import { useOptionalShell, useShell } from './ShellContext';
import { Sidebar } from './Sidebar';
import { Topbar } from './Topbar';
import { Button } from '../components/ui/Button';

// The command palette and the Ask soc-ai panel load on first use, so their
// code stays out of the entry chunk (review 1, C4, src/lib/entryBudget.ts).
const CommandPalette = lazy(() => import('./CommandPalette').then((m) => ({ default: m.CommandPalette })));
const AskPanel = lazy(() => import('../components/AskPanel').then((m) => ({ default: m.AskPanel })));

/** The keys that open the command palette before its code is loaded: Ctrl K,
 *  Cmd K and "/" outside a text field. The first open loads the palette, and
 *  the palette then keeps its own keys. */
export function LazyCommandPalette() {
  const { paletteOpen, openPalette } = useShell();
  const [wanted, setWanted] = useState(false);
  useEffect(() => {
    if (paletteOpen) setWanted(true);
  }, [paletteOpen]);
  useEffect(() => {
    if (wanted) return;
    const onKey = (e: KeyboardEvent) => {
      const mod = e.metaKey || e.ctrlKey;
      const tag = (e.target as HTMLElement | null)?.tagName ?? '';
      const onLogin = window.location.hash.includes('login') || window.location.pathname.includes('login');
      if ((mod && (e.key === 'k' || e.key === 'K')) || (e.key === '/' && !/INPUT|TEXTAREA/.test(tag) && !onLogin)) {
        e.preventDefault();
        openPalette();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [wanted, openPalette]);
  if (!wanted) return null;
  return (
    <Suspense fallback={null}>
      <CommandPalette />
    </Suspense>
  );
}

/** The Ask soc-ai panel, loaded on its first open. A closed panel loads no
 *  code and sends no request. */
function LazyAskPanel() {
  const open = useChat()?.open ?? false;
  if (!open) return null;
  return (
    <Suspense fallback={null}>
      <AskPanel />
    </Suspense>
  );
}

/** The routed screen, held back until /me answers. A screen's own reads are
 *  protected endpoints too, so an unauthenticated visit must not mount it. */
function GatedOutlet() {
  const { status } = useSession();
  if (status === 'pending') return <RouteFallback />;
  return <Outlet />;
}

/** One read of the needs-you count for the sidebar, the bell and the home
 *  page, held until /me answers like every other protected read. One read of
 *  the system state for the Operator entry and the situation strip. */
function SessionNeedsYou({ children }: { children: ReactNode }) {
  const ready = useSession().status === 'ready';
  return (
    <NeedsYouProvider enabled={ready}>
      <SystemStateProvider enabled={ready}>{children}</SystemStateProvider>
    </NeedsYouProvider>
  );
}

/** The one chat panel's state. Its /about read waits for /me like every
 *  other protected read. */
function SessionChat({ children }: { children: ReactNode }) {
  const ready = useSession().status === 'ready';
  return <ChatProvider aboutReady={ready}>{children}</ChatProvider>;
}

/** The tab title of a path: the name of its page, the name of the breadcrumb
 *  and of the sidebar. A host page and an entity page name the record. */
export function shellTabTitle(pathname: string, search: string): string {
  const { crumb, crumb2 } = crumbFor(pathname, search);
  const [, first] = pathname.split('/');
  // One investigation, until the page names it with the rule.
  if (first === 'investigation') return 'Investigation';
  if ((first !== 'hosts' && first !== 'entity') || !crumb2) return crumb;
  // A machine key is no name: "agent:6fcd1e93". The host page names the
  // machine once it has read it.
  return isMachineKey(crumb2) ? crumb : crumb2;
}

/**
 * The tab title of every page. Most tabs read the one title of index.html,
 * and an analyst with an Alerts tab and a Hosts tab could not tell them apart
 * (usability study 2026-11-22, A10). The shell names the page. A page that
 * calls useTabTitle names its record, and that title wins: this element is
 * before the page in the tree, so its effect runs first.
 */
/** The page keys: "g" then a letter (shell/pageKeys.ts). */
function ShellGoKeys() {
  useGoKeys();
  return null;
}

function ShellTabTitle() {
  const { pathname, search } = useLocation();
  useTabTitle(shellTabTitle(pathname, search));
  return null;
}

/**
 * The column of the top bar and the page. While the Ask soc-ai panel is open
 * and the column keeps about 1000 px beside it, the column ends at the left
 * edge of the panel, so the top bar and the page reflow beside it (review
 * 2026-12-05, system-17 and shell-r1). That is a viewport of 1652 px with the
 * sidebar open and 1440 px with the sidebar collapsed. Below that the column
 * would fall under the narrowest width that a page supports, so the panel
 * lies over the page (AskPanel, ASK_DOCK_MIN_PX and
 * ASK_DOCK_MIN_COLLAPSED_PX). A page with the class `beside-ask` takes a margin
 * of its own below that (index.css). The margin moves with the slide of the panel.
 */
export function ShellColumn({ children }: { children: ReactNode }) {
  const docked = useChat()?.open ?? false;
  const navCollapsed = useOptionalShell()?.collapsed ?? false;
  return (
    <div
      data-testid="shell-column"
      data-ask-docked={docked ? '' : undefined}
      data-nav-collapsed={navCollapsed ? '' : undefined}
      // The margin is the pair of rules .shell-column[data-ask-docked] of
      // index.css: the width of the panel, at 1652 px and more, or at 1440 px
      // and more with the sidebar collapsed.
      className="shell-column flex min-w-0 flex-1 flex-col transition-[margin] duration-240 ease-out"
    >
      {children}
    </div>
  );
}

/** The id of the scrolling content of the shell, the target of the skip link. */
export const MAIN_CONTENT_ID = 'main-content';

/**
 * The first stop of the Tab key: a link that moves the focus to the page.
 * It shows only while it has the focus. Without it, 22 Tab presses came
 * before the first control of a page (review 2026-12-06, shell-w9). The link
 * moves the focus and leaves the address as it is, because the Settings page
 * reads the hash of the address.
 */
function SkipToPage() {
  return (
    <a
      href={`#${MAIN_CONTENT_ID}`}
      data-testid="skip-to-page"
      onClick={(e) => {
        e.preventDefault();
        document.getElementById(MAIN_CONTENT_ID)?.focus();
      }}
      className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-[70] focus:rounded-control focus:border focus:border-border-strong focus:bg-surface-card focus:px-3 focus:py-1.5 focus:text-body focus:font-medium focus:text-text focus:shadow-drawer"
    >
      Skip to the page
    </a>
  );
}

/** The keys that scroll a page and that no row key takes. */
const SCROLL_KEYS = new Set([' ', 'PageDown', 'PageUp', 'Home', 'End']);
/** A control that keeps the focus over a change of page: a field or a dialog. */
const KEEPS_FOCUS = 'input, textarea, select, [contenteditable="true"], [role="dialog"]';

/**
 * The scroll keys of a page. The window does not scroll, only `main` does, so
 * PageDown, Space and End did nothing until a press in the page.
 *
 * - A change of page takes the focus from the control that opened it, such as
 *   a link of the sidebar, and gives it to `main`. An open modal goes first:
 *   the menu of a phone returns the focus to its button as it closes.
 * - With the focus on no control, a scroll key lends it to `main`, and the
 *   browser then scrolls `main` with that key. The release of the key takes the
 *   focus back: the row keys, the confirms and Escape read "no control" as their
 *   own, and Enter on the highlighted row of Needs you did nothing after a
 *   PageDown. The focus does not move at the load, so the first Tab still finds
 *   the skip link.
 */
function PageScrollFocus() {
  const { pathname } = useLocation();
  const { modalOpen } = useShell();
  const seen = useRef(pathname);
  useEffect(() => {
    if (modalOpen || seen.current === pathname) return;
    seen.current = pathname;
    const main = document.getElementById(MAIN_CONTENT_ID);
    const active = document.activeElement;
    if (!main || !active || active === document.body) return;
    if (main.contains(active) || active.closest(KEEPS_FOCUS)) return;
    main.focus({ preventScroll: true });
  }, [pathname, modalOpen]);
  useEffect(() => {
    if (modalOpen) return;
    let lent = false;
    const onKey = (e: KeyboardEvent) => {
      if (!SCROLL_KEYS.has(e.key) || e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) return;
      const active = document.activeElement;
      if (active && active !== document.body) return;
      document.getElementById(MAIN_CONTENT_ID)?.focus({ preventScroll: true });
      lent = true;
    };
    const onRelease = () => {
      if (!lent) return;
      lent = false;
      const main = document.getElementById(MAIN_CONTENT_ID);
      if (document.activeElement === main) main?.blur();
    };
    window.addEventListener('keydown', onKey);
    window.addEventListener('keyup', onRelease);
    return () => {
      window.removeEventListener('keydown', onKey);
      window.removeEventListener('keyup', onRelease);
    };
  }, [modalOpen]);
  return null;
}

/** Each page starts at the top of `main`, which holds every page (lib/pageScroll.ts). */
function PageStart() {
  usePageStartsAtTop(MAIN_CONTENT_ID);
  return null;
}

/** Deploy-under-open-tab notice (useUpdateCheck): persistent but
 *  non-blocking, styled after the Dashboard connection banner. It sits
 *  under the Ask soc-ai panel (z-45), which would otherwise lose its Send
 *  button under the notice. It sits above the bulk bar at the bottom of the
 *  window, so it covers no control of the bar. */
function UpdateNotice({ onDismiss }: { onDismiss: () => void }) {
  const bar = useSelectionBarHeight();
  return (
    <div
      role="status"
      // --page-bar is the room of the unsaved bar of Settings (Config.tsx).
      style={{ bottom: `calc(1rem + ${bar}px)`, marginBottom: 'var(--page-bar, 0px)' }}
      className="fixed right-4 z-[44] flex max-w-[360px] items-start gap-2.5 rounded-panel border border-border-strong bg-surface-card px-4 py-3 text-body shadow-drawer"
    >
      <span className="mt-px flex flex-shrink-0 text-accent">
        <RefreshCw size={15} />
      </span>
      <div className="min-w-0 flex-1">
        <div className="font-semibold text-text-2">soc-ai was updated</div>
        <div className="mt-0.5 text-meta leading-[1.5] text-dim">
          Reload for the latest version.
        </div>
        <Button variant="primary" size="sm" onClick={() => window.location.reload()} className="mt-2">
          Reload
        </Button>
      </div>
      <Button
        variant="quiet"
        size="sm"
        onClick={onDismiss}
        aria-label="Dismiss"
        icon={<X size={14} />}
        className="-mr-1.5 -mt-1 px-1.5"
      />
    </div>
  );
}

/** The global authenticated shell: sidebar + topbar + scrolling content. */
export function AppShell() {
  const update = useUpdateCheck();
  const demo = useDemoStatus();
  const location = useLocation();
  return (
    <DemoProvider demo={demo}>
      <ToastProvider>
      <SessionProvider>
      <SessionNeedsYou>
      <SessionChat>
      {/* The tours: the welcome tour, the page tours and the "?" menu that
          opens them. Inside the session, so the state read waits for /me. */}
      <TourProvider>
      {/* The window is a column: the demo banner, then the row of the
          shell. The banner grows with its text on a narrow window, and the
          row takes the rest. A fixed 36 px cut the second line of the banner
          under 900 px (review G3). */}
      <div data-testid="shell-frame" className="flex h-screen flex-col overflow-hidden">
      {/* Demo honesty banner: pinned above the shell on EVERY screen, never
          dismissible. Absent (and the DOM untouched) outside demo mode. */}
      {demo && <DemoBanner />}
      {/* The slot of the one bulk bar, at the end of the column of the page.
          The toast and the notice of an update read its height. */}
      <SelectionBarProvider>
      <div className="flex min-h-0 flex-1 overflow-hidden">
        <ShellTabTitle />
        <ShellGoKeys />
        <SkipToPage />
        <PageScrollFocus />
        <Sidebar />
        <ShellColumn>
          <Topbar />
          {/* The generated admin password is still in use (H1-D5). Shown on
              every page until the password changes. */}
          <GeneratedPasswordBanner />
          {/* Bottom padding keeps the last row of a screen clear of the
              update notice, which floats at the bottom right. */}
          <main
            id={MAIN_CONTENT_ID}
            tabIndex={-1}
            className="relative flex-1 overflow-y-auto pb-20 focus:outline-none"
          >
            {/* Before the page, so the page can put its own place back. */}
            <PageStart />
            {/* Boundary inside the shell so lazily-loaded screens don't unmount
                the sidebar/topbar while their chunk loads; the ErrorBoundary
                keeps a crashing screen (render error, dead chunk after a deploy)
                from unmounting the shell — the card renders in the content pane.
                Keyed by pathname so navigating away from a crashed route remounts
                a clean boundary (the crash doesn't wedge every other screen). */}
            <Suspense fallback={<RouteFallback />}>
              <ErrorBoundary key={location.pathname}>
                <GatedOutlet />
              </ErrorBoundary>
            </Suspense>
            {/* The space that keeps each row in place when the bulk bar
                closes at the end of a list (SelectionBar). */}
            <SelectionBarReserve />
          </main>
          {/* The band of a toast that does not close by itself, such as a
              failed write. The page ends above it, so the toast covers no
              row action (walk 2026-12-13, 1d). */}
          <ToastReserve />
          {/* The one bulk bar of a list with a selection, at the bottom of
              the window. It is in the flow of the column, so the page ends
              above it and a tick moves no row (bulk-chat round 2). */}
          <SelectionBarSlot />
        </ShellColumn>
        {/* The one chat. Every page opens it from the top bar. */}
        <LazyAskPanel />
        <LazyCommandPalette />
        <ShortcutSheet />
        {/* How this flows, over the page that holds the link. */}
        <ShellFlowDrawer />
        <PreviousPageTracker />
        {update.stale && <UpdateNotice onDismiss={update.dismiss} />}
      </div>
      </SelectionBarProvider>
      </div>
      </TourProvider>
      </SessionChat>
      </SessionNeedsYou>
      </SessionProvider>
      </ToastProvider>
    </DemoProvider>
  );
}
