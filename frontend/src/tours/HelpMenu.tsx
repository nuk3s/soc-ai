import { ExternalLink, HelpCircle } from 'lucide-react';
import { Suspense, lazy, useEffect, useId, useRef, useState } from 'react';
import type { KeyboardEvent as ReactKeyboardEvent, ReactNode } from 'react';
import { useLocation } from 'react-router-dom';
import { getAbout, getChangedSettings, getMe } from '../lib/api';
import { releaseNotesUrl } from '../lib/docsSite';
import { lastError } from '../lib/lastError';
import type { AboutInfo, Me } from '../lib/types';
import { GUIDE_URL } from '../shell/pages';
import { useShell } from '../shell/ShellContext';
import { presentSteps } from './anchors';
import { useTours } from './TourProvider';

// The glossary loads on its first open, so its text stays out of the first
// download of the console.
const GlossaryDrawer = lazy(() => import('./GlossaryDrawer').then((m) => ({ default: m.GlossaryDrawer })));

/** How often the open menu looks for the controls of the page tour. */
const LOOK_MS = 250;

// The report text and its box load on demand for the same reason.
const loadTestReport = () => import('../lib/testReport');
const TestReportBox = lazy(() => import('./TestReportBox').then((m) => ({ default: m.TestReportBox })));

/** The longest wait of a press for the facts of the report. A tester needs the
 *  report most when the API does not answer. The browser also permits a copy
 *  only for a few seconds after the press. */
const REPORT_WAIT_MS = 2500;

/**
 * The "?" in the top bar: a menu of help.
 *
 * - Tour this page: the tour of the current page. Off on a page with no tour,
 *   and off while the page shows no control of its tour.
 * - Tour soc-ai from the start: the welcome tour. Page tours keep their state.
 *
 * - About soc-ai: the first-visit card again.
 *
 * No tour starts by itself, so this menu is the one way to open a tour.
 *
 * - Keyboard shortcuts: the shortcut sheet.
 * - Glossary: one plain sentence for each term of the console, in a drawer.
 * - Open the guide on the docs site: the console guide on the docs site, in a new tab.
 * - Release notes: the notes of the running version, in a new tab.
 * - Copy test report: the facts of this tab for a report, as text. The menu
 *   stays open, so the item can state that the text is copied.
 *
 * The menu works in an automated browser too, so a check can open a tour on
 * purpose. It is a menu button: Enter, Space and the arrow keys open it, the
 * arrow keys, Home and End move, Escape closes it and returns the focus to the
 * button, and Tab closes it.
 */
export function HelpMenu() {
  const tours = useTours();
  const { openShortcuts } = useShell();
  const [open, setOpen] = useState(false);
  const [glossaryOpen, setGlossaryOpen] = useState(false);
  // The report that the browser did not copy.
  const [reportText, setReportText] = useState<string | null>(null);
  const btnRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const menuId = useId();
  // Where the first focus goes when the menu opens: the first or the last item.
  const focusOnOpen = useRef<'first' | 'last'>('first');

  const items = (): HTMLElement[] =>
    Array.from(menuRef.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? []);

  const close = (refocus: boolean) => {
    setOpen(false);
    if (refocus) btnRef.current?.focus();
  };

  // Load the tours when the menu opens, so the menu knows the tour of the page.
  const ensureLoaded = tours?.ensureLoaded;
  useEffect(() => {
    if (open) ensureLoaded?.();
  }, [open, ensureLoaded]);

  // The running version names its release notes. Read once, when the menu
  // first opens. With no answer the entry opens the changelog.
  const [version, setVersion] = useState<string | null>(null);
  const askedVersion = useRef(false);
  useEffect(() => {
    if (!open || askedVersion.current) return;
    askedVersion.current = true;
    getAbout({ noteFailure: false })
      .then((a) => setVersion(a.version || null))
      .catch(() => setVersion(null));
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const list = items();
    (focusOnOpen.current === 'last' ? list[list.length - 1] : list[0])?.focus();
    const onDown = (e: MouseEvent) => {
      const t = e.target as Node | null;
      if (t && (menuRef.current?.contains(t) || btnRef.current?.contains(t))) return;
      setOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    return () => document.removeEventListener('mousedown', onDown);
  }, [open]);

  const onMenuKey = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    const list = items();
    const at = list.indexOf(document.activeElement as HTMLElement);
    const move = (i: number) => {
      e.preventDefault();
      list[(i + list.length) % list.length]?.focus();
    };
    switch (e.key) {
      case 'ArrowDown':
        move(at + 1);
        break;
      case 'ArrowUp':
        move(at - 1);
        break;
      case 'Home':
        move(0);
        break;
      case 'End':
        move(list.length - 1);
        break;
      case 'Escape':
        e.preventDefault();
        e.stopPropagation();
        close(true);
        break;
      case 'Tab':
        close(false);
        break;
    }
  };

  const onButtonKey = (e: ReactKeyboardEvent<HTMLButtonElement>) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      focusOnOpen.current = e.key === 'ArrowUp' ? 'last' : 'first';
      setOpen(true);
    }
  };

  const run = (fn: () => void) => () => {
    setOpen(false);
    fn();
  };

  // Settings of the demo has a tour and shows none of its controls, so the
  // item was on and no tour started (walk 2026-12-22, card-3). A page that
  // still loads gets its controls later, so the open menu looks again.
  const pageTour = tours?.pageTour;
  const [canStart, setCanStart] = useState(false);
  useEffect(() => {
    if (!open || !pageTour) return;
    const look = () => setCanStart(presentSteps(pageTour.steps).length > 0);
    look();
    const timer = window.setInterval(look, LOOK_MS);
    return () => window.clearInterval(timer);
  }, [open, pageTour]);

  return (
    <div className="relative flex-none">
      <button
        ref={btnRef}
        type="button"
        data-tour="help"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        aria-label="Help"
        title="Help: tours, keyboard shortcuts and the guide"
        onClick={() => {
          focusOnOpen.current = 'first';
          setOpen((o) => !o);
        }}
        onKeyDown={onButtonKey}
        className="flex h-8 w-8 items-center justify-center rounded-control border border-border-2 text-dim hover:border-border-strong hover:text-text"
      >
        <HelpCircle size={16} />
      </button>
      {open && (
        <div
          ref={menuRef}
          id={menuId}
          role="menu"
          aria-label="Help"
          onKeyDown={onMenuKey}
          className="absolute right-0 top-10 z-[33] w-[248px] animate-fadeUp rounded-panel border border-border-input bg-surface-card p-1.5 shadow-dropdown"
        >
          {tours && (
            <>
              <MenuItem
                disabled={!pageTour || !canStart}
                hint={
                  !pageTour
                    ? 'This page has no tour.'
                    : canStart
                      ? undefined
                      : 'The page does not show the controls of its tour.'
                }
                onSelect={run(() => tours.startPageTour(btnRef.current))}
              >
                Tour this page
              </MenuItem>
              <MenuItem
                hint="The welcome tour of the main controls."
                onSelect={run(() => tours.startFromBeginning(btnRef.current))}
              >
                Tour soc-ai from the start
              </MenuItem>
              <MenuItem
                hint="What soc-ai and its model do."
                onSelect={run(() => tours.showIntroCard(btnRef.current))}
              >
                About soc-ai
              </MenuItem>
            </>
          )}
          <MenuItem onSelect={run(openShortcuts)}>Keyboard shortcuts</MenuItem>
          <MenuItem hint="Each term of the console in one sentence." onSelect={run(() => setGlossaryOpen(true))}>
            Glossary
          </MenuItem>
          <a
            role="menuitem"
            tabIndex={-1}
            href={GUIDE_URL}
            target="_blank"
            rel="noopener noreferrer"
            onClick={() => setOpen(false)}
            className="flex w-full items-center gap-2 rounded-control px-2.5 py-2 text-left text-body text-text-2 outline-none hover:bg-surface-3 focus:bg-surface-3"
          >
            <span className="flex-1">Open the guide on the docs site</span>
            <span className="flex text-faint" aria-hidden="true">
              <ExternalLink size={12} />
            </span>
          </a>
          <a
            role="menuitem"
            tabIndex={-1}
            href={releaseNotesUrl(version)}
            target="_blank"
            rel="noopener noreferrer"
            data-testid="help-release-notes"
            onClick={() => setOpen(false)}
            className="flex w-full items-center gap-2 rounded-control px-2.5 py-2 text-left text-body text-text-2 outline-none hover:bg-surface-3 focus:bg-surface-3"
          >
            <span className="flex-1">Release notes</span>
            <span className="flex text-faint" aria-hidden="true">
              <ExternalLink size={12} />
            </span>
          </a>
          <CopyTestReportItem
            onRefused={(text) => {
              setOpen(false);
              setReportText(text);
            }}
          />
        </div>
      )}
      {glossaryOpen && (
        <Suspense fallback={null}>
          <GlossaryDrawer open onClose={() => setGlossaryOpen(false)} returnFocusRef={btnRef} />
        </Suspense>
      )}
      {reportText !== null && (
        <Suspense fallback={null}>
          <TestReportBox text={reportText} onClose={() => setReportText(null)} returnFocusRef={btnRef} />
        </Suspense>
      )}
    </div>
  );
}

interface ReportReads {
  script: ReturnType<typeof loadTestReport>;
  about: Promise<AboutInfo>;
  me: Promise<Me>;
  names: Promise<string[]>;
}

/** The value of a read, or undefined when it fails or takes too long from now. */
function settle<T>(read: Promise<T>): Promise<T | undefined> {
  return Promise.race([
    read.catch(() => undefined),
    new Promise<undefined>((resolve) => window.setTimeout(() => resolve(undefined), REPORT_WAIT_MS)),
  ]);
}

/**
 * "Copy test report". The reads start when the menu opens, so a press copies
 * at once. The wait for them has its limit from the press. The last error is
 * read at the press too, because a call can fail while the menu is open. The
 * reads of the report note no failure (noteFailure in api.ts).
 */
function CopyTestReportItem({ onRefused }: { onRefused: (text: string) => void }) {
  const { pathname, search } = useLocation();
  const [copied, setCopied] = useState(false);
  // The script of the report did not load, for example after an upgrade.
  const [failed, setFailed] = useState(false);
  const reads = useRef<ReportReads | null>(null);
  const alive = useRef(true);
  const timer = useRef<number>();

  useEffect(() => {
    alive.current = true;
    reads.current ??= {
      script: loadTestReport(),
      about: getAbout({ noteFailure: false }),
      me: getMe({ noteFailure: false }),
      names: getChangedSettings(),
    };
    // A failed read shows at the press, not as an unhandled error.
    for (const read of Object.values(reads.current)) read.catch(() => undefined);
    return () => {
      alive.current = false;
      window.clearTimeout(timer.current);
    };
  }, []);

  const copy = async () => {
    if (!reads.current) return;
    const error = lastError();
    const { script, ...facts } = reads.current;
    const [{ testReportText }, about, me, names] = await Promise.all([
      script,
      settle(facts.about),
      settle(facts.me),
      settle(facts.names),
    ]);
    const text = testReportText({
      version: about?.version ?? null,
      commit: about ? (about.commit ?? null) : undefined,
      role: me?.role ?? null,
      changedSettings: names ?? null,
      pathname,
      search,
      userAgent: navigator.userAgent,
      width: window.innerWidth,
      height: window.innerHeight,
      lastError: error,
      now: new Date(),
    });
    try {
      // The clipboard is undefined on a plain-http address, so this throws too.
      await navigator.clipboard.writeText(text);
    } catch {
      if (alive.current) onRefused(text);
      return;
    }
    if (!alive.current) return;
    setCopied(true);
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setCopied(false), 1500);
  };

  return (
    <MenuItem
      hint={
        failed
          ? 'The report did not load. Reload the page.'
          : 'The text has no alert content, no address and no host name.'
      }
      onSelect={() => void copy().catch(() => alive.current && setFailed(true))}
    >
      <span aria-live="polite">{copied ? 'Copied' : 'Copy test report'}</span>
    </MenuItem>
  );
}

function MenuItem({
  children,
  hint,
  disabled = false,
  onSelect,
}: {
  children: ReactNode;
  hint?: string;
  disabled?: boolean;
  onSelect: () => void;
}) {
  // The label names the item. The hint describes it, so a screen reader
  // reads the name first and the hint after.
  const labelId = useId();
  const hintId = useId();
  return (
    <button
      type="button"
      role="menuitem"
      tabIndex={-1}
      aria-disabled={disabled || undefined}
      aria-labelledby={labelId}
      aria-describedby={hint ? hintId : undefined}
      onClick={disabled ? undefined : onSelect}
      className="flex w-full flex-col items-start rounded-control px-2.5 py-2 text-left outline-none hover:bg-surface-3 focus:bg-surface-3 aria-disabled:cursor-default"
    >
      <span id={labelId} className={`text-body ${disabled ? 'text-faint' : 'text-text-2'}`}>
        {children}
      </span>
      {hint && (
        <span id={hintId} className="mt-0.5 text-micro leading-[1.4] text-faint">
          {hint}
        </span>
      )}
    </button>
  );
}
