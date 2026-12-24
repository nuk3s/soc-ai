// The banner of the demo with private copies: what the demo is, the state of
// the copy, "About this demo", and "Reset my copy". lib/demo.tsx loads this
// file only when the server says that the demo has copies, so the words stay
// out of the entry chunk (lib/entryBudget.ts).
import { useEffect, useId, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useLocation } from 'react-router-dom';
import { ApiError, getInvestigation, resetDemoCopy } from '../lib/api';
import { demoCopy, noteAction, readDemoStatus, rememberCopy, useDemoCopy, type DemoCopy } from '../lib/demoCopy';
import { clearReceipts } from '../lib/sessionReceipts';
import { useModalSurface } from '../lib/useModalSurface';
import { PressError } from './PressError';
import { Button } from './ui/Button';

export const DEMO_COPY_BANNER = [
  'Demo with sample data. Your actions change only your own copy.',
  'A script answers in place of a model.',
  'Do not type private data.',
] as const;

/** soc_ai/demo/guard.py DEMO_COPY_ENDED_NOTE. */
export const DEMO_COPY_ENDED_NOTE = 'Your copy ended. The demo shows the sample data again.';

/** The times are COPY_IDLE_SECONDS, COPY_LIFE_SECONDS, and COPY_EVICT_IDLE_SECONDS
 *  of soc_ai/demo/limits.py. The test of this file compares them. */
export const DEMO_ABOUT = [
  'Some investigations are recordings from a test grid, with corrections that make them agree with the sample data. A person or a script wrote the rest of the data.',
  'A new investigation uses a scripted model. Its searches, citations, and evidence checks run on the sample data.',
  'Your copy ends after 30 minutes with no action, after 2 hours, or when the demo restarts or sleeps.',
  'A full demo can end a copy after 5 minutes with no action.',
  'A real deployment uses your Security Onion grid and your model.',
] as const;

export const DEMO_RESET_TEXT =
  'The reset removes each change that you made. The sample data returns. The reset has no undo.';

/** The state of the copy in one sentence. */
export function copySentence({ copy, endsAt }: DemoCopy): string {
  if (copy === 'ended') return DEMO_COPY_ENDED_NOTE;
  if (copy === 'none') return 'You have no copy yet. Your first action makes one.';
  if (copy === 'unknown') return 'The demo did not state the condition of your copy yet.';
  const at = endsAt ? new Date(endsAt) : null;
  return at && !Number.isNaN(at.getTime())
    ? `You have a copy. If you do nothing more, it ends at ${at.toISOString().slice(11, 16)} UTC at the latest.`
    : 'You have a copy.';
}

/** How long after the stated end the page asks for the state of the copy. */
const AFTER_END_MS = 60_000;

/** A page that read the state of the copy a shorter time ago does not read it
 *  again at a route change or a focus. A copy lives longer than this with no action. */
const PAUSE_MS = 60_000;

/** What counts as an action of the visitor. The focus of the window, a visible
 *  tab, and a network that comes back are no actions: the browser causes them. */
const ACTIONS = ['pointerdown', 'pointermove', 'touchmove', 'wheel', 'keydown', 'input', 'click', 'popstate'];

/** Load the console with none of the marks of the copy that ended. */
function loadAgain(path?: string): void {
  rememberCopy(false);
  clearReceipts();
  if (path) window.location.assign(path);
  else window.location.reload();
}

/** Load the page again after the end of the copy. A record that only the copy had
 *  is gone, and its address opens "No such investigation". An investigation is the
 *  one record with an address that a visitor can make (soc_ai/demo/open_routes.py). */
async function loadAfterEnd(pathname: string, search: string): Promise<void> {
  const page = /^\/investigation\/([^/]+)/.exec(pathname);
  const id = page ? decodeURIComponent(page[1]) : pathname === '/alerts' && new URLSearchParams(search).get('drawer');
  const gone =
    !!id &&
    (await getInvestigation(id).then(
      () => false,
      (e: unknown) => e instanceof ApiError && e.status === 404,
    ));
  loadAgain(gone ? '/app/needs-you' : undefined);
}

export function DemoCopyBar() {
  const copy = useDemoCopy();
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState<'about' | 'reset' | null>(null);

  // The reads of lib/api then know whether the visitor did something. The load of
  // the page is an action too.
  useEffect(() => {
    const act = () => noteAction();
    act();
    const how = { capture: true, passive: true };
    for (const name of ACTIONS) window.addEventListener(name, act, how);
    return () => {
      for (const name of ACTIONS) window.removeEventListener(name, act, how);
      noteAction(Infinity);
    };
  }, []);

  // The copy can end while the page is open and sends nothing.
  useEffect(() => {
    if (copy.copy !== 'active' || !copy.endsAt) return;
    const wait = Date.parse(copy.endsAt) - Date.now();
    if (Number.isNaN(wait)) return;
    const timer = setTimeout(() => void readDemoStatus(), Math.max(wait, 0) + AFTER_END_MS);
    return () => clearTimeout(timer);
  }, [copy]);

  // A full demo ends an idle copy before the stated end. A read then gets the
  // sample data and no refusal, so the page asks for the state after a pause.
  // A tab of a page can change only the query, and a section only the fragment.
  const { pathname, search, hash } = useLocation();
  const readAt = useRef(0);
  useEffect(() => {
    readAt.current = Date.now();
  }, [copy]);
  useEffect(() => {
    const afterPause = () => {
      if (demoCopy().copy === 'active' && Date.now() - readAt.current > PAUSE_MS) void readDemoStatus();
    };
    afterPause();
    // The timers stand still while the computer sleeps, and the sign-in page
    // has no timer. The window gets the focus when the visitor comes back.
    window.addEventListener('focus', afterPause);
    return () => window.removeEventListener('focus', afterPause);
  }, [pathname, search, hash]);
  useEffect(() => {
    const shown = () => {
      if (!document.hidden && demoCopy().copy === 'active') void readDemoStatus();
    };
    document.addEventListener('visibilitychange', shown);
    // The copy can end while the network of the browser is down.
    window.addEventListener('online', shown);
    return () => {
      document.removeEventListener('visibilitychange', shown);
      window.removeEventListener('online', shown);
    };
  }, []);

  // A visible page with no move. The copy can end after its idle time, because
  // the reads of a timer do not keep it, and this read does not keep it either.
  // The sign-in page shows no record of the copy, so it gets no timer.
  const signIn = pathname === '/login';
  useEffect(() => {
    if (copy.copy !== 'active' || signIn) return;
    const timer = setInterval(() => {
      if (!document.hidden) void readDemoStatus();
    }, PAUSE_MS);
    return () => clearInterval(timer);
  }, [copy, signIn]);

  // An Undo of the copy that ended has no record any more.
  const ended = copy.copy === 'ended';
  useEffect(() => {
    if (ended) clearReceipts();
  }, [ended]);

  return (
    <div className="flex flex-wrap items-center justify-center gap-x-3 gap-y-1">
      {ended ? (
        <span data-testid="demo-copy-ended">{DEMO_COPY_ENDED_NOTE}</span>
      ) : (
        <span>
          {DEMO_COPY_BANNER[0]} {/* About this demo states it too, so a phone leaves it out. */}
          <span className="max-[699px]:hidden">{DEMO_COPY_BANNER[1]} </span>
          {DEMO_COPY_BANNER[2]}
        </span>
      )}
      <span className="flex flex-wrap items-center justify-center gap-x-2">
        {ended && (
          <Button
            size="sm"
            loading={loading}
            onClick={() => {
              setLoading(true);
              void loadAfterEnd(pathname, search);
            }}
          >
            Load the page again
          </Button>
        )}
        <Button
          size="sm"
          variant="quiet"
          onClick={() => {
            void readDemoStatus();
            setOpen('about');
          }}
        >
          About this demo
        </Button>
        {copy.copy === 'active' && (
          <Button size="sm" variant="quiet" onClick={() => setOpen('reset')}>
            Reset my copy
          </Button>
        )}
      </span>
      {open === 'about' && (
        <DemoDialog
          title="About this demo"
          onClose={() => setOpen(null)}
          actions={
            <Button size="md" variant="primary" onClick={() => setOpen(null)}>
              Close
            </Button>
          }
        >
          {DEMO_ABOUT.map((text) => (
            <p key={text}>{text}</p>
          ))}
          <p data-testid="demo-copy-state">{copySentence(copy)}</p>
        </DemoDialog>
      )}
      {open === 'reset' && <ResetDialog onClose={() => setOpen(null)} />}
    </div>
  );
}

function ResetDialog({ onClose }: { onClose: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const reset = () => {
    setBusy(true);
    setError(null);
    resetDemoCopy()
      // The page can show a record that only the copy had.
      .then(() => loadAgain('/app/needs-you'))
      .catch((e: unknown) => {
        setError(e instanceof Error && e.message ? e.message : 'The reset failed. Try again.');
        setBusy(false);
      });
  };
  return (
    <DemoDialog
      title="Reset my copy"
      onClose={onClose}
      actions={
        <>
          <Button size="md" variant="quiet" onClick={onClose}>
            Cancel
          </Button>
          <Button size="md" variant="primary" loading={busy} onClick={reset}>
            Reset my copy
          </Button>
        </>
      }
    >
      <p>{DEMO_RESET_TEXT}</p>
      <PressError alert text={error} className="text-body text-danger" />
    </DemoDialog>
  );
}

function DemoDialog({
  title,
  onClose,
  actions,
  children,
}: {
  title: string;
  onClose: () => void;
  actions: ReactNode;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  useModalSurface({ open: true, onClose, containerRef: ref, initialFocusRef: ref });
  return createPortal(
    <div
      className="fixed inset-0 z-[58] flex items-center justify-center p-3"
      style={{ background: 'rgb(var(--bg) / 0.62)' }}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        className="max-h-[calc(100vh-24px)] w-[480px] max-w-full overflow-y-auto rounded-panel border border-border-input bg-surface-card p-5 shadow-dropdown outline-none"
      >
        <h2 id={titleId} className="text-body font-semibold text-text">
          {title}
        </h2>
        <div className="mt-3 space-y-2 text-body leading-[1.6] text-text-2">{children}</div>
        <div className="mt-5 flex flex-wrap items-center justify-end gap-2">{actions}</div>
      </div>
    </div>,
    document.body,
  );
}
