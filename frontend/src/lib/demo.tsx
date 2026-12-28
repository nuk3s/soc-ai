// Demo-mode plumbing. One open (pre-auth) GET /api/v1/demo-status on shell
// mount decides whether the honesty banner and the recorded-run chips render.
//
// Fail-soft by design, same contract as useUpdateCheck: any fetch problem
// (backend down, non-demo deploy, an older backend without the endpoint) just
// means "not a demo" — no banner, no console noise. Raw fetch rather than
// lib/api's request() on purpose: request() redirects to the login page on a
// 401, and this probe must never navigate.
//
// The demo has two forms. With no private copies it refuses each action, and
// the words here say so. With copies (lib/demoCopy.ts) an action is open when
// the server opens it: `actionsClosed` guards such an action, and
// `demoBlocked` guards an action that both forms refuse.
import { Suspense, createContext, useContext, useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import { Info, X } from 'lucide-react';
import { Button } from '../components/ui/Button';
import { demoCopy, demoMark, markedCopy, readDemoStatus, setDemoCopy, useDemoCopy } from './demoCopy';
import { lazyWithReload } from './lazyWithReload';

const DemoCopyBar = lazyWithReload(() => import('../components/DemoCopyBar').then((m) => ({ default: m.DemoCopyBar })));

/** true: the demo. false: no demo. null: the backend did not answer yet. */
export type DemoStatus = boolean | null;

const DemoCtx = createContext<DemoStatus>(false);

/** True when the server marked the page as the public demo. The probe below
 *  answers after the first render, so a list page opened at 24 hours and moved
 *  to 30 days a moment later (outside review 2, A5). The mark is known at the
 *  first render. */
export function pageIsDemo(): boolean {
  return demoMark() !== null;
}

/** How long the console waits before it asks a demo that did not answer again. */
const STATUS_RETRY_MS = 10_000;

/** Fetch the backend's demo flag (fail-soft to false). It is true at the
 *  first render on a page that the server marked, else null until the answer or
 *  the failure. A marked page stays the demo after a failure, and asks again:
 *  a busy demo refuses the read, and the page must keep its banner. The two
 *  route roots, AppShell and Login, each own a call; AppShell shares its result
 *  with descendants via DemoProvider. */
export function useDemoStatus(): DemoStatus {
  const [demo, setDemo] = useState<DemoStatus>(() => (pageIsDemo() ? true : null));
  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const marked = pageIsDemo();
    if (marked && demoCopy().mode === 'closed') setDemoCopy(markedCopy());
    const probe = async () => {
      const answer = await readDemoStatus();
      if (!alive) return;
      if (answer === null && marked) timer = setTimeout(() => void probe(), STATUS_RETRY_MS);
      else setDemo(answer === true);
    };
    void probe();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, []);
  return demo;
}

export function DemoProvider({ demo, children }: { demo: DemoStatus; children: ReactNode }) {
  return <DemoCtx.Provider value={demo}>{children}</DemoCtx.Provider>;
}

/** True when this deployment is the public demo (SOC_AI_DEMO on the backend). */
export function useDemo(): boolean {
  return useContext(DemoCtx) === true;
}

/** False until the backend says whether this is the demo. A surface that shows
 *  once and differs in the demo waits for it. */
export function useDemoKnown(): boolean {
  return useContext(DemoCtx) !== null;
}

/** The one honest note a mutating action shows in the read-only demo, in place
 *  of firing a doomed write and surfacing a raw error. Reused verbatim by every
 *  guarded handler (ack/escalate/assign, config save, action/override). */
export const DEMO_ACTION_NOTE =
  'The read-only demo blocks this action. A live deployment runs it.';

/** The same note in the demo with private copies. The hint of the server
 *  states it too (soc_ai/demo/guard.py DEMO_CLOSED_ACTION_HINT). */
export const DEMO_CLOSED_NOTE = 'The demo does not support this action. A live deployment runs it.';

/** The guard of an action that each form of the demo refuses: the note to show
 *  (and the caller must return WITHOUT its network write), else null (live path
 *  proceeds unchanged). */
export function demoBlocked(demo: boolean): string | null {
  if (!demo) return null;
  return demoCopy().mode === 'closed' ? DEMO_ACTION_NOTE : DEMO_CLOSED_NOTE;
}

/** The guard of an action that the demo with private copies runs: the note in
 *  the demo that refuses each action, else null. */
export function actionsClosed(demo: boolean): string | null {
  return demo && demoCopy().mode === 'closed' ? DEMO_ACTION_NOTE : null;
}

/** True in the demo that refuses each action, for a control that hides there. */
export function useActionsClosed(): boolean {
  const { mode } = useDemoCopy();
  return useDemo() && mode === 'closed';
}

/** The sentence of a refusal that the demo sent, or null for any other error.
 *  A caller states it once, in the neutral tone: the demo refused nothing that
 *  a visitor did wrong, and "The API refused" and "failed" read as a fault. */
export function demoRefusal(err: unknown): string | null {
  const e = err as { reason?: unknown; message?: unknown } | null | undefined;
  if (typeof e?.reason !== 'string' || !e.reason.startsWith('demo_')) return null;
  const hint = typeof e.message === 'string' ? e.message.trim() : '';
  return hint || DEMO_ACTION_NOTE;
}

/** True for a sentence that the demo gives as the reason of a refused press.
 *  A control keeps its error as a text, so the reason code is gone when the
 *  text shows. Each hint of a 403 `demo_mode` starts with these words
 *  (tests/test_demo_mode.py), and no other error does. */
export function isDemoSentence(text: string): boolean {
  return /^The (read-only |public )?demo /.test(text);
}

/** The frame of a demo sentence in the place of an error box: no red. */
export function DemoRefusal({ text, className = '', onDismiss }: { text: string; className?: string; onDismiss?: () => void }) {
  return (
    <div
      role="status"
      data-testid="demo-refusal"
      className={`${className} flex items-start gap-2.5 rounded-control border border-border bg-surface-2 px-3 py-2 text-body`}
    >
      <Info size={14} aria-hidden className="mt-0.5 flex-none text-dim" />
      <div className="min-w-0 flex-1 break-words text-text-2">{text}</div>
      {onDismiss && <Button variant="quiet" onClick={onDismiss} aria-label="Dismiss" className="-my-1.5" icon={<X size={13} />} />}
    </div>
  );
}

/** The note of a list whose rows hold a write that the demo blocks. The list
 *  states it once at its top. Each row stated it, 5 times on one screen of
 *  Needs you (review 2, finding 3). The note said that the demo blocks each
 *  write of the list, above an Escalate that takes the press (final review
 *  F12). */
export const DEMO_LIST_NOTE = 'The demo records no write. Escalate shows a recorded result.';

/** The demo note of a list, once, above the rows. `show` is true when a row
 *  of the list holds a write that the demo blocks. Inside a panel the caller
 *  passes the padding of the panel: the note sat on the left border of
 *  Needs you and Investigations (final review F16). */
export function DemoListNote({ show, className = 'mb-2' }: { show: boolean; className?: string }) {
  const closed = useActionsClosed();
  if (!closed || !show) return null;
  return (
    <p data-testid="demo-list-note" role="note" className={`${className} text-meta text-dim`}>
      {DEMO_LIST_NOTE}
    </p>
  );
}

/** The recorded result of the Escalate of a demo row. The demo showed the main
 *  action off, so a visitor never saw it work (outside review 2, G2). The
 *  press shows this result and sends no write. */
export const DEMO_ESCALATE_RESULT =
  'Recorded result. A live deployment opens one Security Onion case and attaches the alerts of this rule on the same machines. The demo changes no record.';

/** The note after a Dismiss in the demo. The general note stood in red in the
 *  card of the Escalate and named no action, so it read as a block of the
 *  Escalate that works. */
export const DEMO_DISMISS_NOTE = 'The demo records no Dismiss. A live deployment records it, with an undo.';

/** The note of a list that the demo opens at 30 days. A live deployment opens
 *  at 24 hours and says so when it widens the window. The demo widened with no
 *  note (outside review 2, A5). */
export const DEMO_WINDOW_NOTE = 'The demo opens this list at the last 30 days. Some of its seeded events are older than one day.';

/** The demo window note, once, above the rows. `show` is true while the list
 *  keeps the window that the demo chose. */
export function DemoWindowNote({ show, className = 'mb-2' }: { show: boolean; className?: string }) {
  const demo = useDemo();
  if (!demo || !show) return null;
  return (
    <p data-testid="demo-window-note" role="note" className={`${className} text-meta text-dim`}>
      {DEMO_WINDOW_NOTE}
    </p>
  );
}

/** The navigation state of a page that a start of a hunt opens. In the demo the
 *  page is a sample hunt on another subject, so it shows the note below. A
 *  live deployment ignores the mark. */
export const STARTED_HUNT = { state: { startedHunt: true } } as const;

/** The note above the hunt that Start hunt opens in the demo. */
export const DEMO_SAMPLE_HUNT_NOTE = 'The demo starts no hunt. This page shows a sample hunt.';

/** True when a start of a hunt opened this page. */
export function isStartedHunt(state: unknown): boolean {
  return (state as { startedHunt?: unknown } | null)?.startedHunt === true;
}

/** The least height of the banner, in px. The banner grows with its text:
 *  under about 900 px the sentence takes two or three lines, and a fixed
 *  36 px cut the top line (review G3). A host puts the banner and its page in
 *  one column of the height of the window, so the page takes the rest. */
export const DEMO_BANNER_H = 36;

/** The pinned, non-dismissible honesty banner. One definition so the copy
 *  can't drift between the shell and the login screen (the two route roots). */
export function DemoBanner() {
  const { mode } = useDemoCopy();
  return (
    <div
      role="status"
      data-testid="demo-banner"
      className="flex flex-none items-center justify-center border-b px-4 py-1.5 text-center text-body font-medium text-text-2"
      style={{ minHeight: DEMO_BANNER_H, borderColor: 'rgba(75,139,245,.4)', background: 'rgb(var(--surface-card))' }}
    >
      {mode === 'open' ? (
        <Suspense fallback="Demo with sample data.">
          <DemoCopyBar />
        </Suspense>
      ) : (
        // The last sentence is for the demo that refuses each action.
        `Demo. Some investigations are recordings from a test grid, with corrections. A person or a script wrote the rest.${mode === 'closed' ? ' Nothing here is live.' : ''}`
      )}
    </div>
  );
}
