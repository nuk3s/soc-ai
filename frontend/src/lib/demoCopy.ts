// The private copy of a visitor of the interactive demo (SOC_AI_DEMO_COPIES).
//
// The state lives outside of React, because the requests of lib/api read it and
// change it. Outside the interactive demo the state stays `closed`, and no
// function of this file sends a request by itself.
//
// This file is in the entry chunk (lib/entryBudget.ts). Its words and its
// controls are in components/DemoCopyBar.tsx, which loads on first need.
import { useSyncExternalStore } from 'react';

export interface DemoCopy {
  /** closed: a real deployment, or the demo that refuses each action.
   *  open: the demo with private copies. unknown: the page is the demo, and
   *  the server did not say yet which one. The server then decides a press. */
  mode: 'closed' | 'open' | 'unknown';
  copy: 'none' | 'active' | 'ended' | 'unknown';
  /** The time at which the copy ends with no more action of the visitor. */
  endsAt: string | null;
}

export const NO_COPY: DemoCopy = { mode: 'closed', copy: 'none', endsAt: null };

/** The mark of the server in the page of the demo, or null in a real deployment.
 *  "copies" names the demo with private copies, and "true" names the demo that
 *  refuses each action. Any other value names no form. */
export function demoMark(): string | null {
  if (typeof document === 'undefined') return null;
  const mark = document.querySelector('meta[name="soc-ai-demo"]');
  return mark && (mark.getAttribute('content') ?? '');
}

/** What the page knows before the first answer of the server. */
export function markedCopy(): DemoCopy {
  const mark = demoMark();
  return mark === null || mark === 'true' ? NO_COPY : { mode: mark === 'copies' ? 'open' : 'unknown', copy: 'unknown', endsAt: null };
}

let state = markedCopy();
const readers = new Set<() => void>();

export function setDemoCopy(next: DemoCopy): void {
  state = next;
  readers.forEach((read) => read());
}

export const demoCopy = (): DemoCopy => state;

export function useDemoCopy(): DemoCopy {
  return useSyncExternalStore((read) => {
    readers.add(read);
    return () => readers.delete(read);
  }, demoCopy);
}

/** A read this long after the last action of the visitor is a read of a timer.
 *  It is longer than the 15 s of the bell, so an action that sends no request of
 *  its own, such as a scroll, still reaches the server with the next bell read. */
const ACTION_MS = 20_000;

// Infinity: nobody listens for actions, so no read has the mark. DemoCopyBar
// listens, and only the demo with copies shows it.
let actedAt = Infinity;

/** The visitor did something now, or nobody listens any more (Infinity). */
export function noteAction(at: number = Date.now()): void {
  actedAt = at;
}

/** True for a read that no action of the visitor started. The server then lets
 *  the idle time of the copy go on (soc_ai/demo/limits.py NO_ACTION_HEADER). */
export const noAction = (): boolean => Date.now() - actedAt > ACTION_MS;

// A restart of the demo makes a new cookie key, and the server then knows no
// copy of this browser. The browser remembers that it had one.
const HAD_COPY = 'soc-ai:demo-copy';

function hadCopy(): boolean {
  try {
    return localStorage.getItem(HAD_COPY) !== null;
  } catch {
    return false;
  }
}

/** Keep or drop the memory of a copy. */
export function rememberCopy(had: boolean): void {
  try {
    if (had) localStorage.setItem(HAD_COPY, '1');
    else localStorage.removeItem(HAD_COPY);
  } catch {
    // Storage can be blocked. The page then shows no note about an ended copy.
  }
}

// True while the first answer of this page load said that the copy ended. The page
// then loaded after the end and shows the sample data, so a press can make a copy.
let endedAtLoad = false;

/** True when the copy ended while the page was open. The page can still show
 *  records of that copy, so lib/api sends no write until the page loads again. */
export const copyGone = (): boolean => state.copy === 'ended' && !endedAtLoad;

/** Read the demo flag and the state of the copy. Null when no answer came. A
 *  server with no such route is no demo. */
export async function readDemoStatus(): Promise<boolean | null> {
  let body: { demo?: boolean; interactive?: boolean; copy?: DemoCopy['copy']; endsAt?: string | null };
  try {
    const res = await fetch('/api/v1/demo-status', { headers: { Accept: 'application/json' } });
    if (!res.ok) return null;
    body = await res.json();
  } catch {
    return null;
  }
  if (body.interactive === true) {
    const active = body.copy === 'active';
    if (active) rememberCopy(true);
    // A second tab can drop the memory of the copy, and this page knows its own state.
    const was = state.mode === 'open' ? state.copy : 'unknown';
    const ended = !active && (hadCopy() || was === 'active' || was === 'ended');
    endedAtLoad = ended && (was === 'unknown' || endedAtLoad);
    setDemoCopy({
      mode: 'open',
      copy: active ? 'active' : ended ? 'ended' : 'none',
      endsAt: body.endsAt ?? null,
    });
  } else if (state !== NO_COPY) setDemoCopy(NO_COPY);
  return body.demo === true;
}

/** After a refusal of the demo. `again`: a new cookie is there, so the same
 *  request can go one more time. `ended`: the copy ended, so it must not: the
 *  page shows records of that copy. null: neither. A full demo can have ended the
 *  copy too, so the banner reads the state, and the refusal keeps its own words. */
export async function afterDemoRefusal(reason: string | undefined): Promise<'again' | 'ended' | null> {
  if (reason !== 'demo_cookie' && reason !== 'demo_ended' && reason !== 'demo_full') return null;
  await readDemoStatus();
  if (reason === 'demo_full') return null;
  return state.copy === 'ended' ? 'ended' : reason === 'demo_cookie' ? 'again' : null;
}

/** The refusal of a press when only the browser knows that the copy ended. */
export const DEMO_ENDED = 'The demo ended your copy and shows the sample data again. Load the page again.';

/** After a stored write: the first one made the copy. */
export function demoWrote(): void {
  if (state.mode === 'open' && state.copy !== 'active') void readDemoStatus();
}
