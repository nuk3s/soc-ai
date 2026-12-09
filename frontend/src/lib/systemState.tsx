import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';

import { getHealth, getPreflight, type Health, type HealthComponent } from './api';
import type { PreflightSummary } from './types';

// ---------------------------------------------------------------------------
// The system state, read once for the whole shell.
//
// The Operator entry of the sidebar and the situation strip of the home page
// state one count of system warnings. The count has two parts: the
// dependencies that are down or degraded (GET /health), and the setup checks
// that fail or warn (GET /health/preflight). The Status page holds the rows
// behind the count. The usability study of 2026-11-22 found the system state
// on five surfaces with five names (E2), and a collapsed Operator group that
// hid each failure (E8).
// ---------------------------------------------------------------------------

/** How often the dependencies are read again. The top bar reads the same
 *  route on the same cadence. */
export const HEALTH_POLL_MS = 60_000;
/** The wait before the second health read, after a failed first one. The
 *  top bar waits the same time. */
export const HEALTH_RETRY_MS = 5_000;
/** How often the summary of the setup checks is read again. The server keeps
 *  its answer for 10 minutes. */
export const PREFLIGHT_POLL_MS = 300_000;

/** A dependency that is down or degraded, in the words of the operator. */
export interface DownDep {
  key: 'es' | 'llm' | 'so';
  label: string;
  /** The text of the probe. The backend sends no secret in it. */
  detail: string;
  headline: string;
  /** Amber for a probe that answered late, red for one that did not answer. */
  tone: 'warn' | 'danger';
}

/** The failure class of a probe, when the probe could name one. An older
 *  server sends no such field. */
function depKind(c: HealthComponent): string {
  const kind = (c as HealthComponent & { kind?: unknown }).kind;
  return typeof kind === 'string' ? kind : '';
}

/** The headline names the failure that the probe met. A 429 is an answer:
 *  the grid is up and sheds load (dogfood 2026-08-14, D9). A late answer
 *  inside the budget is "slow" (dogfood 2026-10-06). */
function depHeadline(label: string, kind: string, key: DownDep['key']): string {
  if (kind === 'slow') return key === 'es' ? 'The grid is slow. Counts can be late.' : `${label} is slow.`;
  if (kind === 'overloaded') return `${label} is overloaded. Retry later.`;
  if (kind === 'partial') return `${label} reads are incomplete.`;
  return `${label} is not reachable.`;
}

/** The dependencies that do not answer as they must. The grid, the model
 *  gateway and the Security Onion API block work. PCAP is optional and is no
 *  part of the list. A page from an older build has no `so` field, and an
 *  absent field is not a failure. */
export function downDeps(h: Health | null): DownDep[] {
  if (!h) return [];
  const out: DownDep[] = [];
  const dep = (key: DownDep['key'], label: string, c: HealthComponent): DownDep => ({
    key,
    label,
    detail: c.detail,
    headline: depHeadline(label, depKind(c), key),
    tone: depKind(c) === 'slow' ? 'warn' : 'danger',
  });
  if (!h.es.ok) out.push(dep('es', 'The grid', h.es));
  if (!h.llm.ok) out.push(dep('llm', 'The model gateway', h.llm));
  if (h.so && !h.so.ok) out.push(dep('so', 'The Security Onion API', h.so));
  return out;
}

export interface SystemState {
  /** The last good answer of GET /health. Null until the first read lands. */
  health: Health | null;
  /** The last good summary of the setup checks. Null until the first read. */
  preflight: PreflightSummary | null;
  /** True when the newest read of GET /health and its retry failed. */
  healthFailed: boolean;
}

const Ctx = createContext<SystemState | null>(null);

// Re-check on Status runs the setup checks past the server cache. Each read
// of the system state then reads the summary again, so the Operator mark and
// the situation strip state the count of the card. They kept the old count
// for up to PREFLIGHT_POLL_MS beside a card that read "All checks pass."
const preflightListeners = new Set<() => void>();

/** Tell each read of the system state to read the setup checks again. */
export function emitPreflightChanged(): void {
  for (const listener of [...preflightListeners]) listener();
}

function useSystemPoll(enabled: boolean): SystemState {
  const [health, setHealth] = useState<Health | null>(null);
  const [healthFailed, setHealthFailed] = useState(false);
  const [preflight, setPreflight] = useState<PreflightSummary | null>(null);

  useEffect(() => {
    if (!enabled) return;
    let alive = true;
    let retry: ReturnType<typeof setTimeout> | undefined;
    // One failed read hid the Operator mark and stated "could not read" for
    // up to HEALTH_POLL_MS, while the top bar read once more and kept
    // "connected". The shared read keeps the last answer and reads once more
    // before it states a failure, as the top bar does.
    const readHealth = (attempt = 0): Promise<void> =>
      getHealth()
        .then((h) => {
          if (!alive) return;
          setHealth(h);
          setHealthFailed(false);
        })
        .catch(() => {
          if (!alive) return;
          if (attempt === 0) {
            clearTimeout(retry);
            retry = setTimeout(() => {
              if (alive) void readHealth(1);
            }, HEALTH_RETRY_MS);
            return;
          }
          setHealthFailed(true);
        });
    const readPreflight = () =>
      getPreflight()
        .then((p) => {
          if (alive) setPreflight(p);
        })
        .catch(() => {
          /* The count then has one part. The Status page states the failure. */
        });
    void readHealth();
    void readPreflight();
    const onPreflightChanged = () => void readPreflight();
    preflightListeners.add(onPreflightChanged);
    // A parked tab does not poll.
    const h = window.setInterval(() => {
      if (!document.hidden) void readHealth();
    }, HEALTH_POLL_MS);
    const p = window.setInterval(() => {
      if (!document.hidden) void readPreflight();
    }, PREFLIGHT_POLL_MS);
    return () => {
      alive = false;
      clearTimeout(retry);
      preflightListeners.delete(onPreflightChanged);
      window.clearInterval(h);
      window.clearInterval(p);
    };
  }, [enabled]);

  return { health, preflight, healthFailed };
}

/** One read of the system state for every surface below it. `enabled` holds
 *  the read until the session is known. */
export function SystemStateProvider({ enabled, children }: { enabled: boolean; children: ReactNode }) {
  const state = useSystemPoll(enabled);
  return <Ctx.Provider value={state}>{children}</Ctx.Provider>;
}

/** The shared system state. A surface mounted outside the provider reads its
 *  own. */
export function useSystemState(): SystemState {
  const shared = useContext(Ctx);
  const own = useSystemPoll(shared === null);
  return shared ?? own;
}

/** The count of system warnings: each dependency that is down or degraded,
 *  and each setup check that fails or warns. Null before any read landed,
 *  and null while the newest read of GET /health failed: the top bar then
 *  reads "soc-ai API unreachable", and an older answer is no count of now. */
export function systemWarningCount(state: SystemState): number | null {
  if (state.healthFailed) return null;
  if (!state.health && !state.preflight) return null;
  const checks = state.preflight ? state.preflight.failing + state.preflight.warned : 0;
  return downDeps(state.health).length + checks;
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** The system state in one sentence, for the situation strip and for the
 *  tooltip of the Operator entry. */
export function systemStateSentence(state: SystemState): string {
  // The same rule as the count: a failed newest read states no good state
  // from an older answer.
  if (state.healthFailed) return 'The console could not read the system state.';
  if (!state.health && !state.preflight) return 'The console reads the system state.';
  const deps = downDeps(state.health);
  const failing = state.preflight?.failing ?? 0;
  const warned = state.preflight?.warned ?? 0;
  const parts: string[] = deps.map((d) => d.headline);
  if (failing > 0) parts.push(`${plural(failing, 'setup check fails', 'setup checks fail')}.`);
  if (warned > 0) parts.push(`${plural(warned, 'setup check warns', 'setup checks warn')}.`);
  if (parts.length === 0) {
    // Each part states the good state only when the console read that part.
    const good: string[] = [];
    if (state.health) good.push('Each dependency answers.');
    if (state.preflight) good.push('Each setup check passes.');
    return good.join(' ');
  }
  return parts.join(' ');
}
