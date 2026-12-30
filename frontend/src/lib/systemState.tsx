import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';

import { upstreamState } from '../shell/upstream';
import { getHealth, getPreflight, onHealthChanged, type Health, type HealthComponent } from './api';
import type { PreflightSummary } from './types';
import { AUDIT_FAILING, AUDIT_FALLBACK, AUDIT_LOSES, AUDIT_RECOVERED, AUDIT_STOPS } from './writeWords';

// ---------------------------------------------------------------------------
// The system state, read once for the whole shell.
//
// The Operator entry of the sidebar and the situation strip of the home page
// state one count of system warnings. The count has two parts: the
// dependencies that are down or degraded (GET /health), and the setup checks
// that fail or warn (GET /health/preflight). While a dependency is down or
// degraded, the count has the first part only (decision D-33 of 2026-12-25 and
// E-19 of 2026-12-27). The Status page holds the rows behind the count. The usability study of 2026-11-22 found the system state
// on five surfaces with five names (E2), and a collapsed Operator group that
// hid each failure (E8).
// ---------------------------------------------------------------------------

/** How often the dependencies are read again while each one answers. This wait
 *  is also the time in which a soc-ai that stops goes unseen. With
 *  HEALTH_RETRY_MS and HEALTH_LATE_MS it is below 20 s: the pill said
 *  "connected" for up to 105 s over a held read (panel of 1.6.2, M12). The
 *  server keeps a probe for 15 s, so most of these reads probe nothing. */
export const HEALTH_POLL_MS = 10_000;
/** A read with no answer after this time ends the claim "connected". The limit
 *  of the read stays at 20 s, because three slow probes can take 15 s: a late
 *  answer is not a soc-ai that is down. */
export const HEALTH_LATE_MS = 4_000;
/** How often they are read again while the read fails or a dependency is not
 *  ok. The server keeps a probe for the same time. */
export const HEALTH_TROUBLE_POLL_MS = 15_000;
/** The wait before the second health read, after a failed first one. */
export const HEALTH_RETRY_MS = 5_000;
/** How often the summary of the setup checks is read again. The server keeps
 *  its answer for 10 minutes. */
export const PREFLIGHT_POLL_MS = 300_000;

/** A dependency that is down or degraded, in the words of the operator. */
export interface DownDep {
  key: 'es' | 'llm' | 'so' | 'audit';
  label: string;
  /** The text of the probe. The backend sends no secret in it. */
  detail: string;
  headline: string;
  /** Red for a dependency that is down, amber for one that is degraded: the
   *  colours of the health pill (shell/upstream.ts). */
  tone: 'warn' | 'danger';
}

/** The audit leg, by its kind. The leg's own detail names the cause and the
 *  counts. The strip states the effect of a failing leg in the sentence of
 *  the bell: it said "Acknowledge, escalate and comment can stop." (walk
 *  2026-12-12). */
const AUDIT_HEADLINE: Record<string, string> = {
  fallback: `${AUDIT_FALLBACK} The grid has no free shard to create the audit index.`,
  // The sentence of the Dependencies row. The strip said "An audit write
  // failed in the last hour." beside it (review 2026-12-12, round 3).
  recovered: AUDIT_RECOVERED,
};

/** The effect of a failing audit leg, by the fail_closed field of the leg.
 *  Under fail-closed each write stops. Under fail-open soc-ai loses each
 *  record, and the bell says so. The strip said "stops" in both settings
 *  (review 2026-12-12, round 3). A leg of an older server has no field, and
 *  fail-closed is the default. */
function auditFailingHeadline(c: HealthComponent): string {
  return `${AUDIT_FAILING} ${c.fail_closed === false ? AUDIT_LOSES : AUDIT_STOPS}`;
}

/** The headline names the failure that the probe met. A 429 is an answer:
 *  the grid is up and sheds load (dogfood 2026-08-14, D9). A late answer
 *  inside the budget is "slow" (dogfood 2026-10-06). */
function depHeadline(label: string, c: HealthComponent, key: DownDep['key']): string {
  // An older server sends no kind.
  const kind = c.kind ?? '';
  if (key === 'audit') return AUDIT_HEADLINE[kind] ?? auditFailingHeadline(c);
  if (kind === 'slow') return key === 'es' ? `${label} is slow. Counts can be late.` : `${label} is slow.`;
  if (kind === 'overloaded') return `${label} is overloaded. Retry later.`;
  // The API answers the probe, and a write to it failed. The strip said
  // only "6 setup checks warn." (review 2026-12-12, round 3, state G). The
  // detail of the server names the type of the write (F13). Only the Security
  // Onion leg sends these kinds. A write that got no answer can have landed,
  // so its headline claims no failure (panel of 1.6.2, F10).
  if (kind === 'writes_refused') return 'A write to Security Onion failed.';
  if (kind === 'writes_unconfirmed') return 'Security Onion did not confirm a write.';
  if (kind === 'writes_paused') return 'Automatic acknowledge is paused.';
  if (kind === 'partial') return `${label} reads are incomplete.`;
  return `${label} is not reachable.`;
}

/** The dependencies that do not answer as they must. Elasticsearch, the model
 *  gateway, Security Onion and the audit writes block work. The first and the
 *  third have the names of their rows on Status (decision E-23). PCAP is
 *  optional and is no part of the list. A page from an older build has no
 *  `so` or `audit` field, and an absent field is not a failure. */
export function downDeps(h: Health | null): DownDep[] {
  if (!h) return [];
  const out: DownDep[] = [];
  // The tone is the state of the health pill: a dependency that is down is a
  // fault, in red, and a degraded one waits, in amber. The strip showed a
  // failing audit trail in amber beside a red pill (walk 2026-12-12).
  const dep = (key: DownDep['key'], label: string, c: HealthComponent): DownDep => ({
    key,
    label,
    detail: c.detail,
    headline: depHeadline(label, c, key),
    tone: upstreamState(c) === 'down' ? 'danger' : 'warn',
  });
  if (!h.es.ok) out.push(dep('es', 'Elasticsearch', h.es));
  if (!h.llm.ok) out.push(dep('llm', 'The model gateway', h.llm));
  if (h.so && !h.so.ok) out.push(dep('so', 'Security Onion', h.so));
  // An audit trail that soc-ai does not know yet is not down or degraded.
  // The setup check "audit writes" states the unread fact, and the count
  // holds it there (review 2026-12-12, round 3).
  if (h.audit && !h.audit.ok && upstreamState(h.audit) !== 'unknown') {
    out.push(dep('audit', 'The audit trail', h.audit));
  }
  return out;
}

export interface SystemState {
  /** The last good answer of GET /health. Null until the first read lands. */
  health: Health | null;
  /** The last good summary of the setup checks. Null until the first read. */
  preflight: PreflightSummary | null;
  /** True when the newest read of GET /health and its retry failed. */
  healthFailed: boolean;
  /** True when the first read of GET /health failed. The state then says
   *  nothing before the retry, and no list waits for it. */
  healthMissed?: boolean;
  /** True when a read of GET /health waits for its answer for longer than
   *  HEALTH_LATE_MS. The last answer is then no proof that soc-ai answers. */
  healthLate?: boolean;
  /** The error of the newest failed read, while healthFailed is true. */
  healthError?: unknown;
  /** The time of the last good read of GET /health, in ms. */
  healthAt?: number | null;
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

/** True when a dependency is not ok, in any way that the health pill states. */
function inTrouble(h: Health | null): boolean {
  return [h?.es, h?.llm, h?.so, h?.pcap, h?.audit].some((c) => c?.ok === false);
}

type HealthState = Omit<SystemState, 'preflight'>;

function useSystemPoll(enabled: boolean): SystemState {
  const [health, setHealth] = useState<HealthState>({ health: null, healthFailed: false });
  const [preflight, setPreflight] = useState<PreflightSummary | null>(null);

  // The one reader of GET /health in the shell: the pill of the top bar, the
  // Operator mark, the situation strip and the Dependencies panel. One read is
  // open at a time. One timer holds the next read, and a second timer holds the
  // extra read after a failed call of a page.
  useEffect(() => {
    if (!enabled) return;
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let open = false;
    // A write answered while a read was open: that read can be older.
    let again = false;
    // A call of the page failed: a healthy answer can be older than the fault.
    let recheck = false;
    let recheckTimer: ReturnType<typeof setTimeout> | undefined;
    // The failed reads in a row.
    let fails = 0;
    // The start of the oldest read since the last good answer, and the timer
    // that marks the state as late.
    let since: number | null = null;
    let lateTimer: ReturnType<typeof setTimeout> | undefined;
    const planLate = (ms: number) => {
      clearTimeout(lateTimer);
      lateTimer = setTimeout(
        () => setHealth((s) => (s.health && !s.healthFailed ? { ...s, healthLate: true } : s)),
        ms,
      );
    };
    // A parked tab does not poll.
    const plan = (ms: number) => {
      clearTimeout(timer);
      timer = setTimeout(() => (document.hidden ? plan(ms) : read()), ms);
    };
    // The server keeps a probe for the time of this wait. The timer is apart
    // from `timer`, so a write or a return to the tab in the wait does not
    // cancel the read. A hidden tab reads on its return, and a failed read has
    // its own next read.
    const planRecheck = () => {
      clearTimeout(recheckTimer);
      recheckTimer = setTimeout(() => {
        if (document.hidden || fails > 0) return;
        if (open) again = true;
        else read();
      }, HEALTH_TROUBLE_POLL_MS);
    };
    const read = () => {
      clearTimeout(timer);
      open = true;
      again = false;
      if (since === null) {
        since = Date.now();
        planLate(HEALTH_LATE_MS);
      }
      getHealth().then(
        (h) => {
          if (!alive) return;
          open = false;
          fails = 0;
          since = null;
          clearTimeout(lateTimer);
          setHealth({ health: h, healthFailed: false, healthAt: Date.now() });
          if (again) return read();
          const trouble = inTrouble(h);
          plan(trouble ? HEALTH_TROUBLE_POLL_MS : HEALTH_POLL_MS);
          if (recheck && !trouble) planRecheck();
          recheck = false;
        },
        (e: unknown) => {
          if (!alive) return;
          open = false;
          fails += 1;
          // One failed read showed "unreachable" for up to 60 s, while the
          // route answered in under 0.1 s (dogfood 2026-11-17, AB4). A read
          // can fail for a moment: a dropped connection, a laptop that woke
          // up. The state keeps the last answer and reads once more.
          if (fails === 1) {
            setHealth((s) => (s.health || s.healthMissed ? s : { ...s, healthMissed: true }));
            // The second read has its own short time to answer, so one dropped
            // connection does not move the pill. The end is the same for a
            // first read that failed at once and one that failed late.
            planLate(Math.max(0, (since ?? 0) + HEALTH_RETRY_MS + HEALTH_LATE_MS - Date.now()));
            return plan(HEALTH_RETRY_MS);
          }
          clearTimeout(lateTimer);
          setHealth((s) => ({ ...s, healthFailed: true, healthLate: false, healthError: e }));
          plan(HEALTH_TROUBLE_POLL_MS);
        },
      );
    };
    read();
    const stopHealth = onHealthChanged((suspect) => {
      if (suspect) {
        recheck = true;
        // The second read is on its way. One dropped connection fails many
        // calls at once, and a read now would call that an outage.
        if (!open && fails !== 1) read();
        return;
      }
      // A write to Security Onion answered: the pill read green "connected"
      // beside the red card of a refused acknowledge (walk 2026-12-13, 4b).
      if (open) again = true;
      else read();
    });
    const onVisible = () => {
      if (document.hidden || open) return;
      if (fails === 1) fails = 0;
      read();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      alive = false;
      clearTimeout(timer);
      clearTimeout(recheckTimer);
      clearTimeout(lateTimer);
      stopHealth();
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [enabled]);

  useEffect(() => {
    if (!enabled) return;
    let alive = true;
    const readPreflight = () =>
      getPreflight()
        .then((p) => {
          if (alive) setPreflight(p);
        })
        .catch(() => {
          /* The count then has one part. The Status page states the failure. */
        });
    void readPreflight();
    const onPreflightChanged = () => void readPreflight();
    preflightListeners.add(onPreflightChanged);
    const p = window.setInterval(() => {
      if (!document.hidden) void readPreflight();
    }, PREFLIGHT_POLL_MS);
    return () => {
      alive = false;
      preflightListeners.delete(onPreflightChanged);
      window.clearInterval(p);
    };
  }, [enabled]);

  return { ...health, preflight };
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

/** The health pill counts the sensor PCAP, and downDeps leaves it out because
 *  it blocks no work. While another dependency is down or degraded, the count of the mark adds it, so that
 *  the mark is equal to the pill. */
const pcapDown = (h: Health | null) => h?.pcap?.ok === false;

/** The count of system warnings: each dependency that is down or degraded,
 *  and each setup check that fails or warns. While a dependency is down or
 *  degraded, only the dependencies count, as on the health pill, and with them a
 *  sensor PCAP that is down. PCAP alone starts no such state here. Most checks
 *  then fail for the same cause: one outage gave "3 down" on the pill and 12
 *  here (D-33), and one slow dependency gave "1 degraded" and 6 (E-19, SS-15). Setup health on Status still lists each check. Null before any read landed,
 *  and null while the newest read of GET /health failed: the top bar then
 *  states the failure, and an older answer is no count of now. */
export function systemWarningCount(state: SystemState): number | null {
  if (state.healthFailed) return null;
  if (!state.health && !state.preflight) return null;
  const checks = state.preflight ? state.preflight.failing + state.preflight.warned : 0;
  const deps = downDeps(state.health);
  if (deps.length > 0) return deps.length + (pcapDown(state.health) ? 1 : 0);
  return checks;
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
  if (deps.length > 0) {
    // The same rule as the count: no count of the checks.
    if (pcapDown(state.health)) parts.push('The sensor PCAP is not reachable.');
    if (failing + warned > 0) parts.push('Setup health lists the checks that fail or warn.');
    return parts.join(' ');
  }
  if (failing > 0) parts.push(`${plural(failing, 'setup check fails', 'setup checks fail')}.`);
  if (warned > 0) parts.push(`${plural(warned, 'setup check warns', 'setup checks warn')}.`);
  if (parts.length === 0) {
    // The words of the pill, which reads "checking".
    if (state.healthLate) return 'The console reads the system state.';
    // Each part states the good state only when the console read that part.
    const good: string[] = [];
    // Without the setup checks, nothing else states the unread audit trail.
    const audit = state.health?.audit;
    const auditUnread = !state.preflight && !!audit && !audit.ok && upstreamState(audit) === 'unknown';
    if (auditUnread) good.push('soc-ai does not know the state of the audit trail yet.');
    else if (state.health) good.push('Each dependency answers.');
    if (state.preflight) good.push('Each setup check passes.');
    return good.join(' ');
  }
  return parts.join(' ');
}
