import type { StateTone } from '../components/ui/Chip';
import { UPSTREAM_COLOR } from '../shell/upstream';
import type { Health, HealthComponent } from './api';
import { AUDIT_FAILING, AUDIT_FALLBACK, AUDIT_NOT_KNOWN, AUDIT_RECOVERED } from './writeWords';

// ---------------------------------------------------------------------------
// The rows of the dependencies: their names, their order, their states and
// their sentences. The Dependencies panel of Status and the health panel of
// the top bar draw them, so the two surfaces say the same. The health panel
// had its own names and showed the raw error text as its only line (dogfood
// 2026-12-25, SS-16). The file is apart from the Status panel, because the top
// bar is in the entry chunk (lib/entryBudget.ts).
// ---------------------------------------------------------------------------

export type DepState = 'up' | 'slow' | 'degraded' | 'down' | 'unknown';

export interface DepRow {
  key: 'so' | 'es' | 'llm' | 'audit' | 'pcap';
  name: string;
  state: DepState;
  /** What stops while the row is down, for the first line. */
  effect?: string;
  /** The reason in plain words. */
  reason: string;
  /** The probe's own sentence, for a row that is not up. Null when there is
   *  nothing to add. */
  detail: string | null;
}

/** One read of GET /health, failed or not. */
export type HealthRead = { ok: true; health: Health } | { ok: false };

// The wire carries `state` and `elapsed_ms` on each leg and `checked_at` on
// the envelope. The shared Health type names none of them, and this panel adds
// no field to it.
type Leg = HealthComponent & { state?: string; elapsed_ms?: number };

const DEPS: { key: DepRow['key']; name: string }[] = [
  { key: 'so', name: 'Security Onion' },
  { key: 'es', name: 'Elasticsearch' },
  { key: 'llm', name: 'Model gateway' },
  { key: 'audit', name: 'Audit trail' },
];

// The audit leg, by its kind (soc_ai.audit.write_health). Its detail names
// the cause, the time and the counts.
const AUDIT_REASON: Record<string, { state: DepState; reason: string }> = {
  // The sentence of the strip, the jobs row and the toast (lib/writeWords).
  failing: { state: 'down', reason: AUDIT_FAILING },
  fallback: { state: 'degraded', reason: AUDIT_FALLBACK },
  // The first line explains the chip "Degraded", so it names the failure and
  // then the state of now (dogfood 2, SS-17, decision E-20). The detail of the
  // server gives the time and the cause. The server keeps this state for one
  // hour (RECENT_FAILURE_S).
  recovered: { state: 'degraded', reason: `An audit write failed in the last hour. ${AUDIT_RECOVERED}` },
  // Before the first write, when soc-ai cannot read the facts of the grid.
  // The row read green "Up" over a detail that said soc-ai cannot read the
  // shard count (review 2026-12-12, round 3, state F).
  unknown: { state: 'unknown', reason: AUDIT_NOT_KNOWN },
};

function auditRow(name: string, leg: Leg): DepRow {
  if (leg.ok) return { key: 'audit', name, state: 'up', reason: leg.detail || 'No audit write failed.', detail: null };
  const kind = typeof leg.kind === 'string' ? leg.kind : '';
  const known = AUDIT_REASON[kind] ?? AUDIT_REASON.failing;
  // The detail of a leg with no facts holds the sentence of the reason. The
  // row states it once.
  const detail = (leg.detail || '').replace(known.reason, '').trim();
  return { key: 'audit', name, state: known.state, reason: known.reason, detail: detail || null };
}

/** The reason of the Security Onion row, by the kind of a write that did not
 *  end well. The pause of automatic acknowledge claims neither a refusal nor a
 *  lost answer. */
const WRITE_REASON: Record<string, string | undefined> = {
  writes_refused: 'It answers. A write to it failed.',
  writes_unconfirmed: 'It answers. It did not confirm a write.',
  writes_paused: 'It answers. Automatic acknowledge is paused.',
};

// The grid answers in these two states, and soc-ai still reads a part of it.
// The health pill counts them as degraded (shell/upstream.ts), and the row said
// "Down" beside "1 degraded".
const DEGRADED_REASON: Record<string, string | undefined> = {
  overloaded: 'It is overloaded and refuses some requests.',
  partial: 'It reads only part of the grid.',
};

/** What stops while the model gateway is down. The row gave the error and no
 *  consequence (dogfood 2026-12-25, SS-42). */
export const GATEWAY_EFFECT = 'soc-ai cannot investigate, hunt or answer a question until the model gateway answers.';

/** What stops while one half of the grid is down (dogfood 2, SS2-13). */
const GRID_EFFECT: Partial<Record<DepRow['key'], string>> = {
  es: 'soc-ai cannot read alerts or investigate',
  so: 'soc-ai cannot acknowledge, escalate or comment',
};

/** The effect of a row that is down. "unreadable" has none: Elasticsearch
 *  answers, and a setting is absent. The words "until it answers" need a check
 *  that got no answer. A refused password is an answer. */
function downEffect(key: DepRow['key'], name: string, kind: string): string | undefined {
  if (key === 'llm') return GATEWAY_EFFECT;
  const stops = GRID_EFFECT[key];
  if (!stops || kind === 'unreadable') return undefined;
  return kind === 'refused' || kind === 'timeout' ? `${stops} until ${name} answers.` : `${stops}.`;
}

// The probe's failure class, in plain words (soc_ai.webui.probes and
// routes_meta._bounded_probe). An unclassified failure keeps the generic line.
const DOWN_REASON: Record<string, string> = {
  refused: 'soc-ai cannot connect to it.',
  timeout: 'It did not answer in time.',
  unreadable: 'It answers. No events index pattern is set.',
};

function legRow(key: DepRow['key'], name: string, leg: Leg | null | undefined): DepRow {
  if (leg == null) {
    return { key, name, state: 'unknown', reason: 'This server does not report it.', detail: null };
  }
  if (key === 'audit') return auditRow(name, leg);
  if (leg.ok) {
    const ms = typeof leg.elapsed_ms === 'number' ? leg.elapsed_ms : null;
    return {
      key,
      name,
      state: 'up',
      reason: ms === null ? 'It answers.' : `It answered in ${ms} ms.`,
      detail: null,
    };
  }
  const kind = typeof leg.kind === 'string' ? leg.kind : '';
  // The API answers the probe, and a write to Security Onion failed: an
  // acknowledge, an escalation, a case or a comment. The next step of the
  // failed write led to a green "Up" row (review 2026-12-12, round 3, state G
  // and F13). The detail of the server names the write, its time and whether
  // Security Onion refused it or did not confirm it. A write that got no
  // answer can have landed, so its reason claims no failure (panel of 1.6.2,
  // F10).
  const degraded = WRITE_REASON[kind] ?? DEGRADED_REASON[kind];
  if (degraded) {
    return {
      key,
      name,
      state: 'degraded',
      reason: degraded,
      detail: leg.detail || null,
    };
  }
  // A leg that answered late is "slow". A leg that ran out of its budget also
  // carries state "slow" on the wire, with kind "timeout", and soc-ai treats
  // it as down. Its own detail says so.
  if (kind === 'slow') {
    return {
      key,
      name,
      state: 'slow',
      reason: 'It answers slowly. A result can arrive late.',
      detail: leg.detail || null,
    };
  }
  return {
    key,
    name,
    state: 'down',
    effect: downEffect(key, name, kind),
    reason: DOWN_REASON[kind] ?? 'The health check failed.',
    detail: leg.detail || null,
  };
}

/** The four rows, in a fixed order. A failed read makes each row unknown. */
export function depRows(read: HealthRead): DepRow[] {
  if (!read.ok) {
    return DEPS.map(({ key, name }) => ({
      key,
      name,
      state: 'unknown',
      reason: 'The console could not read the health check.',
      detail: null,
    }));
  }
  const h = read.health as Health & Record<string, Leg | null | undefined>;
  return DEPS.map(({ key, name }) => legRow(key, name, h[key]));
}

const PCAP_DOWN = 'soc-ai cannot read packets from the sensor.';

/** The rows of the health panel of the top bar: the rows of Status, without a
 *  dependency that an older server does not report, and the sensor PCAP while
 *  PCAP is on. Status has no row for PCAP. */
export function healthPanelRows(health: Health): DepRow[] {
  const rows = depRows({ ok: true, health }).filter((r) => health[r.key] != null);
  const pcap = health.pcap;
  if (pcap == null) return rows;
  const row = { key: 'pcap', name: 'Sensor PCAP' } as const;
  // The text of the probe is no sentence for the first line, up or down.
  return [
    ...rows,
    pcap.ok
      ? { ...row, state: 'up', reason: 'It answers.', detail: null }
      : { ...row, state: 'down', reason: PCAP_DOWN, detail: pcap.detail || null },
  ];
}

/** The tone of each state, under the colour roles of the design system:
 *  green is healthy, amber waits, red is a failure, and the rest is neutral. */
export const DEP_TONE: Record<DepState, StateTone> = {
  up: 'ok',
  slow: 'waits',
  degraded: 'waits',
  down: 'threat',
  unknown: 'neutral',
};

/** The colour of each state, for the dot and the word of the health panel. */
export const DEP_COLOR: Record<DepState, string> = {
  up: UPSTREAM_COLOR.ok,
  slow: UPSTREAM_COLOR.degraded,
  degraded: UPSTREAM_COLOR.degraded,
  down: UPSTREAM_COLOR.down,
  unknown: UPSTREAM_COLOR.unknown,
};
