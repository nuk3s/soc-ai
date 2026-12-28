/** The health of one upstream, in the console's words. A dependency that is
 *  up and late, overloaded or partial is "degraded". One that does not answer
 *  is "down". The top bar pill said "3 degraded" in amber over three refused
 *  connections (dogfood 2026-10-19, H1-D8). "unknown" is a leg whose state
 *  soc-ai does not know yet: the audit trail before its first write, when
 *  soc-ai cannot read the facts of the grid. It is neutral. A green pill
 *  stood for that state (review 2026-12-12, round 3). */
export type UpstreamState = 'ok' | 'degraded' | 'down' | 'unknown';

// The audit leg is degraded while its records go to an older index
// ('fallback') and for an hour after a failure that a success followed
// ('recovered'). A failing audit leg is down. The Security Onion leg is
// degraded while soc-ai holds a record of a write that Security Onion did not
// accept ('writes_refused') or did not confirm ('writes_unconfirmed'), and
// while automatic acknowledge is paused ('writes_paused'): the API answers the
// probe.
const DEGRADED_KINDS = new Set([
  'slow',
  'overloaded',
  'partial',
  'fallback',
  'recovered',
  'writes_refused',
  'writes_unconfirmed',
  'writes_paused',
]);

export function upstreamState(c: { ok: boolean; kind?: string }): UpstreamState {
  if (c.ok) return 'ok';
  if (c.kind === 'unknown') return 'unknown';
  return DEGRADED_KINDS.has(c.kind ?? '') ? 'degraded' : 'down';
}

export const UPSTREAM_COLOR: Record<UpstreamState, string> = {
  ok: 'rgb(var(--success))',
  degraded: 'rgb(var(--warn))',
  down: 'rgb(var(--danger))',
  unknown: 'rgb(var(--faint))',
};
