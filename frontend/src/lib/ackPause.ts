import type { AutoTriageStatus } from './api';
import { plural } from './plural';
import { utcStamp } from './timeRange';
import { AUDIT_FAILING } from './writeWords';

// ---------------------------------------------------------------------------
// The pause of automatic acknowledge (soc_ai/webui/autotriage_health.py,
// WritePause), in one set of words for each surface that states it.
//
// An acknowledge that the audit trail refused, or that Security Onion did not
// accept or did not answer, pauses each automatic acknowledge. The investigations go on. The
// walk of 2026-12-12 found the pause on the jobs row of Status only: the
// Auto-Investigate panel on the same page and the Alerts page said nothing.
// ---------------------------------------------------------------------------

type PauseFields = Pick<
  AutoTriageStatus,
  'ack_paused_since' | 'ack_paused_until' | 'ack_pause_cause' | 'inherited_refused'
>;

/** An open pause of automatic acknowledge. */
export interface AckPause {
  /** The start of the pause (ISO). */
  since: string;
  /** `grid`: Security Onion refused an acknowledge or did not answer it. Each
   *  other cause is the audit trail. */
  cause: 'audit' | 'grid';
  /** The alerts that wait for automatic acknowledge. */
  waiting: number;
  /** The time of the next test acknowledge (ISO), when it is still to come. */
  testAt: string | null;
}

/** The open pause, or null. A pause whose wait is over, with no alert that
 *  waits, pauses nothing. */
export function openAckPause(s: PauseFields | null | undefined, now: number = Date.now()): AckPause | null {
  if (!s?.ack_paused_since) return null;
  const waiting = s.inherited_refused?.ack_paused ?? 0;
  const until = s.ack_paused_until ? Date.parse(s.ack_paused_until) : Number.NaN;
  const waitOver = !Number.isNaN(until) && until <= now;
  if (waiting <= 0 && waitOver) return null;
  return {
    since: s.ack_paused_since,
    cause: s.ack_pause_cause === 'grid' ? 'grid' : 'audit',
    waiting,
    testAt: s.ack_paused_until && !waitOver ? s.ack_paused_until : null,
  };
}

/** The cause of a pause in one sentence. */
export const ACK_PAUSE_CAUSE: Record<AckPause['cause'], string> = {
  audit: AUDIT_FAILING,
  grid: 'Security Onion did not accept an acknowledge or did not answer it.',
};

/** The pause in words: the start, the cause, the alerts that wait and the
 *  next test acknowledge. The row said "Automatic acknowledge is paused
 *  since", "The audit trail cannot be written." and "3 alerts wait for it.",
 *  and the time of the test was in the hover text only (walk 2026-12-12). */
export function ackPauseWords(p: AckPause): string {
  const sentences = [`soc-ai paused automatic acknowledge at ${utcStamp(p.since)}.`, ACK_PAUSE_CAUSE[p.cause]];
  if (p.waiting > 0) {
    sentences.push(`${plural(p.waiting, 'alert')} ${p.waiting === 1 ? 'waits' : 'wait'} for automatic acknowledge.`);
  }
  if (p.testAt) sentences.push(`soc-ai tests one acknowledge at ${utcStamp(p.testAt)}.`);
  return sentences.join(' ');
}
