// Whether soc-ai can write to Security Onion now (second visual dogfood,
// NY2-05, decision E-05). The fault line of the page stated that each
// escalation stops, and the row under it offered the write.
import { downDeps, useSystemState, type SystemState } from './systemState';

/** The hover of a write button while a fault stops each write. */
export const WRITE_STOPPED = 'soc-ai cannot write to Security Onion now.';

/** The reason that no write can reach Security Onion, or null. Only a fault that
 *  the console shows in red stops a write: Elasticsearch, the Security Onion
 *  API, or an audit trail that stops each write with it. A late or partial
 *  answer stops none. While the newest read of the health failed, the console
 *  knows no fault of now, and the server still refuses the press. */
export function writeStop(state: SystemState): string | null {
  if (state.healthFailed) return null;
  // An older server sends no fail_closed, and fail-closed is the default.
  const failClosed = state.health?.audit?.fail_closed !== false;
  const stops = downDeps(state.health).some(
    (d) => d.tone === 'danger' && (d.key === 'es' || d.key === 'so' || (d.key === 'audit' && failClosed)),
  );
  return stops ? WRITE_STOPPED : null;
}

/** `writeStop` of the system state that the shell reads. */
export function useWriteStop(): string | null {
  return writeStop(useSystemState());
}
