import { ApiError, getMe } from './api';
import { DEMO_CLOSED_NOTE } from './demo';
import { demoCopy } from './demoCopy';
import type { Me } from './types';

/** The role of the visitor of the public demo. The demo /me reports it. */
export const DEMO_ROLE = 'demo';

/** The cached /me, or null when the read fails. */
async function knownMe(): Promise<Me | null> {
  try {
    return await getMe();
  } catch {
    return null;
  }
}

/**
 * An admin-only read, sent only for the role `admin`.
 *
 * The demo /me said "admin", so the Status page and the Settings page sent
 * each admin read, and the demo refused each one with 403 `demo_mode` (cloud
 * review 1, D2). A signed-in analyst got the same refusals. This wrapper reads
 * the cached /me first. For a known role other than `admin`, it rejects with
 * the error that the server gives, and it sends no request. A failed /me read
 * leaves the role unknown, and the read goes: the server answers it.
 */
export async function adminRead<T>(read: () => Promise<T>): Promise<T> {
  const me = await knownMe();
  if (me && me.role !== 'admin') {
    throw me.role === DEMO_ROLE
      ? new ApiError(
          demoCopy().mode === 'closed'
            ? 'The demo is read-only. The admin config is off.'
            : 'The demo does not show the admin settings.',
          403,
          'demo_mode',
        )
      : new ApiError('Only an admin can read this.', 403, 'admin_required');
  }
  return read();
}

/**
 * A bulk preview, sent only where the demo takes it.
 *
 * A bulk preview is a POST, and the demo refuses each POST outside its allow
 * list with 403 `demo_mode`. Needs you and the bell sent one on each load
 * (cloud review 1, D2). For the demo role this rejects with the same error,
 * and it sends no request.
 *
 * The demo with private copies takes a preview, and a preview makes a copy. So
 * it takes the preview of a press or a selection, and not the one of a page
 * load (`onLoad`): a visitor who only reads gets no copy.
 */
export async function sendUnlessDemo<T>(send: () => Promise<T>, onLoad = false): Promise<T> {
  const me = await knownMe();
  if (me?.role === DEMO_ROLE && (onLoad || demoCopy().mode === 'closed')) {
    throw demoCopy().mode === 'closed'
      ? new ApiError('The demo is read-only.', 403, 'demo_mode')
      : new ApiError(DEMO_CLOSED_NOTE, 403, 'demo_mode');
  }
  return send();
}

/** True when the role may see an admin control. The demo shows each such
 *  control, and the press shows the demo note. */
export function seesAdminControls(role: string | undefined): boolean {
  return role === 'admin' || role === DEMO_ROLE;
}
