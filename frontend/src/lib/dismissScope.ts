import { useEffect, useRef, useState } from 'react';
import { getDismissScope, onNeedsYouChanged, type DismissTarget } from './api';

// ---------------------------------------------------------------------------
// What a Dismiss does to Needs you, read at the moment of the press (lab
// round 2026-11-22, EX3a, X3 and X7).
//
// The confirm of a Dismiss states "The investigation then leaves Needs you."
// when that is the case. The loaded page carried the answer as a flag of each
// action. One Dismiss, one Undo or one write on that page changed the answer
// for the other actions, and no new read of the page arrived: the confirm of
// the last Dismiss of two actions stated nothing, and the press took the
// investigation out of Needs you.
//
// Each confirm now asks the server when it opens, and again when a write of
// this tab changes Needs you while it is open. The confirm holds the press
// until the answer arrives. A failed read says so in the confirm and holds
// the press no longer: the Dismiss itself has an undo.
// ---------------------------------------------------------------------------

/** The sentence of the confirm when the press takes the investigation out of
 *  Needs you (range walk 2026-11-22, w4). */
export const DISMISS_LEAVES_TEXT = 'The investigation then leaves Needs you.';
/** The sentence of the confirm while the read is on its way. */
export const DISMISS_SCOPE_READING = 'soc-ai checks what the dismissal does to Needs you.';
/** The sentence of the confirm when the read failed. */
export const DISMISS_SCOPE_FAILED = 'soc-ai could not read what the dismissal does to Needs you.';

/** The read of one open confirm. `leaves` holds the ids of the
 *  investigations that the press takes out of Needs you. */
export type DismissScopeRead =
  | { state: 'reading' }
  | { state: 'read'; leaves: ReadonlySet<string> }
  | { state: 'failed' };

const READING: DismissScopeRead = { state: 'reading' };
const NOTHING: DismissScopeRead = { state: 'read', leaves: new Set() };

/** The scope of the Dismiss that an open confirm asks for. `actions` names
 *  each action that the press dismisses. The answer is `reading` until the
 *  server answers for exactly these actions. `hold` keeps the answer while
 *  the press of the confirm runs: each dismissal of a bulk press changes
 *  Needs you, and the confirm keeps the sentence that it stated. */
export function useDismissScope(
  open: boolean,
  actions: readonly DismissTarget[],
  hold = false,
): DismissScopeRead {
  const key = actions.map((a) => `${a.id}:${a.index}`).join(' ');
  const asked = useRef(actions);
  asked.current = actions;
  const held = useRef(hold);
  held.current = hold;
  // The answer, with the actions that it is for. An answer for other actions
  // or for an earlier open of the confirm is no answer.
  const [answer, setAnswer] = useState<{ key: string; read: DismissScopeRead } | null>(null);
  useEffect(() => {
    if (!open || !key) return;
    let live = true;
    let turn = 0;
    const ask = () => {
      const mine = ++turn;
      setAnswer(null);
      getDismissScope(asked.current)
        .then((scope) => {
          if (live && mine === turn) setAnswer({ key, read: { state: 'read', leaves: new Set(scope.leaves) } });
        })
        .catch(() => {
          if (live && mine === turn) setAnswer({ key, read: { state: 'failed' } });
        });
    };
    ask();
    // A write of this tab changed Needs you while the confirm is open.
    const stop = onNeedsYouChanged(() => {
      if (!held.current) ask();
    });
    return () => {
      live = false;
      stop();
      setAnswer(null);
    };
  }, [open, key]);
  if (!key) return NOTHING;
  return open && answer?.key === key ? answer.read : READING;
}

/** The sentence that the confirm of a Dismiss on one investigation adds for
 *  its scope, or null when the investigation stays in Needs you. */
export function dismissScopeNote(read: DismissScopeRead, invId: string): string | null {
  if (read.state === 'reading') return DISMISS_SCOPE_READING;
  if (read.state === 'failed') return DISMISS_SCOPE_FAILED;
  return read.leaves.has(invId) ? DISMISS_LEAVES_TEXT : null;
}
