// ---------------------------------------------------------------------------
// The tour state: the opt-out and the version of each tour seen. No tour starts
// by itself, so the state decides one thing: the first-visit card shows only to
// an operator with an empty `seen` map and no opt-out.
//
// A signed-in user keeps it on the server (GET/PUT /api/v1/me/tours), so the
// first sign-in holds across browsers. With authentication off, in the demo,
// or when the server has no user for the request, this browser keeps the same
// object in localStorage under STATE_KEY.
// ---------------------------------------------------------------------------
import type { Tour, ToursState } from './types';

/** The localStorage key of the tour state, when the browser keeps it. */
export const STATE_KEY = 'soc-ai.tours';

/** The automation switch. "1" blocks the first-visit card in this browser. It
 *  is separate from the stored opt-out: a test harness sets it. */
export const OFF_KEY = 'soc-ai.tours.off';

const TOUR_ID = /^[a-z][a-z0-9-]{0,47}$/;
const MAX_TOURS = 64;
const MAX_VERSION = 10_000;

/** The first-visit card (IntroCard.tsx). Its close is an entry of the `seen`
 *  map, so the store that records a finished tour records the card too. The
 *  version stays 1: a higher one shows nothing again, see sawNothing(). */
export const INTRO_CARD = { id: 'intro-card', version: 1 } as const;

/** The part of a tour that the seen map reads. */
type Seenable = Pick<Tour, 'id' | 'version'>;

export function defaultState(): ToursState {
  return { off: false, seen: {} };
}

/** Read any value as a tour state. Never throws. The server applies the same
 *  rules (soc_ai/store/user_tours.py). */
export function sanitizeState(raw: unknown): ToursState {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return defaultState();
  const obj = raw as { off?: unknown; seen?: unknown };
  const seen: Record<string, number> = {};
  if (obj.seen && typeof obj.seen === 'object' && !Array.isArray(obj.seen)) {
    for (const [id, version] of Object.entries(obj.seen as Record<string, unknown>)) {
      if (Object.keys(seen).length >= MAX_TOURS) break;
      if (
        TOUR_ID.test(id) &&
        typeof version === 'number' &&
        Number.isInteger(version) &&
        version >= 0 &&
        version <= MAX_VERSION
      ) {
        seen[id] = version;
      }
    }
  }
  return { off: obj.off === true, seen };
}

/** True when the operator saw no tour and no first-visit card, at any version. */
export function sawNothing(state: ToursState): boolean {
  return !Object.values(state.seen).some((version) => version > 0);
}

/** The state with the tour marked seen at its current version. */
export function markSeen(state: ToursState, tour: Seenable): ToursState {
  if ((state.seen[tour.id] ?? 0) >= tour.version) return state;
  return { ...state, seen: { ...state.seen, [tour.id]: tour.version } };
}

export function readBrowserState(): ToursState {
  try {
    const raw = localStorage.getItem(STATE_KEY);
    return raw ? sanitizeState(JSON.parse(raw)) : defaultState();
  } catch {
    return defaultState();
  }
}

export function writeBrowserState(state: ToursState): boolean {
  try {
    localStorage.setItem(STATE_KEY, JSON.stringify(state));
    return true;
  } catch {
    return false;
  }
}
