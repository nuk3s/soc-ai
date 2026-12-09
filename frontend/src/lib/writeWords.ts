// ---------------------------------------------------------------------------
// The words that every write form shares (RU3).
//
// No route of soc-ai removes an acknowledge, and no route closes a case. A
// form that writes to Security Onion states that once, in the same words.
// ---------------------------------------------------------------------------

/** The undo of a write to Security Onion: soc-ai has none. */
export const NO_UNDO = 'soc-ai has no undo for this write. Change it in Security Onion.';

/** The button that starts a new investigation of the same alert with the open
 *  questions as its focus. The old label, "Request more info", named no new
 *  investigation, and the press started one at once. */
export const INVESTIGATE_AGAIN = 'Investigate again with these questions';
