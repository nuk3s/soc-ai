// Pure key → action mapping for the Alerts keyboard-first triage (E2.5).
//
// Extracted verbatim from the Alerts.tsx keydown effect so the guard ORDER,
// the key table, and the clamp semantics are unit-testable without mounting
// the whole screen. The effect in Alerts.tsx stays a thin adapter: it builds
// a TriageKeyContext from component state, calls preventDefault() on any
// non-null action, and dispatches to its local handlers. Behavior contract
// (do not reorder — each guard shadows the ones below it):
//
//   1. palette open            → nothing (the palette owns `/` and Cmd+K)
//   2. focus in an editable    → nothing (typing must never triage)
//   3. help overlay open       → Escape closes it; every other key is inert
//   4. Cmd/Ctrl/Alt held       → nothing (browser shortcuts stay the browser's;
//                                 Shift is allowed — `?` needs it)
//   5. `?`                     → open the cheatsheet
//   6. empty list              → nothing to navigate or act on
//   7. j/↓ k/↑                 → move focus (clamp, no wrap)
//   8. o/Enter a e i x         → row actions, only with a focused row

export interface TriageKeyEvent {
  key: string;
  metaKey: boolean;
  ctrlKey: boolean;
  altKey: boolean;
}

export interface TriageKeyContext {
  /** Command palette open (shared shell signal — no DOM sniffing). */
  paletteOpen: boolean;
  /** ANY modal surface open (drawer OR palette), from ShellContext.modalOpen.
   * Optional so callers that only pass `paletteOpen` keep working. */
  modalOpen?: boolean;
  /** The `?` shortcut cheatsheet overlay open. */
  keyHelpOpen: boolean;
  /** Event target is an input/textarea/select/[contenteditable]. */
  targetIsEditable: boolean;
  /** Number of visible (filtered + sorted) alert groups. */
  rowCount: number;
  /** A focused row exists (focusedIndex valid AND the row still rendered). */
  hasFocusedRow: boolean;
}

export type TriageAction =
  | { kind: 'close-help' } // Escape while the cheatsheet is open
  | { kind: 'open-help' } // ?
  | { kind: 'move'; delta: 1 | -1 } // j/ArrowDown, k/ArrowUp
  | { kind: 'open' } // o / Enter: open the report, or the group in the drawer
  | { kind: 'ack' } // a
  | { kind: 'escalate' } // e
  | { kind: 'investigate' } // i: open the report, or start an investigation
  | { kind: 'toggle-select' }; // x

/** True when the keydown target is a form control or contenteditable —
 * triage shortcuts must never fire while the user is typing. */
export function isEditableTarget(
  el: { tagName?: string; isContentEditable?: boolean } | null,
): boolean {
  const tag = el?.tagName ?? '';
  return /INPUT|TEXTAREA|SELECT/.test(tag) || el?.isContentEditable === true;
}

/** Map one keydown to a triage action, or null for "not ours — don't
 * preventDefault". See the guard-order contract at the top of the file. */
export function resolveTriageKey(
  e: TriageKeyEvent,
  ctx: TriageKeyContext,
): TriageAction | null {
  // Any open modal (drawer or palette) disarms triage — a single shared signal
  // (ShellContext.modalOpen) rather than palette-only. `paletteOpen` stays for
  // callers that pass just that.
  if (ctx.paletteOpen || ctx.modalOpen) return null;
  if (ctx.targetIsEditable) return null;

  // The cheatsheet overlay owns Esc while it's open (any modifier state).
  if (ctx.keyHelpOpen) {
    return e.key === 'Escape' ? { kind: 'close-help' } : null;
  }

  // Shift is allowed (needed for `?`); Cmd/Ctrl/Alt are not.
  if (e.metaKey || e.ctrlKey || e.altKey) return null;

  if (e.key === '?') return { kind: 'open-help' };

  if (ctx.rowCount === 0) return null;

  switch (e.key) {
    case 'j':
    case 'ArrowDown':
      return { kind: 'move', delta: 1 };
    case 'k':
    case 'ArrowUp':
      return { kind: 'move', delta: -1 };
  }

  // Row actions no-op gracefully when nothing is focused or the row vanished
  // under a refresh.
  if (!ctx.hasFocusedRow) return null;

  switch (e.key) {
    case 'o':
    case 'Enter':
      return { kind: 'open' };
    case 'a':
      return { kind: 'ack' };
    case 'e':
      return { kind: 'escalate' };
    case 'i':
      return { kind: 'investigate' };
    case 'x':
      return { kind: 'toggle-select' };
  }
  return null;
}

/** Next focused index for a move: clamp at the ends (no wrap); entering from
 * "unfocused" (-1) lands on the first row going down, the last going up.
 * Assumes rowCount > 0 (resolveTriageKey never emits 'move' on an empty list). */
export function nextFocusIndex(current: number, delta: 1 | -1, rowCount: number): number {
  if (current < 0) return delta > 0 ? 0 : rowCount - 1;
  return Math.min(rowCount - 1, Math.max(0, current + delta));
}

// ── Needs you: the row keys of the decide loop (finding queue-17) ───────────
//
// The same guard order as the Alerts keys, with the keys of the decisions of
// Needs you. A key that writes presses the button of the row: the button
// keeps its confirm, its scope read and its receipt. "a" keeps its meaning
// of Alerts and is not used here.

export type QueueKeyAction =
  | { kind: 'close-help' }
  | { kind: 'open-help' }
  | { kind: 'move'; delta: 1 | -1 }
  | { kind: 'open' } // o / Enter: open the item
  | { kind: 'handled' } // h: Mark as handled
  | { kind: 'escalate' } // e: Escalate to case, behind its confirm
  | { kind: 'dismiss' } // d: Dismiss the first waiting action
  | { kind: 'undo' }; // u: the undo of the receipt of the row

/** The row keys of Needs you, for the shortcut sheet. */
export const NEEDS_YOU_ROW_KEY_HELP: Array<{ keys: string; alt?: string; label: string }> = [
  { keys: 'j / k', alt: '↓ / ↑', label: 'Move to the next or the previous item' },
  { keys: 'o  ↵', label: 'Open the highlighted item' },
  { keys: 'h', label: 'Mark the highlighted investigation as handled' },
  { keys: 'e', label: 'Escalate the highlighted investigation to a case' },
  { keys: 'd', label: 'Dismiss the first waiting action of the highlighted item. A true positive asks first. A lead opens the Dismiss form' },
  { keys: 'u', label: 'Undo the decision of the highlighted item' },
];

/** The line that a decision key states on the highlighted row when the row
 *  holds no step for it. The key did nothing and gave no sign, so the loop
 *  stopped at the first lead (review 2026-12-06, decide-f2). */
export function queueKeyMiss(
  kind: 'handled' | 'escalate' | 'dismiss' | 'undo',
  type: 'campaign' | 'investigation' | 'lead' | 'alerts' | 'rule',
): string {
  const acts: Record<typeof kind, string> = {
    handled: 'The key h marks an investigation as handled.',
    escalate: 'The key e escalates an investigation to a case.',
    dismiss: 'The key d dismisses a waiting action of an investigation or a lead.',
    undo: 'The key u undoes a decision on this page.',
  };
  if (kind === 'undo') return `${acts.undo} This item holds no decision to undo.`;
  const open: Record<typeof type, string> = {
    campaign: 'Open the campaign to decide.',
    investigation: 'This investigation does not offer that step.',
    lead: 'Open the lead to decide.',
    alerts: 'Open the alert groups to decide.',
    rule: 'Open the rule to decide.',
  };
  return `${acts[kind]} ${open[type]}`;
}

/** True on Needs you, the home page. The router mounts the console under a
 *  base path, so the check reads the last segment. */
export function onNeedsYouPage(pathname: string = window.location.pathname): boolean {
  return /\/needs-you\/?$/.test(pathname);
}

/** Map one keydown on Needs you to an action, or null for "not ours". */
export function resolveQueueKey(e: TriageKeyEvent, ctx: TriageKeyContext): QueueKeyAction | null {
  if (ctx.paletteOpen || ctx.modalOpen) return null;
  if (ctx.targetIsEditable) return null;
  if (ctx.keyHelpOpen) return e.key === 'Escape' ? { kind: 'close-help' } : null;
  if (e.metaKey || e.ctrlKey || e.altKey) return null;
  if (e.key === '?') return { kind: 'open-help' };
  if (ctx.rowCount === 0) return null;
  switch (e.key) {
    case 'j':
    case 'ArrowDown':
      return { kind: 'move', delta: 1 };
    case 'k':
    case 'ArrowUp':
      return { kind: 'move', delta: -1 };
  }
  if (!ctx.hasFocusedRow) return null;
  switch (e.key) {
    case 'o':
    case 'Enter':
      return { kind: 'open' };
    case 'h':
      return { kind: 'handled' };
    case 'e':
      return { kind: 'escalate' };
    case 'd':
      return { kind: 'dismiss' };
    case 'u':
      return { kind: 'undo' };
  }
  return null;
}

// ── The lead list (Hunts page, Leads tab) ───────────────────────────────────
// The same guard order as the Alerts table, with the keys of a lead: move,
// open, dismiss and hunt again (review 2026-12-05, hunt-17). `?` stays with
// the shell, which opens the shortcut sheet. `h` opens the confirm of Hunt
// again and never starts a hunt by itself. `d` opens the Dismiss form.

export type LeadKeyAction =
  | { kind: 'move'; delta: 1 | -1 }
  | { kind: 'open' } // o / Enter: read the hunt, or open the lead
  | { kind: 'dismiss' } // d: open the Dismiss form
  | { kind: 'hunt-again' } // h: open the confirm of Hunt again
  | { kind: 'toggle-select' }; // x

/** Map one keydown on the lead list to an action, or null for "not ours". */
export function resolveLeadKey(
  e: TriageKeyEvent,
  ctx: Omit<TriageKeyContext, 'keyHelpOpen'> & { keyHelpOpen?: boolean },
): LeadKeyAction | null {
  if (ctx.paletteOpen || ctx.modalOpen) return null;
  if (ctx.targetIsEditable) return null;
  if (ctx.keyHelpOpen) return null;
  if (e.metaKey || e.ctrlKey || e.altKey) return null;
  if (ctx.rowCount === 0) return null;
  switch (e.key) {
    case 'j':
    case 'ArrowDown':
      return { kind: 'move', delta: 1 };
    case 'k':
    case 'ArrowUp':
      return { kind: 'move', delta: -1 };
  }
  if (!ctx.hasFocusedRow) return null;
  switch (e.key) {
    case 'o':
    case 'Enter':
      return { kind: 'open' };
    case 'd':
      return { kind: 'dismiss' };
    case 'h':
      return { kind: 'hunt-again' };
    case 'x':
      return { kind: 'toggle-select' };
  }
  return null;
}

/** The keys of the lead list, for the help. */
export const LEAD_ROW_KEY_HELP: ReadonlyArray<{ keys: string; label: string }> = [
  { keys: 'j / k', label: 'Move to the next or the previous lead' },
  { keys: 'o  ↵', label: 'Read the hunt of the highlighted lead' },
  { keys: 'd', label: 'Open the Dismiss form' },
  { keys: 'h', label: 'Open the confirm of Hunt again' },
  { keys: 'x', label: 'Select or clear the highlighted lead' },
];
