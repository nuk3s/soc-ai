import { useEffect, useSyncExternalStore } from 'react';
import { useNavigate } from 'react-router-dom';
import { isEditableTarget } from '../lib/triageKeys';
import { useOptionalShell } from './ShellContext';

// ---------------------------------------------------------------------------
// The keyboard path between pages and along a list (review 2026-12-05,
// system-16).
//
// 1. Page keys. "g", then a letter, opens one of the six work pages: n Needs
//    you, a Alerts, i Investigations, c Campaigns, h Hosts, u Hunts. The shell
//    mounts the listener once (useGoKeys in AppShell). It listens in the
//    capture phase on window and stops the second key, so the "c" of the
//    chord does not open Ask soc-ai and the "a" does not acknowledge an
//    Alerts row. A chord waits GO_CHORD_MS for its second key.
//
// 2. Row keys. The shortcut sheet lists the row keys of the page that is
//    open. A page with a key layer registers its list:
//
//        useRowKeyHelp(NEEDS_YOU_ROW_KEYS, 'Row shortcuts act on the row with the accent rail.');
//
//    where NEEDS_YOU_ROW_KEYS is a KeyHelp[] such as
//    [{ keys: 'j / k', label: 'Go to the next row / the previous row' }]. The
//    registration ends when the page unmounts. The page keeps its own
//    keydown handler (lib/triageKeys has the guards: no key in a field, none
//    while a modal is open). The list is help text only. The newest
//    registration wins, so a drawer over a page can register its own list.
//    The Alerts page has its own copy of the sheet; the shell sheet falls
//    back to ROW_KEY_HELP on Alerts while Alerts registers nothing. Needs
//    you and the lead list of the Hunts page register their lists here, so
//    the shell sheet is the one help surface of those pages.
// ---------------------------------------------------------------------------

/** One line of the shortcut sheet: the key cap and what the key does. */
export interface KeyHelp {
  keys: string;
  /** A second key with the same action, on the same line of the sheet. The
   *  sheet names each action once (review 2026-12-06, shell S5). */
  alt?: string;
  label: string;
}

/** The first key of a page chord. */
export const GO_KEY = 'g';

/** How long a chord waits for its second key, in milliseconds. */
export const GO_CHORD_MS = 1500;

/** The second key of each page chord, its page and its name in the sheet.
 *  The names are the names of the sidebar. */
export const GO_KEYS: ReadonlyArray<{ key: string; to: string; page: string }> = [
  { key: 'n', to: '/needs-you', page: 'Needs you' },
  { key: 'a', to: '/alerts', page: 'Alerts' },
  { key: 'i', to: '/investigations', page: 'Investigations' },
  { key: 'c', to: '/campaigns', page: 'Campaigns' },
  { key: 'h', to: '/hosts', page: 'Hosts' },
  { key: 'u', to: '/hunts', page: 'Hunts' },
];

/** The page keys as lines of the shortcut sheet. */
export const GO_KEY_HELP: KeyHelp[] = GO_KEYS.map((g) => ({
  keys: `${GO_KEY} ${g.key}`,
  label: `Open ${g.page}`,
}));

/** The page that a chord opens, or null. */
export function goTarget(second: string): string | null {
  return GO_KEYS.find((g) => g.key === second)?.to ?? null;
}

/**
 * The listener of the page chords. Mount it once, inside the router. It does
 * nothing while the analyst types in a field, while a modal, the palette or
 * the sheet is open, or with a modifier key.
 */
export function useGoKeys(): void {
  const navigate = useNavigate();
  const shell = useOptionalShell();
  const blocked = (shell?.modalOpen ?? false) || (shell?.shortcutsOpen ?? false);
  useEffect(() => {
    if (blocked) return;
    let armedAt = 0;
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) {
        armedAt = 0;
        return;
      }
      if (isEditableTarget(e.target as HTMLElement | null)) {
        armedAt = 0;
        return;
      }
      // Any open modal dialog stops the chords, also one outside the modal
      // stack of the shell. Five dialogs (Close campaign and the others) set
      // aria-modal and never push a modal, so "g" then "h" left the page and
      // lost the draft of the dialog (review 2026-12-06, shell-r2).
      if (document.querySelector('[role="dialog"][aria-modal="true"]')) {
        armedAt = 0;
        return;
      }
      if (armedAt && Date.now() - armedAt <= GO_CHORD_MS) {
        armedAt = 0;
        const to = goTarget(e.key);
        if (!to) return;
        // The second key belongs to the chord and to no other layer.
        e.preventDefault();
        e.stopImmediatePropagation();
        navigate(to);
        return;
      }
      armedAt = e.key === GO_KEY && !e.shiftKey ? Date.now() : 0;
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [blocked, navigate]);
}

// ---- the row keys of the open page ------------------------------------------

interface RowKeyEntry {
  token: number;
  keys: readonly KeyHelp[];
  note?: string;
}

let entries: RowKeyEntry[] = [];
let nextToken = 0;
const listeners = new Set<() => void>();

function emit() {
  for (const l of listeners) l();
}

/** Register the row keys of a page. Returns the function that removes them. */
export function registerRowKeys(keys: readonly KeyHelp[], note?: string): () => void {
  nextToken += 1;
  const token = nextToken;
  entries = [...entries, { token, keys, note }];
  emit();
  return () => {
    entries = entries.filter((e) => e.token !== token);
    emit();
  };
}

function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}

function snapshot(): RowKeyEntry | null {
  return entries.length ? entries[entries.length - 1] : null;
}

/** The row keys that the open page registered, or null. */
export function useRegisteredRowKeys(): { keys: readonly KeyHelp[]; note?: string } | null {
  return useSyncExternalStore(subscribe, snapshot, snapshot);
}

/** A page lists its row keys in the shortcut sheet while it is mounted. Pass
 *  a stable array (a module constant), so the registration does not repeat.
 *  With `enabled` false the page lists nothing: a list with its key layer
 *  off (a collapsed lead list) has no row keys. */
export function useRowKeyHelp(keys: readonly KeyHelp[], note?: string, enabled = true): void {
  useEffect(() => (enabled ? registerRowKeys(keys, note) : undefined), [keys, note, enabled]);
}
