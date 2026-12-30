import { X } from 'lucide-react';
import type { RefObject } from 'react';
import { paletteKeyLabel } from '../shell/platform';
import { GO_KEY_HELP, type KeyHelp } from '../shell/pageKeys';
import { Button } from './ui/Button';

// ── keyboard cheatsheet overlay (E2.5) ──────────────────────────────────────
// A small centered card + backdrop reusing the command-palette overlay styling.
// Lists the global shortcuts (`/`, Cmd+K, `?`, `c`) and the page keys
// ("g" then a letter) on every page. The row keys show on the page that has
// them: the help listed the Alerts keys on every page, where they do nothing
// (dogfood 2026-10-19, V1-S4). `?` opens it on every page, and the command
// palette opens it too. A page registers its row keys with useRowKeyHelp
// (shell/pageKeys.ts, review 2026-12-05, system-16).
/** A placeholder for the palette key. The overlay prints "⌘K" on a Mac and
 *  "Ctrl K" elsewhere. The list said "⌘K" on Linux (dogfood 2026-10-19). */
const PALETTE_KEY = 'mod+K';

/** The row keys of the Alerts page. They act on the highlighted alert group:
 *  the glossary has that name for a row, and the sheet had three others (visual
 *  dogfood, AL-15). */
export const ROW_KEY_HELP: KeyHelp[] = [
  { keys: 'j / k', alt: '↓ / ↑', label: 'Move to the next or the previous alert group' },
  { keys: 'o  ↵', label: 'Open the highlighted alert group' },
  { keys: 'a', label: 'Acknowledge the highlighted alert group. A true positive asks first' },
  { keys: 'e', label: 'Escalate the highlighted alert group to a case' },
  { keys: 'i', label: 'Investigate the highlighted alert group' },
  { keys: 'x', label: 'Select or clear the highlighted alert group' },
];

/** The keys that work on every page. Two keys with one action share a line,
 *  so the sheet names each action once and fits a window of 800 px with no
 *  scroll (review 2026-12-06, shell S5). */
export const GLOBAL_KEY_HELP: KeyHelp[] = [
  // The key name is the platform's, at render time (PALETTE_KEY below).
  { keys: '/', alt: PALETTE_KEY, label: 'Open the command palette to search' },
  { keys: '?', label: 'Show this shortcut help' },
  { keys: 'c', label: 'Open Ask soc-ai' },
  { keys: 'b', label: 'Go to the selection bar' },
  { keys: 'esc', label: 'Close the open panel, or clear the selection' },
];

/** Every key the console knows, the row keys first. */
export const KEY_HELP: KeyHelp[] = [...ROW_KEY_HELP, ...GLOBAL_KEY_HELP];

/** True on the Alerts page, the one page with row keys. The router mounts
 *  the console under a base path, so the check reads the last segment. */
export function onAlertsPage(pathname: string = window.location.pathname): boolean {
  return /\/alerts\/?$/.test(pathname);
}

/** A titled group of lines in the sheet. */
function KeyGroup({ title, keys, testId }: { title: string; keys: readonly KeyHelp[]; testId: string }) {
  return (
    <section data-testid={testId} aria-label={title} className="py-1">
      <h3 className="px-2.5 pb-1 pt-2 text-meta font-medium text-dim">{title}</h3>
      {keys.map((k) => (
        // 24 px for a line of one row: 28 px lines made the Needs you sheet
        // 12 px taller than its body at 1100x800, so the body scrolled
        // (review 2026-12-06, round 4, R3-S5).
        <div key={k.keys + k.label} data-testid="key-line" className="flex items-center gap-3 rounded-control px-2.5 py-1">
          {/* The column holds two key caps, so every label starts at one x. */}
          <span className="flex w-[116px] flex-none items-center gap-1">
            {[k.keys, k.alt].filter((x): x is string => !!x).map((cap) => (
              <kbd
                key={cap}
                className="min-w-[56px] flex-none rounded-chip border border-border-input bg-surface-3 px-1.5 text-center font-mono text-micro text-text-2"
              >
                {cap === PALETTE_KEY ? paletteKeyLabel() : cap}
              </kbd>
            ))}
          </span>
          <span className="text-body text-text-2">{k.label}</span>
        </div>
      ))}
    </section>
  );
}

/** The note under the row keys of Alerts. It names no key that moves the
 *  highlight: j and then a acts on another alert group, and an acknowledge
 *  has no undo (item M5 of the panel of 1.6.2). */
export const rowHelpNote =
  'Row shortcuts act on the highlighted alert group. On a button outside the row, a, e and Enter do not act on the row. The keys do not fire while you type in a field.';

/**
 * The sheet. It lists three groups: the row keys of the open page (when the
 * page has a key layer), the page keys ("g" then a letter), and the keys that
 * work everywhere. A page adds its row keys through useRowKeyHelp
 * (shell/pageKeys.ts); the Alerts page passes `rowKeys` to its own copy.
 */
export function KeyHelpOverlay({
  onClose,
  panelRef,
  rowKeys = false,
  pageKeys,
  pageNote,
  goKeys = true,
}: {
  onClose: () => void;
  /** The dialog, for a caller that traps the focus inside it. */
  panelRef?: RefObject<HTMLDivElement>;
  /** List the Alerts row keys. Only the Alerts page has them. */
  rowKeys?: boolean;
  /** The row keys that the open page registered. They win over `rowKeys`. */
  pageKeys?: readonly KeyHelp[];
  /** The sentence under the sheet when the page has row keys. */
  pageNote?: string;
  /** List the page keys. */
  goKeys?: boolean;
}) {
  const rows = pageKeys && pageKeys.length ? pageKeys : rowKeys ? ROW_KEY_HELP : null;
  const note = pageKeys && pageKeys.length
    ? (pageNote ?? 'Row shortcuts act on the row with the accent rail. The shortcuts do not fire while you type in a field.')
    : rowKeys
      ? rowHelpNote
      : 'The shortcuts do not fire while you type in a field.';
  return (
    <>
      <div onClick={onClose} className="fixed inset-0 z-[60] bg-bg/60 backdrop-blur-[2px]" />
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label="Keyboard shortcuts"
        className="fixed left-1/2 top-1/2 z-[61] flex max-h-[calc(100vh-32px)] -translate-x-1/2 -translate-y-1/2 animate-fadeUp flex-col overflow-hidden rounded-panel border border-border-input bg-surface-card shadow-palette"
        // 500 px holds the column of two key caps and the longest label on
        // one line (review 2026-12-06, shell S5).
        style={{ width: 'min(500px,92vw)' }}
      >
        <div className="flex items-center justify-between border-b border-border-2 px-4 py-3">
          <span className="text-lead font-semibold text-text">Keyboard shortcuts</span>
          <Button variant="quiet" onClick={onClose} aria-label="Close" icon={<X size={15} />} className="-mr-2 px-1.5" />
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto px-2 pb-2">
          {rows && <KeyGroup title="This page" keys={rows} testId="keys-page" />}
          {goKeys && <KeyGroup title="Go to a page" keys={GO_KEY_HELP} testId="keys-go" />}
          <KeyGroup title="Everywhere" keys={GLOBAL_KEY_HELP} testId="keys-global" />
        </div>
        <div className="border-t border-border-2 px-4 py-2 text-meta text-faint">{note}</div>
      </div>
    </>
  );
}
