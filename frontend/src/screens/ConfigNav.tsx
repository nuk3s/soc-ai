// ---------------------------------------------------------------------------
// ConfigNav — the MASTER of the config page's master-detail layout: bold
// top-level section headers (Models & Reasoning, Triage & Workflow, …) with
// their sub-sections indented beneath. Clicking selects a section (the page
// renders only the selected one) and highlights it + its parent. Styled to
// match the app Sidebar nav items. `href="#id"` keeps every entry a real,
// copyable deep-link.
// ---------------------------------------------------------------------------

import { useLayoutEffect, useRef } from 'react';

import { parentTitle } from '../lib/configLayout';

interface ConfigNavChild {
  id: string;
  label: string;
}

export interface ConfigNavGroup {
  label: string;
  children: ConfigNavChild[];
}

interface ConfigNavProps {
  groups: ConfigNavGroup[];
  activeId: string;
  /** Called before scrolling so the page can expand a collapsed target and pin the highlight. */
  onNavigate?: (id: string) => void;
}

function goToSection(id: string, onNavigate?: (id: string) => void) {
  // Master-detail: a nav click SELECTS the section (the page renders only that
  // one), so there is nothing here to scroll to — Config's onNavigate owns
  // selection, hash sync, and resetting the pane to its top.
  onNavigate?.(id);
}

export function ConfigNav({ groups, activeId, onNavigate }: ConfigNavProps) {
  const go = (id: string) => goToSection(id, onNavigate);
  const listRef = useRef<HTMLElement>(null);
  const activeRef = useRef<HTMLAnchorElement>(null);
  // The ids, not the array: a new read of the settings makes a new array of
  // the same sections, and it must not move a list that the reader scrolled.
  const sectionIds = groups.flatMap((g) => g.children.map((c) => c.id)).join(' ');

  // Keep the active entry in view. A link to a section of the System group
  // opened a list that showed no active entry (SS-12 of the 1.6.2 dogfood).
  // scrollTop moves this list only. scrollIntoView can also move the page.
  useLayoutEffect(() => {
    const list = listRef.current;
    const entry = activeRef.current;
    if (!list || !entry) return;
    const top = entry.offsetTop;
    const bottom = top + entry.offsetHeight;
    // Room for two entries above it: an address of a card then scrolls the page,
    // and the first line of the list goes under the top bar.
    if (top < list.scrollTop) list.scrollTop = Math.max(0, top - 2 * entry.offsetHeight);
    else if (bottom > list.scrollTop + list.clientHeight) list.scrollTop = bottom - list.clientHeight;
  }, [activeId, sectionIds]);

  return (
    // The list starts 116 px below the top of the window, and its height
    // leaves 20 px under it, so the last entry is inside the window.
    <nav ref={listRef} data-tour="settings-sections" className="sticky top-5 flex max-h-[calc(100vh-136px)] flex-col gap-0.5 overflow-y-auto pr-1">
      <div className="px-2 pb-1.5 text-meta font-semibold text-faint">
        Sections
      </div>
      {groups.map((g) => {
        const parentActive = g.children.some((c) => c.id === activeId);
        const first = g.children[0];
        return (
          <div key={g.label} className="flex flex-col gap-0.5">
            {/* Top-level header — clicking jumps to its first sub-section. */}
            <a
              href={first ? `#${first.id}` : undefined}
              onClick={(e) => {
                e.preventDefault();
                if (first) go(first.id);
              }}
              className="mt-2.5 rounded-control px-2 py-1 text-meta font-semibold first:mt-0 hover:bg-surface-3"
              // A group head that is not active is `faint`, 5.4 to 1 on the
              // panel. The verdict token held 4.1 to 1 at 12 px, and a verdict
              // color has no job in the nav (review 2026-12-06, shell-r5).
              style={{ color: parentActive ? 'rgb(var(--text-2))' : 'rgb(var(--faint))' }}
            >
              {parentTitle(g.label)}
            </a>
            {g.children.map((s) => {
              const active = s.id === activeId;
              return (
                <a
                  key={s.id}
                  ref={active ? activeRef : undefined}
                  aria-current={active ? 'page' : undefined}
                  href={`#${s.id}`}
                  onClick={(e) => {
                    e.preventDefault();
                    go(s.id);
                  }}
                  className="rounded-control py-1 pl-4 pr-2 text-body font-medium hover:bg-surface-3"
                  style={{
                    background: active ? 'rgb(var(--surface-3))' : 'transparent',
                    color: active ? 'rgb(var(--text))' : 'rgb(var(--dim))',
                  }}
                >
                  {s.label}
                </a>
              );
            })}
          </div>
        );
      })}
    </nav>
  );
}

/**
 * Sub-lg (< 1024px) replacement for the sidebar ConfigNav, which is
 * `hidden ... lg:block` and so vanishes on narrow viewports with no substitute.
 * A sticky "Jump to section" <select> mirroring the same grouped section list
 * (parents as <optgroup>, sub-sections as <option>); picking one expands the
 * target and instant-snaps to it via the shared goToSection mechanism. Shown
 * only below lg (`block lg:hidden`) so it never doubles the sidebar.
 */
export function ConfigNavSelect({ groups, activeId, onNavigate }: ConfigNavProps) {
  // Reflect the scroll-spy's active section, but only when it's actually one of
  // our options — otherwise fall back to the disabled placeholder.
  const selected = groups.some((g) => g.children.some((c) => c.id === activeId))
    ? activeId
    : '';
  return (
    <label
      id="config-jump-bar"
      className="sticky top-0 z-10 mb-4 flex items-center gap-2 bg-bg/95 py-2 text-meta font-semibold text-faint backdrop-blur lg:hidden"
    >
      Jump to section
      <select
        value={selected}
        onChange={(e) => {
          if (e.target.value) goToSection(e.target.value, onNavigate);
        }}
        className="min-w-0 flex-1 rounded-control border border-border-input bg-bg px-2.5 py-1.5 text-body font-normal normal-case tracking-normal text-text outline-none focus:border-accent"
      >
        <option value="" disabled>
          Choose a section
        </option>
        {groups.map((g) => (
          <optgroup key={g.label} label={g.label}>
            {g.children.map((c) => (
              <option key={c.id} value={c.id}>
                {c.label}
              </option>
            ))}
          </optgroup>
        ))}
      </select>
    </label>
  );
}
