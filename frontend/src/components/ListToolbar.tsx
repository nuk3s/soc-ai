import { Bookmark, EyeOff, Plus, Search, X } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { cn } from '../lib/cn';
import { SkeletonBar } from './States';
import { Button } from './ui/Button';
import { PressError } from './PressError';
import { ViewMenu } from './ViewMenu';

/**
 * The list layer's one toolbar.
 *
 * Alerts, Investigations, Hunts and Hosts each invented their own filter bar,
 * their own selection strip and their own empty state, so four screens of the
 * same product read as four products (dogfood B1, 2026-08-11). This component
 * owns what is genuinely common — the chip row of preset and saved views, the
 * opt-in search box, the selection count and the bulk-action slot — and takes
 * each screen's own facet controls as children, because a verdict multi-select
 * and a host role filter have nothing to share but their placement.
 *
 * Layout, top to bottom:
 *
 *   [ Views · preset chips · saved-view chips · + Save view ]   (omitted when a
 *                                                                screen has none)
 *   [ search | facets …                            | trailing ]  ← always
 *   [ N selected · M not on this page · bulk actions · Clear ]   ← when selecting
 *
 * The selection strip is APPENDED, never a swap for the facet row. Alerts used
 * to replace its filter row during selection and could afford to — its preset
 * tabs sat above, so something filter-shaped survived. Generalised to the other
 * three that rule deleted the only filter Hunts has, blanked a typed search
 * term that was still applied server-side, and made "Clear" (which discards the
 * selection) the only way back to the controls.
 */

export interface ToolbarPreset {
  id: string;
  label: string;
  /** Null is a count that soc-ai has not read yet: a dim bar of fixed width
   *  holds its place, so the chips do not move when the count lands. */
  count?: number | string | null;
  active: boolean;
  /** One sentence that states what the chip filters to. */
  title?: string;
}

/** A saved view as the chip row needs it — the full row lives in lib/types. */
export interface ToolbarView {
  id: number;
  name: string;
}

export interface ListToolbarSearch {
  value: string;
  onChange: (next: string) => void;
  placeholder?: string;
  /** Accessible name; defaults to the placeholder. */
  label?: string;
  /** Size the box to its placeholder, at 240 px or more. The Hosts box cut
   *  "Search name, address, MAC, OS, role, agent…" at "OS". */
  fitPlaceholder?: boolean;
}

export interface ListToolbarSelection {
  count: number;
  onClear: () => void;
  /** "3 selected" by default; Hosts says "3 hosts selected". */
  noun?: string;
  /** Replaces the count line entirely. Alerts selects two different things at
   *  once — detection groups AND individual events — and one number cannot say
   *  that honestly. */
  summary?: ReactNode;
  /** How many of the selected ids this page does not show. Rendered as its own
   *  marker whenever non-zero: a selection that outlives a filter change is
   *  correct, but only if the operator can tell it happened. */
  offPageCount?: number;
  /** Drop just the off-page ids. Without it the marker is read-only. */
  onClearOffPage?: () => void;
  actions?: ReactNode;
  /** "Select all that match the filter" (the bulk plan, 2026-12). The strip
   *  offers it when every visible row is selected and more records match.
   *  `total` is the count of the server for the filter of the page. */
  matching?: ListToolbarMatching;
}

export interface ListToolbarMatching {
  total: number;
  /** More records can match than `total` states, so the words say "at least". */
  floor?: boolean;
  /** True after the press: the selection is every record that matches. */
  active: boolean;
  /** Whether every visible row is selected. The offer shows only then. */
  allVisibleSelected: boolean;
  onSelectAll: () => void;
  /** "investigations", "items". The default is "items". */
  noun?: string;
  /** The whole words of the offer and of the line after the press, for a page
   *  with no filter in force. The default words name a filter. */
  whole?: { offer: string; selected: string };
}

export interface ListToolbarProps {
  presets?: ToolbarPreset[];
  /** The word before the preset chips. "Views" by default; Hunts filters on
   *  the type of run, so it says "Type". */
  presetsLabel?: string;
  onPreset?: (id: string) => void;
  views?: ToolbarView[];
  /** The saved view currently applied, if the screen tracks one. */
  activeViewId?: number | null;
  onApplyView?: (view: ToolbarView) => void;
  onDeleteView?: (view: ToolbarView) => void;
  /** Capture the screen's current filter state under a name. Absent → no
   *  control. A rejected promise KEEPS the composer open with the typed name,
   *  so a refused save is recoverable rather than a vanished one. */
  onSaveView?: (name: string) => void | Promise<void>;
  /** The last saved-view write's error, shown beside the composer. */
  viewError?: string | null;
  /** Why this screen cannot save a view. Renders a DISABLED save control and
   *  the reason instead of the working one. Omitting the control silently is
   *  how four list screens taught an analyst the feature did not exist
   *  (dogfood 2026-09-07, D3). */
  saveViewUnavailable?: string | null;
  /** Show `saveViewUnavailable` in the hover of the disabled Save view only,
   *  with no sentence beside it. Optional; the default shows the sentence. */
  saveViewNoteInHover?: boolean;
  /** Draw no facet row when the screen gives it no search, no facets and no
   *  trailing control. Optional; the default keeps the row of 37 px. */
  collapseEmptyFacets?: boolean;
  search?: ListToolbarSearch;
  /** The screen's own facet controls. */
  children?: ReactNode;
  /** Right-aligned extras that stay put through a selection (density, Rebuild now). */
  trailing?: ReactNode;
  /** Right-aligned extras on the row of the views, such as the density and
   *  the sort. The facet row then keeps its filters on one line. Without a
   *  row of views they go to the facet row. */
  viewsTrailing?: ReactNode;
  /** The controls of how the list looks, such as the density and the sort. The
   *  toolbar then draws one "View" menu at the end of the row of the views, with
   *  these controls and Save view in it (P-14). Optional; without it Save view
   *  stands in the row. */
  viewMenu?: ReactNode;
  selection?: ListToolbarSelection;
  /** A class for the selection strip, such as the height of a column head
   *  row of two lines that the strip must cover. */
  selectionClassName?: string;
  /** A transient status line — "Deleted 2 investigations", a sweep note. */
  note?: ReactNode;
}

// A filter chip is a toggle of the view: 28 px tall, as a small Button, with
// the control radius. Weight 500 (design system, 2026-12-05). A chip that is
// not selected is quiet: no border and no fill. The selected chip is
// surface-3 with the control border and the text color. Accent is for the
// focus ring only. The chips had an accent border and an accent wash, a look
// apart from every other control (seams 2026-12-06, S6). The border is
// transparent on a quiet chip, so a press does not move the row.
const CHIP_BASE =
  'flex h-7 items-center gap-1.5 rounded-control border px-2.5 text-meta font-medium transition-colors duration-120 ease-out';

/** The classes of one filter chip, selected or not. Every filter row of the
 *  console uses them: the presets here, the type filter of Needs you, the
 *  tabs of the lead list, the filters of the analytic hits and of the
 *  Campaigns list. Four looks of one control were in use (seams 2026-12-06,
 *  S6 and S8). */
export function filterChipClass(active: boolean): string {
  return cn(
    CHIP_BASE,
    active ? 'border-border-strong bg-surface-3 text-text' : 'border-transparent text-dim hover:bg-surface-3 hover:text-text-2',
  );
}

/** The classes of the count in a filter chip: mono, brighter on the selected chip. */
export function filterChipCountClass(active: boolean): string {
  return cn('font-mono text-micro tabular-nums', active ? 'text-text-2' : 'text-faint');
}

/** The one toggle chip of a filter row. A page that filters in place, with
 *  no change of the address, uses it: the reason chips of the rules on Needs
 *  you, for example. A chip that changes the address is a `Link` with
 *  `filterChipClass`. */
export function FilterChip({
  label,
  count,
  active,
  onClick,
  icon,
  title,
  onDelete,
  deleteLabel,
  testId,
}: {
  label: string;
  count?: number | string | null;
  active: boolean;
  onClick: () => void;
  icon?: ReactNode;
  title?: string;
  onDelete?: () => void;
  deleteLabel?: string;
  testId?: string;
}) {
  return (
    <span className="group/chip relative flex items-center">
      <button
        type="button"
        data-testid={testId}
        aria-pressed={active}
        title={title}
        onClick={onClick}
        className={cn(filterChipClass(active), onDelete ? 'pr-[26px]' : '')}
      >
        {icon}
        <span className="max-w-[220px] break-words">{label}</span>
        {count === null ? (
          <span data-testid="chip-count-pending" className="flex items-center">
            <span className="sr-only">counting</span>
            <SkeletonBar width={16} height={8} />
          </span>
        ) : (
          count !== undefined && <span className={filterChipCountClass(active)}>{count}</span>
        )}
      </button>
      {onDelete && (
        <button
          type="button"
          aria-label={deleteLabel}
          title={deleteLabel}
          onClick={onDelete}
          className="absolute right-[7px] flex text-faint opacity-0 transition-opacity hover:text-danger focus:opacity-100 group-hover/chip:opacity-100"
        >
          <X size={11} />
        </button>
      )}
    </span>
  );
}

/**
 * The armed half of a saved view's delete, in the chip's own place.
 *
 * The × deleted on the first click — no confirm, no undo, and the row gone
 * server-side — from a target sitting a few pixels inside the chip the operator
 * clicks to APPLY the view. This is the app's standing destructive pattern
 * (a runbook row, a hunt, an investigation): arm, then confirm, with the way
 * out as prominent as the way through.
 */
function DeleteConfirm({
  name,
  onConfirm,
  onCancel,
}: {
  name: string;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  return (
    <span
      className={cn(CHIP_BASE, 'border-border-strong bg-surface-1 text-text-2')}
      role="group"
      aria-label={`Delete the saved view "${name}"?`}
    >
      <span className="max-w-[160px] break-words">Delete "{name}"?</span>
      {/* A delete of a view has no undo: the one red button (design system). */}
      <Button
        variant="danger"
        className="h-6 px-2"
        autoFocus
        onClick={onConfirm}
        aria-label={`Confirm delete of the saved view "${name}"`}
      >
        Delete
      </Button>
      <Button variant="quiet" className="h-6 px-2" onClick={onCancel}>
        Cancel
      </Button>
    </span>
  );
}

export function ListToolbar({
  presets,
  presetsLabel = 'Views',
  onPreset,
  views,
  activeViewId,
  onApplyView,
  onDeleteView,
  onSaveView,
  search,
  children,
  trailing: facetTrailing,
  viewsTrailing,
  viewMenu,
  selection,
  selectionClassName,
  note,
  viewError,
  saveViewUnavailable,
  saveViewNoteInHover = false,
  collapseEmptyFacets = false,
}: ListToolbarProps) {
  const [naming, setNaming] = useState(false);
  const [draft, setDraft] = useState('');
  const [saving, setSaving] = useState(false);
  /** The one view whose delete is armed. Null = none; arming a second disarms
   *  the first, so there is never more than one live destructive control. */
  const [pendingDelete, setPendingDelete] = useState<number | null>(null);

  // A screen that CANNOT save a view still gets the row, because that is the
  // only place the reason can be said.
  const hasChips = !!presets?.length || !!views?.length || !!onSaveView || !!saveViewUnavailable || !!viewMenu;
  const trailing = facetTrailing ?? (hasChips ? undefined : viewsTrailing);
  const selecting = (selection?.count ?? 0) > 0;

  const closeNaming = () => {
    setDraft('');
    setNaming(false);
  };
  /** The composer goes away with its focus. In the menu the panel takes the
   *  focus, so Escape and Tab still act on the menu. */
  const focusMenu = (from: HTMLElement) => from.closest<HTMLElement>('[data-testid="view-menu"]')?.focus();
  const commitName = (done: () => void) => {
    const name = draft.trim();
    if (!name || saving) return;
    const out = onSaveView?.(name);
    // Close ONLY once the write has actually landed. Closing first threw the
    // typed name away on every refusal, so a real `too_many_views` produced no
    // chip, no name and no message.
    if (!out || typeof (out as Promise<void>).then !== 'function') {
      closeNaming();
      done();
      return;
    }
    setSaving(true);
    void (out as Promise<void>)
      .then(() => {
        closeNaming();
        done();
      })
      .catch(() => {
        /* stay open with the name; `viewError` says why */
      })
      .finally(() => setSaving(false));
  };

  // Save view and its composer, in the row of the views or in the View menu.
  // `done` runs after the write landed.
  const saveControl = (done: () => void) => (
    <>
      {onSaveView &&
        (naming ? (
          <span className={cn('flex items-center gap-1.5', viewMenu ? 'flex-wrap' : '')}>
            <input
              autoFocus
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') commitName(done);
                if (e.key === 'Escape') {
                  // In the menu this Escape ends the name and not the menu.
                  if (viewMenu) e.preventDefault();
                  focusMenu(e.currentTarget);
                  closeNaming();
                }
              }}
              placeholder="Name this view"
              aria-label="Name this view"
              className="w-[190px] rounded-control border border-border-input bg-bg px-2.5 py-1 text-meta text-text outline-none focus:border-accent"
            />
            <Button variant="primary" onClick={() => commitName(done)} disabled={saving}>
              {saving ? 'Saving' : 'Save'}
            </Button>
            <Button
              variant="quiet"
              onClick={(e) => {
                focusMenu(e.currentTarget);
                closeNaming();
              }}
            >
              Cancel
            </Button>
          </span>
        ) : (
          <Button
            variant="quiet"
            icon={<Plus size={12} />}
            onClick={() => setNaming(true)}
            title="Save the filters currently applied as a named view. Views follow you between workstations."
          >
            Save view
          </Button>
        ))}
      {/* Unavailable, and saying so. The control stays visible and inert so
          the analyst learns the feature exists and what it needs, instead
          of finding a blank strip and drawing the other conclusion. */}
      {!onSaveView && saveViewUnavailable && (
        <>
          <Button variant="quiet" icon={<Plus size={12} />} disabled title={saveViewUnavailable}>
            Save view
          </Button>
          {!saveViewNoteInHover && <span className="text-meta text-faint">{saveViewUnavailable}</span>}
        </>
      )}
    </>
  );
  const canSaveHere = !!onSaveView || !!saveViewUnavailable;

  return (
    <div>
      {hasChips && (
        <div
          data-testid="list-toolbar-views"
          className="mb-2.5 flex flex-wrap items-center gap-1.5"
        >
          <span className="mr-0.5 text-meta text-dim">
            {presetsLabel}
          </span>
          {presets?.map((p) => (
            <FilterChip
              key={p.id}
              label={p.label}
              count={p.count}
              active={p.active}
              title={p.title}
              onClick={() => onPreset?.(p.id)}
            />
          ))}
          {views?.map((v) =>
            pendingDelete === v.id ? (
              <DeleteConfirm
                key={v.id}
                name={v.name}
                onConfirm={() => {
                  setPendingDelete(null);
                  onDeleteView?.(v);
                }}
                onCancel={() => setPendingDelete(null)}
              />
            ) : (
              <FilterChip
                key={v.id}
                label={v.name}
                active={activeViewId === v.id}
                icon={<Bookmark size={11} className="flex-none" />}
                // The title says what THIS press does. It read "Apply the
                // saved view …" in both states, on a control rendering
                // aria-pressed — so the one affordance that could have
                // explained the toggle instead denied there was one.
                title={
                  activeViewId === v.id
                    ? `Clear the saved view "${v.name}" and show everything`
                    : `Apply the saved view "${v.name}"`
                }
                onClick={() => onApplyView?.(v)}
                onDelete={onDeleteView ? () => setPendingDelete(v.id) : undefined}
                deleteLabel={`Delete the saved view "${v.name}"`}
              />
            ),
          )}
          {!viewMenu && saveControl(() => undefined)}
          {/* The menu states a refused save beside the name. The row keeps
              the error too, because the menu can close. */}
          {viewError && (
            <PressError as="span" alert={!(viewMenu && naming)} text={viewError} className="text-meta text-danger" />
          )}
          {(viewsTrailing || viewMenu) && (
            <>
              <div className="flex-1" />
              {viewsTrailing}
              {viewMenu && (
                <ViewMenu>
                  {(close) => (
                    <>
                      {viewMenu}
                      {canSaveHere && (
                        <div className="flex flex-wrap items-center gap-1.5 border-t border-border-faint pt-2">
                          {saveControl(close)}
                          {viewError && naming && (
                            <PressError as="span" alert text={viewError} className="text-meta text-danger" />
                          )}
                        </div>
                      )}
                    </>
                  )}
                </ViewMenu>
              )}
            </>
          )}
        </div>
      )}

      {/* The facet row. ALWAYS rendered — the controls that produced the list
          have to stay visible and usable while a selection is being assembled.
          An earlier cut swapped this row out for the selection strip, which on
          Hunts removed the screen's only filter, wiped the typed search term
          out of the box while it was still applied server-side, and left
          "Clear" (which discards the selection) as the only way back. */}
      {!(collapseEmptyFacets && !search && children == null && trailing == null) && (
      <div className="mb-2.5 flex min-h-[37px] flex-wrap items-center gap-2">
        {search && (
          <span className="relative flex min-w-0 max-w-full items-center">
            <Search size={13} className="pointer-events-none absolute left-[9px] text-faint" />
            <input
              type="search"
              value={search.value}
              onChange={(e) => search.onChange(e.target.value)}
              placeholder={search.placeholder ?? 'Search'}
              aria-label={search.label ?? search.placeholder ?? 'Search'}
              style={
                search.fitPlaceholder && search.placeholder
                  ? { width: `calc(${search.placeholder.length}ch + 40px)`, minWidth: 240, maxWidth: '100%' }
                  : undefined
              }
              className={cn(
                !(search.fitPlaceholder && search.placeholder) && 'w-[240px]',
                'h-8 rounded-control border border-border-input bg-bg pl-[28px] pr-3 text-body text-text outline-none focus:border-accent',
              )}
            />
          </span>
        )}
        {children}
        {trailing && (
          <>
            <div className="flex-1" />
            {trailing}
          </>
        )}
      </div>
      )}

      {/* Its own row: a bulk-action result names the hosts it did and did not
          reach, which is long enough to shove a right-aligned control onto a
          second line if it shares the facet row. */}
      {note && <div className="mb-2.5 text-body text-text-2">{note}</div>}

      {/* The selection strip, APPENDED under the facets rather than replacing
          them. Compact and accented so it reads as a mode without costing the
          filters their place. It lies over the column head row of the list in
          a holder of no height: the first tick moved every row down 64 px, so
          the next checkbox was not under the pointer (review 2026-12-06,
          triage-x5). A list with bulk verbs passes no selection here: its
          selection goes to the one bar at the bottom of the window
          (components/SelectionBar, bulk-chat round 2). */}
      {selecting && selection && (
        <div data-testid="list-toolbar-selection-holder" className="relative z-20 h-0">
          <SelectionStrip selection={selection} overlay className={selectionClassName} />
        </div>
      )}
    </div>
  );
}

/**
 * The selection strip of a list: the count, the off-page marker, the bulk
 * actions and Clear.
 *
 * ListToolbar renders it under its facet row. The leads list on the Hunts
 * page has its own header with tabs, and renders this strip on its own, so
 * the two selections read and act the same.
 */
export function SelectionStrip({
  selection,
  className,
  overlay = false,
}: {
  selection: ListToolbarSelection;
  className?: string;
  /** The strip lies over the column head row and takes no place. */
  overlay?: boolean;
}) {
  // One frame in both forms: the leads list drew a taller strip with no
  // shadow beside the strip of the other lists (review 2026-12-06,
  // hunt-x12). Only the position differs.
  return (
    <div
      data-testid="list-toolbar-selection"
      data-overlay={overlay ? 'true' : undefined}
      className={cn(
        'flex flex-wrap items-center gap-2 rounded-panel border border-accent-deep bg-surface-3 px-3 py-px shadow-dropdown',
        overlay ? 'absolute inset-x-0 top-0' : 'mb-3.5',
        className,
      )}
    >
      <SelectionSummary selection={selection} />
      {selection.actions}
      <Button variant="quiet" onClick={selection.onClear}>
        Clear
      </Button>
    </div>
  );
}

/** The words after the count of the selected rows that the page does not show. */
export const OFF_PAGE_WORDS = 'not on this page';

/** The count of a selection, "Select all N that match the filter" and the
 *  marker of the selected rows that the page does not show. The strip of a
 *  list and the bulk bar at the bottom of the window state them with these
 *  words. `countClassName` adds classes to the count alone: the bulk bar
 *  hangs the count into the column of the row boxes with it. */
export function SelectionSummary({
  selection,
  countClassName = '',
}: {
  selection: Omit<ListToolbarSelection, 'actions'>;
  countClassName?: string;
}) {
  return (
    <>
      <span className={`text-body text-dim ${countClassName}`.trim()}>
        {selection.matching?.active ? (
          (selection.matching.whole?.selected ?? (
            <>
              {selection.matching.floor ? 'At least' : 'All'} <span className="font-mono text-accent">{selection.matching.total.toLocaleString('en-US')}</span>{' '}
              {selection.matching.noun ?? 'items'} that match the filter are selected.
            </>
          ))
          ) : (
            selection.summary ?? (
              <>
                <span className="font-mono text-accent">{selection.count}</span>{' '}
                {selection.noun ?? 'selected'}
              </>
            )
          )}
        </span>
        {selection.matching &&
          !selection.matching.active &&
          selection.matching.allVisibleSelected &&
          selection.matching.total > selection.count && (
            <Button variant="quiet" data-testid="select-all-matching" onClick={selection.matching.onSelectAll}>
              {selection.matching.whole?.offer ??
                (selection.matching.floor
                  ? `Select all that match the filter, at least ${selection.matching.total.toLocaleString('en-US')}`
                  : `Select all ${selection.matching.total.toLocaleString('en-US')} that match the filter`)}
            </Button>
          )}
        {/* Selection outlives a filter change on purpose — but silently, it is
            a trap: the operator submits ids nothing on screen shows. Say so,
            and offer the narrower exit than "Clear". */}
        {!!selection.offPageCount && (
          <button
            type="button"
            onClick={selection.onClearOffPage}
            disabled={!selection.onClearOffPage}
            title="These were selected under a different filter or on another page. They are still included in a bulk action."
            className="flex items-center gap-1.5 rounded-chip border border-warn/40 bg-warn/10 px-2 py-0.5 text-meta font-semibold text-warn enabled:hover:border-warn"
          >
            <EyeOff size={11} className="flex-none" />
            {selection.offPageCount} {OFF_PAGE_WORDS}
            {selection.onClearOffPage && <X size={11} className="flex-none" />}
          </button>
        )}
    </>
  );
}
