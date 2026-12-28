// The one bulk bar at the bottom of the window (bulk-chat round 2, lane 4).
//
// The strip of a selection took its own row above the list on
// Investigations and Alerts, so the first tick moved each row down about
// 115 px. On Hunts it lay over the head row and wrapped over the first row
// under 1024 px. The bar now goes to a slot of the shell under the page: the
// page gains no row on a tick, and the bar covers no row.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { BulkPlan, BulkPress, BulkPreview } from '../lib/bulkApi';
import { ToastProvider, useToast } from '../lib/toast';
import type { ReactNode } from 'react';
import { BulkBar } from './BulkBar';
import { MultiSelect } from './MultiSelect';
import { SelectionBarProvider, SelectionBarSlot } from './SelectionBar';

const api = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
}));

vi.mock('../lib/bulkApi', () => api);

function plan(verb: BulkPlan['verb'], applies: number, extra: Partial<BulkPlan> = {}): BulkPlan {
  return {
    verb,
    applies,
    alerts: null,
    alerts_known: true,
    writes_so: verb === 'acknowledge',
    can_undo: verb !== 'acknowledge',
    skips: [],
    options: {},
    ...extra,
  };
}

function preview(plans: BulkPlan[]): BulkPreview {
  return {
    proposal_id: 1,
    token: 'tok-1',
    expires_at: '2026-12-15T10:15:00Z',
    count: 2,
    total: 2,
    cap: 2000,
    by_type: { investigation: 2 },
    digest: 'd',
    sample: [],
    plans,
  };
}

function running(): BulkPress {
  return {
    press_id: 9,
    state: 'running',
    verb: 'archive',
    by: 'casey',
    at: '2026-12-15T10:00:00Z',
    reason: 'old_no_action',
    note: '',
    done: 10,
    skipped: [],
    failed: [],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    remaining: 90,
    count: 100,
    total: 100,
    alerts: 0,
    alerts_planned: null,
    can_undo: false,
    undo_of: null,
    undone_at: null,
    undone_by: null,
  };
}

const TWO = [
  { type: 'investigation' as const, id: 'inv-1' },
  { type: 'investigation' as const, id: 'inv-2' },
];

type BarProps = Parameters<typeof BulkBar>[0];

/** A page with a list, the slot of the shell after it, as AppShell lays them out. */
function Shell({ bar, page }: { bar: Partial<BarProps>; page?: ReactNode }) {
  const props: BarProps = {
    scope: 'investigations',
    targets: [],
    allMatching: null,
    matchingTotal: 2,
    verbs: ['acknowledge', 'dismiss', 'archive'],
    ...bar,
  };
  return (
    <ToastProvider>
      <SelectionBarProvider>
        <main id="main-content" tabIndex={-1} data-testid="page">
          {page}
          <ul>
            <li data-testid="row-1">
              <input type="checkbox" aria-label="Select row 1" />
            </li>
          </ul>
          <BulkBar {...props} />
        </main>
        <SelectionBarSlot />
      </SelectionBarProvider>
    </ToastProvider>
  );
}

beforeEach(() => {
  api.previewBulk.mockResolvedValue(
    preview([plan('acknowledge', 2), plan('dismiss', 2), plan('archive', 2)]),
  );
});

afterEach(() => {
  vi.clearAllMocks();
  vi.useRealTimers();
});

describe('the one bar at the bottom of the window', () => {
  it('goes to the slot of the shell, so the page gains no row on a tick', async () => {
    const onClear = vi.fn();
    const { rerender } = render(<Shell bar={{ selection: { count: 0, onClear } }} />);
    const page = screen.getByTestId('page');
    const before = page.innerHTML;
    // NEGATIVE CONTROL: no selection, no bar.
    expect(screen.queryByTestId('selection-bar')).toBeNull();
    rerender(<Shell bar={{ targets: TWO, selection: { count: 2, onClear } }} />);
    const bar = await screen.findByTestId('selection-bar');
    const slot = screen.getByTestId('selection-bar-slot');
    expect(slot).toContainElement(bar);
    expect(page).not.toContainElement(bar);
    // The page holds the same nodes before and after the tick.
    expect(page.innerHTML).toBe(before);
  });

  it('holds the count, the verbs, the effect line and Clear in one bar', async () => {
    const onSelectAll = vi.fn();
    render(
      <Shell
        bar={{
          targets: TWO,
          selection: {
            count: 2,
            onClear: vi.fn(),
            noun: 'investigations selected',
            matching: { total: 40, active: false, allVisibleSelected: true, onSelectAll, noun: 'investigations' },
          },
        }}
      />,
    );
    const bar = await screen.findByTestId('selection-bar');
    const strip = within(bar).getByTestId('list-toolbar-selection');
    expect(strip).toHaveTextContent('2 investigations selected');
    fireEvent.click(within(bar).getByTestId('select-all-matching'));
    expect(onSelectAll).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(within(bar).getByTestId('bulk-archive')).toHaveTextContent('Archive 2 investigations'));
    expect(within(bar).getByTestId('bulk-line').textContent).not.toBe('');
    // Clear is the last control of the row.
    const buttons = within(strip).getAllByRole('button');
    expect(buttons[buttons.length - 1]).toHaveTextContent('Clear');
  });

  it('states the count and Clear for a selection that no verb takes', async () => {
    const onClear = vi.fn();
    render(
      <Shell
        bar={{
          targets: [],
          selection: { count: 3, onClear, summary: <span>3 events</span> },
          extra: <button type="button">Bulk Investigate</button>,
        }}
      />,
    );
    const bar = await screen.findByTestId('selection-bar');
    expect(bar).toHaveTextContent('3 events');
    expect(within(bar).getByRole('button', { name: 'Bulk Investigate' })).toBeTruthy();
    expect(within(bar).queryByTestId('bulk-acknowledge')).toBeNull();
    fireEvent.click(within(bar).getByRole('button', { name: 'Clear' }));
    expect(onClear).toHaveBeenCalledTimes(1);
    // No verb, so no preview.
    expect(api.previewBulk).not.toHaveBeenCalled();
  });

  it('keeps the progress line and Stop after the selection clears', async () => {
    api.executeBulk.mockResolvedValue(running());
    api.getBulkPress.mockResolvedValue(running());
    const onClear = vi.fn();
    const { rerender } = render(<Shell bar={{ targets: TWO, selection: { count: 2, onClear } }} />);
    const archive = await screen.findByTestId('bulk-archive');
    await waitFor(() => expect(archive).not.toBeDisabled());
    await act(async () => {
      fireEvent.click(archive);
    });
    rerender(<Shell bar={{ targets: [], selection: { count: 0, onClear } }} />);
    const bar = await screen.findByTestId('selection-bar');
    expect(within(bar).getByTestId('bulk-stop')).toBeTruthy();
    // No count and no Clear while nothing is selected.
    expect(within(bar).queryByRole('button', { name: 'Clear' })).toBeNull();
  });

  it('clears the selection on Escape from the page or the bar', async () => {
    const onClear = vi.fn();
    render(<Shell bar={{ targets: TWO, selection: { count: 2, onClear } }} />);
    const bar = await screen.findByTestId('selection-bar');
    // The bar acts after the dispatch, when no other listener took the key.
    fireEvent.keyDown(document.body, { key: 'Escape' });
    await waitFor(() => expect(onClear).toHaveBeenCalledTimes(1));
    const clear = within(bar).getByRole('button', { name: 'Clear' });
    clear.focus();
    fireEvent.keyDown(clear, { key: 'Escape' });
    await waitFor(() => expect(onClear).toHaveBeenCalledTimes(2));
    // The focus leaves the bar for the page, so it is not lost.
    expect(document.activeElement).toBe(screen.getByTestId('page'));
  });

  // Dogfood round 2, R2-BAR-07: the keyboard reached the bar only after a
  // Tab through the whole list, 153 presses on Investigations.
  it('moves the focus from a ticked row to the first control of the bar on the key b', async () => {
    const onClear = vi.fn();
    render(
      <>
        <Shell bar={{ targets: TWO, selection: { count: 2, onClear } }} />
        <input aria-label="Search" />
      </>,
    );
    const bar = await screen.findByTestId('selection-bar');
    const box = screen.getByRole('checkbox', { name: 'Select row 1' });
    box.focus();
    fireEvent.keyDown(box, { key: 'b' });
    expect(bar.contains(document.activeElement)).toBe(true);
    // NEGATIVE CONTROLS: a field takes the letter, and a modifier is no shortcut.
    const search = screen.getByRole('textbox', { name: 'Search' });
    search.focus();
    fireEvent.keyDown(search, { key: 'b' });
    expect(document.activeElement).toBe(search);
    box.focus();
    fireEvent.keyDown(box, { key: 'b', ctrlKey: true });
    expect(document.activeElement).toBe(box);
  });

  // Dogfood round 2, R2-BAR-08: the filled button was a disabled
  // "Acknowledge 0 campaigns · 0 alerts" beside the outline "Archive 1
  // campaign".
  it('gives the emphasis to the first verb that applies to the selection', async () => {
    api.previewBulk.mockResolvedValue({
      ...preview([plan('acknowledge', 0), plan('dismiss', 2, { by_type: { rule: 2 } }), plan('archive', 2)]),
      by_type: { rule: 2 },
    });
    render(<Shell bar={{ targets: TWO, selection: { count: 2, onClear: vi.fn() } }} />);
    await waitFor(() => expect(screen.getByTestId('bulk-dismiss').getAttribute('data-variant')).toBe('primary'));
    expect(screen.getByTestId('bulk-acknowledge').getAttribute('data-variant')).toBe('secondary');
    expect(screen.getByTestId('bulk-archive').getAttribute('data-variant')).toBe('secondary');
  });

  // Panel 1.6.2, M1: the one blue button of a selection of true positives was
  // Dismiss. Two testers cleared their queue with it.
  it('fills no button when the first verb is a Dismiss of investigations', async () => {
    api.previewBulk.mockResolvedValue(
      preview([
        plan('acknowledge', 0),
        plan('dismiss', 2, { by_type: { investigation: 2 }, options: { true_positives: 1 } }),
        plan('archive', 2),
      ]),
    );
    render(<Shell bar={{ targets: TWO, selection: { count: 2, onClear: vi.fn() } }} />);
    const select = await screen.findByTestId('bulk-dismiss-reason');
    const variants = () =>
      ['acknowledge', 'dismiss', 'archive'].map((v) => screen.getByTestId(`bulk-${v}`).getAttribute('data-variant'));
    expect(variants()).toEqual(['secondary', 'secondary', 'secondary']);
    // A picked reason does not fill the button either.
    fireEvent.change(select, { target: { value: 'expected' } });
    expect(screen.getByTestId('bulk-dismiss')).toBeEnabled();
    expect(variants()).toEqual(['secondary', 'secondary', 'secondary']);
    // The line of the Dismiss names the true positive before the press.
    expect(screen.getByTestId('bulk-line')).toHaveTextContent(
      'Takes 2 investigations out of Needs you, 1 of them a true positive, and declines their waiting actions.',
    );
  });

  it('control: an Acknowledge that applies keeps the emphasis', async () => {
    render(<Shell bar={{ targets: TWO, selection: { count: 2, onClear: vi.fn() } }} />);
    await waitFor(() => expect(screen.getByTestId('bulk-acknowledge').getAttribute('data-variant')).toBe('primary'));
    expect(screen.getByTestId('bulk-dismiss').getAttribute('data-variant')).toBe('secondary');
  });

  // Dogfood round 2, R2-BAR-09: the reason selects had no visible label,
  // and the Dismiss reason stood after Archive and its reason.
  it('puts each reason beside its verb, with a visible label', async () => {
    api.previewBulk.mockResolvedValue({
      ...preview([plan('acknowledge', 0), plan('dismiss', 2), plan('archive', 2)]),
      by_type: { campaign: 2 },
    });
    render(<Shell bar={{ scope: 'campaigns', targets: TWO, selection: { count: 2, onClear: vi.fn() } }} />);
    const bar = await screen.findByTestId('bulk-bar-controls');
    await waitFor(() => expect(within(bar).getByTestId('bulk-dismiss-reason')).toBeTruthy());
    const order = [...bar.querySelectorAll('button, select')].map(
      (el) => el.getAttribute('data-testid') ?? el.textContent,
    );
    const at = (id: string) => order.indexOf(id);
    expect(at('bulk-dismiss-reason')).toBe(at('bulk-dismiss') + 1);
    expect(at('bulk-archive-reason')).toBe(at('bulk-archive') + 1);
    // Each select has a label in view, with the words of its accessible name.
    for (const [id, words] of [
      ['bulk-dismiss-reason', 'Dismiss reason'],
      ['bulk-archive-reason', 'Archive reason'],
    ] as const) {
      const select = within(bar).getByTestId(id);
      expect(select.closest('label')?.textContent?.startsWith(words)).toBe(true);
      expect(within(bar).getByRole('combobox', { name: words })).toBe(select);
    }
  });

  it('leaves Escape to a field and to a control that took it', async () => {
    const onClear = vi.fn();
    render(
      <>
        <Shell bar={{ targets: TWO, selection: { count: 2, onClear } }} />
        <input aria-label="Ask" />
      </>,
    );
    await screen.findByTestId('selection-bar');
    // NEGATIVE CONTROLS: a field, a key that a control handled, a key outside
    // the page and the bar.
    fireEvent.keyDown(screen.getByRole('checkbox', { name: 'Select row 1' }), { key: 'Escape' });
    await waitFor(() => expect(onClear).toHaveBeenCalledTimes(1));
    onClear.mockClear();
    const ask = screen.getByRole('textbox', { name: 'Ask' });
    fireEvent.keyDown(ask, { key: 'Escape' });
    const taken = new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true });
    taken.preventDefault();
    document.body.dispatchEvent(taken);
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0));
    });
    expect(onClear).not.toHaveBeenCalled();
  });

  // Review of the bar 2026-12-19, finding 4: one Escape closed another layer
  // and cleared the selection too.
  it('leaves Escape to an open filter menu of the page', async () => {
    const onClear = vi.fn();
    render(
      <Shell
        bar={{ targets: TWO, selection: { count: 2, onClear } }}
        page={
          <MultiSelect
            label="Verdict"
            options={[{ value: 'tp', label: 'True positive' }]}
            value={[]}
            onChange={() => {}}
          />
        }
      />,
    );
    await screen.findByTestId('selection-bar');
    fireEvent.click(screen.getByTestId('multiselect-trigger'));
    const option = screen.getByRole('checkbox', { name: 'True positive' });
    fireEvent.keyDown(option, { key: 'Escape' });
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0));
    });
    // The menu closed, and the selection stays.
    expect(screen.queryByRole('checkbox', { name: 'True positive' })).toBeNull();
    expect(onClear).not.toHaveBeenCalled();
    // NEGATIVE CONTROL: the next Escape clears.
    fireEvent.keyDown(screen.getByTestId('multiselect-trigger'), { key: 'Escape' });
    await waitFor(() => expect(onClear).toHaveBeenCalledTimes(1));
  });

  it('leaves Escape to a listener of the page that runs after the bar and takes the key', async () => {
    const onClear = vi.fn();
    render(<Shell bar={{ targets: TWO, selection: { count: 2, onClear } }} />);
    await screen.findByTestId('selection-bar');
    // The shortcut sheet of Alerts closes on Escape from a window listener
    // that the page adds after the bar opened.
    const sheet = (e: KeyboardEvent) => {
      if (e.key === 'Escape') e.preventDefault();
    };
    window.addEventListener('keydown', sheet);
    try {
      fireEvent.keyDown(document.body, { key: 'Escape' });
      await act(async () => {
        await new Promise((r) => setTimeout(r, 0));
      });
      expect(onClear).not.toHaveBeenCalled();
    } finally {
      window.removeEventListener('keydown', sheet);
    }
    // NEGATIVE CONTROL: with no such listener, Escape clears.
    fireEvent.keyDown(document.body, { key: 'Escape' });
    await waitFor(() => expect(onClear).toHaveBeenCalledTimes(1));
  });

  it('cancels an armed control on the first Escape, and on a change of the selection', async () => {
    const onClear = vi.fn();
    const onCancel = vi.fn();
    const { rerender } = render(
      <Shell bar={{ targets: TWO, selection: { count: 2, onClear }, armed: { onCancel } }} />,
    );
    await screen.findByTestId('selection-bar');
    fireEvent.keyDown(document.body, { key: 'Escape' });
    await waitFor(() => expect(onCancel).toHaveBeenCalledTimes(1));
    expect(onClear).not.toHaveBeenCalled();
    // A new selection cancels the armed control too.
    rerender(
      <Shell bar={{ targets: TWO.slice(0, 1), selection: { count: 1, onClear }, armed: { onCancel } }} />,
    );
    expect(onCancel).toHaveBeenCalledTimes(2);
    // NEGATIVE CONTROL: with nothing armed, Escape clears.
    rerender(<Shell bar={{ targets: TWO.slice(0, 1), selection: { count: 1, onClear } }} />);
    fireEvent.keyDown(document.body, { key: 'Escape' });
    await waitFor(() => expect(onClear).toHaveBeenCalledTimes(1));
    expect(onCancel).toHaveBeenCalledTimes(2);
  });

  it('renders in place when no shell holds a slot', async () => {
    render(
      <ToastProvider>
        <div data-testid="host">
          <BulkBar
            scope="investigations"
            targets={TWO}
            allMatching={null}
            matchingTotal={2}
            verbs={['archive']}
            selection={{ count: 2, onClear: vi.fn() }}
          />
        </div>
      </ToastProvider>,
    );
    expect(screen.getByTestId('host')).toContainElement(await screen.findByTestId('selection-bar'));
  });
});

describe('the toast above the bar', () => {
  function Probe({ px }: { px: number }) {
    const { toast, reserveBottom } = useToast();
    return (
      <>
        <button type="button" onClick={() => reserveBottom(px)}>
          reserve
        </button>
        <button type="button" onClick={() => toast({ message: 'Archived 2 investigations.', duration: 0 })}>
          toast
        </button>
      </>
    );
  }

  it('sits above the bar by the height of the bar', () => {
    render(
      <ToastProvider>
        <Probe px={72} />
      </ToastProvider>,
    );
    fireEvent.click(screen.getByRole('button', { name: 'toast' }));
    const region = screen.getByRole('region', { name: 'Notifications' });
    // NEGATIVE CONTROL: no bar, the toast keeps its place at the bottom.
    expect(region.style.bottom).toBe('calc(1rem + 0px)');
    fireEvent.click(screen.getByRole('button', { name: 'reserve' }));
    expect(region.style.bottom).toBe('calc(1rem + 72px)');
  });
});
