// The preset views of the Investigations list (production review 2026-11-12,
// ui-core 7).
//
// The nav badge said 39 (9 verdicts that need more info plus 30 actions) and
// the list opened on 64 other rows: 24 hours, every verdict. No control showed
// the 39. The list now has the views Needs you, True positives and Failed. One
// press each, and `?view=` names the active one. The badge opens Needs you,
// and the view asks the server query the badge counts.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { NeedsYouCount } from '../lib/api';
import type { InvestigationList, InvestigationRow } from '../lib/types';

const row = (over: Partial<InvestigationRow>): InvestigationRow => ({
  id: 'INV-X',
  name: 'ET INFO NTLM Session Setup Request',
  kind: 'suricata',
  verdict: 'false_positive',
  conf: 0.8,
  host: '192.0.2.10',
  dst: '198.51.100.7',
  status: 'complete',
  when: '2h',
  ts: new Date(Date.now() - 2 * 3_600_000).toISOString(),
  alertId: 'ev-x',
  isPrimary: true,
  fallback: false,
  ...over,
});

const list = (rows: InvestigationRow[], over: Partial<InvestigationList> = {}): InvestigationList => ({
  rows,
  total: rows.length,
  running: 0,
  truePositives: 0,
  totalAll: rows.length,
  active: false,
  limit: 50,
  offset: 0,
  ...over,
});

const COUNT: NeedsYouCount = {
  leads_needing_decision: 0,
  unread_shadow_hits: 0,
  untriaged_groups: 0,
  needs_more_info: 1,
  pending_actions: 2,
  decisions: 3,
  review: 0,
  investigations_waiting: 2,
  total: 3,
  unknown: [],
  alert_window: '7d',
  verdict_window: '30d',
  alert_floor: false,
};

const listInvestigations = vi.hoisted(() => vi.fn());
const listSavedViews = vi.hoisted(() => vi.fn());
const getNeedsYouCount = vi.hoisted(() => vi.fn());
const countWaitingInWindow = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  listInvestigations,
  listSavedViews,
  getNeedsYouCount,
}));

vi.mock('../lib/investigationCounts', () => ({ countWaitingInWindow }));

import { activePreset, filtersFromSearch, impactOrder, Investigations, presetFromSearch } from './Investigations';

function Probe() {
  const location = useLocation();
  return <div data-testid="loc">{location.pathname + location.search}</div>;
}

const mount = (url: string) =>
  render(
    <MemoryRouter initialEntries={[url]}>
      <Investigations />
      <Probe />
    </MemoryRouter>,
  );

const params = () => new URL(screen.getByTestId('loc').textContent ?? '', 'http://x').searchParams;
const lastQuery = () => listInvestigations.mock.calls[listInvestigations.mock.calls.length - 1][0];
const daysBack = (since: string) => (Date.now() - new Date(since).getTime()) / 86_400_000;
const chips = () => within(screen.getByTestId('list-toolbar-views'));
const chip = (name: RegExp) => chips().getByRole('button', { name });

beforeEach(() => {
  listInvestigations.mockReset();
  listInvestigations.mockResolvedValue(list([row({})]));
  listSavedViews.mockReset();
  listSavedViews.mockResolvedValue([]);
  getNeedsYouCount.mockReset();
  getNeedsYouCount.mockResolvedValue(COUNT);
  countWaitingInWindow.mockReset();
  countWaitingInWindow.mockResolvedValue(1);
});

describe('the preset views', () => {
  it('offers Needs you with the count of the window, True positives, Failed and All', async () => {
    // The chip obeys the window of the page (bulk plan, decision 45): one
    // read of the Needs you view in the window. The badge counts every age.
    mount('/investigations');
    await screen.findByTestId('inv-name-INV-X');
    await waitFor(() => expect(chip(/^Needs you/).textContent).toBe('Needs you1 in 24 hours · 2 in 30 days'));
    expect(countWaitingInWindow).toHaveBeenCalled();
    expect(countWaitingInWindow.mock.calls[0][0].since).toBeTruthy();
    expect(chip(/^True positives/)).toBeTruthy();
    expect(chip(/^Failed/)).toBeTruthy();
    expect(chip(/^All/).getAttribute('aria-pressed')).toBe('true');
  });

  // Review N3 and range R2C-04: the chip read "Needs you 0" beside a badge
  // of 5 at any age, and only the hovers named the windows. The chip states
  // both counts with their windows on screen.
  it('states the count of the window and the count of the badge at any age on the chip', async () => {
    getNeedsYouCount.mockResolvedValue({ ...COUNT, investigations_waiting: 5, verdict_window: 'all' });
    countWaitingInWindow.mockResolvedValue(0);
    mount('/investigations?range=30d');
    await screen.findByTestId('inv-name-INV-X');
    await waitFor(() => expect(chip(/^Needs you/).textContent).toBe('Needs you0 in 30 days · 5 at any age'));
  });

  it('states the badge number with no bound on the window', async () => {
    mount('/investigations?range=all');
    await screen.findByTestId('inv-name-INV-X');
    await waitFor(() => expect(chip(/^Needs you/).textContent).toBe('Needs you2'));
    expect(countWaitingInWindow).not.toHaveBeenCalled();
  });

  it('names the window of the page in the hover of the chip under a bounded window', async () => {
    mount('/investigations?range=24h');
    await screen.findByTestId('inv-name-INV-X');
    await waitFor(() => expect(chip(/^Needs you/).textContent).toBe('Needs you1 in 24 hours · 2 in 30 days'));
    const title = chip(/^Needs you/).getAttribute('title') ?? '';
    expect(title).toContain('with an event in the last 24 hours');
    expect(title).toContain('A press opens the Needs you view for the last 30 days.');
    // NEGATIVE CONTROL: the words of the badge are for a count at any age.
    expect(title).not.toContain('at any age');
    expect(title).not.toContain('The badge on Investigations counts');
  });

  it('keeps the old total of the list out of the chip while the read of the view runs', async () => {
    listInvestigations.mockResolvedValue(list([row({})], { total: 4812 }));
    mount('/investigations?range=24h');
    await screen.findByTestId('inv-name-INV-X');
    await waitFor(() => expect(chip(/^Needs you/).textContent).toBe('Needs you1 in 24 hours · 2 in 30 days'));
    // The read of the Needs you view does not answer yet.
    listInvestigations.mockImplementation(() => new Promise(() => {}));
    fireEvent.click(chip(/^Needs you/));
    await waitFor(() => expect(params().get('view')).toBe('needs_you'));
    await waitFor(() => expect(chip(/^Needs you/).textContent).toBe('Needs you2'));
    expect(chip(/^Needs you/).textContent).not.toContain('4812');
  });

  it('opens Needs you in one press, with the query and the window of the badge', async () => {
    mount('/investigations');
    await screen.findByTestId('inv-name-INV-X');
    fireEvent.click(chip(/^Needs you/));
    await waitFor(() => expect(lastQuery().needsYou).toBe(true));
    expect(daysBack(lastQuery().since)).toBeCloseTo(30, 0);
    expect(lastQuery().verdict).toEqual([]);
    await waitFor(() => expect(params().get('view')).toBe('needs_you'));
    expect(params().get('range')).toBe('30d');
    expect(chip(/^Needs you/).getAttribute('aria-pressed')).toBe('true');
    expect(chip(/^All/).getAttribute('aria-pressed')).toBe('false');
  });

  it('opens Needs you from the badge link, and the list total is the badge number', async () => {
    listInvestigations.mockResolvedValue(
      list(
        [
          row({ id: 'INV-NMI', verdict: 'needs_more_info' }),
          row({ id: 'INV-TP', verdict: 'true_positive', alertId: 'ev-tp' }),
        ],
        { total: 2 },
      ),
    );
    mount('/investigations?view=needs_you&range=30d');
    await screen.findByTestId('inv-name-INV-NMI');
    expect(listInvestigations.mock.calls[0][0].needsYou).toBe(true);
    expect(daysBack(listInvestigations.mock.calls[0][0].since)).toBeCloseTo(30, 0);
    expect(screen.getByTestId('investigations-count').textContent).toContain(
      '2 investigations match in the last 30 days',
    );
    await waitFor(() => expect(chip(/^Needs you/).textContent).toBe('Needs you2'));
    expect(chip(/^Needs you/).getAttribute('aria-pressed')).toBe('true');
  });

  it('states the count as a minimum when more can wait than soc-ai read', async () => {
    const floor = { ...COUNT, investigations_waiting: 500, decisions: 500, investigations_floor: true };
    getNeedsYouCount.mockResolvedValue(floor);
    listInvestigations.mockResolvedValue(list([row({})], { total: 500 }));
    const { unmount } = mount('/investigations?view=needs_you&range=30d');
    await screen.findByTestId('inv-name-INV-X');
    await waitFor(() => expect(chip(/^Needs you/).textContent).toBe('Needs youat least 500'));
    expect(screen.getByTestId('investigations-count').textContent).toContain('At least 500 investigations match');
    expect(screen.getByText('1 to 50 of at least 500')).toBeInTheDocument();
    unmount();
    // The chip under another window marks the count of the badge alone.
    const second = mount('/investigations?range=24h');
    await waitFor(() => expect(chip(/^Needs you/).textContent).toBe('Needs you1 in 24 hours · at least 500 in 30 days'));
    second.unmount();
    // NEGATIVE CONTROL: a whole count, and a list that is not the Needs you view.
    getNeedsYouCount.mockResolvedValue({ ...floor, investigations_floor: false });
    const third = mount('/investigations?view=needs_you&range=30d');
    await waitFor(() => expect(chip(/^Needs you/).textContent).toBe('Needs you500'));
    third.unmount();
    getNeedsYouCount.mockResolvedValue(floor);
    mount('/investigations?range=all');
    await waitFor(() => expect(chip(/^Needs you/).textContent).toBe('Needs youat least 500'));
    expect(screen.getByTestId('investigations-count').textContent).not.toContain('At least');
  });

  it('links the Needs you view to the Needs you page with the total of the top bar', async () => {
    mount('/investigations?view=needs_you&range=30d');
    // The note stands before its count lands.
    const note = await screen.findByTestId('needs-you-page-note');
    await waitFor(() => expect(note.textContent).toBe('This view lists the investigations that wait on you. The Needs you page lists all 3 decisions.'));
    expect(within(note).getByRole('link', { name: 'Needs you page' }).getAttribute('href')).toBe('/needs-you');
  });

  // Review 2026-11-23, Y3: the top bar marks a floor of the count with "+",
  // and the note stated "all 203 decisions".
  it('states the total of the top bar as a floor when the grid stopped at its group limit', async () => {
    getNeedsYouCount.mockResolvedValue({ ...COUNT, untriaged_groups: 200, decisions: 203, total: 203, alert_floor: true });
    mount('/investigations?view=needs_you&range=30d');
    const note = await screen.findByTestId('needs-you-page-note');
    await waitFor(() =>
      expect(note.textContent).toBe(
        'This view lists the investigations that wait on you. The Needs you page lists at least 203 decisions.',
      ),
    );
  });

  it('states the total of the top bar as a floor when a part of the count is not read', async () => {
    getNeedsYouCount.mockResolvedValue({ ...COUNT, leads_needing_decision: null, unknown: ['leads_needing_decision'] });
    mount('/investigations?view=needs_you&range=30d');
    const note = await screen.findByTestId('needs-you-page-note');
    await waitFor(() =>
      expect(note.textContent).toBe(
        'This view lists the investigations that wait on you. The Needs you page lists at least 3 decisions.',
      ),
    );
  });

  it('keeps the place of the note when soc-ai cannot read the count (X-15)', async () => {
    getNeedsYouCount.mockRejectedValue(new Error('no answer'));
    mount('/investigations?view=needs_you&range=30d');
    const note = await screen.findByTestId('needs-you-page-note');
    await waitFor(() => expect(note.textContent).toMatch(/The Needs you page lists every decision\.$/));
  });

  it('states no Needs you note outside the Needs you view', async () => {
    mount('/investigations');
    await screen.findByTestId('inv-name-INV-X');
    expect(screen.queryByTestId('needs-you-page-note')).toBeNull();
  });

  it('opens True positives in one press and keeps the window on screen', async () => {
    mount('/investigations?range=7d');
    await screen.findByTestId('inv-name-INV-X');
    fireEvent.click(chip(/^True positives/));
    await waitFor(() => expect(lastQuery().verdict).toEqual(['true_positive']));
    expect(lastQuery().needsYou).toBeUndefined();
    expect(daysBack(lastQuery().since)).toBeCloseTo(7, 0);
    await waitFor(() => expect(params().get('view')).toBe('true_positives'));
    expect(params().get('verdict')).toBe('true_positive');
  });

  it('opens Failed in one press, with the query of the Dashboard tile', async () => {
    mount('/investigations');
    await screen.findByTestId('inv-name-INV-X');
    fireEvent.click(chip(/^Failed/));
    await waitFor(() => expect(lastQuery().verdict).toEqual(['pipeline_error']));
    expect(lastQuery().errorState).toBe('live');
    expect(daysBack(lastQuery().since)).toBeCloseTo(30, 0);
    await waitFor(() => expect(params().get('view')).toBe('failed'));
  });

  // WI7: the server sorts by impact across every page, the page keeps the
  // server order, and the header names the sort.
  it('asks the server for the impact order and names it in the header', async () => {
    const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString();
    listInvestigations.mockResolvedValue(
      list([
        { ...row({ id: 'INV-OWNED', verdict: 'true_positive', alertId: 'a3', ts: hoursAgo(3) }), impact: 'succeeded' } as InvestigationRow,
        { ...row({ id: 'INV-ATTEMPT', verdict: 'true_positive', alertId: 'a2', ts: hoursAgo(2) }), impact: 'attempted' } as InvestigationRow,
        row({ id: 'INV-NEW', verdict: 'true_positive', alertId: 'a1', ts: hoursAgo(1) }),
      ]),
    );
    mount('/investigations?view=true_positives');
    await screen.findByTestId('inv-name-INV-OWNED');
    expect(lastQuery().sort).toBe('impact');
    const order = screen.getAllByTestId(/^inv-name-/).map((el) => el.getAttribute('data-testid'));
    expect(order).toEqual(['inv-name-INV-OWNED', 'inv-name-INV-ATTEMPT', 'inv-name-INV-NEW']);
    // One line: the head reads "Impact", and the title holds the full words
    // (triage-x15).
    const head = screen.getByRole('button', { name: 'Sort by Impact, descending' });
    expect(head.textContent).toContain('Impact');
    expect(head.textContent).not.toContain('then event');
    expect(head.getAttribute('title')).toMatch(/^Impact, then event time\./);
    expect(head.className).toContain('whitespace-nowrap');
  });

  // NEGATIVE CONTROL. Outside the True positives view the list keeps its
  // time order, whatever impact a row states.
  it('keeps the time order outside the True positives view', async () => {
    const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString();
    listInvestigations.mockResolvedValue(
      list([
        row({ id: 'INV-NEW', verdict: 'true_positive', alertId: 'a1', ts: hoursAgo(1) }),
        { ...row({ id: 'INV-OWNED', verdict: 'true_positive', alertId: 'a3', ts: hoursAgo(3) }), impact: 'succeeded' } as InvestigationRow,
      ]),
    );
    mount('/investigations');
    await screen.findByTestId('inv-name-INV-OWNED');
    const order = screen.getAllByTestId(/^inv-name-/).map((el) => el.getAttribute('data-testid'));
    expect(order).toEqual(['inv-name-INV-NEW', 'inv-name-INV-OWNED']);
    expect(lastQuery().sort).toBeUndefined();
    // The column holds the time of the event. "When" named no time (panel 1.6.2, L4).
    expect(screen.getByRole('button', { name: 'Sort by Event, descending' })).toHaveTextContent(/^Event/);
  });

  // Review 2026-12-06, triage-y4: the Failed view moved the window to 30d,
  // and a press on All kept 30d with no notice. The window of the analyst
  // comes back when the analyst leaves the view.
  it('puts the window of the analyst back when the analyst leaves Failed', async () => {
    mount('/investigations?range=7d');
    await screen.findByTestId('inv-name-INV-X');
    fireEvent.click(chip(/^Failed/));
    await waitFor(() => expect(daysBack(lastQuery().since)).toBeCloseTo(30, 0));
    // Needs you owns a window too: the window of the analyst stays saved.
    fireEvent.click(chip(/^Needs you/));
    await waitFor(() => expect(lastQuery().needsYou).toBe(true));
    fireEvent.click(chip(/^All/));
    await waitFor(() => expect(lastQuery().needsYou).toBeUndefined());
    await waitFor(() => expect(daysBack(lastQuery().since)).toBeCloseTo(7, 0));
    expect(params().get('range')).toBe('7d');
  });

  it('keeps the window on screen when no view set it', async () => {
    // NEGATIVE CONTROL: True positives owns no window, so All keeps 7d and
    // puts back no earlier window.
    mount('/investigations?range=7d');
    await screen.findByTestId('inv-name-INV-X');
    fireEvent.click(chip(/^True positives/));
    await waitFor(() => expect(lastQuery().verdict).toEqual(['true_positive']));
    fireEvent.click(chip(/^All/));
    await waitFor(() => expect(lastQuery().verdict ?? []).toEqual([]));
    await waitFor(() => expect(params().get('view')).toBeNull());
    expect(daysBack(lastQuery().since)).toBeCloseTo(7, 0);
  });

  it('leaves the view with All, and keeps the window', async () => {
    mount('/investigations?view=needs_you&range=30d');
    await screen.findByTestId('inv-name-INV-X');
    fireEvent.click(chip(/^All/));
    await waitFor(() => expect(lastQuery().needsYou).toBeUndefined());
    await waitFor(() => expect(params().get('view')).toBeNull());
    expect(daysBack(lastQuery().since)).toBeCloseTo(30, 0);
  });
});

// Review 2026-12-06, triage-y5: a true positive in the Needs you view with
// no action that waits had no line that said what waits.
describe('the step line of the Needs you view', () => {
  const rows = () => [
    row({ id: 'INV-TP', verdict: 'true_positive', pendingActions: 0, waitingActions: [] }),
    row({ id: 'INV-NMI', verdict: 'needs_more_info', pendingActions: 0, waitingActions: [], alertId: 'ev-2' }),
    row({ id: 'INV-NULL', verdict: 'true_positive', pendingActions: null, alertId: 'ev-3' }),
  ];

  it('names Mark as handled for a true positive with no action that waits', async () => {
    listInvestigations.mockResolvedValue(list(rows()));
    mount('/investigations?view=needs_you');
    expect((await screen.findByTestId('needs-you-step-INV-TP')).textContent).toBe(
      'Mark as handled on the investigation page.',
    );
    // NEGATIVE CONTROL: another verdict, and a count that the server did not
    // read, prove no step.
    expect(screen.queryByTestId('needs-you-step-INV-NMI')).toBeNull();
    expect(screen.queryByTestId('needs-you-step-INV-NULL')).toBeNull();
  });

  it('NEGATIVE CONTROL: prints no step line outside the Needs you view', async () => {
    listInvestigations.mockResolvedValue(list(rows()));
    mount('/investigations?range=7d');
    await screen.findByTestId('inv-name-INV-TP');
    expect(screen.queryByTestId('needs-you-step-INV-TP')).toBeNull();
  });
});

describe('the preset rules', () => {
  it('reads a view from the URL and fills the facets the URL leaves out', () => {
    expect(presetFromSearch('?view=needs_you')).toBe('needs_you');
    expect(filtersFromSearch('?view=failed')).toMatchObject({
      range: '30d',
      verdicts: ['pipeline_error'],
      errorState: 'live',
    });
    expect(filtersFromSearch('?view=true_positives&range=7d')).toMatchObject({
      range: '7d',
      verdicts: ['true_positive'],
    });
  });

  // NEGATIVE CONTROLS. An unknown view names nothing, and a chip lights only
  // when the filters on screen are the view's own.
  it('names no view for an unknown value or for changed filters', () => {
    expect(presetFromSearch('?view=everything')).toBeNull();
    expect(filtersFromSearch('?view=everything').verdicts).toEqual([]);
    const off = { errorState: null, needsYou: false, pendingOnly: false };
    expect(activePreset({ ...off, verdicts: ['true_positive'] })).toBe('true_positives');
    expect(activePreset({ ...off, verdicts: ['true_positive', 'false_positive'] })).toBeNull();
    expect(activePreset({ ...off, verdicts: ['pipeline_error'] })).toBeNull();
    expect(activePreset({ ...off, verdicts: ['true_positive'], pendingOnly: true })).toBeNull();
  });

  // WI7: the server sorts the true positives by impact across every page.
  // The console sorted each page of 50 rows under a header that said "When".
  it('reads the impact order of the server under the default time sort only', () => {
    expect(impactOrder('true_positives', { key: 'when', dir: 'desc' })).toBe(true);
    // NEGATIVE CONTROL: another sort, another direction or another view keeps its own order.
    expect(impactOrder('true_positives', { key: 'when', dir: 'asc' })).toBe(false);
    expect(impactOrder('true_positives', { key: 'name', dir: 'desc' })).toBe(false);
    expect(impactOrder(null, { key: 'when', dir: 'desc' })).toBe(false);
  });
});
