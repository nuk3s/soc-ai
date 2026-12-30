// Analytic hits — one surface for the live hits and the shadow hits.
//
// The second dogfood found two faults the band could not fix: a card did not
// separate the analytic from the instance it fired on, and a live hit had no
// surface at all. These tests pin both, and they pin the rules that keep the
// surface honest: the real hit is never lighter than the provisional one, a hit
// with incomplete receipts reads "could not run" and is still listed, a failed
// read reads as a failure, and a hit a lead holds sends the analyst to the lead
// instead of starting a second hunt beside it.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAnalytic: vi.fn(),
  getAnalyticHits: vi.fn(),
  getEvent: vi.fn(),
  getHuntCatalog: vi.fn(),
  markAnalyticShadowHitsRead: vi.fn(),
  markShadowHitRead: vi.fn(),
  setAnalyticStatus: vi.fn(),
  startHuntConsole: vi.fn(),
}));

import {
  ApiError,
  getAnalyticHits,
  getHuntCatalog,
  markAnalyticShadowHitsRead,
  markShadowHitRead,
  setAnalyticStatus,
  startHuntConsole,
  type AnalyticHit,
} from '../lib/api';
import {
  CHIP_ANALYTIC_REMOVED,
  CHIP_LIVE,
  CHIP_LOCAL,
  CHIP_NO_LEAD,
  CHIP_RECORDED_IN_SHADOW,
  CHIP_SHADOW,
  CHIP_SHIPPED,
  UNREAD_DOT,
} from '../lib/tooltips';
import { DemoProvider } from '../lib/demo';
import { ShellProvider } from '../shell/ShellContext';
import { AnalyticHits, huntObjective } from './AnalyticHits';
import { anyRow, onRow } from '../test/rowNames';

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const RECEIPTS = {
  matched_ids: ['a1', 'a2'],
  matched_fields: ['event.code'],
  dry_run: { window_days: 30, fires: 2, entities: ['10.1.99.5'] },
  overlap: [],
  baseline: null,
  complete: true,
  missing: [],
};

const LIVE: AnalyticHit = {
  id: 41,
  analytic_id: 'identity-dcsync',
  analytic_title: 'A non-machine account requests directory replication: DCSync',
  analytic_status: 'live',
  recorded_in_shadow: false,
  tier: 'shipped',
  entity_kind: 'user',
  entity_key: 'domainadmin',
  born_at: iso(6 * HOUR),
  first_seen_at: iso(6 * HOUR),
  occurrences: 3,
  summary: null,
  state: 'hit',
  missing: [],
  receipts: RECEIPTS,
  read: null,
  lead_id: 6,
  lead_status: 'open',
  document_count: 2,
};

const SHADOW: AnalyticHit = {
  id: 42,
  analytic_id: 'local-ntlm-failures',
  analytic_title: 'Remote NTLM logon failures target localuser account',
  analytic_status: 'shadow',
  recorded_in_shadow: true,
  tier: 'local',
  entity_kind: 'host',
  entity_key: '10.1.99.5',
  born_at: iso(33 * HOUR),
  first_seen_at: iso(33 * HOUR),
  occurrences: 4,
  summary: 'The 30 day dry run would have fired 8 times on 1 host.',
  state: 'hit',
  missing: [],
  receipts: RECEIPTS,
  read: false,
  lead_id: null,
  lead_status: null,
  document_count: 8,
};

const COUNTS = { all: 2, unread: 1, live: 1, shadow: 1 };
/** Both hits are from the window, so no older unread hit is in the list. */
const WINDOW = { days: 7, in_window: 2, older_unread: 0 };

function LocationProbe() {
  const l = useLocation();
  return <div data-testid="loc">{l.pathname + l.search}</div>;
}

const mount = (path = '/hunts') =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <ShellProvider>
        <Routes>
          <Route path="/hunts" element={<AnalyticHits />} />
        </Routes>
        <LocationProbe />
      </ShellProvider>
    </MemoryRouter>,
  );

const card = async (id: number) => await screen.findByTestId(`analytic-hit-${id}`);

/** The group that holds one hit: the header of its analytic, and its cards.
 *  The header names the analytic, its status and its tier, and it carries the
 *  decisions on the analytic (review 2026-11-12, F2). */
const groupOf = async (id: number) => {
  const el = (await card(id)).closest('[data-testid^="analytic-group-"]');
  if (!(el instanceof HTMLElement)) throw new Error(`hit ${id} is in no group`);
  return el;
};

beforeEach(() => {
  vi.mocked(getAnalyticHits)
    .mockReset()
    .mockResolvedValue({ hits: [LIVE, SHADOW], counts: COUNTS, window: WINDOW });
  vi.mocked(markShadowHitRead).mockReset().mockResolvedValue({ ok: true });
  vi.mocked(markAnalyticShadowHitsRead).mockReset().mockResolvedValue({ read: 1 });
  vi.mocked(setAnalyticStatus).mockReset().mockResolvedValue({} as never);
  vi.mocked(startHuntConsole).mockReset().mockResolvedValue({ hunt_id: 'H9' });
  vi.mocked(getHuntCatalog).mockReset().mockResolvedValue(CATALOG_RAN);
});

const CATALOG_RAN = {
  specs: [],
  sweeps_enabled: true,
  sweep_interval_minutes: 60,
  sweep_window_minutes: 61,
  last_sweep_at: new Date(Date.now() - 600_000).toISOString(),
  prior_sweeps_enabled: true,
  last_prior_run_at: new Date(Date.now() - 600_000).toISOString(),
};

describe('the block', () => {
  it('names the window, counts the hits and states the order', async () => {
    mount();
    await card(41);
    expect(screen.getByTestId('analytic-hits-window').textContent).toBe(
      '2 in the last 7 days · 0 older unread',
    );
    expect(
      screen.getByText(
        'What the analytics found. ' +
          'Unread shadow hits come first, then live hits, then read shadow hits.',
      ),
    ).toBeTruthy();
  });

  // The server puts the unread shadow hit first under All, so the hit
  // Needs-you counts is in view. The console keeps that order and does not
  // move the live hit back to the top.
  it('asks the server for the window and reads the hits in the order it answers', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({ hits: [SHADOW, LIVE], counts: COUNTS });
    mount();
    await card(41);
    expect(getAnalyticHits).toHaveBeenCalledWith({
      days: 7,
      filter: 'all',
      limit: 50,
      offset: 0,
    });
    const cards = screen.getAllByTestId(/^analytic-hit-\d+$/);
    expect(cards.map((c) => c.getAttribute('data-testid'))).toEqual([
      'analytic-hit-42',
      'analytic-hit-41',
    ]);
  });

  it('counts each filter on its chip and writes the chip to the address', async () => {
    mount();
    await card(41);
    const unread = screen.getByRole('button', { name: /^Unread/ });
    expect(unread.textContent).toContain('1');

    fireEvent.click(unread);
    await waitFor(() => expect(screen.getByTestId('loc').textContent).toBe('/hunts?hits=unread'));
    await waitFor(() =>
      expect(getAnalyticHits).toHaveBeenCalledWith({
        days: 7,
        filter: 'unread',
        limit: 50,
        offset: 0,
      }),
    );

    fireEvent.click(screen.getByRole('button', { name: /^All/ }));
    await waitFor(() => expect(screen.getByTestId('loc').textContent).toBe('/hunts'));
  });

  it('opens on the filter the address names', async () => {
    mount('/hunts?hits=shadow');
    await card(41);
    expect(getAnalyticHits).toHaveBeenCalledWith({
      days: 7,
      filter: 'shadow',
      limit: 50,
      offset: 0,
    });
  });

  it('reads a failed list as a failure and never as a quiet week', async () => {
    vi.mocked(getAnalyticHits).mockRejectedValue(new ApiError('down', 503));
    mount();
    expect(await screen.findByText('Could not read the analytic hits.')).toBeTruthy();
  });

  it('states the absence when no analytic hit anything', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({
      hits: [],
      counts: { all: 0, unread: 0, live: 0, shadow: 0 },
    });
    mount();
    expect(
      await screen.findByText(
        'No analytic hit in the last 7 days. No analytic matched an event that the sweeps read.',
      ),
    ).toBeTruthy();
  });

  // F2. Production had the sweeps off and no sweep on record, and the empty
  // list said no analytic matched an event that the sweeps read.
  it('says the sweeps have not run when no sweep ran', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({
      hits: [],
      counts: { all: 0, unread: 0, live: 0, shadow: 0 },
    });
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG_RAN,
      sweeps_enabled: false,
      last_sweep_at: null,
      last_prior_run_at: null,
    });
    mount();
    const line = await screen.findByText(/^No analytic hit in the last 7 days\. Sweeps are off/);
    expect(line.textContent).toBe(
      'No analytic hit in the last 7 days. Sweeps are off. The match analytics do not run. ' +
        'The profile sweep has not run yet.',
    );
    expect(line.textContent).not.toContain('matched an event');
  });

  it('cannot tell when the catalog is unreadable', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({
      hits: [],
      counts: { all: 0, unread: 0, live: 0, shadow: 0 },
    });
    vi.mocked(getHuntCatalog).mockRejectedValue(new Error('down'));
    mount();
    expect(
      await screen.findByText(
        'No analytic hit in the last 7 days. soc-ai cannot tell if the sweeps ran.',
      ),
    ).toBeTruthy();
  });

  // A failed first read reads as a failure. A poll failing after a good read
  // kept the cards and the counts with nothing to date them, so a dead API read
  // as a fresh list. `failCount >= 2` is the house threshold.
  describe('on a failing poll', () => {
    beforeEach(() => vi.useFakeTimers());
    afterEach(() => vi.useRealTimers());

    const settle = () => act(async () => { await vi.advanceTimersByTimeAsync(0); });
    const poll = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });

    it('dates the hits it is still showing', async () => {
      vi.mocked(getAnalyticHits)
        .mockResolvedValueOnce({ hits: [LIVE, SHADOW], counts: COUNTS })
        .mockRejectedValue(new ApiError('down', 503));
      mount();
      await settle();
      expect(screen.queryByText(/This data is from/)).toBeNull();

      await poll(130_000);
      expect(screen.getByText(/This data is from/)).toBeTruthy();
      expect(screen.getByTestId('analytic-hit-41')).toBeTruthy();
    });

    it('rides out one missed poll without a marker', async () => {
      vi.mocked(getAnalyticHits)
        .mockResolvedValueOnce({ hits: [LIVE, SHADOW], counts: COUNTS })
        .mockRejectedValueOnce(new ApiError('down', 503))
        .mockResolvedValue({ hits: [LIVE, SHADOW], counts: COUNTS });
      mount();
      await settle();
      await poll(70_000);
      expect(screen.queryByText(/This data is from/)).toBeNull();
    });
  });
});

// N1. Production listed 50 of 148 hits under All, said nothing about the
// rest and gave no way to read them.
describe('paging', () => {
  const liveHit = (n: number): AnalyticHit => ({
    ...LIVE,
    id: 1000 + n,
    // One analytic for each hit. A group shows three hits and folds the
    // rest, and these tests count the hits the pages read.
    analytic_id: `identity-dcsync-${n}`,
    entity_key: `host-${n}`,
    lead_id: null,
    lead_status: null,
  });
  const WINDOW = Array.from({ length: 120 }, (_, n) => liveHit(n));
  const WINDOW_COUNTS = { all: 120, unread: 0, live: 120, shadow: 0 };

  beforeEach(() => {
    vi.mocked(getAnalyticHits).mockImplementation(async (opts = {}) => {
      const from = opts.offset ?? 0;
      return { hits: WINDOW.slice(from, from + (opts.limit ?? 50)), counts: WINDOW_COUNTS };
    });
  });

  const shown = () => screen.getByTestId('analytic-hits-shown').textContent;
  const cardCount = () => screen.getAllByTestId(/^analytic-hit-\d+$/).length;

  it('states the share of the window the list holds', async () => {
    mount();
    // W1: every hit here is read, so the block opens on one line.
    fireEvent.click(await screen.findByRole('button', { name: 'Show hits' }));
    await card(1000);
    expect(cardCount()).toBe(50);
    expect(shown()).toBe('50 of 120 hits');
  });

  it('reads the next page on Show more and keeps the pages before it', async () => {
    mount();
    // W1: every hit here is read, so the block opens on one line.
    fireEvent.click(await screen.findByRole('button', { name: 'Show hits' }));
    await card(1000);
    fireEvent.click(screen.getByRole('button', { name: 'Show more' }));
    await waitFor(() => expect(cardCount()).toBe(100));
    expect(getAnalyticHits).toHaveBeenCalledWith({
      days: 7,
      filter: 'all',
      limit: 50,
      offset: 50,
    });
    expect(shown()).toBe('100 of 120 hits');
    const ids = screen.getAllByTestId(/^analytic-hit-\d+$/).map((c) => c.dataset.testid);
    expect(ids.slice(0, 2)).toEqual(['analytic-hit-1000', 'analytic-hit-1001']);
    expect(ids.slice(49, 51)).toEqual(['analytic-hit-1049', 'analytic-hit-1050']);

    fireEvent.click(screen.getByRole('button', { name: 'Show more' }));
    await waitFor(() => expect(cardCount()).toBe(120));
    expect(shown()).toBe('120 of 120 hits');
    // Negative control: the whole window is on screen, so no control offers more.
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull();
  });

  it('lists a hit that two pages both hold one time', async () => {
    // The window moved between two reads, so page 2 starts with the last hit
    // of page 1.
    vi.mocked(getAnalyticHits).mockImplementation(async (opts = {}) => {
      const from = opts.offset ?? 0;
      const start = from === 0 ? 0 : from - 1;
      return { hits: WINDOW.slice(start, start + 50), counts: WINDOW_COUNTS };
    });
    mount();
    // W1: every hit here is read, so the block opens on one line.
    fireEvent.click(await screen.findByRole('button', { name: 'Show hits' }));
    await card(1000);
    fireEvent.click(screen.getByRole('button', { name: 'Show more' }));
    await waitFor(() => expect(cardCount()).toBe(99));
    expect(screen.getAllByTestId('analytic-hit-1049')).toHaveLength(1);
  });

  it('offers no Show more when the list holds the whole window', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({ hits: [LIVE, SHADOW], counts: COUNTS });
    mount();
    await card(41);
    expect(shown()).toBe('2 of 2 hits');
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull();
  });

  it('counts against the filter on screen', async () => {
    mount('/hunts?hits=live');
    await card(1000);
    expect(shown()).toBe('50 of 120 hits');
    vi.mocked(getAnalyticHits).mockResolvedValue({
      hits: [SHADOW],
      counts: { all: 121, unread: 1, live: 120, shadow: 1 },
    });
    fireEvent.click(screen.getByRole('button', { name: /^Unread/ }));
    await card(42);
    expect(shown()).toBe('1 of 1 hit');
  });

  it('starts a new filter on its first page', async () => {
    mount();
    // W1: every hit here is read, so the block opens on one line.
    fireEvent.click(await screen.findByRole('button', { name: 'Show hits' }));
    await card(1000);
    fireEvent.click(screen.getByRole('button', { name: 'Show more' }));
    await waitFor(() => expect(cardCount()).toBe(100));
    vi.mocked(getAnalyticHits).mockClear();
    fireEvent.click(screen.getByRole('button', { name: /^Live/ }));
    await waitFor(() =>
      expect(getAnalyticHits).toHaveBeenCalledWith({
        days: 7,
        filter: 'live',
        limit: 50,
        offset: 0,
      }),
    );
    await waitFor(() => expect(cardCount()).toBe(50));
    expect(getAnalyticHits).not.toHaveBeenCalledWith(expect.objectContaining({ offset: 50 }));
  });
});

describe('the card', () => {
  it('names the analytic on the header and the hit on the card', async () => {
    mount();
    const live = await card(41);
    const header = await groupOf(41);
    expect(within(header).getByText('Analytic:')).toBeTruthy();
    expect(within(header).getByRole('button', { name: LIVE.analytic_title })).toBeTruthy();
    // The card does not repeat the analytic.
    expect(within(live).queryByText('Analytic:')).toBeNull();
    expect(within(live).getByText('Hit:')).toBeTruthy();
    const entity = within(live).getByText('domainadmin');
    // The user carries its type, so a machine of the same name never opens.
    expect(entity.getAttribute('href')).toBe('/entity/domainadmin?type=user');
    expect(within(live).getByText('cites 2 events')).toBeTruthy();
    expect(within(live).getByText(/first seen 6h ago/)).toBeTruthy();
    expect(within(live).getByText(/seen 3 times/)).toBeTruthy();
  });

  it('carries the status chips and the tier chips with their sentences', async () => {
    mount();
    const live = await groupOf(41);
    expect(within(live).getByText('live').getAttribute('title')).toBe(CHIP_LIVE);
    expect(within(live).getByText('shipped').getAttribute('title')).toBe(CHIP_SHIPPED);

    const shadow = await groupOf(42);
    expect(within(shadow).getByText('shadow').getAttribute('title')).toBe(CHIP_SHADOW);
    expect(within(shadow).getByText('local').getAttribute('title')).toBe(CHIP_LOCAL);
  });

  it('gives the live hit the weight and leaves the shadow hit provisional', async () => {
    mount();
    const live = await card(41);
    const shadow = await card(42);
    expect(
      within(await groupOf(41)).getByRole('button', { name: LIVE.analytic_title }).className,
    ).toContain('font-semibold');
    expect(
      within(await groupOf(42)).getByRole('button', { name: SHADOW.analytic_title }).className,
    ).not.toContain('font-semibold');
    // The border is the weight of the hit: solid for live, dashed for shadow.
    expect(live.style.borderLeft).toContain('solid');
    expect(shadow.style.borderLeft).toContain('dashed');
    expect(live.getAttribute('data-hit-status')).toBe('live');
    expect(shadow.getAttribute('data-hit-status')).toBe('shadow');
  });

  it('marks an unread shadow hit and never a live hit', async () => {
    mount();
    const shadow = await card(42);
    expect(within(shadow).getByTitle(UNREAD_DOT)).toBeTruthy();
    const live = await card(41);
    expect(within(live).queryByTitle(UNREAD_DOT)).toBeNull();
  });

  it('links the lead that holds the hit and offers no second hunt', async () => {
    mount();
    const live = await card(41);
    expect(within(live).getByText('Lead 6').getAttribute('href')).toBe('/leads/6');
    expect(within(live).getByText('Open lead 6').getAttribute('href')).toBe('/leads/6');
    expect(within(live).queryByRole('button', { name: anyRow('Hunt this entity') })).toBeNull();
    expect(within(live).getByText('The lead holds this hit. Decide there.')).toBeTruthy();
  });

  // The note said "Decide there" over a lead that had been promoted a day
  // earlier. The decision was made, and the card sent the analyst to make it
  // again. The note follows the lead's state. A closed lead prints the end
  // state the server sends, in the words of the lead list (study 2026-11-22,
  // D6): the card read "was dismissed" beside "Closed. The lead hunt found no
  // threat." on the list.
  it('follows the lead state in the note beside the lead link', async () => {
    const note = async (lead_status: string, lead_label?: string | null) => {
      vi.mocked(getAnalyticHits).mockResolvedValue({
        hits: [{ ...LIVE, lead_status, lead_label }],
        counts: COUNTS,
      });
      const view = mount();
      const live = await card(41);
      const text = within(live).getByText('Open lead 6').nextElementSibling?.textContent;
      view.unmount();
      return text;
    };
    expect(await note('open')).toBe('The lead holds this hit. Decide there.');
    expect(await note('hunting', null)).toBe('The lead holds this hit. Decide there.');
    expect(await note('dismissed', 'Closed. The lead hunt found no threat.')).toBe(
      'Closed. The lead hunt found no threat.',
    );
    expect(
      await note('promoted', 'Closed. The lead hunt did not confirm a threat · 1 finding needs more info.'),
    ).toBe('Closed. The lead hunt did not confirm a threat · 1 finding needs more info.');
    expect(await note('promoted', 'Closed. An investigation closed the lead.')).toBe(
      'Closed. An investigation closed the lead.',
    );
    // An older server sends the status alone. The word "promoted" stays off
    // the card: the console never defines it.
    expect(await note('promoted')).toBe('The lead is closed.');
    expect(await note('dismissed')).toBe('The lead is closed.');
  });

  it('offers the hunt on a hit that formed no lead, and says so', async () => {
    mount();
    const shadow = await card(42);
    expect(within(shadow).getByText('no lead').getAttribute('title')).toBe(CHIP_NO_LEAD);
    fireEvent.click(within(shadow).getByRole('button', { name: onRow('Hunt this entity') }));
    await waitFor(() => expect(startHuntConsole).toHaveBeenCalledTimes(1));
    expect(vi.mocked(startHuntConsole).mock.calls[0][0]).toContain('10.1.99.5');
  });

  // The demo answered that it has no sample hunt, and the unread count went
  // from 5 to 4 (final check of the demo, m6).
  it.each([
    [true, 0],
    [false, 1],
  ])('marks the hit read for a hunt, with the demo %s: %i time(s)', async (demo, times) => {
    if (demo) vi.mocked(startHuntConsole).mockRejectedValue(new Error('The demo has no sample hunt for this.'));
    render(
      <MemoryRouter initialEntries={['/hunts']}>
        <DemoProvider demo={demo}>
          <ShellProvider>
            <AnalyticHits />
          </ShellProvider>
        </DemoProvider>
      </MemoryRouter>,
    );
    fireEvent.click(within(await card(42)).getByRole('button', { name: onRow('Hunt this entity') }));
    await waitFor(() => expect(startHuntConsole).toHaveBeenCalledTimes(1));
    expect(markShadowHitRead).toHaveBeenCalledTimes(times);
    if (demo) expect(await card(42)).toHaveAttribute('data-read', 'false');
  });

  it('states a summary that adds a fact', async () => {
    mount();
    const shadow = await card(42);
    expect(within(shadow).getByText(SHADOW.summary!)).toBeTruthy();
  });

  it('drops a summary that only repeats the analytic title', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({
      hits: [
        { ...SHADOW, summary: SHADOW.analytic_title, receipts: { ...RECEIPTS, dry_run: null } },
      ],
      counts: COUNTS,
    });
    mount();
    const shadow = await card(42);
    expect(within(shadow).queryByTestId('analytic-hit-summary')).toBeNull();
  });

  // The dry run is the one fact the two lines do not carry, and it sat behind
  // Show evidence. A card whose stored summary says nothing new now states it.
  it('states the dry run when the stored summary adds nothing', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({
      hits: [{ ...SHADOW, summary: `${SHADOW.entity_key} (3 events)` }],
      counts: COUNTS,
    });
    mount();
    const shadow = await card(42);
    expect(within(shadow).getByTestId('analytic-hit-summary').textContent).toBe(
      'The 30 day dry run would have fired 2 times on 1 host. No live analytic read these events.',
    );
  });

  it('keeps the stored summary when it carries a fact of its own', async () => {
    mount();
    const shadow = await card(42);
    expect(within(shadow).getByTestId('analytic-hit-summary').textContent).toBe(SHADOW.summary);
  });

  it('claims nothing about an overlap it cannot see on a live hit', async () => {
    mount();
    const live = await card(41);
    expect(within(live).getByTestId('analytic-hit-summary').textContent).toBe(
      'The 30 day dry run would have fired 2 times on 1 user.',
    );
  });

  it('hides a summary that only repeats the entity and the document count', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({
      hits: [
        {
          ...SHADOW,
          summary: `${SHADOW.analytic_title}: ${SHADOW.entity_key} (3 events)`,
          receipts: { ...RECEIPTS, dry_run: null },
        },
      ],
      counts: COUNTS,
    });
    mount();
    const shadow = await card(42);
    expect(within(shadow).queryByTestId('analytic-hit-summary')).toBeNull();
  });

  // Review 1, HHC-15. The sweep stores at most three document ids, so the
  // number of ids is not the number of events. The card read "3 documents"
  // over a hit of 4 events, and its summary line was hidden.
  it.each([
    ['4 events', '(4 events)'],
    ['500 events', '(500 events)'],
    ['3 events', '(3 events)'],
    ['1 event', '(1 event)'],
    ['4 events', '(4 documents)'],
  ])('states %s one time for a summary that ends in %s', async (words, tail) => {
    vi.mocked(getAnalyticHits).mockResolvedValue({
      hits: [
        {
          ...SHADOW,
          summary: `${SHADOW.analytic_title}: ${SHADOW.entity_key} ${tail}`,
          document_count: 3,
          document_ids: ['d-1', 'd-2', 'd-3'],
          receipts: { ...RECEIPTS, dry_run: null, matched_ids: ['d-1', 'd-2', 'd-3'] },
        },
      ],
      counts: COUNTS,
    });
    mount();
    const shadow = await card(42);
    expect(within(shadow).getByTestId('analytic-hit-count').textContent).toBe(words);
    expect(shadow.textContent!.split(words)).toHaveLength(2);
    expect(within(shadow).queryByTestId('analytic-hit-summary')).toBeNull();
    // The number of ids stays with the evidence.
    expect(within(shadow).getByText('3 event ids')).toBeTruthy();
    if (words !== '3 events') expect(shadow.textContent).not.toContain('3 events');
    expect(shadow.textContent).not.toContain('document');
  });

  it('keeps the quoted fields of a summary, without the entity and the count', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({
      hits: [
        {
          ...SHADOW,
          summary: `${SHADOW.analytic_title}: ${SHADOW.entity_key} (4 events). threat: Trojan:Win64/Example; action: Quarantine.`,
          document_count: 3,
        },
      ],
      counts: COUNTS,
    });
    mount();
    const shadow = await card(42);
    expect(within(shadow).getByTestId('analytic-hit-count').textContent).toBe('4 events');
    expect(within(shadow).getByTestId('analytic-hit-summary').textContent).toBe(
      'threat: Trojan:Win64/Example; action: Quarantine.',
    );
  });

  // A departure states its own events in its sentence. The number of ids
  // beside it is what the hit cites.
  it('says that a departure cites its events', async () => {
    const summary = 'New outbound port for this host: 4443. 48 events in the last 24 h.';
    vi.mocked(getAnalyticHits).mockResolvedValue({
      hits: [{ ...SHADOW, summary, document_count: 3 }],
      counts: COUNTS,
    });
    mount();
    const shadow = await card(42);
    expect(within(shadow).getByTestId('analytic-hit-count').textContent).toBe('cites 3 events');
    expect(within(shadow).getByTestId('analytic-hit-summary').textContent).toBe(summary);
  });

  it('gives the hunt the event count and the quoted fields', () => {
    const head = `${SHADOW.analytic_title}: ${SHADOW.entity_key} (4 events)`;
    const start = `Investigate ${SHADOW.entity_key}. The shadow analytic "${SHADOW.analytic_title}" matched it`;
    expect(huntObjective({ ...SHADOW, summary: head })).toBe(`${start} in 4 events.`);
    expect(huntObjective({ ...SHADOW, summary: `${head}. threat: X.` })).toBe(
      `${start} in 4 events. threat: X.`,
    );
    // Control: no summary gives no count.
    expect(huntObjective({ ...SHADOW, summary: null })).toBe(`${start}.`);
  });

  it('lists a hit whose evidence is incomplete and calls it could not run', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({
      hits: [
        {
          ...SHADOW,
          state: 'could_not_run',
          missing: ['dry_run'],
          receipts: { ...RECEIPTS, dry_run: null, complete: false, missing: ['dry_run'] },
        },
      ],
      counts: COUNTS,
    });
    mount();
    const shadow = await card(42);
    expect(within(shadow).getByText('could not run')).toBeTruthy();
    expect(within(shadow).getByText(/This is not an all-clear/)).toBeTruthy();
    // No hit of the analytic proves itself, so the header offers no approval.
    expect(
      within(await groupOf(42)).queryByRole('button', { name: anyRow('Approve analytic') }),
    ).toBeNull();
    expect(within(await groupOf(42)).getByRole('button', { name: onRow('Reject analytic') })).toBeTruthy();
  });
});

describe('reading a shadow hit', () => {
  it('reads the hit when the evidence opens, and keeps the card in place', async () => {
    mount();
    const shadow = await card(42);
    fireEvent.click(within(shadow).getByRole('button', { name: onRow('Show evidence') }));
    await waitFor(() => expect(markShadowHitRead).toHaveBeenCalledWith(42));
    // The call is on record before its answer clears the dot.
    await waitFor(() => expect(within(shadow).queryByTitle(UNREAD_DOT)).toBeNull());
    // One load. The list does not reorder under the hand that is working it.
    expect(getAnalyticHits).toHaveBeenCalledTimes(1);
    expect(await screen.findByTestId('analytic-hit-42')).toBeTruthy();
  });

  it('offers Mark read on an unread hit and takes it away once it is read', async () => {
    mount();
    const shadow = await card(42);
    fireEvent.click(within(shadow).getByRole('button', { name: onRow('Mark read') }));
    await waitFor(() => expect(markShadowHitRead).toHaveBeenCalledWith(42));
    await waitFor(() =>
      expect(within(shadow).queryByRole('button', { name: anyRow('Mark read') })).toBeNull(),
    );
  });

  it('states a failed read rather than showing the hit as read', async () => {
    vi.mocked(markShadowHitRead).mockRejectedValue(new ApiError('down', 503));
    mount();
    const shadow = await card(42);
    fireEvent.click(within(shadow).getByRole('button', { name: onRow('Mark read') }));
    expect(await within(shadow).findByText('The hit was not marked read. Try again.')).toBeTruthy();
    expect(within(shadow).getByTitle(UNREAD_DOT)).toBeTruthy();
  });

  // The counts came from the same fetch as the rows, and the read does not
  // refetch by design, so the chips held "Unread 1" over a list with no unread
  // dot until the next poll. The rows hold still; the numbers do not have to.
  it('takes the hit off the unread count without reordering the list', async () => {
    mount();
    const shadow = await card(42);
    expect(screen.getByRole('button', { name: /^Unread/ }).textContent).toContain('1');

    fireEvent.click(within(shadow).getByRole('button', { name: onRow('Mark read') }));
    await waitFor(() => expect(markShadowHitRead).toHaveBeenCalledWith(42));
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /^Unread/ }).textContent).toContain('0'),
    );
    // The other three chips are untouched: the hit is still a hit.
    expect(screen.getByRole('button', { name: /^All/ }).textContent).toContain('2');
    expect(screen.getByRole('button', { name: /^Shadow/ }).textContent).toContain('1');
    expect(getAnalyticHits).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('analytic-hit-42')).toBeTruthy();
  });

  it('names the time a read hit was read', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({
      hits: [{ ...SHADOW, read: true, read_at: iso(2 * HOUR) }],
      counts: COUNTS,
    });
    mount();
    const shadow = await card(42);
    expect(within(shadow).getByText('read 2h ago')).toBeTruthy();
    expect(within(shadow).getByText('read 2h ago').getAttribute('title')).toContain(
      "An analyst opened this hit's evidence or acted on it 2h ago.",
    );
  });
});

describe('deciding on a shadow analytic', () => {
  it('asks for the reason and posts the approval, and reads the hits of the analytic', async () => {
    mount();
    const shadow = await groupOf(42);
    fireEvent.click(within(shadow).getByRole('button', { name: onRow('Approve analytic') }));
    fireEvent.change(within(shadow).getByPlaceholderText('Why it goes live'), {
      target: { value: 'it proved itself' },
    });
    fireEvent.click(within(shadow).getByRole('button', { name: onRow('Confirm') }));
    await waitFor(() =>
      expect(setAnalyticStatus).toHaveBeenCalledWith(
        'local-ntlm-failures',
        'live',
        'it proved itself',
      ),
    );
    // The decision reads the unread hits of the analytic, in one write.
    await waitFor(() => expect(markAnalyticShadowHitsRead).toHaveBeenCalledTimes(1));
    expect(vi.mocked(markAnalyticShadowHitsRead).mock.calls[0][0]).toBe('local-ntlm-failures');
    expect(markShadowHitRead).not.toHaveBeenCalled();
  });

  it('retires the analytic with a reason when it is rejected', async () => {
    mount();
    const shadow = await groupOf(42);
    fireEvent.click(within(shadow).getByRole('button', { name: onRow('Reject analytic') }));
    fireEvent.change(within(shadow).getByPlaceholderText('Why it is rejected'), {
      target: { value: 'it fires on backups' },
    });
    fireEvent.click(within(shadow).getByRole('button', { name: onRow('Confirm') }));
    await waitFor(() =>
      expect(setAnalyticStatus).toHaveBeenCalledWith(
        'local-ntlm-failures',
        'retired',
        'it fires on backups',
      ),
    );
  });

  it('offers no analytic decision on a live hit', async () => {
    mount();
    const live = await groupOf(41);
    expect(within(live).queryByRole('button', { name: anyRow('Approve analytic') })).toBeNull();
    expect(within(live).queryByRole('button', { name: anyRow('Reject analytic') })).toBeNull();
    expect(within(live).queryByRole('button', { name: anyRow('Mark read') })).toBeNull();
    expect(within(live).queryByRole('button', { name: /^Mark \d+ read/ })).toBeNull();
  });
});

// The row flag holds the status of the last sighting. It stays until the
// analytic fires again, so the card wore the shadow chip and offered "Approve
// analytic" on an analytic the analyst had approved the day before. The chip
// and the two decisions read the analytic. The half, the border and the weight
// read the flag.
// N5 of the 2026-10-05 verification. Six cards named a removed analytic by
// its raw id with a "live" chip. The hits API sent `analytic_exists: false`.
describe('a hit whose analytic the catalog no longer lists', () => {
  const GONE_LIVE: AnalyticHit = {
    ...LIVE,
    id: 51,
    analytic_id: 'prior-retired-from-the-catalog',
    analytic_title: 'prior-retired-from-the-catalog',
    analytic_exists: false,
  };
  const GONE_SHADOW: AnalyticHit = {
    ...SHADOW,
    id: 52,
    analytic_id: 'local-gone',
    analytic_title: 'local-gone',
    analytic_exists: false,
  };

  it('states the removal in place of the status chip', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({ hits: [GONE_LIVE], counts: COUNTS });
    mount();
    const hit = await groupOf(51);
    expect(within(hit).getByText('analytic removed').getAttribute('title')).toBe(
      CHIP_ANALYTIC_REMOVED,
    );
    expect(within(hit).queryByText('live')).toBeNull();
    expect(within(hit).queryByText('shadow')).toBeNull();
  });

  // C7: the card showed the slug. A summary with no title leaves the id in
  // words, and the hover keeps the id.
  it('names the analytic in words, as text that opens nothing', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({ hits: [GONE_LIVE], counts: COUNTS });
    mount();
    const hit = await groupOf(51);
    const title = within(hit).getByTestId('analytic-group-title');
    expect(title.tagName).toBe('SPAN');
    expect(title.textContent).toBe('Prior retired from the catalog');
    expect(title.getAttribute('title')).toBe('Analytic prior-retired-from-the-catalog');
    expect(within(hit).queryByRole('button', { name: /retired from the catalog/i })).toBeNull();
  });

  it('reads the title of a removed analytic from the summary the sweep wrote', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({
      hits: [{ ...GONE_LIVE, summary: 'Defender adjudicates a threat on a server: domainadmin (2 documents)' }],
      counts: COUNTS,
    });
    mount();
    const hit = await groupOf(51);
    expect(within(hit).getByTestId('analytic-group-title').textContent).toBe(
      'Defender adjudicates a threat on a server',
    );
    expect(within(hit).getByText('analytic removed')).toBeTruthy();
  });

  it('offers no decision on an analytic that is gone', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({ hits: [GONE_SHADOW], counts: COUNTS });
    mount();
    const hit = await card(52);
    const header = await groupOf(52);
    expect(within(header).queryByRole('button', { name: anyRow('Approve analytic') })).toBeNull();
    expect(within(header).queryByRole('button', { name: anyRow('Reject analytic') })).toBeNull();
    // The read state is a fact about the hit, so the hit can still be read,
    // and the header still reads the hits of the analytic in one press.
    expect(within(hit).getByRole('button', { name: onRow('Mark read') })).toBeTruthy();
    expect(within(header).getByRole('button', { name: onRow('Mark 1 read') })).toBeTruthy();
  });

  it('keeps the status chip and the drawer on an analytic that exists', async () => {
    // Negative control: true from this server, and absent from an older one.
    vi.mocked(getAnalyticHits).mockResolvedValue({
      hits: [{ ...LIVE, analytic_exists: true }, SHADOW],
      counts: COUNTS,
    });
    mount();
    const live = await groupOf(41);
    expect(within(live).getByText('live').getAttribute('title')).toBe(CHIP_LIVE);
    expect(within(live).getByRole('button', { name: LIVE.analytic_title })).toBeTruthy();
    expect(within(live).queryByText('analytic removed')).toBeNull();
    const shadow = await groupOf(42);
    expect(within(shadow).getByText('shadow')).toBeTruthy();
    expect(within(shadow).queryByText('analytic removed')).toBeNull();
  });
});

describe('a hit recorded in shadow whose analytic is live now', () => {
  const APPROVED: AnalyticHit = { ...SHADOW, analytic_status: 'live', recorded_in_shadow: true };

  const mountApproved = async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({ hits: [APPROVED], counts: COUNTS });
    mount();
    return await card(42);
  };

  it('wears the live chip and states where it was recorded', async () => {
    const hit = await mountApproved();
    const header = await groupOf(42);
    expect(within(header).getByText('live').getAttribute('title')).toBe(CHIP_LIVE);
    expect(within(header).queryByText('shadow')).toBeNull();
    expect(within(hit).getByText('recorded in shadow').getAttribute('title')).toBe(
      CHIP_RECORDED_IN_SHADOW,
    );
  });

  it('offers neither decision on an analytic that is already live', async () => {
    await mountApproved();
    const header = await groupOf(42);
    expect(within(header).queryByRole('button', { name: anyRow('Approve analytic') })).toBeNull();
    expect(within(header).queryByRole('button', { name: anyRow('Reject analytic') })).toBeNull();
  });

  it('stays on the shadow half it lists under, and stays readable', async () => {
    const hit = await mountApproved();
    expect(hit.getAttribute('data-hit-status')).toBe('shadow');
    // The hit keeps the dashed border of the half it was recorded in.
    expect(hit.style.borderLeft).toContain('dashed');
    expect(within(hit).getByTitle(UNREAD_DOT)).toBeTruthy();
    fireEvent.click(within(hit).getByRole('button', { name: onRow('Mark read') }));
    await waitFor(() => expect(markShadowHitRead).toHaveBeenCalledWith(42));
  });

  it('takes a read hit off the unread count like any hit of the shadow half', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({ hits: [APPROVED], counts: COUNTS });
    mount();
    const hit = await card(42);
    expect(screen.getByRole('button', { name: /^Unread/ }).textContent).toContain('1');
    fireEvent.click(within(hit).getByRole('button', { name: onRow('Mark read') }));
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /^Unread/ }).textContent).toContain('0'),
    );
  });

  it('leaves the chip off a hit of an analytic that is still in shadow', async () => {
    mount();
    const shadow = await groupOf(42);
    expect(within(shadow).getByText('shadow').getAttribute('title')).toBe(CHIP_SHADOW);
    expect(within(shadow).queryByText('recorded in shadow')).toBeNull();
    expect(within(shadow).getByRole('button', { name: onRow('Approve analytic') })).toBeTruthy();
    expect(within(shadow).getByRole('button', { name: onRow('Reject analytic') })).toBeTruthy();
  });

  it('leaves the chip off a hit that was born live', async () => {
    mount();
    const live = await card(41);
    expect(within(await groupOf(41)).getByText('live').getAttribute('title')).toBe(CHIP_LIVE);
    expect(within(live).queryByText('recorded in shadow')).toBeNull();
    expect(live.getAttribute('data-hit-status')).toBe('live');
  });
});

// The page holds the fold, because a Needs-you link opens this block before it
// scrolls there. The block draws the chevron only when the page offers it.
describe('the fold', () => {
  const mountFolded = (collapsed: boolean) =>
    render(
      <MemoryRouter initialEntries={['/hunts']}>
        <ShellProvider>
          <AnalyticHits collapsed={collapsed} onToggleCollapsed={() => {}} />
        </ShellProvider>
      </MemoryRouter>,
    );

  it('keeps the title, the count and the unread figure while it is folded', async () => {
    mountFolded(true);
    expect(
      await screen.findByText('2 in the last 7 days · 0 older unread · 1 unread in all'),
    ).toBeTruthy();
    expect(screen.getByTestId('define-hit')).toBeTruthy();
    expect(screen.queryByTestId('analytic-hit-41')).toBeNull();
    expect(screen.queryByRole('button', { name: /^Unread/ })).toBeNull();
  });

  it('draws the cards again when it is open', async () => {
    mountFolded(false);
    expect(await screen.findByTestId('analytic-hit-41')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Analytic hits', expanded: true })).toBeTruthy();
  });

  it('carries no chevron where the page offers no fold', async () => {
    mount();
    await card(41);
    expect(screen.queryByRole('button', { name: 'Analytic hits' })).toBeNull();
  });
});
