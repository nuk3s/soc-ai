// The Hunts tab after the review of 2026-12-06. The list states the answer of
// a hunt whose verdicts oppose it in the neutral tone (N2), folds the catalog
// hunts that could not run (hunt-13), names a hunt by the first sentence of
// its objective (hunt-12), holds no section head (N7), and keeps the window
// sentence in a hover (N8).
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { DemoProvider } from '../lib/demo';
import type { HuntRow } from '../lib/types';

const getHuntsMock = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunts: getHuntsMock,
  getHuntStats: vi.fn().mockResolvedValue([]),
  getHuntTemplates: vi.fn().mockResolvedValue([]),
  getHuntSchedules: vi.fn().mockResolvedValue({ schedules: [], masterSwitchEnabled: true }),
  getShadowHits: vi.fn().mockResolvedValue({ hits: [], unread: 0 }),
  getAnalytics: vi.fn().mockResolvedValue({ analytics: [], counts: {} }),
  getAnalyticHits: vi.fn().mockResolvedValue({ hits: [], counts: { all: 0, unread: 0, live: 0, shadow: 0 } }),
  getNeedsYou: vi.fn().mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0 }),
  getLeads: vi.fn().mockResolvedValue([]),
  getThreats: vi.fn().mockResolvedValue({ window: { since: '', until: '' }, rows: [], authorized: [], total: 0 }),
}));

const session = vi.hoisted(() => ({ me: null as null | { role: string } }));
vi.mock('../shell/Session', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../shell/Session')>()),
  useSession: () => ({ me: session.me }),
}));

import { ListToolbar } from '../components/ListToolbar';
import { ShellProvider } from '../shell/ShellContext';
import { Hunts } from './Hunts';

const row = (over: Partial<HuntRow>): HuntRow =>
  ({
    id: 'H1',
    objective: 'Hosts beaconing to rare external IPs',
    kind: 'chat',
    status: 'complete',
    findingCount: 1,
    affectedHosts: 1,
    confidence: 0.7,
    startedBy: 'analyst',
    when: '8m',
    ts: '2026-12-05T10:00:00+00:00',
    chatCount: 0,
    ...over,
  }) as HuntRow;

function renderHunts(rows: HuntRow[], path = '/hunts?tab=hunts') {
  getHuntsMock.mockResolvedValue(rows);
  return render(
    <MemoryRouter initialEntries={[path]}>
      <DemoProvider demo={false}>
        <ShellProvider>
          <Routes>
            <Route path="/hunts" element={<Hunts />} />
          </Routes>
        </ShellProvider>
      </DemoProvider>
    </MemoryRouter>,
  );
}

const SPLIT = row({
  id: 'H22',
  objective: 'Lead 22 hunt',
  outcome: 'threats_confirmed',
  outcome_label: '1 confirmed, 0 need more info, of 1 threat finding',
  assessment: 'no_malicious_indication',
});

describe('the status cell of a hunt whose verdicts oppose its answer (N2, round 3 H8)', () => {
  // Round 3, H8: the row read a grey "No malicious indication" over a
  // confirmed threat. A confirmed threat reads as the hunt page chip reads
  // it, in the threat tone, and the hover names the answer of the hunt.
  it('states a confirmed threat in the threat tone, in the words of the hunt page chip', async () => {
    renderHunts([{ ...SPLIT, findingsConfirmed: 1 }]);
    const status = await screen.findByTestId('hunt-status');
    // The state chip names the tone by its role (hunt-x7).
    expect(status.getAttribute('data-tone')).toBe('threat');
    expect(status.getAttribute('data-split')).toBe('verdicts');
    expect(status.textContent).toBe('1 threat finding confirmed');
    expect(within(status).queryByTestId('hunt-status-verdicts')).toBeNull();
    expect(status.textContent).not.toContain('No malicious indication');
    // The hover keeps the label of the server and names the hunt answer.
    expect(status.getAttribute('title')).toContain('1 confirmed, 0 need more info, of 1 threat finding');
    expect(status.getAttribute('title')).toContain('Hunt answer: No malicious indication.');
  });

  it('reads the count of the server label when the row carries no count', async () => {
    renderHunts([SPLIT]);
    expect((await screen.findByTestId('hunt-status')).textContent).toBe('1 threat finding confirmed');
  });

  // Decision D-39 of 2026-12-25 reversed the rule that left the chip to the
  // answer: a hunt whose verdicts found no threat read "Malicious".
  it('states the verdicts that found no threat under a "Malicious" answer', async () => {
    renderHunts([
      { ...SPLIT, outcome: 'no_threat_confirmed', outcome_label: 'No threat confirmed', assessment: 'malicious' },
    ]);
    const status = await screen.findByTestId('hunt-status');
    expect(status.getAttribute('data-tone')).toBe('ok');
    expect(status.getAttribute('data-split')).toBeNull();
    expect(status.textContent).toBe('No threat confirmed');
  });

  it('NEGATIVE CONTROL: a hunt whose answer agrees keeps the red of the verdicts and no split', async () => {
    renderHunts([{ ...SPLIT, assessment: 'malicious' }]);
    const status = await screen.findByTestId('hunt-status');
    // The state chip names the tone by its role (hunt-x7).
    expect(status.getAttribute('data-tone')).toBe('threat');
    expect(status.getAttribute('data-split')).toBeNull();
    // The chip reads as the hunt page chip, and the hover keeps the words of
    // the server (HHC-28, second pass).
    expect(status.textContent).toBe('1 threat finding confirmed');
    expect(status.getAttribute('title')).toContain('1 confirmed, 0 need more info, of 1 threat finding');
    expect(status.getAttribute('title')).not.toContain('Hunt answer');
  });

});

describe('the catalog hunts that could not run (hunt-13)', () => {
  const idle = (n: number) =>
    row({ id: `C${n}`, objective: `Catalog spec ${n}`, kind: 'triggered', starter: 'catalog', outcome: 'could_not_run' });

  it('fold under one line at the end of the table', async () => {
    renderHunts([row({}), idle(1), idle(2), idle(3)]);
    await screen.findByText('Hosts beaconing to rare external IPs');
    expect(screen.queryByText('Catalog spec 1')).toBeNull();
    expect(screen.getByTestId('hunts-idle-catalog').textContent).toBe(
      '3 catalog hunts could not run in this window.',
    );
    fireEvent.click(screen.getByRole('button', { name: 'Show them' }));
    expect(screen.getByText('Catalog spec 1')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Hide them' }).getAttribute('aria-expanded')).toBe('true');
  });

  it('select-all takes only the rows on screen, never the folded hunts (hunt-r3)', async () => {
    renderHunts([row({}), idle(1), idle(2), idle(3)]);
    await screen.findByText('Hosts beaconing to rare external IPs');
    fireEvent.click(screen.getByTitle('Select all'));
    // The bar states the count. Delete has no count (dogfood round 2, R2-BAR-08).
    expect(screen.getByTestId('list-toolbar-selection').textContent).toContain('1 selected');
    expect(screen.getByTestId('list-toolbar-selection').textContent).not.toContain('4 selected');
  });

  // Dogfood round 2, R2-BAR-08: an analyst saw an enabled "Delete selected
  // (1)" whose hover said that it needs the admin role. Investigations shows
  // no Delete to an analyst.
  it('shows no Delete to an analyst', async () => {
    session.me = { role: 'analyst' };
    try {
      renderHunts([row({})]);
      await screen.findByText('Hosts beaconing to rare external IPs');
      fireEvent.click(screen.getByTitle('Select all'));
      expect(screen.getByTestId('list-toolbar-selection').textContent).toContain('1 selected');
      expect(within(screen.getByTestId('hunts-bulk')).queryByRole('button', { name: /^Delete/ })).toBeNull();
    } finally {
      session.me = null;
    }
  });

  it('control: an admin sees Delete in the bar', async () => {
    renderHunts([row({})]);
    await screen.findByText('Hosts beaconing to rare external IPs');
    fireEvent.click(screen.getByTitle('Select all'));
    expect(within(screen.getByTestId('hunts-bulk')).getByRole('button', { name: 'Delete' })).toBeTruthy();
  });

  it('NEGATIVE CONTROL: with the fold open, select-all takes the catalog hunts too (hunt-r3)', async () => {
    renderHunts([row({}), idle(1), idle(2), idle(3)]);
    await screen.findByText('Hosts beaconing to rare external IPs');
    fireEvent.click(screen.getByRole('button', { name: 'Show them' }));
    fireEvent.click(screen.getByTitle('Select all'));
    expect(screen.getByTestId('list-toolbar-selection').textContent).toContain('4 selected');
  });

  it('NEGATIVE CONTROL: a table of idle hunts alone shows them, with no fold', async () => {
    renderHunts([idle(1), idle(2)]);
    expect(await screen.findByText('Catalog spec 1')).toBeTruthy();
    expect(screen.queryByTestId('hunts-idle-catalog')).toBeNull();
  });
});

describe('the hunt table head', () => {
  it('names a hunt by the first sentence of its objective, and shows the rest whole below the name', async () => {
    const objective =
      'Internal hosts that expose a new external service this week. The host must never have used that service before. Compare each host with its baseline.';
    renderHunts([row({ objective })]);
    const link = await screen.findByTestId('hunt-row-objective');
    expect(link.textContent).toBe('Internal hosts that expose a new external service this week');
    expect(link.getAttribute('title')).toBe(objective);
    // The owner rule keeps the whole objective in the cell (2026-10-07).
    const rest = screen.getByTestId('hunt-row-objective-rest');
    expect(rest.textContent).toBe(
      'The host must never have used that service before. Compare each host with its baseline.',
    );
    expect(rest.className).not.toMatch(/\btruncate\b|line-clamp/);
  });

  it('NEGATIVE CONTROL: an objective of one sentence shows no second line', async () => {
    renderHunts([row({ objective: 'Internal hosts that expose a new external service this week.' })]);
    await screen.findByTestId('hunt-row-objective');
    expect(screen.queryByTestId('hunt-row-objective-rest')).toBeNull();
  });

  it('holds no section head that repeats the tab count (N7)', async () => {
    renderHunts([row({})]);
    await screen.findByText('Objective');
    expect(screen.queryByRole('button', { name: /^(Collapse |Expand )?Hunts$/ })).toBeNull();
    // The tab names the list once. The h1 of the page is "Hunts" too
    // (review 2026-12-06, shell-x9), and it is no section head.
    expect(screen.getAllByText(/^Hunts$/).filter((el) => !el.closest('h1')).length).toBe(1);
  });
});

describe('the window sentence beside the time filter (N8)', () => {
  it('is in the hover of a mark, and a screen reader reads it', async () => {
    renderHunts([row({})]);
    const note = await screen.findByTestId('hunts-window-note');
    expect(note.className).toContain('sr-only');
    expect(screen.getByTestId('hunts-window-mark').getAttribute('title')).toBe(note.textContent);
  });
});

describe('the saved views note (N7, system-10)', () => {
  it('moves into the hover of the disabled control when the screen asks', () => {
    const reason = 'Saved views need a signed-in session.';
    const { unmount } = render(<ListToolbar saveViewUnavailable={reason} saveViewNoteInHover />);
    expect(screen.getByRole('button', { name: 'Save view' }).getAttribute('title')).toBe(reason);
    expect(screen.queryByText(reason)).toBeNull();
    unmount();
    // NEGATIVE CONTROL: the default keeps the sentence in view.
    render(<ListToolbar saveViewUnavailable={reason} />);
    expect(screen.getByText(reason)).toBeTruthy();
  });
});

describe('the empty facet row (N7)', () => {
  it('is not drawn when the screen asks and gives it nothing', () => {
    const { container, unmount } = render(<ListToolbar presets={[{ id: 'a', label: 'All', active: true }]} collapseEmptyFacets />);
    expect(container.querySelector('.min-h-\\[37px\\]')).toBeNull();
    unmount();
    // NEGATIVE CONTROL: the default keeps the row.
    const other = render(<ListToolbar presets={[{ id: 'a', label: 'All', active: true }]} />);
    expect(other.container.querySelector('.min-h-\\[37px\\]')).not.toBeNull();
  });
});
