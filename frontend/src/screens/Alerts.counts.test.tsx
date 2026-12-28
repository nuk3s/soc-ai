// What the Alerts screen's counts are counting.
//
// Range dogfood: a list showing ONE row was captioned "59 detections", and the
// preset chips carried the same 59. Every number on the screen was measured
// against the array the grid returned, before any of the analyst's own
// narrowing was applied, so the caption described a list nobody was looking at.
// A count under a list is a claim about that list.
//
// The chips are the same claim in miniature: a chip's badge answers "how many
// rows would I get if I clicked this", so it has to be measured against the
// facets already in force. Otherwise the All chip and the footer, sitting on
// the same screen, print different numbers for the same list.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getAlertsEmptyReason: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
  listSavedViews: vi.fn().mockResolvedValue([]),
  getInvestigation: vi.fn(() => new Promise(() => {})),
  startAutoTriage: vi.fn(),
  getAutoTriageStatus: vi.fn(() => new Promise(() => {})),
}));

import { queueOf } from '../test/alertQueue';
import { ALERTS_FOOTER, Alerts } from './Alerts';
import { getAlerts, getAlertsEmptyReason } from '../lib/api';

/** The group the range's one critical detection stood for. */
const CRITICAL: AlertGroup = {
  id: 'g-critical',
  name: 'ET EXPLOIT Suspicious Deserialization Attempt',
  kind: 'suricata',
  sev: 'critical',
  count: 4,
  verdict: 'untriaged',
  conf: null,
  latest: '2m ago',
  inherited: false,
  events: [],
};

/** Fifty-eight ordinary rows behind it, as the window really held them. */
const REST: AlertGroup[] = Array.from({ length: 58 }, (_, i) => ({
  ...CRITICAL,
  id: `g-${i}`,
  name: `ET INFO Routine Detection ${i}`,
  sev: i % 2 === 0 ? 'high' : 'low',
  count: 2,
}));

const ALL = [CRITICAL, ...REST]; // 59 detections

const mount = (url: string) =>
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={[url]}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );

const headerLine = () => screen.getByTestId('alerts-scope').textContent ?? '';
// The line under the rows states no count (review 2026-12-06, triage-w7).
const footerLine = () => screen.queryByTestId('alerts-footer')?.textContent ?? null;

/** The text of each view chip. A chip states no count (panel 1.6.2, O6). */
const chipTexts = (): string[] =>
  screen
    .getAllByRole('button')
    .filter((b) => b.hasAttribute('aria-pressed') && /^(Mine|In review|Critical|Needs decision|All)/.test((b.textContent ?? '').trim()))
    .map((b) => (b.textContent ?? '').trim());

beforeEach(() => {
  vi.mocked(getAlerts).mockReset().mockResolvedValue(queueOf(ALL));
  vi.mocked(getAlertsEmptyReason).mockReset().mockResolvedValue({ reason: 'not_empty', hint: '' });
});

describe('Alerts counts what is on the screen', () => {
  it('captions the footer with the rows the analyst can see', async () => {
    mount('/alerts?sev=critical');
    await screen.findByText(CRITICAL.name);

    expect(screen.queryByText(REST[0].name)).toBeNull();
    expect(headerLine()).toContain('1 alert group matches the filters ·');
    // The footer does not state the count a third time.
    expect(footerLine()).toBe(ALERTS_FOOTER);
  });

  it('says the same thing on the header line', async () => {
    mount('/alerts?sev=critical');
    await screen.findByText(CRITICAL.name);

    // The window holds fifty-nine detections, so "1 detection in window" would
    // be false. The words name the filters (panel 1.6.2, O6).
    // Review N1 and review 2 E4: the line states the scope while the toggle
    // hides the acknowledged and escalated alerts.
    expect(headerLine()).toBe('1 alert group matches the filters · acknowledged and escalated alerts hidden');
    expect(screen.getByTestId('alerts-acked-scope').textContent).toBe(' · acknowledged and escalated alerts hidden');
    expect(screen.getByRole('button', { name: 'Hide acknowledged' })).toHaveAttribute(
      'title',
      expect.stringContaining('alert events') as unknown as string,
    );
  });

  it('states that the events include acknowledged alerts when they show (AA6)', async () => {
    // The Dashboard tile counts acknowledged alerts. The header states which
    // set it counts, so the two numbers do not read as one count.
    mount('/alerts?sev=critical&hide_acked=false');
    await screen.findByText(CRITICAL.name);
    expect(screen.getByTestId('alerts-acked-scope').textContent).toBe(' · acknowledged alerts included');
  });

  it('states the count of a view in the header after a press on its chip', async () => {
    mount('/alerts');
    await screen.findByText(REST[0].name);
    expect(headerLine()).toContain('59 alert groups in window');
    fireEvent.click(screen.getByRole('button', { name: 'Critical' }));
    await waitFor(() => expect(headerLine()).toBe('1 alert group matches the filters · acknowledged and escalated alerts hidden'));
  });

  it('states zero for a filter that no row matches', async () => {
    mount('/alerts?verdict=true_positive');
    // Nothing survives the facet, so wait on the count and not on a row. The
    // header states "counting" until the fetch lands.
    await waitFor(() => expect(headerLine()).toContain('0 alert groups match the filters'));

    expect(screen.queryByText(CRITICAL.name)).toBeNull();
    // No row: no line that asks for a select of a row.
    expect(footerLine()).toBeNull();
  });

  it('still counts every row when no facet narrows the list', async () => {
    // Negative control. A screen that answered "1 detection" whatever it was
    // showing would pass every test above and be a worse lie than the one being
    // fixed. Unnarrowed, the caption is the whole window.
    mount('/alerts');
    await screen.findByText(CRITICAL.name);

    expect(footerLine()).toBe(ALERTS_FOOTER);
    expect(footerLine()).not.toMatch(/\d/);
    expect(headerLine()).toBe('59 alert groups in window · acknowledged and escalated alerts hidden');
    // One count on the page: no digit on a view chip.
    expect(chipTexts()).toEqual(['Mine', 'In review', 'Critical', 'Needs decision', 'All']);
  });
});

// ---------------------------------------------------------------------------
// The other way every number on that line can be wrong, and the harder one to
// see. The grid caps each terms aggregation at a fixed number of distinct
// groups and returns the biggest ones plus a lump sum for the rest. So the
// caption was a true count of what came back and a false count of what is
// there — and unlike a failed read it looks completely ordinary, because a
// number without a mark on it reads as a total.

describe('Alerts says when the queue is bigger than the rows', () => {
  it('renders the counts as floors and says why', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf(ALL, { truncated: true, other_docs: 41908 }));
    mount('/alerts');
    await screen.findByText(CRITICAL.name);

    // The "+" carries the claim; the clause carries the meaning. Neither on
    // its own is enough: a bare "+" is a mark somebody has to already know how
    // to read, and a sentence with plain numbers above it leaves two readings
    // on screen at once.
    expect(headerLine()).toContain('59+ alert groups in window');
    expect(headerLine()).toContain('more than the queue can show');
    const line = screen.getByTestId('alerts-scope');
    expect(line.getAttribute('title') ?? '').toMatch(/This number is a minimum\./);
    // triage-13: the chart under the header no longer repeats the counts of
    // the header sentence, so the floor is stated once. Its bars keep the
    // "+" (AlertOutcomes.test.tsx).
    expect(screen.queryByTestId('alert-outcomes-count')).toBeNull();
  });

  it('leaves an uncapped queue alone', async () => {
    // NEGATIVE CONTROL. Every ordinary window is smaller than the ceiling, and
    // a caption that always hedged would be a caption nobody reads.
    vi.mocked(getAlerts).mockResolvedValue(queueOf(ALL));
    mount('/alerts');
    await screen.findByText(CRITICAL.name);

    expect(headerLine()).toBe('59 alert groups in window · acknowledged and escalated alerts hidden');
    expect(screen.getByTestId('alerts-scope').getAttribute('title')).toBeNull();
  });

  it('does not infer the cap from a full-looking page', async () => {
    // The rule the host dossier's peer list learned the hard way: a page that
    // happens to be exactly cap-sized is not a cut one, and re-deriving the
    // flag from a copied constant goes quietly false the day the cap moves —
    // or, here, the day a muted rule is dropped after the cap is applied. Only
    // the server that cut can say it was cut.
    vi.mocked(getAlerts).mockResolvedValue(queueOf(ALL, { truncated: false, other_docs: 0 }));
    mount('/alerts');
    await screen.findByText(CRITICAL.name);

    expect(headerLine()).not.toContain('+');
    expect(screen.queryByText(/more than the queue can show/)).toBeNull();
    expect(screen.queryByTestId('alert-outcomes-count')).toBeNull();
  });
});

// triage-w4 (review 2026-12-06). The panel of the chart went away while the
// page read another window, and again for a window with no group. The
// toolbar under it moved by about 190 px under the pointer.
describe('the chart panel of Alerts holds its place', () => {
  it('stays, dimmed, while the page reads another window', async () => {
    mount('/alerts');
    await screen.findByText(CRITICAL.name);
    vi.mocked(getAlerts).mockImplementation(() => new Promise(() => {}));
    fireEvent.click(screen.getByRole('button', { name: '7d' }));
    await waitFor(() => expect(screen.getByTestId('alert-outcomes')).toHaveAttribute('aria-busy', 'true'));
  });

  it('folds to its head line for a window with no group', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([]));
    mount('/alerts');
    await waitFor(() => expect(screen.getByTestId('alert-outcomes')).toHaveAttribute('data-empty', 'true'));
    expect(screen.queryByTestId('alert-volume')).toBeNull();
  });

  it('NEGATIVE CONTROL: a window with groups is not dimmed', async () => {
    mount('/alerts');
    await screen.findByText(CRITICAL.name);
    expect(screen.getByTestId('alert-outcomes')).not.toHaveAttribute('aria-busy');
  });
});
