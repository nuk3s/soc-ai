// What the Alerts list says about its own state (dogfood 2026-10-01: P5, P7,
// P8, P9, D16, RL8, RL12, RL13, RL15).
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../lib/api')>();
  return {
    ...orig,
    getAlerts: vi.fn(),
    getAlertsEmptyReason: vi.fn(() => new Promise(() => {})),
    getMe: vi.fn(),
    getAlertGroupEvents: vi.fn(),
    getInvestigation: vi.fn(() => new Promise(() => {})),
    getRepresentative: vi.fn(),
    startHunt: vi.fn(),
    ackGroup: vi.fn(),
    escalateGroup: vi.fn(),
    assignAlert: vi.fn(),
    startAutoTriage: vi.fn(),
    getAutoTriageStatus: vi.fn(),
    stopAutoTriage: vi.fn(),
    listSavedViews: vi.fn(),
  };
});

import { ApiError, RequestTimeoutError, getAlertGroupEvents, getAlerts, getAutoTriageStatus, getMe, listSavedViews } from '../lib/api';
import { NO_COPY, setDemoCopy } from '../lib/demoCopy';
import { queueOf } from '../test/alertQueue';
import { Alerts } from './Alerts';
import { ShellProvider } from '../shell/ShellContext';
import { openViewMenu } from '../test/viewMenu';

const mkGroup = (o: Partial<AlertGroup> = {}): AlertGroup => ({
  id: 'es-1',
  name: 'ET SCAN Test Detection',
  kind: 'suricata',
  sev: 'high',
  count: 3,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  inherited: false,
  events: [],
  ...o,
});

let intervalSpy: { mock: { calls: unknown[][] }; mockRestore: () => void };
let location = '';

function LocationProbe() {
  const l = useLocation();
  location = l.pathname + l.search;
  return null;
}

beforeEach(() => {
  vi.clearAllMocks();
  location = '';
  vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup()]));
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(getAutoTriageStatus).mockResolvedValue({
    active: false,
    total: 0,
    hunted: 0,
    skipped: 0,
    failed: 0,
  } as never);
  vi.mocked(listSavedViews).mockResolvedValue([]);
  intervalSpy = vi.spyOn(window, 'setInterval');
});

afterEach(() => {
  setDemoCopy(NO_COPY);
  intervalSpy.mockRestore();
});

function mount(path = '/alerts') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <ShellProvider>
        <Alerts />
        <LocationProbe />
      </ShellProvider>
    </MemoryRouter>,
  );
}

async function poll() {
  const call = intervalSpy.mock.calls.find((c) => c[1] === 10000);
  expect(call).toBeTruthy();
  await act(async () => {
    (call![0] as () => void)();
  });
}

const headerLine = () => screen.getByTestId('alerts-scope').textContent ?? '';

describe('a range change shows that the new window is loading (P5)', () => {
  it('does not caption the old window with the new chip pressed', async () => {
    mount();
    await screen.findByText('ET SCAN Test Detection');
    expect(headerLine()).toContain('1 alert group');

    vi.mocked(getAlerts).mockReturnValue(new Promise(() => {}));
    fireEvent.click(screen.getByRole('button', { name: '30d' }));

    // One short line names the window that loads. It holds no count of the
    // old window (review 2026-12-06, triage-w4).
    const line = await screen.findByTestId('alerts-switching');
    expect(line.textContent).toContain('Counting the 30d window');
    expect(line.textContent).not.toContain('1 alert group');
    expect(screen.queryByTestId('alerts-scope')).toBeNull();
  });

  it('NEGATIVE CONTROL: a background poll does not flash the loading line', async () => {
    mount();
    await screen.findByText('ET SCAN Test Detection');
    await poll();
    expect(screen.queryByTestId('alerts-switching')).toBeNull();
    expect(headerLine()).toContain('1 alert group');
  });
});

describe('the filters live in the URL (P8, RL15)', () => {
  it('writes the range, the hide-acknowledged toggle and the sort back on change', async () => {
    mount('/alerts?view=all');
    await screen.findByText('ET SCAN Test Detection');
    expect(location).toBe('/alerts?view=all');

    fireEvent.click(screen.getByRole('button', { name: '7d' }));
    await waitFor(() => expect(location).toContain('range=7d'));
    // One toggle form: aria-pressed, no checkbox icon (triage-x15).
    const toggle = screen.getByRole('button', { name: /Hide acknowledged/ });
    expect(toggle).toHaveAttribute('aria-pressed', 'true');
    expect(toggle.querySelector('svg')).toBeNull();
    fireEvent.click(toggle);
    await waitFor(() => expect(location).toContain('hide_acked=false'));
    await waitFor(() => expect(screen.getByRole('button', { name: /Hide acknowledged/ })).toHaveAttribute('aria-pressed', 'false'));
    // The column header. The sort menu holds the same words as an option.
    fireEvent.click(screen.getAllByText(/^Last seen/).find((el) => el.tagName !== 'OPTION')!);
    await waitFor(() => expect(location).toContain('sort=latest%3Adesc'));
    // Other parameters stay.
    expect(location).toContain('view=all');
  });

  it('seeds the sort from the URL', async () => {
    mount('/alerts?sort=count:asc');
    await screen.findByText('ET SCAN Test Detection');
    openViewMenu();
    expect((screen.getByLabelText('Sort') as HTMLSelectElement).value).toBe('count');
    expect(screen.getByTestId('alerts-sort-dir').textContent).toBe('↑');
  });

  it('NEGATIVE CONTROL: default values leave the URL clean', async () => {
    mount('/alerts');
    await screen.findByText('ET SCAN Test Detection');
    expect(location).toBe('/alerts');
  });
});

describe('a failing poll names the age of the rows (RL12)', () => {
  it('says that the rows are from the last read', async () => {
    mount();
    await screen.findByText('ET SCAN Test Detection');
    vi.mocked(getAlerts).mockRejectedValue(new ApiError('The grid did not answer.', 503));
    await poll();

    // The date and the zone of the read (dogfood 2026-10-19, R2-D17), in UTC
    // with the label (round 3, T3).
    const line = await screen.findByText(/^Showing the last read from/);
    expect(line.textContent).toMatch(
      /^Showing the last read from \d{4}-\d{2}-\d{2} \d\d:\d\d UTC\. The grid did not answer\.$/,
    );
    expect(screen.getByText('ET SCAN Test Detection')).toBeTruthy();
  });

  it('names the demo with copies, which has no grid', async () => {
    setDemoCopy({ ...NO_COPY, mode: 'open' });
    mount();
    await screen.findByText('ET SCAN Test Detection');
    vi.mocked(getAlerts).mockRejectedValue(new ApiError('The demo gets too many requests from you.', 429, 'demo_rate'));
    await poll();
    const line = await screen.findByText(/^Showing the last read from/);
    expect(line).toHaveTextContent(/UTC\. The demo did not answer the last read\.$/);
  });

  it('NEGATIVE CONTROL: a good poll shows no stale line', async () => {
    mount();
    await screen.findByText('ET SCAN Test Detection');
    await poll();
    expect(screen.queryByText(/last read/)).toBeNull();
  });
});

describe('an invalid filter is the analyst to fix, not an outage (P7, RL8)', () => {
  const HINT = 'The filter names a field the grid does not allow.';

  it('shows the hint inline, offers no Retry and stops polling', async () => {
    vi.mocked(getAlerts).mockRejectedValue(new ApiError(HINT, 400, 'bad_oql'));
    mount('/alerts?q=bogus:field');

    expect(await screen.findByText('The filter is not valid')).toBeTruthy();
    expect(screen.getByText(HINT)).toBeTruthy();
    expect(screen.queryByText('Could not load the alerts')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();

    const sent = vi.mocked(getAlerts).mock.calls.length;
    await poll();
    await poll();
    expect(vi.mocked(getAlerts).mock.calls.length).toBe(sent);
  });

  it('shows the reason of a filter that the grid rejected and stops polling', async () => {
    const rejected =
      'The field destination.ip is an IP field. An IP field takes an address or a CIDR range in quotes. ' +
      'Elasticsearch states: query_shard_exception: Can only use prefix queries on keyword, text and ' +
      'wildcard fields - not on [destination.ip] which is of type [ip]. The result is unknown.';
    vi.mocked(getAlerts).mockRejectedValue(new ApiError(rejected, 400, 'query_rejected'));
    mount('/alerts?q=destination.ip:192.0.2.*');

    expect(await screen.findByText('The grid rejected the filter')).toBeTruthy();
    expect(screen.getByText(rejected)).toBeTruthy();
    expect(screen.queryByText('Could not load the alerts')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();

    const sent = vi.mocked(getAlerts).mock.calls.length;
    await poll();
    expect(vi.mocked(getAlerts).mock.calls.length).toBe(sent);
  });

  it('NEGATIVE CONTROL: a grid outage keeps the Retry card', async () => {
    vi.mocked(getAlerts).mockRejectedValue(new ApiError('The grid did not answer.', 503));
    mount();
    expect(await screen.findByText('Could not load the alerts')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeTruthy();
    expect(screen.queryByText('The filter is not valid')).toBeNull();
  });
});

describe('the empty state names the filter that emptied the list (D16, P9, RL13)', () => {
  it('names the Mine view', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup({ owner: 'someone-else' })]));
    mount('/alerts?view=mine');
    expect(await screen.findByText('No open alert group is assigned to you in this window. The list hides acknowledged and escalated alert groups.')).toBeTruthy();
    expect(screen.queryByText(/Widen the time range/)).toBeNull();
  });

  it('names the verdict filter', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup({ verdict: 'false_positive' })]));
    mount('/alerts?verdict=true_positive');
    expect(
      await screen.findByText('No open alert group matches the verdict filter in this window. The list hides acknowledged and escalated alert groups.'),
    ).toBeTruthy();
  });

  it('does not offer to widen the widest window', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([]));
    mount('/alerts?range=30d&hide_acked=false');
    expect(await screen.findByText('No alert group fired in this window.')).toBeTruthy();
  });

  // triage-x14 (review 2026-12-06): "Widen the time range." stood with no
  // control when the probe of the wider windows found nothing. The probe
  // offers a button when a wider window holds a detection.
  it('a narrow window states no widen sentence with no control', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([]));
    mount('/alerts?range=1h&hide_acked=false');
    expect(await screen.findByText('No alert group fired in this window.')).toBeTruthy();
    expect(screen.queryByText(/Widen the time range/)).toBeNull();
  });
});

// The default 24 h list was empty and pointed nowhere, while the last 30 days
// held 4 groups (dogfood 2026-10-06, W2).
describe('the empty state offers the wider window, and the landing widens to the newest row', () => {
  const byRange = (rows: Record<string, AlertGroup[]>) =>
    vi.mocked(getAlerts).mockImplementation((q) => Promise.resolve(queueOf(rows[q?.range ?? ''] ?? [])));

  // The button names a window a read found a detection in. It offered the
  // last 7 days where those were empty too (dogfood 2026-10-19, R2-D20).
  it('offers the narrowest wider window that holds a detection, and reads it on a press', async () => {
    byRange({ '7d': [mkGroup({ name: 'ET WEEK Detection' })], '30d': [mkGroup({ name: 'ET WEEK Detection' })] });
    mount('/alerts?range=1h');
    const widen = await screen.findByTestId('alerts-widen');
    expect(widen.textContent).toBe('Show the last 7 days · 1 alert group');
    fireEvent.click(widen);
    expect(await screen.findByText('ET WEEK Detection')).toBeTruthy();
    expect(screen.queryByTestId('alerts-widen')).toBeNull();
  });

  it('offers no window where the wider windows are empty too', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([]));
    mount('/alerts?range=1h');
    await waitFor(() =>
      expect(vi.mocked(getAlerts).mock.calls.some((c) => c[0]?.range === '30d')).toBe(true),
    );
    await act(async () => {});
    expect(screen.queryByTestId('alerts-widen')).toBeNull();
  });

  it('offers no wider window at the widest one', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([]));
    mount('/alerts?range=30d');
    await screen.findByText(/No open alert group in this window/);
    expect(screen.queryByTestId('alerts-widen')).toBeNull();
  });

  it('lands on the narrowest window that holds a group, and says so', async () => {
    byRange({ '30d': [mkGroup({ name: 'ET OLD Detection' })] });
    mount('/alerts');
    expect(await screen.findByText('ET OLD Detection')).toBeTruthy();
    expect(screen.getByTestId('alerts-widened').textContent).toBe(
      'The last 24 hours held no open alert group. The list shows the last 30 days.',
    );
    expect(vi.mocked(getAlerts).mock.calls.some((c) => c[0]?.range === '7d')).toBe(true);
  });

  // NEGATIVE CONTROL. A link names its window, and the screen keeps it. The
  // probe only offers the wider window.
  it('keeps a window a link named, empty or not', async () => {
    byRange({ '30d': [mkGroup({ name: 'ET OLD Detection' })] });
    mount('/alerts?range=24h');
    await screen.findByText(/No open alert group in this window/);
    expect((await screen.findByTestId('alerts-widen')).textContent).toBe('Show the last 30 days · 1 alert group');
    expect(screen.queryByText('ET OLD Detection')).toBeNull();
    expect(screen.queryByTestId('alerts-widened')).toBeNull();
  });

  // NEGATIVE CONTROL. A list with rows reads nothing more.
  it('reads no wider window when the default one has a group', async () => {
    mount('/alerts');
    await screen.findByText('ET SCAN Test Detection');
    expect(vi.mocked(getAlerts).mock.calls.every((c) => c[0]?.range === '24h')).toBe(true);
  });
});

// triage-x14 (review 2026-12-06): during a window change the rows of the
// earlier window stood at full strength under the title of the new window.
describe('the rows during a window change', () => {
  it('dim and say busy while the page reads the new window', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup()]));
    mount('/alerts?range=1h&hide_acked=false');
    // The first read lands: the row of the window is on screen.
    await screen.findByText(mkGroup().name);
    const table = screen.getByTestId('alerts-table');
    // NEGATIVE CONTROL: a settled window is not busy.
    expect(table).not.toHaveAttribute('aria-busy');
    vi.mocked(getAlerts).mockReturnValue(new Promise(() => {}));
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: '24h' }));
    });
    await waitFor(() => expect(screen.getByTestId('alerts-table')).toHaveAttribute('aria-busy', 'true'));
    expect(screen.getByTestId('alerts-table').className).toContain('opacity-50');
  });
});

// Panel 1.6.2, F4. One of two clusters did not answer. The list went from 45
// groups to 36 with "updated now" and no word, and a later fault called the
// short list "the last good read".
const SKIPPED = '1 of 2 clusters did not answer in full (sensor-b skipped)';
const NOTICE = `This read is incomplete: ${SKIPPED}. The counts are minimums.`;

describe('a read that left out a cluster says so (F4)', () => {
  it('marks the counts and names the cluster', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup()], { incomplete: SKIPPED }));
    mount();
    expect(await screen.findByTestId('alerts-incomplete')).toHaveTextContent(NOTICE);
    expect(headerLine()).toContain('1+ alert groups in window');
    // The group limit is another cause, and no narrower filter helps here.
    expect(headerLine()).not.toContain('more than the queue can show');
    expect(screen.getByTestId('alerts-scope').getAttribute('title')).not.toMatch(/stopped at its limit/);
    // The chart of the window counts the same rows.
    expect(document.body.textContent).toMatch(/1\+/);
  });

  it('says it over an empty list too', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([], { incomplete: SKIPPED }));
    mount('/alerts?range=30d');
    expect(await screen.findByTestId('alerts-incomplete')).toHaveTextContent(NOTICE);
    // The empty list claims no absence over the cluster that did not answer.
    expect(
      screen.getByText(
        'soc-ai found no open alert group in the part of the grid that answered. The list hides acknowledged and escalated alert groups.',
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/^No open alert group/)).toBeNull();
  });

  it.each([
    ['view=mine', 'soc-ai found no open alert group assigned to you in the part of the grid that answered. The list hides acknowledged and escalated alert groups.'],
    ['view=critical', 'soc-ai found no open critical alert group in the part of the grid that answered. The list hides acknowledged and escalated alert groups.'],
    ['sev=high', 'soc-ai found no open alert group that matches the severity filter in the part of the grid that answered. The list hides acknowledged and escalated alert groups.'],
  ])('limits the empty words under %s', async (search, words) => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([], { incomplete: SKIPPED }));
    mount(`/alerts?${search}`);
    expect(await screen.findByText(words)).toBeTruthy();
  });

  it('limits the line of a landing that widened after an incomplete read', async () => {
    vi.mocked(getAlerts).mockImplementation(async (q) =>
      q?.range === '7d' ? queueOf([mkGroup()]) : queueOf([], { incomplete: SKIPPED }),
    );
    mount('/alerts');
    expect(await screen.findByText('ET SCAN Test Detection')).toBeTruthy();
    // The wider read is whole, so only this line still names the gap.
    expect(screen.queryByTestId('alerts-incomplete')).toBeNull();
    expect(screen.getByTestId('alerts-widened').textContent).toBe(
      'In the last 24 hours, soc-ai found no open alert group in the part of the grid that answered. The list shows the last 7 days.',
    );
  });

  it('marks the count of the wider window as a minimum', async () => {
    vi.mocked(getAlerts).mockImplementation(async (q) =>
      queueOf(q?.range === '7d' ? [mkGroup()] : [], { incomplete: SKIPPED }),
    );
    mount('/alerts?range=24h');
    expect((await screen.findByTestId('alerts-widen')).textContent).toBe('Show the last 7 days · 1+ alert groups');
  });

  // The confirm stated "Open cases for 3 alerts", and "soc-ai opens no case" for a group
  // whose open alerts can sit on the skipped cluster.
  const OPEN = { ackedCount: 0, escalatedCount: 0 };
  const HANDLED = { ackedCount: 3, escalatedCount: 0 };
  const pressKey = async () => {
    await screen.findByText('ET SCAN Test Detection');
    return waitFor(() => {
      fireEvent.keyDown(window, { key: 'j' });
      fireEvent.keyDown(window, { key: 'e' });
      return screen.getByTestId('escalate-confirm');
    });
  };
  const pressBulk = async () => {
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Select ET SCAN Test Detection' }));
    const strip = await screen.findByTestId('list-toolbar-selection');
    fireEvent.click(within(strip).getByRole('button', { name: 'Escalate to cases' }));
    return screen.findByTestId('escalate-confirm');
  };
  it.each([
    ['the key, an open group', OPEN, pressKey],
    ['the key, an acknowledged group', HANDLED, pressKey],
    ['the bulk bar, an open group', OPEN, pressBulk],
    ['the bulk bar, an acknowledged group', HANDLED, pressBulk],
  ])('the escalate confirm states no count: %s', async (_what, counts, press) => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup(counts)], { incomplete: SKIPPED }));
    mount('/alerts?view=all');
    const confirm = await press();
    expect(confirm).toHaveTextContent('Open one Security Onion case for each pair of machines and attach the alerts of ET SCAN Test Detection.');
    expect(confirm.textContent).not.toMatch(/opens no case|already acknowledged|Open 3/);
    expect(within(confirm).getByRole('button', { name: 'Open the cases' })).toBeTruthy();
  });

  it('NEGATIVE CONTROL: the confirm of a whole read states its count', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup(OPEN)]));
    mount('/alerts?view=all');
    expect(within(await pressKey()).getByRole('button', { name: 'Open cases for 3 alerts' })).toBeTruthy();
  });

  it('says that the last read was incomplete when the next one fails', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup()], { incomplete: SKIPPED }));
    mount();
    await screen.findByTestId('alerts-incomplete');
    vi.mocked(getAlerts).mockRejectedValue(new ApiError('The grid did not answer.', 503));
    await poll();
    const line = await screen.findByText(/^Showing the last read from/);
    expect(line).toHaveTextContent(/UTC\. The grid did not answer\. That read was incomplete\.$/);
    // One line, not two.
    expect(screen.queryByTestId('alerts-incomplete')).toBeNull();
  });

  it('NEGATIVE CONTROL: a whole read shows no notice and no mark', async () => {
    mount();
    await screen.findByText('ET SCAN Test Detection');
    expect(screen.queryByTestId('alerts-incomplete')).toBeNull();
    expect(headerLine()).not.toContain('+');
  });
});

describe('the stale line names what did not answer (M12)', () => {
  it.each([
    ['a refused connection', new TypeError('Failed to fetch')],
    ['a client timeout', new RequestTimeoutError(30_000)],
    ['a 502 of a proxy', new ApiError('Bad gateway', 502)],
    ['a 504 of a proxy', new ApiError('Gateway timeout', 504)],
  ])('names soc-ai after %s', async (_what, error) => {
    mount();
    await screen.findByText('ET SCAN Test Detection');
    vi.mocked(getAlerts).mockRejectedValue(error);
    await poll();
    const line = await screen.findByText(/^Showing the last read from/);
    expect(line).toHaveTextContent(/UTC\. soc-ai did not answer\.$/);
  });

  it('NEGATIVE CONTROL: a 503 of soc-ai names the grid', async () => {
    mount();
    await screen.findByText('ET SCAN Test Detection');
    vi.mocked(getAlerts).mockRejectedValue(new ApiError('Retry shortly.', 503, 'grid_unavailable'));
    await poll();
    expect(await screen.findByText(/^Showing the last read from/)).toHaveTextContent(/The grid did not answer\.$/);
  });
});

describe('a lost escalate marks its row and its event (F10)', () => {
  const NOTE = 'An earlier escalate of this alert got no answer from Security Onion. A case can exist.';

  it('states the count on the row and the note on the event', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup({ unconfirmedEscalations: 1 })]));
    vi.mocked(getAlertGroupEvents).mockResolvedValue([
      { id: 'ev-1', src: '192.0.2.1', dst: '192.0.2.2', host: 'h', ago: '1m', escalationNote: NOTE },
      { id: 'ev-2', src: '192.0.2.1', dst: '192.0.2.3', host: 'h', ago: '2m', escalationNote: null },
    ]);
    mount();
    expect(await screen.findByText('1 escalation not confirmed')).toBeTruthy();
    fireEvent.click(screen.getByText('ET SCAN Test Detection'));
    const marks = await screen.findAllByText('Escalation not confirmed');
    expect(marks).toHaveLength(1);
    expect(marks[0]).toHaveAttribute('title', NOTE);
  });

  it('uses the plural', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup({ unconfirmedEscalations: 2 })]));
    mount();
    expect(await screen.findByText('2 escalations not confirmed')).toBeTruthy();
  });

  it('NEGATIVE CONTROL: a row with no open claim has no mark', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup({ unconfirmedEscalations: 0 })]));
    mount();
    await screen.findByText('ET SCAN Test Detection');
    expect(screen.queryByText(/not confirmed/)).toBeNull();
  });
});
