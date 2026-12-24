// What the Alerts list says about its own state (dogfood 2026-10-01: P5, P7,
// P8, P9, D16, RL8, RL12, RL13, RL15).
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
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

import { ApiError, getAlerts, getAutoTriageStatus, getMe, listSavedViews } from '../lib/api';
import { NO_COPY, setDemoCopy } from '../lib/demoCopy';
import { queueOf } from '../test/alertQueue';
import { Alerts } from './Alerts';
import { ShellProvider } from '../shell/ShellContext';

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

const headerLine = () => screen.getByText(/untriaged ·/).textContent ?? '';

describe('a range change shows that the new window is loading (P5)', () => {
  it('does not caption the old window with the new chip pressed', async () => {
    mount();
    await screen.findByText('ET SCAN Test Detection');
    expect(headerLine()).toContain('1 detection');

    vi.mocked(getAlerts).mockReturnValue(new Promise(() => {}));
    fireEvent.click(screen.getByRole('button', { name: '30d' }));

    // One short line names the window that loads. It holds no count of the
    // old window (review 2026-12-06, triage-w4).
    const line = await screen.findByTestId('alerts-switching');
    expect(line.textContent).toContain('Counting the 30d window');
    expect(line.textContent).not.toContain('1 detection');
    expect(screen.queryByText(/untriaged ·/)).toBeNull();
  });

  it('NEGATIVE CONTROL: a background poll does not flash the loading line', async () => {
    mount();
    await screen.findByText('ET SCAN Test Detection');
    await poll();
    expect(screen.queryByTestId('alerts-switching')).toBeNull();
    expect(headerLine()).toContain('1 detection');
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
  it('says the rows are the last good read', async () => {
    mount();
    await screen.findByText('ET SCAN Test Detection');
    vi.mocked(getAlerts).mockRejectedValue(new ApiError('The grid did not answer.', 503));
    await poll();

    // The date and the zone of the read (dogfood 2026-10-19, R2-D17), in UTC
    // with the label (round 3, T3).
    const line = await screen.findByText(/^Showing the last good read from/);
    expect(line.textContent).toMatch(
      /^Showing the last good read from \d{4}-\d{2}-\d{2} \d\d:\d\d UTC\. The grid did not answer\.$/,
    );
    expect(screen.getByText('ET SCAN Test Detection')).toBeTruthy();
  });

  it('names the demo with copies, which has no grid', async () => {
    setDemoCopy({ ...NO_COPY, mode: 'open' });
    mount();
    await screen.findByText('ET SCAN Test Detection');
    vi.mocked(getAlerts).mockRejectedValue(new ApiError('The demo gets too many requests from you.', 429, 'demo_rate'));
    await poll();
    const line = await screen.findByText(/^Showing the last good read from/);
    expect(line).toHaveTextContent(/UTC\. The demo did not answer the last read\.$/);
  });

  it('NEGATIVE CONTROL: a good poll shows no stale line', async () => {
    mount();
    await screen.findByText('ET SCAN Test Detection');
    await poll();
    expect(screen.queryByText(/last good read/)).toBeNull();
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
    expect(await screen.findByText('No detection is assigned to you in this window.')).toBeTruthy();
    expect(screen.queryByText(/Widen the time range/)).toBeNull();
  });

  it('names the verdict filter', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([mkGroup({ verdict: 'false_positive' })]));
    mount('/alerts?verdict=true_positive');
    expect(
      await screen.findByText('No detection matches the verdict filter in this window.'),
    ).toBeTruthy();
  });

  it('does not offer to widen the widest window', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([]));
    mount('/alerts?range=30d&hide_acked=false');
    expect(await screen.findByText('No detection fired in this window.')).toBeTruthy();
  });

  // triage-x14 (review 2026-12-06): "Widen the time range." stood with no
  // control when the probe of the wider windows found nothing. The probe
  // offers a button when a wider window holds a detection.
  it('a narrow window states no widen sentence with no control', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([]));
    mount('/alerts?range=1h&hide_acked=false');
    expect(await screen.findByText('No detection fired in this window.')).toBeTruthy();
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
    expect(widen.textContent).toBe('Show the last 7 days · 1 detection');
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
    await screen.findByText(/No open detection in this window/);
    expect(screen.queryByTestId('alerts-widen')).toBeNull();
  });

  it('lands on the narrowest window that holds a group, and says so', async () => {
    byRange({ '30d': [mkGroup({ name: 'ET OLD Detection' })] });
    mount('/alerts');
    expect(await screen.findByText('ET OLD Detection')).toBeTruthy();
    expect(screen.getByTestId('alerts-widened').textContent).toBe(
      'The last 24 hours held no open detection. The list shows the last 30 days.',
    );
    expect(vi.mocked(getAlerts).mock.calls.some((c) => c[0]?.range === '7d')).toBe(true);
  });

  // NEGATIVE CONTROL. A link names its window, and the screen keeps it. The
  // probe only offers the wider window.
  it('keeps a window a link named, empty or not', async () => {
    byRange({ '30d': [mkGroup({ name: 'ET OLD Detection' })] });
    mount('/alerts?range=24h');
    await screen.findByText(/No open detection in this window/);
    expect((await screen.findByTestId('alerts-widen')).textContent).toBe('Show the last 30 days · 1 detection');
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
