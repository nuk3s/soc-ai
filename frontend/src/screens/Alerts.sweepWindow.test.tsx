// The header Bulk Investigate sweeps the last 24 hours, whatever window the
// Alerts list shows. The owner rule: a part of a page that the time filter
// does not filter says so in visible words. The button, the progress line and
// the summary now say "last 24 hours". A selection is not a window, so the
// selection path says nothing of one.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, useNavigate } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';

const GROUP = vi.hoisted(() => ({
  id: 'g1',
  name: 'ET SCAN Test Detection',
  kind: 'suricata',
  sev: 'high',
  count: 3,
  verdict: 'untriaged',
  conf: null,
  latest: '2m ago',
  inherited: false,
  events: [],
}));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn().mockResolvedValue({ groups: [GROUP], truncated: false, other_docs: 0 }),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
  startAutoTriage: vi.fn(),
  getAutoTriageStatus: vi.fn(),
}));

import { type AutoTriageStatus, getAlerts, getAutoTriageStatus, startAutoTriage } from '../lib/api';
import { Alerts } from './Alerts';

const status = (over: Partial<AutoTriageStatus> = {}): AutoTriageStatus => ({
  active: true,
  total: 5,
  hunted: 0,
  skipped: 0,
  failed: 0,
  // The server clears the finish at the start of a batch and sets it at the end.
  finished_at: over.active === false ? '2026-12-25T10:00:00+00:00' : null,
  severities: ['critical', 'high'],
  note: null,
  current: null,
  tool_calls: 0,
  ...over,
});

const mount = async (groups: unknown[] = [GROUP]) => {
  vi.mocked(getAlerts).mockResolvedValue({ groups, truncated: false, other_docs: 0 } as never);
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={['/alerts']}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
  await screen.findByText(GROUP.name);
};

/** The header button: the sweep. A selection bar holds a second one. */
const sweepButton = () => screen.getAllByRole('button', { name: /Bulk Investigate/ })[0];

/** The header sweep: the button opens the confirm of its scope, and the
 *  confirm starts it (triage-13). */
const startSweep = () => {
  fireEvent.click(sweepButton());
  fireEvent.click(screen.getByRole('button', { name: 'Start the sweep' }));
};

beforeEach(() => {
  vi.mocked(startAutoTriage).mockReset();
  vi.mocked(getAutoTriageStatus).mockReset();
  // No batch is in progress at the open of the page. A test that starts one
  // gives the polls their answer (`polls`).
  vi.mocked(getAutoTriageStatus).mockResolvedValue(status({ active: false }));
});

/** The answers of the status polls after the page opened. */
const polls = (over: Partial<AutoTriageStatus> = {}) =>
  vi.mocked(getAutoTriageStatus).mockResolvedValue(status(over));

describe('the confirm of the header sweep (triage-13)', () => {
  it('states the scope, and the first press starts nothing', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(status({ active: false, hunted: 1 }));
    await mount();
    fireEvent.click(sweepButton());
    expect(startAutoTriage).not.toHaveBeenCalled();
    const ask = screen.getByTestId('bulk-ask');
    expect(ask.textContent).toContain(
      'soc-ai investigates the untriaged high and critical alert groups of the last 24 hours. The filters of the list do not apply.',
    );
    fireEvent.change(within(ask).getByRole('combobox'), { target: { value: 'low' } });
    expect(screen.getByTestId('bulk-ask-scope').textContent).toContain('low, medium, high and critical');
    fireEvent.click(within(ask).getByRole('button', { name: 'Start the sweep' }));
    await waitFor(() => expect(startAutoTriage).toHaveBeenCalledWith({ minSeverity: 'low', range: '24h' }));
  });

  it('Cancel starts nothing (negative control)', async () => {
    await mount();
    fireEvent.click(sweepButton());
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByTestId('bulk-ask')).toBeNull();
    expect(startAutoTriage).not.toHaveBeenCalled();
  });
});

describe('Bulk Investigate names its window', () => {
  it('says last 24 hours on the header button', async () => {
    await mount();
    expect(sweepButton().textContent).toContain('last 24 hours');
  });

  it('asks the server for the 24 hours the button names', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(status({ active: false, hunted: 1 }));
    await mount();
    startSweep();
    await waitFor(() => expect(startAutoTriage).toHaveBeenCalled());
    expect(startAutoTriage).toHaveBeenCalledWith({ minSeverity: 'high', range: '24h' });
  });

  it('says last 24 hours on the progress line of a sweep', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(status());
    await mount();
    polls();
    startSweep();
    const line = await screen.findByTestId('bulk-investigate-progress');
    // The severities come with the first status poll, a real 2 s interval. The
    // default 5 s wait leaves a loaded runner 3 s for it, so allow 10 s.
    await waitFor(
      () => expect(line.textContent).toBe('A sweep of Alerts for the last 24 hours is in progress on critical and high alerts.'),
      { timeout: 10_000 },
    );
  });

  it('says last 24 hours in the summary of a sweep', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(
      status({ active: false, hunted: 2, skipped: 0, total: 2 }),
    );
    await mount();
    startSweep();
    expect(await screen.findByText('The sweep of the last 24 hours investigated 2 alerts.')).toBeTruthy();
  });

  it('says last 24 hours when a sweep finds nothing', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(
      status({ active: false, total: 0, note: 'nothing to hunt' }),
    );
    await mount();
    startSweep();
    expect(await screen.findByText('Last 24 hours: nothing to hunt')).toBeTruthy();
  });

  it('names no window for a selection', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(status({ note: 'soc-ai investigates 1 selected alert.' }));
    await mount();
    fireEvent.click(screen.getByTitle('Select all'));
    const buttons = screen.getAllByRole('button', { name: /Bulk Investigate/ });
    fireEvent.click(buttons[buttons.length - 1]);
    await waitFor(() => expect(startAutoTriage).toHaveBeenCalledWith({ alertIds: ['g1'] }));
    const line = await screen.findByTestId('bulk-investigate-progress');
    expect(line.textContent).not.toContain('24 hours');
  });
});

// Panel 1.6.2, M3. The result of a batch went with a 6 s toast, the band read
// "49/25 investigated", no text before the press named the caps, and a refused
// press lost the selection.
describe('the result, the counts and the caps of Bulk Investigate', () => {
  afterEach(() => {
    vi.useRealTimers();
  });
  const tick = (ms: number) => act(async () => void (await vi.advanceTimersByTimeAsync(ms)));
  const band = () => screen.getByTestId('bulk-investigate-band');
  /** Select every group and press Bulk Investigate in the bar. */
  const pressSelection = () => {
    fireEvent.click(screen.getByTitle('Select all'));
    const buttons = screen.getAllByRole('button', { name: /Bulk Investigate/ });
    fireEvent.click(buttons[buttons.length - 1]);
  };
  const many = (n: number) =>
    Array.from({ length: n }, (_, i) => ({ ...GROUP, id: `g${i}`, name: i ? `ET SCAN Test ${i}` : GROUP.name }));
  const selectedCount = () => screen.getByTestId('alerts-bulk').textContent;

  it('keeps the result on the page until Dismiss', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(
      status({ active: false, total: 25, hunted: 24, failed: 1, skipped: 25 }),
    );
    await mount();
    vi.useFakeTimers();
    startSweep();
    await tick(10_000);
    const strip = screen.getByTestId('bulk-investigate-result');
    expect(strip.textContent).toContain('investigated 24 of 25 alerts and skipped 25.');
    expect(strip.getAttribute('role')).toBe('status');
    // One copy: the result is no toast.
    expect(screen.getAllByText(/investigated 24 of 25 alerts/)).toHaveLength(1);
    fireEvent.click(within(strip).getByRole('button', { name: 'Dismiss' }));
    expect(screen.queryByTestId('bulk-investigate-result')).toBeNull();
  });

  it('counts the investigated alerts of the total, and the others apart', async () => {
    const now = status({ total: 25, hunted: 20, failed: 1, skipped: 25, prior_covered: 3 });
    vi.mocked(startAutoTriage).mockResolvedValue(now);
    await mount();
    startSweep();
    await screen.findByTestId('bulk-investigate-band');
    await waitFor(() =>
      expect(band().textContent).toContain(
        '20 of 25 alerts investigated · 3 from earlier verdicts · 25 skipped · 1 failed',
      ),
    );
    expect(band().textContent).toContain('96%');
  });

  it('states no count before the server gave one', async () => {
    vi.mocked(startAutoTriage).mockReturnValue(new Promise(() => {}));
    await mount();
    startSweep();
    await screen.findByTestId('bulk-investigate-band');
    expect(band().textContent).not.toMatch(/investigated|%/);
  });

  it('names the cap of one sweep in the confirm and on the band', async () => {
    polls({ active: false, max_targets: 25 });
    vi.mocked(startAutoTriage).mockResolvedValue(status());
    await mount();
    fireEvent.click(sweepButton());
    await waitFor(() =>
      expect(screen.getByTestId('bulk-ask-scope').textContent).toContain('One sweep investigates at most 25 alerts.'),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Start the sweep' }));
    await screen.findByTestId('bulk-investigate-band');
    expect(band().textContent).toContain('One sweep investigates at most 25 alerts.');
  });

  it('names no cap that the server did not send (negative control)', async () => {
    await mount();
    fireEvent.click(sweepButton());
    expect(screen.getByTestId('bulk-ask-scope').textContent).not.toContain('at most');
  });

  it('sends nothing for 51 groups, and keeps the selection', async () => {
    await mount(many(51));
    pressSelection();
    const strip = await screen.findByRole('alert');
    expect(strip.textContent).toContain(
      'Bulk Investigate takes at most 50 alerts. The selection holds 51. Select fewer rows. Then press again.',
    );
    expect(startAutoTriage).not.toHaveBeenCalled();
    expect(selectedCount()).toContain('51 selected');
  });

  it('sends 50 groups, and clears the selection after the server accepts', async () => {
    let accept!: (s: AutoTriageStatus) => void;
    vi.mocked(startAutoTriage).mockReturnValue(new Promise((r) => (accept = r)));
    await mount(many(50));
    pressSelection();
    expect(vi.mocked(startAutoTriage).mock.calls[0][0]?.alertIds).toHaveLength(50);
    expect(selectedCount()).toContain('50 selected');
    await act(async () => accept(status({ total: 50 })));
    await waitFor(() =>
      expect(screen.queryByTestId('alerts-bulk')?.textContent ?? '').not.toContain('50 selected'),
    );
  });

  it('keeps the selection after a refusal of the server', async () => {
    vi.mocked(startAutoTriage).mockRejectedValue(new Error('timeout'));
    await mount();
    pressSelection();
    await screen.findByRole('alert');
    expect(selectedCount()).toContain('1 selected');
  });

  it('claims no result of the batch of another person', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(status({ note: 'already running', hunted: 3 }));
    await mount();
    polls({ active: false, total: 5, hunted: 5 });
    vi.useFakeTimers();
    pressSelection();
    await tick(0);
    expect(screen.getByRole('alert').textContent).toContain(
      'Another sweep is in progress. soc-ai did not start this one.',
    );
    expect(selectedCount()).toContain('1 selected');
    await tick(5_000);
    expect(screen.queryByTestId('bulk-investigate-band')).toBeNull();
    expect(screen.queryByTestId('bulk-investigate-result')).toBeNull();
    expect(screen.getByRole('alert').textContent).toContain('The other sweep ended.');
  });

  it('closes the selection button during a batch, and keeps the result of the batch', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(status());
    await mount();
    polls({ hunted: 2 });
    vi.useFakeTimers();
    startSweep();
    await tick(0);
    vi.mocked(startAutoTriage).mockResolvedValue(status({ note: 'already running' }));
    pressSelection();
    await tick(0);
    const buttons = screen.getAllByRole('button', { name: /Bulk Investigate/ });
    expect(buttons[buttons.length - 1]).toBeDisabled();
    expect(startAutoTriage).toHaveBeenCalledTimes(1);
    expect(selectedCount()).toContain('1 selected');
    expect(band().textContent).toContain('last 24 hours');
    polls({ active: false, total: 5, hunted: 5 });
    await tick(4_000);
    expect(screen.getByTestId('bulk-investigate-result').textContent).toContain(
      'The sweep of the last 24 hours investigated 5 alerts.',
    );
    const after = screen.getAllByRole('button', { name: /Bulk Investigate/ });
    expect(after[after.length - 1]).toBeEnabled();
  });

  it.each([
    ['answers already running', () => Promise.resolve(status({ note: 'already running' }))],
    ['gives no answer', () => Promise.reject(new Error('timeout'))],
  ])('starts no second batch from the palette when the server %s', async (_name, second) => {
    vi.mocked(startAutoTriage).mockResolvedValue(status());
    vi.mocked(getAlerts).mockResolvedValue({ groups: [GROUP], truncated: false, other_docs: 0 } as never);
    /** The palette starts the sweep with this navigation. */
    const Palette = () => {
      const navigate = useNavigate();
      return <button onClick={() => navigate('/alerts', { state: { autoTriage: true } })}>Palette sweep</button>;
    };
    render(
      <ToastProvider>
        <MemoryRouter initialEntries={['/alerts']}>
          <ShellProvider>
            <Palette />
            <Alerts />
          </ShellProvider>
        </MemoryRouter>
      </ToastProvider>,
    );
    await screen.findByText(GROUP.name);
    polls({ hunted: 2 });
    vi.useFakeTimers();
    startSweep();
    await tick(0);
    vi.mocked(startAutoTriage).mockImplementation(second);
    fireEvent.click(screen.getByRole('button', { name: 'Palette sweep' }));
    await tick(5_000);
    expect(startAutoTriage).toHaveBeenCalledTimes(1);
    expect(band().textContent).toContain('last 24 hours');
    expect(screen.getByRole('alert').textContent).toContain(
      'A sweep is already in progress. soc-ai did not start a second one.',
    );
    polls({ active: false, total: 5, hunted: 5 });
    await tick(4_000);
    expect(screen.getByTestId('bulk-investigate-result').textContent).toContain(
      'The sweep of the last 24 hours investigated 5 alerts.',
    );
    // The batch ended, so the line about it goes.
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('shows a batch that was in progress when the page opened, and its result', async () => {
    vi.useFakeTimers();
    polls({ total: 5, hunted: 2 });
    render(
      <ToastProvider>
        <MemoryRouter initialEntries={['/alerts']}>
          <ShellProvider>
            <Alerts />
          </ShellProvider>
        </MemoryRouter>
      </ToastProvider>,
    );
    await tick(100);
    expect(band().textContent).toContain('A sweep of Alerts is in progress');
    expect(band().textContent).toContain('2 of 5 alerts investigated');
    expect(band().textContent).not.toContain('last 24 hours');
    polls({ active: false, total: 5, hunted: 5 });
    await tick(4_000);
    expect(screen.queryByTestId('bulk-investigate-band')).toBeNull();
    expect(screen.getByTestId('bulk-investigate-result').textContent).toContain('The sweep investigated 5 alerts.');
  });

  it('keeps the watch through failed polls, and names the third in a row', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(status({ hunted: 1 }));
    await mount();
    vi.mocked(getAutoTriageStatus).mockRejectedValue(new Error('down'));
    vi.useFakeTimers();
    startSweep();
    await tick(4_500);
    expect(band().textContent).toContain('1 of 5 alerts investigated');
    expect(band().textContent).not.toContain('did not answer');
    await tick(2_000);
    expect(band().textContent).toContain(
      'soc-ai did not answer the last status checks. The sweep can still be in progress.',
    );
    polls({ active: false, total: 5, hunted: 5 });
    await tick(4_000);
    expect(screen.getByTestId('bulk-investigate-result').textContent).toContain('investigated 5 alerts.');
  });

  it('says on the band that the sweep read a part of the grid', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(status({ degraded: true, grid_errors: ['severity high'] }));
    await mount();
    startSweep();
    await screen.findByTestId('bulk-investigate-band');
    await waitFor(() =>
      expect(band().textContent).toContain('The sweep could not read the grid for 1 of its queries.'),
    );
  });

  it('gives the grid fault to the last sweep on a batch that the page found', async () => {
    // A selection keeps the mark of the sweep before it, and the status does
    // not say which type the found batch is.
    vi.useFakeTimers();
    polls({ degraded: true, grid_errors: ['severity high'] });
    render(
      <ToastProvider>
        <MemoryRouter initialEntries={['/alerts']}>
          <ShellProvider>
            <Alerts />
          </ShellProvider>
        </MemoryRouter>
      </ToastProvider>,
    );
    await tick(100);
    const words = 'The last sweep could not read the grid for 1 of its queries.';
    expect(band().textContent).toContain(words);
    polls({ active: false, total: 5, hunted: 5, degraded: true, grid_errors: ['severity high'] });
    await tick(4_000);
    expect(screen.getByTestId('bulk-investigate-result').textContent).toContain(words);
  });

  // Review 2: a batch that still plans holds the counts and the finish of the
  // batch before it (claim() in soc_ai/webui/autotriage.py).
  const OLD = '2026-12-25T09:00:00+00:00';
  const NEW = '2026-12-25T10:05:00+00:00';
  const before = { total: 25, hunted: 25, tool_calls: 40, finished_at: OLD, last_finished_at: OLD };
  const openPage = async () => {
    render(
      <ToastProvider>
        <MemoryRouter initialEntries={['/alerts']}>
          <ShellProvider>
            <Alerts />
          </ShellProvider>
        </MemoryRouter>
      </ToastProvider>,
    );
    await tick(100);
  };
  const expectPlanning = () => {
    expect(band().textContent).toContain('It reads the alerts.');
    expect(band().textContent).not.toMatch(/investigated|%|critical|tool calls/);
  };

  it.each([
    ['after another batch', before, { finished_at: OLD, last_finished_at: OLD }],
    ['after a start of soc-ai', { total: 0, last_finished_at: null }, { finished_at: null, last_finished_at: null }],
  ])('gives no count and no result for a found batch whose plan failed, %s', async (_name, plan, end) => {
    vi.useFakeTimers();
    polls(plan);
    await openPage();
    expectPlanning();
    await tick(4_000);
    expectPlanning();
    polls({ ...plan, active: false, ...end });
    await tick(2_000);
    // The band stays for a moment after the end, with no old count.
    expect(screen.queryByTestId('bulk-investigate-band')?.textContent ?? '').not.toContain('of 25');
    await tick(2_000);
    expect(screen.queryByTestId('bulk-investigate-band')).toBeNull();
    expect(screen.queryByTestId('bulk-investigate-result')).toBeNull();
  });

  it('gives the counts and the result of a found batch after its plan (control)', async () => {
    vi.useFakeTimers();
    polls(before);
    await openPage();
    polls({ total: 4, hunted: 1, last_finished_at: OLD });
    await tick(2_500);
    // The status of a selection holds no severity, so a band with severities is a sweep.
    expect(band().textContent).toContain('A sweep of Alerts is in progress on critical and high alerts.');
    expect(band().textContent).toContain('1 of 4 alerts investigated');
    expect(band().textContent).not.toContain('It reads the alerts.');
    polls({ active: false, total: 4, hunted: 4, finished_at: NEW, last_finished_at: NEW });
    await tick(4_000);
    expect(screen.getByTestId('bulk-investigate-result').textContent).toContain('The sweep investigated 4 alerts.');
  });

  it('gives no count of the last batch when a press meets a batch that plans', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(status({ ...before, note: 'already running' }));
    await mount();
    polls(before);
    vi.useFakeTimers();
    pressSelection();
    await tick(0);
    expectPlanning();
    await tick(2_500);
    expectPlanning();
    polls({ ...before, active: false });
    await tick(4_000);
    expect(screen.queryByTestId('bulk-investigate-result')).toBeNull();
    expect(screen.getByRole('alert').textContent).toContain('The other sweep ended.');
  });

  it('ends the watch when the next batch plans before the poll', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(status({ last_finished_at: OLD }));
    await mount();
    vi.useFakeTimers();
    startSweep();
    await tick(0);
    // The sweep finished, and the scheduler took the slot at once.
    polls({ total: 5, hunted: 5, finished_at: NEW, last_finished_at: NEW });
    await tick(4_000);
    expect(screen.queryByTestId('bulk-investigate-band')).toBeNull();
    expect(screen.getByTestId('bulk-investigate-result').textContent).toContain(
      'The sweep of the last 24 hours investigated 5 alerts.',
    );
  });

  it.each([
    ['the next batch replaced its counts', { total: 9, hunted: 1, last_finished_at: NEW }],
    ['soc-ai restarted', { active: false, total: 0, finished_at: null, last_finished_at: null }],
  ])('claims no counts for a sweep when %s', async (_name, end) => {
    vi.mocked(startAutoTriage).mockResolvedValue(status({ last_finished_at: OLD }));
    await mount();
    vi.useFakeTimers();
    startSweep();
    await tick(0);
    polls(end);
    await tick(4_000);
    expect(screen.queryByTestId('bulk-investigate-band')).toBeNull();
    const line = screen.getByTestId('bulk-investigate-result').textContent;
    expect(line).toContain('The sweep ended, but this page did not get its result.');
    expect(line).not.toMatch(/\d/);
  });

  // Review 3: a later batch can also finish before the poll. Its counts and its
  // finish are then on the status, and the id of the batch tells it apart.
  const LATER = {
    active: false, batch_id: 'b2', total: 0, hunted: 0, skipped: 25,
    skipped_reasons: { already_triaged: 25 }, finished_at: NEW, last_finished_at: NEW,
  };

  it.each([
    ['a later batch finished', LATER],
    ['a later batch with the same total finished', { ...LATER, total: 25, hunted: 3, skipped: 0 }],
    ['a later batch is in progress', { ...LATER, active: true, finished_at: null }],
  ])('claims no counts for its own sweep when %s before the poll', async (_name, end) => {
    vi.mocked(startAutoTriage).mockResolvedValue(status({ batch_id: 'b1', total: 25, last_finished_at: OLD }));
    await mount();
    vi.useFakeTimers();
    startSweep();
    await tick(0);
    polls({ batch_id: 'b1', total: 25, hunted: 24, last_finished_at: OLD });
    await tick(2_000);
    expect(band().textContent).toContain('24 of 25 alerts investigated');
    polls(end);
    await tick(2_000);
    // The band stays for a moment after the end, with no count of the later batch.
    expect(screen.queryByTestId('bulk-investigate-band')?.textContent ?? '').not.toMatch(/skipped|3 of 25/);
    await tick(2_000);
    const line = screen.getByTestId('bulk-investigate-result').textContent;
    expect(line).toContain('The sweep ended, but this page did not get its result.');
    expect(line).not.toMatch(/\d/);
  });

  it('gives the counts of its own sweep when the id is the same (control)', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(status({ batch_id: 'b1', total: 25, last_finished_at: OLD }));
    await mount();
    vi.useFakeTimers();
    startSweep();
    await tick(0);
    polls({ active: false, batch_id: 'b1', total: 25, hunted: 25, finished_at: NEW, last_finished_at: NEW });
    await tick(4_000);
    expect(screen.getByTestId('bulk-investigate-result').textContent).toBe(
      'The sweep of the last 24 hours investigated 25 alerts.',
    );
  });

  it.each([
    ['in progress', { batch_id: 'b1', total: 25, hunted: 24, last_finished_at: OLD }],
    ['in planning', { ...before, batch_id: 'b0' }],
  ])('gives no line for a found batch %s when a later batch finished before the poll', async (_name, found) => {
    vi.useFakeTimers();
    polls(found);
    await openPage();
    expect(band()).toBeTruthy();
    polls(LATER);
    await tick(4_000);
    expect(screen.queryByTestId('bulk-investigate-band')).toBeNull();
    expect(screen.queryByTestId('bulk-investigate-result')).toBeNull();
  });

  it('takes the id of a found batch from the first status after its plan', async () => {
    vi.useFakeTimers();
    polls({ ...before, batch_id: 'b0' });
    await openPage();
    polls({ batch_id: 'b1', total: 4, hunted: 1, last_finished_at: OLD });
    await tick(2_500);
    expect(band().textContent).toContain('1 of 4 alerts investigated');
    polls({ active: false, batch_id: 'b1', total: 4, hunted: 4, finished_at: NEW, last_finished_at: NEW });
    await tick(4_000);
    expect(screen.getByTestId('bulk-investigate-result').textContent).toContain('The sweep investigated 4 alerts.');
  });

  // The next plan writes its skip reasons, its grid faults and its left-out
  // counts before its reset, while the counts are still those of this batch.
  it('keeps the plan of its own sweep in the result while the next batch plans', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(
      status({ batch_id: 'b1', total: 5, skipped: 2, skipped_reasons: { inherited: 2 }, last_finished_at: OLD }),
    );
    await mount();
    vi.useFakeTimers();
    startSweep();
    await tick(0);
    polls({
      batch_id: 'b1', total: 5, hunted: 5, skipped: 2, finished_at: NEW, last_finished_at: NEW,
      skipped_reasons: { already_triaged: 30 }, degraded: true, grid_errors: ['severity high'],
      events_not_read: 40, pairs_over_cap: 7,
    });
    await tick(4_000);
    expect(screen.getByTestId('bulk-investigate-result').textContent).toBe(
      'The sweep of the last 24 hours investigated 5 alerts and skipped 2. A prior verdict covers 2.',
    );
  });
});
