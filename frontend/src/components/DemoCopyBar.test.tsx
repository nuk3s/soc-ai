// The banner of the demo with private copies: the words, the state of the copy,
// the dialog About this demo, and the reset.
import { readFileSync } from 'node:fs';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, useNavigate } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DEMO_CLOSED_NOTE, DemoBanner, DemoProvider } from '../lib/demo';
import { DEMO_ENDED, NO_COPY, rememberCopy, setDemoCopy, type DemoCopy } from '../lib/demoCopy';
import { receiptsKey } from '../lib/sessionReceipts';
import { DEMO_ABOUT, DEMO_COPY_ENDED_NOTE, copySentence } from './DemoCopyBar';
import { DemoDisabledState } from './DemoDisabledState';
import { DemoHuntQuestions } from './DemoHuntQuestions';

const NONE: DemoCopy = { mode: 'open', copy: 'none', endsAt: null };
const ACTIVE: DemoCopy = { mode: 'open', copy: 'active', endsAt: '2026-12-23T10:05:00Z' };
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

afterEach(() => {
  cleanup();
  setDemoCopy(NO_COPY);
  rememberCopy(false);
  sessionStorage.clear();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('the banner', () => {
  it('keeps its sentence in the demo with no copies', () => {
    render(<DemoBanner />, { wrapper: MemoryRouter });
    expect(screen.getByTestId('demo-banner')).toHaveTextContent(
      'Demo. Some investigations are recordings from a test grid, with corrections. A person or a script wrote the rest. Nothing here is live.',
    );
    expect(screen.queryByRole('button')).toBeNull();
  });

  it('says that actions change the own copy, and offers the reset with a copy only', async () => {
    setDemoCopy(NONE);
    render(<DemoBanner />, { wrapper: MemoryRouter });
    expect(await screen.findByText(/Your actions change only your own copy\./)).toHaveTextContent(
      'Demo with sample data. Your actions change only your own copy. A script answers in place of a model. Do not type private data.',
    );
    expect(screen.queryByRole('button', { name: 'Reset my copy' })).toBeNull();
    setDemoCopy(ACTIVE);
    expect(await screen.findByRole('button', { name: 'Reset my copy' })).toBeInTheDocument();
  });

  it('says that the copy ended, and drops the receipts of the copy', async () => {
    sessionStorage.setItem(receiptsKey(), '[]');
    setDemoCopy({ ...NONE, copy: 'ended' });
    render(<DemoBanner />, { wrapper: MemoryRouter });
    expect(await screen.findByTestId('demo-copy-ended')).toHaveTextContent(DEMO_COPY_ENDED_NOTE);
    expect(screen.getByRole('button', { name: 'Load the page again' })).toBeInTheDocument();
    await waitFor(() => expect(Object.keys(sessionStorage)).toEqual([]));
  });
});

describe('Load the page again', () => {
  const press = async (path: string, answer: () => Promise<Response>) => {
    const fetcher = vi.fn((_url: string) => answer());
    vi.stubGlobal('fetch', fetcher);
    const assign = vi.spyOn(window.location, 'assign').mockImplementation(() => {});
    const reload = vi.spyOn(window.location, 'reload').mockImplementation(() => {});
    rememberCopy(true);
    setDemoCopy({ ...NONE, copy: 'ended' });
    render(
      <MemoryRouter initialEntries={[path]}>
        <DemoBanner />
      </MemoryRouter>,
    );
    fireEvent.click(await screen.findByRole('button', { name: 'Load the page again' }));
    await waitFor(() => expect(assign.mock.calls.length + reload.mock.calls.length).toBe(1));
    expect(Object.keys(localStorage)).not.toContain('soc-ai:demo-copy');
    return { assign, reload, asked: fetcher.mock.calls.map(([url]) => url) };
  };
  const missing = () => Promise.resolve(json({ detail: { reason: 'not_found', hint: 'No record.' } }, 404));

  it.each(['/investigation/A1', '/alerts?range=30d&drawer=A1'])(
    'opens Needs you when only the ended copy had the record of %s',
    async (path) => {
      const { assign, asked } = await press(path, missing);
      expect(assign).toHaveBeenCalledWith('/app/needs-you');
      expect(asked).toEqual(['/api/v1/investigations/A1']);
    },
  );

  it.each([
    ['the sample data has the investigation', () => Promise.resolve(json({ id: 'A1' }))],
    ['the read fails for another reason', () => Promise.resolve(json({}, 503))],
  ])('loads the page in place when %s', async (_case, answer) => {
    expect((await press('/investigation/A1', answer)).reload).toHaveBeenCalled();
  });

  it('loads a list in place with no read', async () => {
    const { reload, asked } = await press('/alerts?range=30d', missing);
    expect(reload).toHaveBeenCalled();
    expect(asked).toEqual([]);
  });
});

describe('About this demo', () => {
  it('opens with the state of the copy', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new TypeError('down'))));
    setDemoCopy(ACTIVE);
    render(<DemoBanner />, { wrapper: MemoryRouter });
    fireEvent.click(await screen.findByRole('button', { name: 'About this demo' }));
    const dialog = screen.getByRole('dialog', { name: 'About this demo' });
    for (const text of DEMO_ABOUT) expect(dialog).toHaveTextContent(text);
    expect(screen.getByTestId('demo-copy-state')).toHaveTextContent('it ends at 10:05 UTC at the latest.');
  });

  it('has a sentence for each state', () => {
    expect(copySentence(NONE)).toBe('You have no copy yet. Your first action makes one.');
    expect(copySentence({ ...ACTIVE, endsAt: null })).toBe('You have a copy.');
    expect(copySentence({ ...NONE, copy: 'ended' })).toBe(DEMO_COPY_ENDED_NOTE);
  });
});

// A full demo ends an idle copy before its stated end, and a read of the page
// then gets the sample data with no refusal.
describe('a copy that a full demo ended', () => {
  let move: ReturnType<typeof useNavigate>;
  function Page() {
    move = useNavigate();
    return <DemoBanner />;
  }
  const asked = () => vi.mocked(fetch).mock.calls.map(([url]) => url);
  let now = 0;
  async function openPage(copy: DemoCopy, path = '/') {
    now = Date.now();
    vi.spyOn(Date, 'now').mockImplementation(() => now);
    vi.stubGlobal(
      'fetch',
      vi.fn(() => Promise.resolve(json({ demo: true, interactive: true, copy: 'ended', endsAt: null }))),
    );
    rememberCopy(copy.copy === 'active');
    setDemoCopy(copy);
    render(
      <MemoryRouter initialEntries={[path]}>
        <Page />
      </MemoryRouter>,
    );
    await screen.findByRole('button', { name: 'About this demo' });
  }

  it('shows the note at the first move after a pause', async () => {
    await openPage(ACTIVE);
    // Control: a move soon after the last read sends nothing.
    act(() => move('/alerts'));
    expect(asked()).toEqual([]);
    now += 5 * 60_000;
    act(() => move('/hunts'));
    expect(await screen.findByTestId('demo-copy-ended')).toHaveTextContent(DEMO_COPY_ENDED_NOTE);
    expect(asked()).toEqual(['/api/v1/demo-status']);
  });

  it.each([
    ['the query', '/hunts?tab=hunts'],
    ['the fragment', '/hunts#analytic-hits'],
  ])('shows the note at a move that changes only %s', async (_part, to) => {
    await openPage(ACTIVE, '/hunts');
    now += 5 * 60_000;
    act(() => move(to));
    expect(await screen.findByTestId('demo-copy-ended')).toHaveTextContent(DEMO_COPY_ENDED_NOTE);
    expect(screen.queryByRole('button', { name: 'Reset my copy' })).toBeNull();
    expect(asked()).toEqual(['/api/v1/demo-status']);
  });

  // The timers of the page stand still while the computer sleeps, and the
  // sign-in page has no timer.
  it.each(['/hunts', '/login'])('shows the note when the window gets the focus after a pause on %s', async (path) => {
    await openPage(ACTIVE, path);
    // Control: a focus soon after the last read sends nothing.
    fireEvent.focus(window);
    expect(asked()).toEqual([]);
    now += 5 * 60_000;
    fireEvent.focus(window);
    expect(await screen.findByTestId('demo-copy-ended')).toHaveTextContent(DEMO_COPY_ENDED_NOTE);
    expect(asked()).toEqual(['/api/v1/demo-status']);
  });

  it('shows the note when the hidden tab becomes visible', async () => {
    await openPage(ACTIVE);
    const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(true);
    fireEvent(document, new Event('visibilitychange'));
    expect(asked()).toEqual([]);
    hidden.mockReturnValue(false);
    fireEvent(document, new Event('visibilitychange'));
    expect(await screen.findByTestId('demo-copy-ended')).toHaveTextContent(DEMO_COPY_ENDED_NOTE);
    expect(asked()).toEqual(['/api/v1/demo-status']);
  });

  it('asks nothing for a visitor with no copy', async () => {
    await openPage(NONE);
    now += 5 * 60_000;
    act(() => move('/hunts'));
    fireEvent(document, new Event('visibilitychange'));
    fireEvent(window, new Event('online'));
    fireEvent.focus(window);
    expect(asked()).toEqual([]);
  });

  it('shows the note when the network comes back', async () => {
    await openPage(ACTIVE);
    fireEvent(window, new Event('online'));
    expect(await screen.findByTestId('demo-copy-ended')).toHaveTextContent(DEMO_COPY_ENDED_NOTE);
    expect(asked()).toEqual(['/api/v1/demo-status']);
  });

  describe('on a page with no move', () => {
    // The first render loads the banner, so the fake clock starts after it.
    // A new state then starts the timer on the fake clock.
    const still = async (copy: DemoCopy, path?: string) => {
      await openPage(copy, path);
      vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
      act(() => setDemoCopy({ ...copy }));
    };
    const wait = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));
    afterEach(() => vi.useRealTimers());

    it('shows the note after one minute, and then asks no more', async () => {
      await still(ACTIVE);
      await wait(59_000);
      expect(asked()).toEqual([]);
      await wait(1_000);
      expect(screen.getByTestId('demo-copy-ended')).toHaveTextContent(DEMO_COPY_ENDED_NOTE);
      await wait(10 * 60_000);
      expect(asked()).toEqual(['/api/v1/demo-status']);
    });

    it('asks one time in each minute while the copy is active', async () => {
      await still(ACTIVE);
      vi.mocked(fetch).mockImplementation(() =>
        Promise.resolve(json({ demo: true, interactive: true, copy: 'active', endsAt: ACTIVE.endsAt })),
      );
      await wait(5 * 60_000);
      expect(asked()).toHaveLength(5);
    });

    it('asks nothing in a hidden tab, with no copy, and on the sign-in page', async () => {
      await still(ACTIVE);
      vi.spyOn(document, 'hidden', 'get').mockReturnValue(true);
      await wait(5 * 60_000);
      expect(asked()).toEqual([]);
      cleanup();
      vi.useRealTimers();
      vi.restoreAllMocks();
      for (const [copy, path] of [[NONE, '/'], [ACTIVE, '/login']] as const) {
        await still(copy, path);
        await wait(5 * 60_000);
        expect(asked()).toEqual([]);
        cleanup();
        vi.useRealTimers();
        vi.restoreAllMocks();
      }
    });
  });
});

describe('the reset', () => {
  it('asks first, sends one request, and loads the console again', async () => {
    const calls: [string, string | undefined][] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((url: string, init?: RequestInit) => {
        calls.push([url, init?.method]);
        return Promise.resolve(json({}));
      }),
    );
    const assign = vi.spyOn(window.location, 'assign').mockImplementation(() => {});
    rememberCopy(true);
    sessionStorage.setItem(receiptsKey(), '[]');
    setDemoCopy(ACTIVE);
    render(<DemoBanner />, { wrapper: MemoryRouter });
    fireEvent.click(await screen.findByRole('button', { name: 'Reset my copy' }));
    const dialog = screen.getByRole('dialog', { name: 'Reset my copy' });
    expect(dialog).toHaveTextContent('The reset has no undo.');
    expect(calls).toEqual([]);
    fireEvent.click(screen.getAllByRole('button', { name: 'Reset my copy' }).slice(-1)[0]);
    await waitFor(() => expect(assign).toHaveBeenCalledWith('/app/needs-you'));
    expect(calls).toEqual([['/api/v1/demo/reset', 'POST']]);
    expect(Object.keys(localStorage)).not.toContain('soc-ai:demo-copy');
    expect(Object.keys(sessionStorage)).toEqual([]);
  });

  it('shows a refusal in the dialog and stays on the page', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() => Promise.resolve(json({ detail: { reason: 'demo_rate', hint: 'The demo gets too many requests from you.' } }, 429))),
    );
    const assign = vi.spyOn(window.location, 'assign').mockImplementation(() => {});
    setDemoCopy(ACTIVE);
    render(<DemoBanner />, { wrapper: MemoryRouter });
    fireEvent.click(await screen.findByRole('button', { name: 'Reset my copy' }));
    fireEvent.click(screen.getAllByRole('button', { name: 'Reset my copy' }).slice(-1)[0]);
    expect(await screen.findByTestId('demo-refusal')).toHaveTextContent('The demo gets too many requests');
    expect(assign).not.toHaveBeenCalled();
  });
});

describe('the locked settings page', () => {
  it('keeps its words with no copies and says less with copies', () => {
    const { rerender } = render(<DemoDisabledState what="Admin configuration" />);
    expect(screen.getByText('Read-only demo')).toBeInTheDocument();
    setDemoCopy(NONE);
    rerender(<DemoDisabledState what="Admin configuration" />);
    expect(screen.getByText('Off in the demo')).toBeInTheDocument();
    expect(screen.queryByText(/recorded investigations/)).toBeNull();
  });
});

describe('New hunt', () => {
  it('lists each complete question and links it to its own hunt', async () => {
    const hunt = (id: string, status: string) => ({ id, status, kind: 'chat', objective: `Question ${id}` });
    const fetcher = vi.fn((_url: string, _init?: RequestInit) =>
      Promise.resolve(json([hunt('A1', 'complete'), hunt('B2', 'running'), hunt('C3', 'complete')])),
    );
    vi.stubGlobal('fetch', fetcher);
    setDemoCopy(NONE);
    render(
      <MemoryRouter>
        <DemoProvider demo>
          <DemoHuntQuestions onClose={() => {}} />
        </DemoProvider>
      </MemoryRouter>,
    );
    expect(await screen.findByRole('link', { name: 'Question A1' })).toHaveAttribute('href', '/hunts/A1');
    expect(screen.getByRole('link', { name: 'Question C3' })).toHaveAttribute('href', '/hunts/C3');
    expect(screen.queryByText('Question B2')).toBeNull();
    expect(screen.queryByRole('textbox')).toBeNull();
    // The drawer starts nothing.
    expect(fetcher.mock.calls.every((c) => !(c[1] as RequestInit | undefined)?.method)).toBe(true);
  });
});

describe('the words that the server states too', () => {
  const guard = readFileSync('../soc_ai/demo/guard.py', 'utf8');
  const limits = readFileSync('../soc_ai/demo/limits.py', 'utf8');

  it('are equal to those of soc_ai/demo', () => {
    for (const text of [DEMO_CLOSED_NOTE, DEMO_ENDED, DEMO_COPY_ENDED_NOTE]) expect(guard).toContain(`"${text}"`);
    // Each time of the text is the time that the server uses.
    const seconds = (name: string) => {
      const factors = new RegExp(`^${name} = ([\\d_* ]+)$`, 'm').exec(limits)?.[1].split('*');
      return (factors ?? [NaN]).reduce((product: number, n) => product * Number(String(n).replace(/_/g, '')), 1);
    };
    const about = DEMO_ABOUT.join(' ');
    expect(about).toContain(`after ${seconds('COPY_IDLE_SECONDS') / 60} minutes with no action, after ${seconds('COPY_LIFE_SECONDS') / 3600} hours`);
    expect(about).toContain(`A full demo can end a copy after ${seconds('COPY_EVICT_IDLE_SECONDS') / 60} minutes with no action.`);
  });
});
