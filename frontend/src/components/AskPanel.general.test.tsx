// The Ask soc-ai panel on the general scope: one rolling thread per analyst.
//
// The Dashboard's "Ask soc-ai" box was a hand-off once: it prefilled the Hunt
// Console's objective and navigated, so "what datasets do I have?" became a
// multi-minute background job producing a formal report. The chat answers in
// the turn instead, and when a question genuinely needs a sweep the agent
// PROPOSES one that the analyst confirms.
//
// The properties pinned here are the ones that make it more than a chat window:
// the answer lands in the panel, on the page the analyst is on, a long turn
// shows what the agent is doing (a bare typing indicator reads as "hung",
// dogfood 2026-08-06), and the proposed hunt never starts itself.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ChatThread } from '../lib/api';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getGeneralChat: vi.fn(),
  postGeneralChat: vi.fn(),
  clearGeneralChat: vi.fn(),
  startHuntConsole: vi.fn(),
}));

import { ApiError, clearGeneralChat, getGeneralChat, postGeneralChat, startHuntConsole } from '../lib/api';
import { DemoProvider } from '../lib/demo';
import { NO_COPY, setDemoCopy, type DemoCopy } from '../lib/demoCopy';
import { WithChat } from '../test/chatHarness';
import { DEMO_ANSWER_OLDER, demoThreads } from './AskPanel';

type Msg = ChatThread['messages'][number];

const thread = (messages: Msg[], over: Partial<ChatThread> = {}): ChatThread => ({
  messages,
  pending: false,
  ...over,
});

const said = (text: string): Msg => ({ role: 'assistant', text });

/** A hunt-proposal row exactly as the backend serializes it — `applied` is
 *  `false`, not absent, on these rows. No cast: `ChatMessage` discriminates on
 *  `kind`, so this fixture is checked against the same union the panel reads. */
const proposed = (objective: string, why: string, text = 'Nothing obvious in the last hour.'): Msg => ({
  role: 'assistant',
  text,
  messageId: 7,
  kind: 'hunt_proposal',
  applied: false,
  proposal: { objective, why },
});

function Here() {
  const loc = useLocation();
  return <div data-testid="here">{loc.pathname}</div>;
}

const here = () => screen.getByTestId('here').textContent;

/** A page with no object: the panel opens on the general scope. */
const mount = () => {
  const view = render(
    <MemoryRouter initialEntries={['/dashboard']}>
      <WithChat>
        <Here />
      </WithChat>
    </MemoryRouter>,
  );
  fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai' }));
  return view;
};

const ask = (text: string) => {
  fireEvent.change(screen.getByPlaceholderText(/ask/i), { target: { value: text } });
  fireEvent.click(screen.getByLabelText('Send'));
};

beforeEach(() => {
  sessionStorage.clear(); // the draft is persisted per thread
  vi.clearAllMocks(); // calls accumulate across tests; several assert on call[0]
  vi.mocked(getGeneralChat).mockResolvedValue(thread([]));
  vi.mocked(postGeneralChat).mockResolvedValue(thread([]));
  vi.mocked(clearGeneralChat).mockResolvedValue(thread([]));
  vi.mocked(startHuntConsole).mockResolvedValue({ hunt_id: 'H-1' });
});

describe('the general scope: the answer arrives here', () => {
  it('restores the rolling thread on mount', async () => {
    // Persistent per-analyst thread: the Dashboard is a launcher screen and the
    // analyst navigates away constantly, so history has to survive the mount.
    vi.mocked(getGeneralChat).mockResolvedValue(thread([said('You have 3 datasets.')]));
    mount();
    expect(await screen.findByText('You have 3 datasets.')).toBeTruthy();
  });

  it('answers in the panel instead of navigating to the Hunt Console', async () => {
    mount();
    vi.mocked(postGeneralChat).mockResolvedValue(
      thread([{ role: 'user', text: 'noisiest rule?' }, said('ET SCAN, 412 events.')]),
    );
    ask('noisiest rule?');

    expect(await screen.findByText('ET SCAN, 412 events.')).toBeTruthy();
    expect(vi.mocked(postGeneralChat).mock.calls[0][0]).toBe('noisiest rule?');
    // The old box's whole behaviour was this navigation. It must be gone.
    expect(here()).toBe('/dashboard');
  });

  it('says what the agent is doing while the turn is in flight', async () => {
    vi.mocked(getGeneralChat).mockResolvedValue(
      thread([], { pending: true, progress_tools: ['t_query_events_oql'] }),
    );
    mount();
    expect(await screen.findByText(/Querying events/i)).toBeTruthy();
  });
});

describe('the general scope: the hunt proposal', () => {
  it('shows the objective and why the sweep is needed, alongside the answer', async () => {
    vi.mocked(getGeneralChat).mockResolvedValue(
      thread([proposed('Sweep zeek.conn for periodic egress over 7d', 'one turn cannot cover a week')]),
    );
    mount();

    expect(await screen.findByText('Sweep zeek.conn for periodic egress over 7d')).toBeTruthy();
    expect(screen.getByText(/one turn cannot cover a week/)).toBeTruthy();
    // The proposal rides on the SAME row as the answer; a card that replaced it
    // would throw away what the agent already established.
    expect(screen.getByText('Nothing obvious in the last hour.')).toBeTruthy();
  });

  it('never starts the hunt on its own', async () => {
    vi.mocked(getGeneralChat).mockResolvedValue(thread([proposed('Sweep zeek.conn over 7d', 'why')]));
    mount();
    await screen.findByText('Sweep zeek.conn over 7d');

    // The analyst confirms — nothing about rendering a proposal may launch a
    // multi-minute background job.
    expect(startHuntConsole).not.toHaveBeenCalled();
    expect(here()).toBe('/dashboard');
  });

  it('starts the agent-written objective on confirm and opens the hunt', async () => {
    vi.mocked(getGeneralChat).mockResolvedValue(thread([proposed('Sweep zeek.conn over 7d', 'why')]));
    mount();
    fireEvent.click(await screen.findByRole('button', { name: /start.*hunt/i }));

    expect(startHuntConsole).toHaveBeenCalledWith('Sweep zeek.conn over 7d');
    // Optimistic navigation to the live hunt, same as the Hunt Console's own box.
    expect(await screen.findByText('/hunts/H-1')).toBeTruthy();
  });

  it('clamps the objective to what the hunt endpoint accepts', async () => {
    // A model that runs long must not produce a card that 422s on click
    // (dogfood r3: "422 on large hunt objective").
    const long = 'x'.repeat(13_000);
    vi.mocked(getGeneralChat).mockResolvedValue(thread([proposed(long, 'why')]));
    mount();
    fireEvent.click(await screen.findByRole('button', { name: /start.*hunt/i }));

    expect(vi.mocked(startHuntConsole).mock.calls[0][0].length).toBe(12_000);
  });

  it('keeps the analyst on the Dashboard when the hunt will not start', async () => {
    vi.mocked(getGeneralChat).mockResolvedValue(thread([proposed('Sweep zeek.conn over 7d', 'why')]));
    vi.mocked(startHuntConsole).mockRejectedValue(new Error('hunts are disabled'));
    mount();
    fireEvent.click(await screen.findByRole('button', { name: /start.*hunt/i }));

    expect(await screen.findByText(/hunts are disabled/)).toBeTruthy();
    expect(here()).toBe('/dashboard');
  });

  it('renders an ordinary answer as prose, with no start control', async () => {
    vi.mocked(getGeneralChat).mockResolvedValue(thread([said('You have 3 datasets.')]));
    mount();
    await screen.findByText('You have 3 datasets.');
    expect(screen.queryByRole('button', { name: /start.*hunt/i })).toBeNull();
  });
});

describe('the general scope: starting over', () => {
  it('offers no clear control on a thread with nothing in it', async () => {
    mount();
    await screen.findByPlaceholderText(/ask/i);
    expect(screen.queryByRole('button', { name: /clear/i })).toBeNull();
  });

  it('discards this analyst’s thread and re-reads it', async () => {
    // The thread is PERSISTENT and per-analyst, so without this the scratchpad
    // is permanent — and its history is what the next turn's prompt carries.
    vi.mocked(getGeneralChat).mockResolvedValue(thread([said('You have 3 datasets.')]));
    mount();
    await screen.findByText('You have 3 datasets.');

    vi.mocked(getGeneralChat).mockResolvedValue(thread([]));
    fireEvent.click(screen.getByRole('button', { name: /clear/i }));
    // The first press asks, and the second one deletes (HHC-47).
    expect(clearGeneralChat).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Clear conversation' }));

    expect(clearGeneralChat).toHaveBeenCalled();
    expect(await screen.findByText(/soc-ai answers here/i)).toBeTruthy(); // back to the empty hint
  });
});

describe('the general scope: starter chips', () => {
  it('a starter chip submits the question immediately, with no second click on Send', async () => {
    vi.mocked(postGeneralChat).mockResolvedValue(
      thread([{ role: 'user', text: 'What datasets do I have?' }], { pending: true }),
    );
    mount();
    await screen.findByText('What datasets do I have?'); // the chip

    fireEvent.click(screen.getByRole('button', { name: 'What datasets do I have?' }));

    await waitFor(() => expect(postGeneralChat).toHaveBeenCalledWith('What datasets do I have?'));
  });
});

// A recorded answer of the demo cannot know what the visitor changed.
describe('the note under a recorded answer of the demo', () => {
  const RECORDED = 'Recorded sample answer. The demo asks no model. Three rules are noisy.';
  afterEach(() => setDemoCopy(NO_COPY));
  const show = async (copy: DemoCopy['copy'], text: string) => {
    setDemoCopy({ mode: 'open', copy, endsAt: null });
    vi.mocked(getGeneralChat).mockResolvedValue(thread([{ role: 'user', text: 'noisiest rule?' }, said(text)]));
    mount();
    await screen.findByText(text);
    await screen.findByTestId('demo-chat-foot');
  };

  it('says that the answer is older than the change of the visitor', async () => {
    await show('active', RECORDED);
    expect(screen.getByTestId('demo-chat-older')).toHaveTextContent(DEMO_ANSWER_OLDER);
  });

  it.each([
    ['before the first action', 'none', RECORDED],
    ['under another answer', 'active', 'The demo has no recorded answer to this question.'],
  ] as const)('NEGATIVE CONTROL: does not show %s', async (_name, copy, text) => {
    await show(copy, text);
    expect(screen.queryByTestId('demo-chat-older')).toBeNull();
  });
});

// The server of the demo stores no thread: the read is empty, and each answer
// holds the last exchange only (final check of the demo, m4 and m5).
describe('the thread of the demo', () => {
  const page = (demo: boolean) =>
    render(
      <MemoryRouter initialEntries={['/dashboard']}>
        <DemoProvider demo={demo}>
          <WithChat>
            <Here />
          </WithChat>
        </DemoProvider>
      </MemoryRouter>,
    );
  const open = () => fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai' }));
  const exchange = async (question: string, answer: string) => {
    vi.mocked(postGeneralChat).mockResolvedValueOnce(thread([{ role: 'user', text: question }, said(answer)]));
    ask(question);
    await screen.findByText(answer);
  };
  // One test is one page visit. A test that failed before its Clear left its
  // answers to the next tests, and they failed too.
  beforeEach(() => demoThreads.clear());
  afterEach(() => setDemoCopy(NO_COPY));

  it.each([
    ['with no copies', NO_COPY],
    ['with copies', { mode: 'open', copy: 'none', endsAt: null } as DemoCopy],
  ])('keeps the earlier answers and the suggested questions %s', async (_name, state) => {
    setDemoCopy(state);
    page(true);
    open();
    await exchange('First question', 'First answer.');
    // The questions stay under the answer, and one of them can be pressed.
    expect(screen.getByRole('button', { name: 'What datasets do I have?' })).toBeEnabled();
    await exchange('Second question', 'Second answer.');
    const all = ['First question', 'First answer.', 'Second question', 'Second answer.'];
    const showsAll = () => {
      for (const text of all) expect(screen.getAllByText(text)).toHaveLength(1);
    };
    showsAll();
    expect(screen.getByTestId('ask-message-count')).toHaveTextContent('4 messages');
    // The panel closes and opens on the same page visit.
    fireEvent.click(screen.getByRole('button', { name: 'Close Ask soc-ai' }));
    vi.mocked(getGeneralChat).mockClear();
    open();
    // The answers show at once, and the empty read of the server leaves them.
    // Each check reads the page again: a render can replace the paragraph of an
    // answer, so a node from an earlier wait can be out of the page.
    showsAll();
    expect(getGeneralChat).toHaveBeenCalledTimes(1);
    await act(async () => {});
    showsAll();
    fireEvent.click(screen.getByRole('button', { name: 'Clear conversation' }));
    fireEvent.click(screen.getByRole('button', { name: 'Clear conversation' }));
    await waitFor(() => expect(screen.queryByText('First answer.')).toBeNull());
    // A cleared answer does not come back with the next one.
    await exchange('Third question', 'Third answer.');
    expect(screen.queryByText('Second answer.')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Clear conversation' }));
    fireEvent.click(screen.getByRole('button', { name: 'Clear conversation' }));
    await waitFor(() => expect(screen.queryByText('Third answer.')).toBeNull());
  });

  it('keeps the earlier answers after a refused question', async () => {
    page(true);
    open();
    await exchange('First question', 'First answer.');
    vi.mocked(postGeneralChat).mockRejectedValueOnce(new ApiError('The demo stops here.', 429, 'demo_rate'));
    ask('Second question');
    expect(await screen.findByText('The demo stops here.')).toBeInTheDocument();
    await exchange('Third question', 'Third answer.');
    expect(screen.getByText('First answer.')).toBeInTheDocument();
    expect(screen.queryByText('Second question')).toBeNull();
  });

  it('NEGATIVE CONTROL: a real deployment shows the thread of the server, and no questions under it', async () => {
    page(false);
    open();
    await exchange('First question', 'First answer.');
    expect(screen.queryByTestId('demo-chat-foot')).toBeNull();
    await exchange('Second question', 'Second answer.');
    expect(screen.queryByText('First answer.')).toBeNull();
  });
});
