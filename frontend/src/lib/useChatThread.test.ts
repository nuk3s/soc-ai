// useChatThread is the transport slice every chat surface shares: the mount
// fetch, a poll that re-arms ONLY while a turn is pending (and rides out a
// transient failure before giving up), send with a one-in-flight guard,
// network-error surfacing, and the per-subject draft.
//
// These tests pin the contract that makes it reusable rather than a third
// copy-paste: the idle cost (exactly one GET — a dashboard-resident chat that
// polls forever is a cost bug, not a cosmetic one), the pending-only poll, and
// the fact that the endpoints and the subject are PARAMETERS. A surface with no
// investigation id (the Dashboard general chat) passes a constant subject and
// endpoints that ignore it; nothing investigation-shaped may be baked in.
//
// Fake timers throughout (the poll is a 1.5s setTimeout). Note: no `waitFor` —
// testing-library only recognises JEST fake timers, so under vitest's it waits
// on a clock nothing advances and the test dies on the 5s timeout. `flush()`
// below is the fake-timer-safe equivalent.
import { act, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ChatThread } from './api';
import { loadChatDraft, saveChatDraft } from './chatDraft';
import { useChatThread } from './useChatThread';

const NET_ERR = 'Could not reach the server. Try again.';
const POLL_MS = 1500;

/** A settled thread snapshot — no turn in flight, so the poll must not re-arm. */
const idle = (...texts: string[]): ChatThread => ({
  messages: texts.map((text) => ({ role: 'assistant' as const, text })),
  pending: false,
});

/** A snapshot with a turn still running — the only state that arms the poll. */
const busy = (...texts: string[]): ChatThread => ({ ...idle(...texts), pending: true });

/** A promise the test settles by hand, to hold a request in flight. */
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

let fetchThread: ReturnType<typeof vi.fn>;
let sendMessage: ReturnType<typeof vi.fn>;

const mount = (subject = 'INV-A', seed?: ChatThread['messages']) =>
  renderHook(({ s }: { s: string }) => useChatThread({ subject: s, seed, fetchThread, sendMessage }), {
    initialProps: { s: subject },
  });

/** Advance the clock (firing the poll) AND settle the promise chains it starts. */
const tick = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
/** Settle already-resolved promises without moving the clock. */
const flush = () => tick(0);

const texts = (thread: { messages: { text: string }[] }) => thread.messages.map((m) => m.text);

beforeEach(() => {
  vi.useFakeTimers();
  sessionStorage.clear();
  fetchThread = vi.fn().mockResolvedValue(idle());
  sendMessage = vi.fn().mockResolvedValue(idle());
});

afterEach(() => {
  vi.useRealTimers();
});

describe('useChatThread transport', () => {
  it('costs exactly one GET while the thread is idle', async () => {
    fetchThread.mockResolvedValue(idle('older reply'));
    const { result } = mount();
    await flush();

    expect(texts(result.current)).toEqual(['older reply']);
    expect(fetchThread).toHaveBeenCalledTimes(1);
    expect(fetchThread).toHaveBeenCalledWith('INV-A');

    // No turn is pending, so nothing may re-arm — 20 poll intervals later the
    // surface has still issued exactly the one mount GET.
    await tick(POLL_MS * 20);
    expect(fetchThread).toHaveBeenCalledTimes(1);
  });

  it('leaves a freshly-seeded thread alone when the server has nothing to add', async () => {
    // An empty, idle server thread adds nothing over the seed — applying it
    // would blank the seeded conversation the screen already rendered.
    fetchThread.mockResolvedValue(idle());
    const { result } = mount('INV-A', [{ role: 'assistant', text: 'seeded verdict' }]);
    await flush();

    expect(fetchThread).toHaveBeenCalledTimes(1);
    expect(texts(result.current)).toEqual(['seeded verdict']);
  });

  it('re-arms the poll only while a turn is pending, and stops when the reply lands', async () => {
    const { result } = mount();
    await flush();

    sendMessage.mockResolvedValue(busy());
    act(() => result.current.setDraft('why not a false positive?'));
    await act(async () => { result.current.send(); });

    expect(result.current.pending).toBe(true);
    fetchThread.mockResolvedValue(busy());
    await tick(POLL_MS);
    expect(fetchThread).toHaveBeenCalledTimes(2); // poll armed by the pending turn
    await tick(POLL_MS);
    expect(fetchThread).toHaveBeenCalledTimes(3);

    // The reply lands: pending clears and the poll must NOT re-arm.
    fetchThread.mockResolvedValue(idle('here is why'));
    await tick(POLL_MS);
    expect(fetchThread).toHaveBeenCalledTimes(4);
    expect(result.current.pending).toBe(false);
    await tick(POLL_MS * 10);
    expect(fetchThread).toHaveBeenCalledTimes(4);
  });

  it('carries the in-flight turn tool progress, and drops it once idle', async () => {
    const { result } = mount();
    await flush();

    sendMessage.mockResolvedValue({ ...busy(), progress_tools: ['t_events_query'] });
    act(() => result.current.setDraft('dig'));
    await act(async () => { result.current.send(); });
    expect(result.current.progressTools).toEqual(['t_events_query']);

    fetchThread.mockResolvedValue({ ...idle('done'), progress_tools: ['t_events_query'] });
    await tick(POLL_MS);
    expect(result.current.progressTools).toEqual([]);
  });

  it('blocks a second send while a turn is in flight', async () => {
    const { result } = mount();
    await flush();

    const first = deferred<ChatThread>();
    sendMessage.mockReturnValueOnce(first.promise);
    act(() => result.current.setDraft('first'));
    act(() => result.current.send());
    expect(result.current.pending).toBe(true);

    act(() => result.current.setDraft('second'));
    act(() => result.current.send());
    expect(sendMessage).toHaveBeenCalledTimes(1);

    first.resolve(idle('answer'));
    await flush();
    expect(result.current.pending).toBe(false);
  });

  it('surfaces an unreachable server on send as an assistant bubble', async () => {
    const { result } = mount();
    await flush();

    sendMessage.mockRejectedValueOnce(new TypeError('network down'));
    act(() => result.current.setDraft('question'));
    await act(async () => { result.current.send(); });

    expect(result.current.pending).toBe(false);
    expect(texts(result.current)).toEqual(['question', NET_ERR]);
  });

  it('retries a transient poll failure and delivers the reply', async () => {
    const { result } = mount();
    await flush();

    sendMessage.mockResolvedValue(busy('q'));
    act(() => result.current.setDraft('q'));
    await act(async () => { result.current.send(); });

    // One dropped GET (a request timeout while the grid is slow, a connection
    // blip) says nothing about the turn, which the backend keeps running. The
    // turn must stay pending — abandoning it here would hide a reply that
    // lands moments later and free the composer for a send the server 409s.
    fetchThread.mockRejectedValueOnce(new TypeError('network down')).mockResolvedValue(idle('q', 'answer'));
    await tick(POLL_MS);
    expect(result.current.pending).toBe(true);
    expect(texts(result.current)).toEqual(['q']);

    await tick(POLL_MS);
    expect(result.current.pending).toBe(false);
    expect(texts(result.current)).toEqual(['q', 'answer']);
  });

  it('gives up after repeated poll failures and stops polling', async () => {
    const { result } = mount();
    await flush();

    sendMessage.mockResolvedValue(busy('q'));
    act(() => result.current.setDraft('q'));
    await act(async () => { result.current.send(); });

    fetchThread.mockRejectedValue(new TypeError('network down'));
    // Two failures in a row are still a wait, not a verdict on the server.
    await tick(POLL_MS * 2);
    expect(result.current.pending).toBe(true);
    expect(texts(result.current)).toEqual(['q']);

    // The third is the cap: one error bubble, pending cleared, and nothing
    // re-arms — a chat that polls a dead server forever is a cost bug.
    await tick(POLL_MS);
    expect(result.current.pending).toBe(false);
    expect(texts(result.current)).toEqual(['q', NET_ERR]);

    const callsAfterFailure = fetchThread.mock.calls.length;
    await tick(POLL_MS * 5);
    expect(fetchThread).toHaveBeenCalledTimes(callsAfterFailure);
  });

  it('drops a reply for a subject the surface has since left', async () => {
    // F40: the Investigation component is reused across investigations. A send
    // still in flight when the screen swaps subject must not clobber the new
    // subject's thread.
    const late = deferred<ChatThread>();
    sendMessage.mockReturnValueOnce(late.promise);
    const { result, rerender } = mount('INV-A');
    await flush();

    act(() => result.current.setDraft('question to A'));
    act(() => result.current.send());
    expect(texts(result.current)).toEqual(['question to A']);

    fetchThread.mockResolvedValue(idle('B thread'));
    rerender({ s: 'INV-B' });
    await flush();
    expect(texts(result.current)).toEqual(['B thread']);

    late.resolve(idle('reply to A'));
    await flush();
    expect(texts(result.current)).toEqual(['B thread']);
  });

  it('stops polling after unmount', async () => {
    sendMessage.mockResolvedValue(busy('q'));
    const { result, unmount } = mount();
    await flush();

    act(() => result.current.setDraft('q'));
    await act(async () => { result.current.send(); });
    expect(result.current.pending).toBe(true);

    unmount();
    await tick(POLL_MS * 5);
    expect(fetchThread).toHaveBeenCalledTimes(1); // the armed poll was cleared
  });

  it('restores the draft per subject and clears it once sent', async () => {
    const { result, rerender } = mount('INV-A');
    await flush();

    act(() => result.current.setDraft('half-typed for A'));
    expect(loadChatDraft('INV-A')).toBe('half-typed for A');

    // Swapping subject must not bleed A's text into B's stored draft.
    rerender({ s: 'INV-B' });
    await flush();
    expect(result.current.draft).toBe('');
    expect(loadChatDraft('INV-B')).toBe('');
    expect(loadChatDraft('INV-A')).toBe('half-typed for A');

    rerender({ s: 'INV-A' });
    await flush();
    expect(result.current.draft).toBe('half-typed for A');

    await act(async () => { result.current.send(); });
    expect(result.current.draft).toBe('');
    expect(loadChatDraft('INV-A')).toBe('');
  });

  it('serves a surface with no investigation id — endpoints may ignore the subject', async () => {
    // The Dashboard general chat is one rolling per-user thread: its endpoints
    // take no id at all. It passes a constant subject, which still keys the
    // draft and the stale-response guard.
    const getGeneral = vi.fn().mockResolvedValue(idle('what can I help with?'));
    const postGeneral = vi.fn().mockResolvedValue(idle('what can I help with?', 'answer'));
    saveChatDraft('general', 'restored on return');

    const { result } = renderHook(() =>
      useChatThread({
        subject: 'general',
        fetchThread: () => getGeneral(),
        sendMessage: (_subject: string, text: string) => postGeneral(text),
      }),
    );
    await flush();

    expect(getGeneral).toHaveBeenCalledWith();
    expect(texts(result.current)).toEqual(['what can I help with?']);
    expect(result.current.draft).toBe('restored on return');

    await act(async () => { result.current.send(); });
    expect(postGeneral).toHaveBeenCalledWith('restored on return');
    expect(texts(result.current)).toEqual(['what can I help with?', 'answer']);
  });

  it('refreshes on demand (an applied verdict re-reads the thread)', async () => {
    const { result } = mount();
    await flush();

    fetchThread.mockResolvedValue(idle('proposal applied'));
    await act(async () => { await result.current.refresh(); });
    expect(texts(result.current)).toEqual(['proposal applied']);
  });
});

describe('a send that the server refuses (dogfood 2026-12-15)', () => {
  const HINT = 'The chat is answering an earlier message. Wait for the answer, then send again.';

  it('shows the hint of a 409 chat_busy and puts the question back in the box', async () => {
    const { ApiError } = await import('./api');
    const { result } = mount();
    await flush();

    sendMessage.mockRejectedValueOnce(new ApiError(HINT, 409, 'chat_busy'));
    fetchThread.mockResolvedValueOnce(busy('An answer of another analyst.'));
    act(() => result.current.setDraft('question'));
    await act(async () => { result.current.send(); });
    await flush();

    expect(result.current.notice).toBe(HINT);
    expect(result.current.draft).toBe('question');
    expect(texts(result.current)).not.toContain('question');
    expect(texts(result.current)).not.toContain(NET_ERR);
    // The turn of the other analyst shows as the work in progress.
    expect(result.current.pending).toBe(true);
  });

  it('clears the hint on the next send', async () => {
    const { ApiError } = await import('./api');
    const { result } = mount();
    await flush();
    sendMessage.mockRejectedValueOnce(new ApiError(HINT, 409, 'chat_busy'));
    act(() => result.current.setDraft('question'));
    await act(async () => { result.current.send(); });
    await flush();
    await tick(POLL_MS);
    sendMessage.mockResolvedValueOnce(idle('Here.'));
    await act(async () => { result.current.send(); });
    await flush();
    expect(result.current.notice).toBeNull();
  });
});

// A demo_overload is a 503, and the panel said that the server did not answer
// (final check of the demo, m1).
describe('a refusal of the demo', () => {
  const HINT = 'The demo has too many requests now. Try again in one minute.';
  const refuse = async (reason: string | undefined, status = 503) => {
    const { ApiError } = await import('./api');
    return new ApiError(HINT, status, reason);
  };

  it.each([
    ['demo_overload', 503],
    ['demo_overload', 408],
    ['demo_rate', 429],
    ['demo_busy', 429],
  ])('%s with status %i shows its hint and gives the question back', async (reason, status) => {
    const { result } = mount();
    await flush();
    sendMessage.mockRejectedValueOnce(await refuse(reason, status));
    act(() => result.current.send('What is my noisiest rule?'));
    await flush();
    expect(result.current.notice).toBe(HINT);
    expect(result.current.draft).toBe('What is my noisiest rule?');
    expect(texts(result.current)).toEqual([]);
  });

  it('NEGATIVE CONTROL: another 503 keeps the network text', async () => {
    const { result } = mount();
    await flush();
    sendMessage.mockRejectedValueOnce(await refuse(undefined));
    act(() => result.current.send('q'));
    await flush();
    expect(result.current.notice).toBeNull();
    expect(texts(result.current)).toEqual(['q', NET_ERR]);
  });

  it('of the poll shows its hint after the last try', async () => {
    fetchThread.mockResolvedValueOnce(busy()).mockRejectedValue(await refuse('demo_overload'));
    const { result } = mount();
    await flush();
    await tick(POLL_MS * 3);
    expect(texts(result.current)).toEqual([HINT]);
  });
});

// The mount read of a slow server lands late. It held an older thread, took the
// question of the analyst off the screen, and stopped the poll for its answer.
describe('a read that lands after a question of the analyst', () => {
  const STORED = idle('An older answer.');
  const question = { role: 'user' as const, text: 'q' };
  const withQuestion: ChatThread = { messages: [...STORED.messages, question], pending: true };
  const answered: ChatThread = {
    messages: [...STORED.messages, question, { role: 'assistant', text: 'The answer.' }],
    pending: false,
  };
  const hold = () => {
    const read = deferred<ChatThread>();
    const post = deferred<ChatThread>();
    fetchThread.mockReturnValueOnce(read.promise);
    sendMessage.mockReturnValueOnce(post.promise);
    return { read, post, ...mount() };
  };

  it('keeps the question and its answer when the read lands after the send', async () => {
    const { read, post, result } = hold();
    act(() => result.current.send('q'));
    post.resolve(withQuestion);
    await flush();
    read.resolve(STORED);
    await flush();
    expect(texts(result.current)).toEqual(['An older answer.', 'q']);
    expect(result.current.pending).toBe(true);
    fetchThread.mockResolvedValue(answered);
    await tick(POLL_MS);
    expect(texts(result.current)).toEqual(['An older answer.', 'q', 'The answer.']);
  });

  it.each([
    ['from before the question', STORED],
    ['with the question', withQuestion],
  ])('shows the question one time when a thread %s lands during the send', async (_name, thread) => {
    const { read, post, result } = hold();
    act(() => result.current.send('q'));
    read.resolve(thread);
    await flush();
    expect(texts(result.current)).toEqual(['An older answer.', 'q']);
    expect(result.current.pending).toBe(true);
    post.resolve(answered);
    await flush();
    expect(texts(result.current)).toEqual(['An older answer.', 'q', 'The answer.']);
    expect(result.current.pending).toBe(false);
  });

  it('keeps a question that did not reach the server, until a later read', async () => {
    const { read, result } = hold();
    sendMessage.mockReset().mockRejectedValueOnce(new Error('down'));
    act(() => result.current.send('q'));
    await flush();
    read.resolve(STORED);
    await flush();
    expect(texts(result.current)).toEqual(['An older answer.', 'q', NET_ERR]);
    // NEGATIVE CONTROL: Clear conversation reads again, and that read is whole.
    fetchThread.mockResolvedValue(idle());
    await act(async () => { await result.current.refresh(); });
    expect(texts(result.current)).toEqual([]);
    // The question never reached the server, so it is in the box again.
    expect(result.current.draft).toBe('q');
  });

  it('puts no question in the box when the later read holds it', async () => {
    const { read, result } = hold();
    sendMessage.mockReset().mockRejectedValueOnce(new Error('down'));
    act(() => result.current.send('q'));
    await flush();
    read.resolve(STORED);
    await flush();
    fetchThread.mockResolvedValue(answered); // the answer to the send was lost, not the send
    await act(async () => { await result.current.refresh(); });
    expect(texts(result.current)).toEqual(['An older answer.', 'q', 'The answer.']);
    expect(result.current.draft).toBe('');
  });

  it.each([
    ['a refusal that is not chat_busy', async () => new (await import('./api')).ApiError('Too long.', 422, 'too_long')],
    ['a network error', async () => new Error('down')],
  ])('polls a turn in flight that a read showed during a send, after %s', async (_name, error) => {
    const { read, post, result } = hold();
    act(() => result.current.send('q'));
    read.resolve(busy('An older answer.')); // a turn of another tab works
    await flush();
    post.reject(await error());
    await flush();
    expect(result.current.pending).toBe(true);
    fetchThread.mockResolvedValue(idle('An older answer.', 'The answer of the other turn.'));
    await tick(POLL_MS);
    expect(texts(result.current)).toEqual(['An older answer.', 'The answer of the other turn.']);
    expect(result.current.pending).toBe(false);
    expect(result.current.draft).toBe('q');
  });

  it('drops an older read that lands after a later read during a send', async () => {
    const { read, post, result } = hold();
    act(() => result.current.send('q'));
    fetchThread.mockResolvedValueOnce(idle('An older answer.', 'A card result.'));
    await act(async () => { await result.current.refresh(); });
    read.resolve(STORED);
    await flush();
    expect(texts(result.current)).toEqual(['An older answer.', 'A card result.', 'q']);
    // The answer to the send still applies.
    post.resolve(answered);
    await flush();
    expect(texts(result.current)).toEqual(['An older answer.', 'q', 'The answer.']);
    expect(result.current.pending).toBe(false);
  });

  it('keeps the question and the error under a later read that landed during the send', async () => {
    const { post, result } = hold();
    act(() => result.current.send('q'));
    fetchThread.mockResolvedValueOnce(idle('An older answer.', 'A card result.'));
    await act(async () => { await result.current.refresh(); });
    post.reject(new Error('down'));
    await flush();
    expect(texts(result.current)).toEqual(['An older answer.', 'A card result.', 'q', NET_ERR]);
    expect(result.current.pending).toBe(false);
  });

  it('gives a refused question back and shows the stored thread', async () => {
    const { ApiError } = await import('./api');
    const { read, result } = hold();
    sendMessage.mockReset().mockRejectedValueOnce(new ApiError('Too long.', 400, 'too_long'));
    act(() => result.current.send('q'));
    await flush();
    read.resolve(STORED);
    await flush();
    expect(result.current.draft).toBe('q');
    expect(texts(result.current)).toEqual(['An older answer.']);
  });

  it('drops a poll that lands after a later read', async () => {
    fetchThread.mockResolvedValueOnce(busy('An older answer.'));
    const { result } = mount();
    await flush();
    const poll = deferred<ChatThread>();
    fetchThread.mockReturnValueOnce(poll.promise);
    await tick(POLL_MS);
    fetchThread.mockResolvedValue(idle());
    await act(async () => { await result.current.refresh(); }); // the thread is cleared
    poll.resolve(STORED);
    await flush();
    expect(texts(result.current)).toEqual([]);
  });
});

describe('the text in the box', () => {
  it('stays when a suggested question is sent', async () => {
    const { result } = mount();
    await flush();
    act(() => result.current.setDraft('half a question'));
    await act(async () => { result.current.send('A suggested question'); });
    expect(sendMessage).toHaveBeenCalledWith('INV-A', 'A suggested question');
    expect(result.current.draft).toBe('half a question');
    expect(loadChatDraft('INV-A')).toBe('half a question');
  });

  it('stays when a refused question comes back', async () => {
    const { ApiError } = await import('./api');
    const { result } = mount();
    await flush();
    const post = Promise.reject(new ApiError('Wait.', 409, 'other'));
    post.catch(() => undefined);
    sendMessage.mockReturnValueOnce(post);
    act(() => result.current.send('First'));
    act(() => result.current.setDraft('Second'));
    await flush();
    expect(result.current.draft).toBe('Second\nFirst');
    expect(loadChatDraft('INV-A')).toBe('Second\nFirst');
  });

  it('stays when a question waits in the box, and a question goes in one time', async () => {
    const { result } = mount();
    await flush();
    act(() => result.current.addToDraft('First'));
    act(() => result.current.addToDraft('Second'));
    act(() => result.current.addToDraft('Second'));
    expect(result.current.draft).toBe('First\nSecond');
  });
});
