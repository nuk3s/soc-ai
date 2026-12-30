// The end of the thread (HHC2-04) and the footer of an answer with no card (HHC2-12).
// jsdom has no layout, so each test gives the sizes. tests/browser/test_df2_chat.py
// measures the real panel.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ChatThreadView, type ChatDockMessage } from './ChatDock';

let view = 600;
let scrollTo: ReturnType<typeof vi.fn>;
let card = { top: 0, height: 0 };
const END = 2000;

beforeEach(() => {
  view = 600;
  card = { top: 0, height: 0 };
  scrollTo = vi.fn();
  Object.defineProperty(HTMLElement.prototype, 'scrollTo', { configurable: true, value: scrollTo });
  vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockImplementation(() => view);
  vi.spyOn(HTMLElement.prototype, 'scrollHeight', 'get').mockReturnValue(END);
  vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (this: HTMLElement) {
    const at = this.dataset.chatCard ? card : { top: 0, height: 0 };
    return { ...at, bottom: at.top + at.height } as DOMRect;
  });
});
afterEach(() => vi.restoreAllMocks());

type Props = Partial<Parameters<typeof ChatThreadView>[0]>;
const thread = (props: Props) => (
  <MemoryRouter>
    <ChatThreadView
      label="Chat"
      placeholder="Ask"
      messages={[]}
      pending={false}
      draft=""
      onDraft={() => {}}
      onSend={() => {}}
      {...props}
    />
  </MemoryRouter>
);
const user: ChatDockMessage = { role: 'user', text: 'Which alerts?' };
const answer: ChatDockMessage = { role: 'assistant', text: 'No record.' };
const cardRow = (m: ChatDockMessage, i: number) =>
  m.role === 'assistant' ? <div key={i} data-chat-card="1" /> : null;

/** A thread whose list went to its end when the messages came. */
async function atEnd(props: Props = {}) {
  const base: Props = { messages: [user, answer], ...props };
  const { rerender } = render(thread({ ...base, messages: [] }));
  rerender(thread(base));
  await waitFor(() => expect(scrollTo).toHaveBeenCalled());
  scrollTo.mockClear();
  return async (next: Props) => {
    await act(async () => rerender(thread({ ...base, ...next })));
  };
}
const scrollBy = (...tops: number[]) => {
  for (const top of tops) {
    screen.getByRole('log').scrollTop = top;
    fireEvent.scroll(screen.getByRole('log'));
  }
};

describe('the last line of the thread stays whole (HHC2-04)', () => {
  it.each([
    ['the state line', { stateNote: 'The grid does not answer.' }],
    ['the reason of a blocked send', { blockedReason: 'The model gateway does not answer.' }],
    ['a longer question', { draft: 'One\ntwo\nthree' }],
  ])('goes to the end when %s takes room from the list', async (_name, props) => {
    const show = await atEnd();
    view = 575;
    await show(props);
    expect(scrollTo).toHaveBeenCalledTimes(1);
    expect(scrollTo.mock.calls[0][0]).toMatchObject({ top: END });
  });

  it('goes to the end when the first step of the turn shows', async () => {
    const show = await atEnd({ messages: [user], pending: true });
    await show({ progressTools: ['propose_bulk'] });
    expect(scrollTo).toHaveBeenCalledTimes(1);
    expect(scrollTo.mock.calls[0][0]).toMatchObject({ top: END });
  });

  it('moves nothing when the list keeps its height', async () => {
    const show = await atEnd();
    await show({ draft: 'One' });
    expect(scrollTo).not.toHaveBeenCalled();
  });

  it('does not move a reader who scrolled up', async () => {
    const show = await atEnd({ messages: [user], pending: true });
    scrollBy(1400, 500);
    view = 575;
    await show({ stateNote: 'The grid does not answer.', progressTools: ['propose_bulk'] });
    expect(scrollTo).not.toHaveBeenCalled();
  });

  it('follows again after the reader came back to the end', async () => {
    const show = await atEnd();
    scrollBy(1400, 500, 1400);
    view = 575;
    await show({ stateNote: 'The grid does not answer.' });
    expect(scrollTo).toHaveBeenCalledTimes(1);
  });

  it('keeps the top of a card that does not fit', async () => {
    card = { top: 900, height: 700 };
    const props = { renderSpecial: cardRow, showCard: { id: 1 } };
    const show = await atEnd({ renderSpecial: cardRow });
    await show(props);
    expect(scrollTo.mock.calls[0][0]).toMatchObject({ top: 900 - 16 });
    scrollTo.mockClear();
    view = 575;
    await show({ ...props, stateNote: 'The grid does not answer.' });
    expect(scrollTo).not.toHaveBeenCalled();
  });
});

describe('the last line stays whole when the thread itself grows', () => {
  // jsdom has no ResizeObserver, so the test tells the panel about each new size.
  let body = 0;
  let sizes: () => void = () => {};
  beforeEach(() => {
    body = 1800;
    vi.stubGlobal('ResizeObserver', class {
      constructor(read: () => void) { sizes = read; }
      observe() {}
      disconnect() {}
    });
    vi.spyOn(HTMLElement.prototype, 'offsetHeight', 'get').mockImplementation(() => body);
  });
  afterEach(() => vi.unstubAllGlobals());
  const resize = (to: { body?: number; view?: number }) => {
    body = to.body ?? body;
    view = to.view ?? view;
    act(() => sizes());
  };
  // The sample list opens more content and has aria-expanded. The other two do not.
  const button = (m: ChatDockMessage, i: number) =>
    m.role === 'assistant' ? (
      <div key={i}>
        <button aria-expanded={false}>
          <span>Show the sample records</span>
        </button>
        <button>Acknowledge 1 alert</button>
        <input aria-label="Note" />
      </div>
    ) : null;

  it.each([
    ['a card loads', { body: 2000 }],
    ['the window gets lower', { view: 500 }],
  ])('goes to the end when %s', async (_name, to) => {
    await atEnd();
    resize(to);
    expect(scrollTo).toHaveBeenCalledTimes(1);
    expect(scrollTo.mock.calls[0][0]).toMatchObject({ top: END });
  });

  it('moves nothing when the thread gets shorter', async () => {
    await atEnd();
    resize({ body: 1700 });
    expect(scrollTo).not.toHaveBeenCalled();
  });

  it('does not move a reader who scrolled up', async () => {
    await atEnd();
    scrollBy(1400, 500);
    resize({ body: 2000 });
    expect(scrollTo).not.toHaveBeenCalled();
  });

  it('moves nothing for the growth of a press in the thread, then or later', async () => {
    const show = await atEnd({ renderSpecial: button });
    fireEvent.click(screen.getByText('Show the sample records'));
    resize({ body: 2000 });
    view = 575;
    await show({ stateNote: 'The grid does not answer.' });
    expect(scrollTo).not.toHaveBeenCalled();
  });

  // Review 2, finding 1: the red line of a refused press stood out of view.
  it.each([
    ['the reason of a refused press', () => fireEvent.click(screen.getByText('Acknowledge 1 alert'))],
    ['the box for the words of a reason', () => fireEvent.change(screen.getByLabelText('Note'), { target: { value: 'x' } })],
  ])('goes to the end for %s, and again for the state line', async (_name, press) => {
    const show = await atEnd({ renderSpecial: button });
    press();
    resize({ body: 2000 });
    expect(scrollTo).toHaveBeenCalledTimes(1);
    view = 575;
    await show({ stateNote: 'The grid does not answer.' });
    expect(scrollTo).toHaveBeenCalledTimes(2);
    expect(scrollTo.mock.calls[1][0]).toMatchObject({ top: END });
  });

  it('does not move a reader who scrolled up before the press', async () => {
    await atEnd({ renderSpecial: button });
    scrollBy(1400, 500);
    fireEvent.click(screen.getByText('Acknowledge 1 alert'));
    resize({ body: 2000 });
    expect(scrollTo).not.toHaveBeenCalled();
  });

  // The reader stands away from the end, and the pressed button is at the lower edge.
  const refused = (m: ChatDockMessage, i: number) => (
    <div key={i}>{button(m, i)}{m.role === 'assistant' && <div role="alert" data-chat-card="1" />}</div>
  );
  it.each([
    ['moves by the hidden part of the refusal', 590, false, 1],
    ['moves nothing after the reader scrolled again', 590, true, 0],
    ['moves nothing for a refusal far under the view', 900, false, 0],
    ['moves nothing for a refusal in view', 500, false, 0],
  ])('away from the end: %s', async (_name, top, scrolls, moves) => {
    await atEnd({ renderSpecial: refused });
    vi.mocked(HTMLElement.prototype.getBoundingClientRect).mockImplementation(function (this: HTMLElement) {
      const box = this.dataset.chatCard ? { top, height: 40 } : { top: 0, height: 600 };
      return { ...box, bottom: box.top + box.height } as DOMRect;
    });
    scrollBy(1400, 500);
    fireEvent.click(screen.getByText('Acknowledge 1 alert'));
    if (scrolls) scrollBy(480);
    resize({ body: 2000 });
    expect(scrollTo).toHaveBeenCalledTimes(moves);
    if (moves) expect(scrollTo.mock.calls[0][0]).toMatchObject({ top: 500 + 30 + 16 });
  });

  // The list has the same place before and after, so the browser sends no scroll event.
  it('follows again after the sample list opened and closed at the end', async () => {
    await atEnd({ renderSpecial: button });
    scrollBy(1400);
    fireEvent.click(screen.getByText('Show the sample records'));
    resize({ body: 1900 });
    fireEvent.click(screen.getByText('Show the sample records'));
    resize({ body: 1800 });
    expect(scrollTo).not.toHaveBeenCalled();
    resize({ body: 1840 });
    expect(scrollTo).toHaveBeenCalledTimes(1);
  });

  it('follows again after the reader came back to the end', async () => {
    await atEnd({ renderSpecial: button });
    fireEvent.click(screen.getByText('Show the sample records'));
    resize({ body: 1900 });
    scrollBy(1400);
    resize({ body: 2000 });
    expect(scrollTo).toHaveBeenCalledTimes(1);
  });
});

describe('the footer of an answer with no card (HHC2-12)', () => {
  const foot = async (tools: string) => {
    render(thread({ messages: [{ role: 'assistant', text: 'No alert has the id X-1.', tools }] }));
    await screen.findByText('No alert has the id X-1.');
    return screen.queryByText(/^Tools used/)?.textContent ?? null;
  };

  it.each(['propose_action', 'propose_bulk', 'propose_action, propose_bulk'])(
    'shows no footer for %s alone',
    async (tools) => {
      expect(await foot(tools)).toBeNull();
    },
  );

  it('keeps the reads of the answer', async () => {
    expect(await foot('t_soc_list, propose_action, t_query_events_oql')).toBe(
      'Tools used: 1 list read, 1 event query',
    );
  });
});
