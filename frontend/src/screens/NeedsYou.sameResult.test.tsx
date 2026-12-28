// Panel of 1.6.2, O5: after one sweep about 20 rows of "Other investigations"
// led with one sentence, and the rule name that tells them apart was small
// grey text. The page was 5 to 7 windows tall. Rows with one sentence stand in
// one closed line, and the rule name leads each row inside it. The header also
// states what the sweeps added, because the count rose with no cause.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { Link, MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn() };
});
vi.mock('../lib/bulkApi', async () => {
  const actual = await vi.importActual<typeof import('../lib/bulkApi')>('../lib/bulkApi');
  return {
    ...actual,
    previewBulk: vi.fn(() => new Promise(() => {})),
    listBulkPresses: vi.fn(() => new Promise(() => {})),
  };
});
import { emitNeedsYouChanged, getNeedsYouCount, getNeedsYouItems, type NeedsYouItem, type NeedsYouItems } from '../lib/api';
import { ToastProvider } from '../lib/toast';

const OpenLink = () => <Link to="/needs-you">open the page</Link>;

const SAME = 'The evidence does not show what the client did.';

const inv = (n: number, over: Partial<NeedsYouItem> = {}): NeedsYouItem => ({
  type: 'investigation',
  id: `run-${n}`,
  title: n % 5 === 0 ? 'ET POLICY curl' : `ET SCAN Nmap ${n % 5}`,
  detail: 'The verdict needs more info.',
  since: '2026-08-12T10:00:00Z',
  href: `/investigation/run-${n}`,
  stage: null,
  verdict: 'needs_more_info',
  severity: n === 7 ? 'high' : 'low',
  headline: SAME,
  canCloseNoVerdict: true,
  part: 'threat',
  ageGroup: 'older',
  ...over,
});
const many = (n: number) => Array.from({ length: n }, (_, i) => inv(i + 1));
const FIRST = inv(100, { title: 'ET INFO first', headline: 'The host read one page.' });
const LAST = inv(101, { title: 'ET INFO last', headline: 'The host sent one mail.' });

const list = (items: NeedsYouItem[], over: Partial<NeedsYouItems> = {}): NeedsYouItems => ({
  items,
  total: items.length,
  ...over,
});

function mount(path: string | { pathname: string; state: unknown } = '/needs-you') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <ToastProvider>
        <Routes>
          <Route path="/needs-you" element={<NeedsYou />} />
          <Route path="*" element={<p>another page</p>} />
        </Routes>
      </ToastProvider>
    </MemoryRouter>,
  );
}

const rows = () => screen.getAllByTestId('needs-you-item');
const visible = () => rows().filter((r) => r.closest('[hidden]') === null);
const row = (id: string) => rows().find((r) => r.id === `queue-investigation-${id}`)!;
const fold = () => screen.findByTestId('needs-you-fold');
const toggle = () => within(screen.getByTestId('needs-you-fold')).getByRole('button', { name: /the investigations/ });

beforeEach(() => {
  sessionStorage.clear();
  Element.prototype.scrollIntoView = vi.fn();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
});
afterEach(() => {
  cleanup();
  vi.mocked(getNeedsYouItems).mockReset();
  vi.mocked(getNeedsYouCount).mockReset();
});

describe('investigations with the same result on Needs you', () => {
  it('shows one closed line for 20 equal rows, with the count, the sentence, the severity and the rules', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue(list([FIRST, ...many(20), LAST]));
    mount();
    const line = await fold();
    expect(visible().map((r) => r.id)).toEqual(['queue-investigation-run-100', 'queue-investigation-run-101']);
    expect(line).toHaveTextContent('20 investigations with the same result');
    expect(within(line).getByTestId('needs-you-fold-line')).toHaveTextContent(SAME);
    expect(line).toHaveTextContent('Rules: ET SCAN Nmap 1 (4), ET SCAN Nmap 2 (4), and 3 more rules');
    expect(within(line).getByTestId('severity-tag')).toHaveAttribute('data-severity', 'high');
    // The fold stands at the place of its first row.
    expect(line.compareDocumentPosition(row('run-100')) & Node.DOCUMENT_POSITION_PRECEDING).toBeTruthy();
    expect(line.compareDocumentPosition(row('run-101')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(toggle()).toHaveAttribute('aria-expanded', 'false');
    // The total counts each investigation.
    expect(screen.getByTestId('needs-you-total')).toHaveTextContent('22 decisions wait on you.');
  });

  it('shows the 20 rows at one press, each led by its rule name, with the sentence one time', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue(list(many(20)));
    mount();
    await fold();
    fireEvent.click(toggle());
    expect(toggle()).toHaveAttribute('aria-expanded', 'true');
    expect(toggle()).toHaveTextContent('Hide the investigations');
    expect(visible()).toHaveLength(20);
    const first = row('run-5');
    expect(within(first).getAllByRole('link')[0]).toHaveTextContent('ET POLICY curl');
    expect(within(first).queryByTestId('needs-you-item-headline')).toBeNull();
    expect(screen.getAllByText(SAME)).toHaveLength(1);
    fireEvent.click(toggle());
    expect(visible()).toHaveLength(0);
  });

  it('NEGATIVE CONTROL: two equal rows and three equal true positives keep their rows', async () => {
    const tp = (n: number) => inv(n, { verdict: 'true_positive', canCloseNoVerdict: false });
    vi.mocked(getNeedsYouItems).mockResolvedValue(list([tp(31), tp(32), tp(33), inv(1), inv(2)]));
    mount();
    await screen.findByTestId('needs-you-list');
    expect(visible()).toHaveLength(5);
    expect(screen.queryByTestId('needs-you-fold')).toBeNull();
    // The sentence leads, and the rule name follows in the normal text.
    expect(within(row('run-1')).getByTestId('needs-you-item-headline')).toHaveTextContent(SAME);
    const title = within(row('run-1')).getByTestId('needs-you-item-title');
    expect(title).toHaveTextContent('ET SCAN Nmap 1');
    expect(title).toHaveClass('text-body', 'text-text');
  });

  it('selects the rows of the fold with its box, with no words about rows off the page', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue(list([FIRST, ...many(20)]));
    mount();
    const box = within(await fold()).getByRole('checkbox');
    fireEvent.click(box);
    expect(box).toBeChecked();
    expect(await screen.findByTestId('needs-you-bulk')).toHaveTextContent(/20 selected/);
    expect(screen.getByTestId('needs-you-bulk')).not.toHaveTextContent(/not on|off/i);
    // A closed fold with a part of its rows selected states it on the box.
    fireEvent.click(toggle());
    fireEvent.click(within(row('run-3')).getByTestId('needs-you-select'));
    fireEvent.click(toggle());
    expect(box).toBePartiallyChecked();
  });

  it('skips the closed rows with j, and reads them when the fold is open', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue(list([FIRST, ...many(3), LAST]));
    mount();
    await fold();
    fireEvent.keyDown(document.body, { key: 'j' });
    expect(row('run-100')).toHaveAttribute('data-active', 'true');
    fireEvent.keyDown(document.body, { key: 'j' });
    expect(row('run-101')).toHaveAttribute('data-active', 'true');
    fireEvent.click(toggle());
    row('run-100').focus();
    fireEvent.keyDown(row('run-100'), { key: 'j' });
    expect(row('run-1')).toHaveAttribute('data-active', 'true');
  });

  // The line is no row, so its button cleared the highlight, and j went to the
  // first row of the page (final review, keys 1).
  it('goes from the button of the line to the row after it with j, and to the row before it with k', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue(list([FIRST, inv(102, { headline: 'The host sent one file.' }), ...many(20), LAST]));
    mount();
    await fold();
    act(() => toggle().focus());
    fireEvent.click(toggle());
    fireEvent.keyDown(toggle(), { key: 'j' });
    expect(document.activeElement?.id).toBe('queue-investigation-run-1');
    act(() => toggle().focus());
    fireEvent.keyDown(toggle(), { key: 'k' });
    expect(document.activeElement?.id).toBe('queue-investigation-run-102');
    // With the rows closed, the next visible row is after the fold.
    act(() => toggle().focus());
    fireEvent.click(toggle());
    fireEvent.keyDown(toggle(), { key: 'j' });
    expect(document.activeElement?.id).toBe('queue-investigation-run-101');
  });

  it('NEGATIVE CONTROL: a control outside the list keeps no place, so j goes to the first row', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue(list([FIRST, ...many(20), LAST]));
    mount();
    await fold();
    act(() => toggle().focus());
    const outside = document.body.appendChild(document.createElement('button'));
    act(() => outside.focus());
    fireEvent.keyDown(outside, { key: 'j' });
    outside.remove();
    expect(document.activeElement?.id).toBe('queue-investigation-run-100');
  });

  it('opens the fold for a jump to a row in it, while the rules are closed', async () => {
    const TP = inv(50, { verdict: 'true_positive', headline: 'The upload succeeded.', relatedGroupId: 'g', canCloseNoVerdict: false });
    const RULE: NeedsYouItem = { ...inv(60), type: 'rule', id: 'r1', headline: null, verdict: 'false_positive', count: 3, part: 'housekeeping' };
    const items = [TP, ...many(4).map((i) => (i.id === 'run-3' ? { ...i, relatedGroupId: 'g' } : i)), RULE];
    vi.mocked(getNeedsYouItems).mockResolvedValue(list(items));
    mount();
    await fold();
    fireEvent.click(within(within(row('run-50')).getByTestId('needs-you-item-siblings')).getByRole('link'));
    await waitFor(() => expect(row('run-3')).toHaveFocus());
    expect(row('run-3').closest('[hidden]')).toBeNull();
    // The rules stay closed.
    expect(rows().find((r) => r.dataset.type === 'rule')!.closest('[hidden]')).not.toBeNull();
  });

  it('keeps the open fold for Back, and a fresh open starts closed', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue(list(many(3)));
    mount();
    await fold();
    fireEvent.click(toggle());
    cleanup();
    mount({ pathname: '/needs-you', state: { back: true } });
    await fold();
    expect(visible()).toHaveLength(3);
    cleanup();
    // The state of a press on the sidebar holds no Back.
    render(
      <MemoryRouter initialEntries={['/other']}>
        <ToastProvider>
          <Routes>
            <Route path="/needs-you" element={<NeedsYou />} />
            <Route path="*" element={<OpenLink />} />
          </Routes>
        </ToastProvider>
      </MemoryRouter>,
    );
    fireEvent.click(screen.getByRole('link', { name: 'open the page' }));
    await fold();
    expect(visible()).toHaveLength(0);
  });

  it('hides no row that the analyst sees when a later read makes the fold', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValueOnce(list(many(2))).mockResolvedValue(list(many(3)));
    mount();
    await screen.findByTestId('needs-you-list');
    const seen = row('run-1');
    fireEvent.click(within(seen).getByRole('button', { name: /^Close with no verdict/ }));
    act(() => emitNeedsYouChanged());
    await fold();
    // The new row was never on screen, so it stays behind the line.
    expect(visible().map((r) => r.id)).toEqual(['queue-investigation-run-1', 'queue-investigation-run-2']);
    // The row is the same element, so an open form keeps its text.
    expect(row('run-1')).toBe(seen);
    fireEvent.click(toggle());
    expect(visible()).toHaveLength(3);
    fireEvent.click(toggle());
    expect(visible()).toHaveLength(0);
  });

  it('keeps 2 visible rows and the line while a sweep adds 18 equal rows one read at a time', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValueOnce(list([...many(2), LAST]));
    mount();
    await screen.findByTestId('needs-you-list');
    for (const n of [3, 4, 20]) {
      // The newest row comes first, as the server sends it.
      vi.mocked(getNeedsYouItems).mockResolvedValue(list([...many(n).reverse(), LAST]));
      act(() => emitNeedsYouChanged());
      await waitFor(() => expect(screen.getByTestId('needs-you-fold')).toHaveTextContent(`${n} investigations with the same result`));
      expect(visible().map((r) => r.id)).toEqual(['run-2', 'run-1', 'run-101'].map((id) => `queue-investigation-${id}`));
    }
    expect(toggle()).toHaveAttribute('aria-expanded', 'false');
    expect(toggle()).toHaveTextContent('Show the investigations');
    // The keys read the visible rows only.
    for (const id of ['run-2', 'run-1', 'run-101']) {
      fireEvent.keyDown(document.body, { key: 'j' });
      expect(row(id)).toHaveAttribute('data-active', 'true');
    }
    // A Back shows the same rows, so the highlighted row is on screen.
    cleanup();
    mount({ pathname: '/needs-you', state: { back: true } });
    await fold();
    expect(visible()).toHaveLength(3);
    fireEvent.click(toggle());
    expect(visible()).toHaveLength(21);
    fireEvent.click(toggle());
    expect(visible().map((r) => r.id)).toEqual(['queue-investigation-run-101']);
  });

  it('shows the highlighted row after Back when a sweep made the fold while the page was closed', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue(list([...many(2), LAST]));
    mount();
    await screen.findByTestId('needs-you-list');
    fireEvent.keyDown(document.body, { key: 'j' });
    expect(row('run-1')).toHaveAttribute('data-active', 'true');
    cleanup();
    vi.mocked(getNeedsYouItems).mockResolvedValue(list([...many(20), LAST]));
    mount({ pathname: '/needs-you', state: { back: true } });
    await fold();
    expect(visible().map((r) => r.id)).toEqual(['run-1', 'run-2', 'run-101'].map((id) => `queue-investigation-${id}`));
    await waitFor(() => expect(row('run-1')).toHaveAttribute('data-active', 'true'));
  });

  it('goes to a hidden row of a fold that shows a part of its rows', async () => {
    const TP = inv(50, { verdict: 'true_positive', headline: 'The upload succeeded.', relatedGroupId: 'g', canCloseNoVerdict: false });
    const items = (n: number) => [TP, ...many(n).map((i) => (i.id === 'run-3' ? { ...i, relatedGroupId: 'g' } : i))];
    vi.mocked(getNeedsYouItems).mockResolvedValueOnce(list(items(2))).mockResolvedValue(list(items(4)));
    mount();
    await screen.findByTestId('needs-you-list');
    act(() => emitNeedsYouChanged());
    await fold();
    expect(visible()).toHaveLength(3);
    fireEvent.click(within(within(row('run-50')).getByTestId('needs-you-item-siblings')).getByRole('link'));
    await waitFor(() => expect(row('run-3')).toHaveFocus());
    expect(row('run-3').closest('[hidden]')).toBeNull();
  });

  it('keeps a row with a differing verdict out of the fold, so its amber line shows', async () => {
    const items = many(4).map((i) => (i.id === 'run-2' ? { ...i, verdictsDiffer: true, differingVerdicts: 2 } : i));
    vi.mocked(getNeedsYouItems).mockResolvedValue(list(items));
    mount();
    expect(await fold()).toHaveTextContent('3 investigations with the same result');
    expect(visible().map((r) => r.id)).toEqual(['queue-investigation-run-2']);
    expect(within(row('run-2')).getByTestId('needs-you-item-related')).toHaveTextContent('2 other verdicts on this activity differ.');
  });
});

describe('the sentence of the sweeps on Needs you', () => {
  it('states what the sweeps added, under the total', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue(list(many(30), { sweep_added: 25, sweep_added_floor: false }));
    mount();
    expect(await screen.findByTestId('needs-you-sweeps')).toHaveTextContent(
      /^In the last 24 hours, sweeps of Alerts added 25 investigations that wait\.$/,
    );
  });

  it('states a floor when the list read fewer rows, and never a part above the whole', async () => {
    const counts = (investigation: number) => ({ investigation, rule: 0, lead: 0, campaign: 0, alert_group: 0 });
    vi.mocked(getNeedsYouItems).mockResolvedValue(
      list(many(3), { total: 260, sweep_added: 200, sweep_added_floor: true, counts_by_type: counts(260) }),
    );
    mount();
    expect(await screen.findByTestId('needs-you-sweeps')).toHaveTextContent('sweeps of Alerts added at least 200 of the 260 investigations that wait.');
    cleanup();
    vi.mocked(getNeedsYouItems).mockResolvedValue(list(many(2), { sweep_added: 3, counts_by_type: counts(2) }));
    mount();
    expect(await screen.findByTestId('needs-you-sweeps')).toHaveTextContent('sweeps of Alerts added 2 of the 2 investigations that wait.');
  });

  it('NEGATIVE CONTROL: shows no sentence for 0, for an older server, and under the filter of another type', async () => {
    const RULE: NeedsYouItem = { ...inv(60), type: 'rule', id: 'r1', headline: null, verdict: 'false_positive', count: 3, part: 'housekeeping' };
    for (const [read, path] of [
      [list(many(3), { sweep_added: 0 }), '/needs-you'],
      [list(many(3)), '/needs-you'],
      [list([...many(3), RULE], { sweep_added: 3 }), '/needs-you?type=rule'],
    ] as const) {
      vi.mocked(getNeedsYouItems).mockResolvedValue(read);
      mount(path);
      await screen.findByTestId('needs-you-total');
      expect(screen.queryByTestId('needs-you-sweeps')).toBeNull();
      cleanup();
    }
  });
});
