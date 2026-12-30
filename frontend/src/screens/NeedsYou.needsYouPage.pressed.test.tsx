// Second visual dogfood of 2026-12-27 (lane needs-you-page, NY2-08). After an
// Acknowledge the message showed, and the pressed rows kept live buttons for 3
// to 5 seconds, until the list read landed. The analyst could press the same
// rule again.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn() };
});
const bulk = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
  listBulkPresses: vi.fn(),
}));
vi.mock('../lib/bulkApi', () => bulk);

import { NeedsYou } from './NeedsYou';
import { getNeedsYouCount, getNeedsYouItems, type NeedsYouItem, type NeedsYouItems } from '../lib/api';
import { ToastProvider } from '../lib/toast';

const rule = (id: string): NeedsYouItem => ({
  type: 'rule',
  id,
  title: `ET INFO Example ${id}`,
  detail: '4 open false positives.',
  since: '2026-09-01T00:00:00Z',
  href: `/needs-you/rule/${id}`,
  stage: null,
  verdict: 'false_positive',
  count: 4,
  confident: 4,
  weak: 0,
  acknowledges: 4,
  action: { label: 'Decide on the rule', writes: 'Acknowledge writes to Security Onion.' },
  part: 'housekeeping',
  ageGroup: 'week',
});
const list = (...items: NeedsYouItem[]): NeedsYouItems => ({ items, total: items.length, unknown: [] });

const PRESS = {
  press_id: 7,
  state: 'done',
  verb: 'acknowledge',
  by: 'casey',
  at: '2026-12-27T10:00:00Z',
  reason: '',
  note: '',
  done: 1,
  skipped: [],
  failed: [],
  held_back: 0,
  unconfirmed: 0,
  cause: null,
  remaining: 0,
  count: 1,
  total: 1,
  alerts: 4,
  alerts_planned: 4,
  can_undo: false,
  undo_of: null,
  undone_at: null,
  undone_by: null,
};

/** The next list reads wait until the test answers them. */
let land: ((answer: NeedsYouItems) => void)[] = [];
let fail: ((e: Error) => void)[] = [];
const holdReads = () =>
  vi.mocked(getNeedsYouItems).mockImplementation(
    () =>
      new Promise((resolve, reject) => {
        land.push(resolve);
        fail.push(reject);
      }),
  );

const row = (id: string) => screen.getAllByTestId('needs-you-item').find((r) => r.id.endsWith(`-${id}`))!;
const ack = (id: string) => within(row(id)).getByTestId('needs-you-rule-ack');
const box = (id: string) => within(row(id)).getByTestId('needs-you-select');

async function mount() {
  vi.mocked(getNeedsYouItems).mockResolvedValue(list(rule('one'), rule('two')));
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={['/needs-you?type=rule']}>
        <NeedsYou />
      </MemoryRouter>
    </ToastProvider>,
  );
  await screen.findAllByTestId('needs-you-item');
  holdReads();
}

/** Press the row button of one rule, and wait for its message. */
async function pressRow(id: string) {
  fireEvent.click(ack(id));
  await screen.findByText('Acknowledged 4 alerts.');
  await waitFor(() => expect(land.length).toBeGreaterThan(0));
}

beforeEach(() => {
  sessionStorage.clear();
  land = [];
  fail = [];
  for (const fn of Object.values(bulk)) fn.mockReset();
  bulk.listBulkPresses.mockReturnValue(new Promise(() => {}));
  bulk.previewBulk.mockResolvedValue({
    proposal_id: 1,
    token: 'tok-1',
    expires_at: '2026-12-27T10:15:00Z',
    count: 1,
    total: 1,
    cap: 2000,
    by_type: { rule: 1 },
    digest: 'd',
    sample: [],
    plans: [
      { verb: 'acknowledge', applies: 1, alerts: 4, alerts_known: true, writes_so: true, can_undo: false, skips: [], options: {} },
    ],
  });
  bulk.executeBulk.mockResolvedValue(PRESS);
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
});
afterEach(() => {
  cleanup();
  vi.mocked(getNeedsYouItems).mockReset();
});

describe('a pressed row until the list read lands', () => {
  it('takes no second press, and works again when soc-ai left it', async () => {
    await mount();
    await pressRow('one');
    expect(ack('one')).toBeDisabled();
    expect(box('one')).toBeDisabled();
    // The step is a link and stays. NEGATIVE CONTROL: another row works.
    expect(within(row('one')).getByRole('link', { name: /^Decide on the rule/ })).toBeInTheDocument();
    expect(ack('two')).toBeEnabled();
    expect(box('two')).toBeEnabled();
    await act(async () => land[land.length - 1](list(rule('one'), rule('two'))));
    await waitFor(() => expect(ack('one')).toBeEnabled());
    expect(box('one')).toBeEnabled();
  });

  it('is free again after a failed read', async () => {
    await mount();
    await pressRow('one');
    expect(ack('one')).toBeDisabled();
    await act(async () => fail[fail.length - 1](new Error('The read failed.')));
    await waitFor(() => expect(ack('one')).toBeEnabled());
  });

  it('holds each row of a bulk press', async () => {
    await mount();
    fireEvent.click(box('one'));
    fireEvent.click(box('two'));
    const bar = await screen.findByTestId('needs-you-bulk');
    await waitFor(() => expect(within(bar).getByTestId('bulk-acknowledge')).toBeEnabled());
    fireEvent.click(within(bar).getByTestId('bulk-acknowledge'));
    await waitFor(() => expect(land.length).toBeGreaterThan(0));
    for (const id of ['one', 'two']) {
      expect(ack(id)).toBeDisabled();
      expect(box(id)).toBeDisabled();
    }
    // The box of the group stays in place.
    expect(screen.getByTestId('needs-you-group-select')).toBeDisabled();
    await act(async () => land[land.length - 1](list(rule('two'))));
    await waitFor(() => expect(ack('two')).toBeEnabled());
    expect(screen.getAllByTestId('needs-you-item')).toHaveLength(1);
    expect(screen.getByTestId('needs-you-group-select')).toBeEnabled();
  });

  it('holds the rows of the press when the selection changes during the press', async () => {
    let answer: (press: typeof PRESS) => void = () => {};
    bulk.executeBulk.mockReturnValue(new Promise((resolve) => (answer = resolve)));
    await mount();
    fireEvent.click(box('one'));
    const bar = await screen.findByTestId('needs-you-bulk');
    await waitFor(() => expect(within(bar).getByTestId('bulk-acknowledge')).toBeEnabled());
    fireEvent.click(within(bar).getByTestId('bulk-acknowledge'));
    await waitFor(() => expect(bulk.executeBulk).toHaveBeenCalled());
    fireEvent.click(box('one'));
    fireEvent.click(box('two'));
    await act(async () => answer(PRESS));
    await waitFor(() => expect(land.length).toBeGreaterThan(0));
    expect(ack('one')).toBeDisabled();
    // The press did not take this row.
    expect(ack('two')).toBeEnabled();
  });

  it('NEGATIVE CONTROL: a bulk press that changed no item holds no row', async () => {
    bulk.executeBulk.mockResolvedValue({ ...PRESS, done: 0, alerts: 0 });
    await mount();
    fireEvent.click(box('one'));
    const bar = await screen.findByTestId('needs-you-bulk');
    await waitFor(() => expect(within(bar).getByTestId('bulk-acknowledge')).toBeEnabled());
    fireEvent.click(within(bar).getByTestId('bulk-acknowledge'));
    await waitFor(() => expect(land.length).toBeGreaterThan(0));
    expect(ack('one')).toBeEnabled();
  });
});
