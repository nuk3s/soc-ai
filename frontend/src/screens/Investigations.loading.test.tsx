// While the list loads, the header of Investigations read "0 investigations
// in total · 0 in progress · 0 true positives", and a moment later it read
// the true counts (review 2026-12-06, triage-w5). A list header states no
// count while its read is in flight: a dim bar of fixed width holds the
// place, then the count shows. The rows of the list are six dim rows.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { NeedsYouCount } from '../lib/api';
import type { InvestigationList, InvestigationRow } from '../lib/types';

const listInvestigations = vi.hoisted(() => vi.fn());
const listSavedViews = vi.hoisted(() => vi.fn());
const getNeedsYouCount = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  listInvestigations,
  listSavedViews,
  getNeedsYouCount,
}));

import { Investigations } from './Investigations';

const row = (id: string): InvestigationRow =>
  ({
    id,
    name: 'GPL ICMP Large ICMP Packet',
    kind: 'suricata',
    verdict: 'false_positive',
    conf: 0.7,
    host: '192.0.2.10',
    dst: '198.51.100.7',
    status: 'complete',
    when: '9h',
    ts: new Date(Date.now() - 9 * 3_600_000).toISOString(),
    alertId: `ev-${id}`,
    isPrimary: true,
    fallback: false,
  }) as InvestigationRow;

const LIST: InvestigationList = {
  rows: [row('INV-1'), row('INV-2'), row('INV-3')],
  total: 3,
  running: 0,
  truePositives: 0,
  totalAll: 3,
  active: false,
  limit: 50,
  offset: 0,
};

function deferred<T>() {
  let resolve: (v: T) => void = () => {};
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

const mount = () =>
  render(
    <MemoryRouter initialEntries={['/investigations?range=all']}>
      <Investigations />
    </MemoryRouter>,
  );

const count = () => screen.getByTestId('investigations-count');

beforeEach(() => {
  listInvestigations.mockReset();
  listSavedViews.mockReset();
  listSavedViews.mockResolvedValue([]);
  getNeedsYouCount.mockReset();
});

describe('the header of Investigations while the list loads', () => {
  it('states no count while the read is in flight, then the count', async () => {
    const read = deferred<InvestigationList>();
    listInvestigations.mockReturnValue(read.promise);
    getNeedsYouCount.mockReturnValue(new Promise(() => {}));
    mount();
    expect(within(count()).getByRole('img', { name: 'counting' })).toBeInTheDocument();
    expect(count().textContent).not.toMatch(/\d/);
    expect(screen.getByTestId('skeleton-rows')).toBeInTheDocument();
    expect(screen.getByText('Loading investigations')).toBeInTheDocument();

    await act(async () => read.resolve(LIST));
    expect(count().textContent).toMatch(/^3 investigations in total/);
    // NEGATIVE CONTROL: once the read lands, no bar is left in the line.
    expect(within(count()).queryByRole('img', { name: 'counting' })).toBeNull();
    expect(screen.queryByTestId('skeleton-rows')).toBeNull();
  });

  it('NEGATIVE CONTROL: a true zero states 0 and no bar', async () => {
    listInvestigations.mockResolvedValue({ ...LIST, rows: [], total: 0, totalAll: 0 });
    getNeedsYouCount.mockReturnValue(new Promise(() => {}));
    mount();
    expect(await screen.findByText(/^0 investigations in total/)).toBeInTheDocument();
    expect(within(count()).queryByRole('img', { name: 'counting' })).toBeNull();
  });

  // shell-x4 (review 2026-12-06): a failed first read stated "0
  // investigations in total" over the error.
  it('states no count after a failed first read', async () => {
    listInvestigations.mockRejectedValue(new Error('HTTP 500'));
    getNeedsYouCount.mockReturnValue(new Promise(() => {}));
    mount();
    expect(await screen.findByTestId('investigations-count-unread')).toHaveTextContent(
      'soc-ai could not read the count.',
    );
    expect(count().textContent).not.toMatch(/\d/);
  });

  it('holds the place of the Needs you count of its view chip until the count lands', async () => {
    const needs = deferred<NeedsYouCount>();
    listInvestigations.mockResolvedValue(LIST);
    getNeedsYouCount.mockReturnValue(needs.promise);
    mount();
    const chip = await screen.findByRole('button', { name: /Needs you/ });
    expect(within(chip).getByTestId('chip-count-pending')).toBeInTheDocument();
    await act(async () =>
      needs.resolve({ total: 4, investigations_waiting: 4 } as unknown as NeedsYouCount),
    );
    expect(within(chip).queryByTestId('chip-count-pending')).toBeNull();
    expect(chip.textContent).toContain('4');
  });
});

// Round 7, decide-triage-z1: during a change of view the count line joined
// the words of the new view with the number of the old view while the read
// was in flight ("41 failed investigations", then "0 investigations in total"
// with "updated now"). The line states only the answer of the view on
// screen, and the "updated" note waits with it.
describe('the header of Investigations during a change of view', () => {
  const ALL: InvestigationList = { ...LIST, total: 41, totalAll: 41 };
  const FAILED: InvestigationList = { ...LIST, rows: [], total: 0, totalAll: 41 };
  const viewChip = (name: RegExp) =>
    within(screen.getByTestId('list-toolbar-views')).getByRole('button', { name });
  const updated = () => screen.queryByText(/^updated /);

  it('holds the count and the updated note until the read of the new view lands', async () => {
    getNeedsYouCount.mockReturnValue(new Promise(() => {}));
    listInvestigations.mockResolvedValue(ALL);
    mount();
    await waitFor(() => expect(count().textContent).toMatch(/^41 investigations in total/));
    expect(updated()).not.toBeNull();

    // All to Failed, with the read held.
    const toFailed = deferred<InvestigationList>();
    listInvestigations.mockReturnValue(toFailed.promise);
    fireEvent.click(viewChip(/^Failed/));
    await waitFor(() => expect(viewChip(/^Failed/).getAttribute('aria-pressed')).toBe('true'));
    expect(within(count()).getByRole('img', { name: 'counting' })).toBeInTheDocument();
    expect(count().textContent).not.toMatch(/\d/);
    expect(updated()).toBeNull();
    await act(async () => toFailed.resolve(FAILED));
    await waitFor(() => expect(count().textContent).toBe('No failed investigation started in the last 30 days.'));
    expect(updated()).not.toBeNull();

    // Failed to All, with the read held.
    const toAll = deferred<InvestigationList>();
    listInvestigations.mockReturnValue(toAll.promise);
    fireEvent.click(viewChip(/^All/));
    await waitFor(() => expect(viewChip(/^All/).getAttribute('aria-pressed')).toBe('true'));
    expect(within(count()).getByRole('img', { name: 'counting' })).toBeInTheDocument();
    expect(count().textContent).not.toMatch(/0 investigations in total/);
    expect(updated()).toBeNull();
    await act(async () => toAll.resolve(ALL));
    await waitFor(() => expect(count().textContent).toMatch(/^41 investigations in total/));
    expect(within(count()).queryByRole('img', { name: 'counting' })).toBeNull();
  });

  it('NEGATIVE CONTROL: a poll of the same view keeps the count and the note', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      getNeedsYouCount.mockReturnValue(new Promise(() => {}));
      listInvestigations.mockResolvedValue({ ...ALL, active: true });
      mount();
      await waitFor(() => expect(count().textContent).toMatch(/^41 investigations in total/));
      const held = deferred<InvestigationList>();
      listInvestigations.mockReturnValue(held.promise);
      const calls = listInvestigations.mock.calls.length;
      await act(async () => {
        vi.advanceTimersByTime(10_500);
      });
      await waitFor(() => expect(listInvestigations.mock.calls.length).toBeGreaterThan(calls));
      expect(count().textContent).toMatch(/^41 investigations in total/);
      expect(within(count()).queryByRole('img', { name: 'counting' })).toBeNull();
      expect(updated()).not.toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });
});

// Round 8, old-rows: while the read of a new view was in flight, the rows of
// the old view stayed on screen under the chip of the new view, with a
// "Loading" line above them. The dim rows of a first read hold their place
// until the answer of the view on screen lands.
describe('the rows of Investigations during a change of view', () => {
  const ALL: InvestigationList = { ...LIST, total: 41, totalAll: 41 };
  const FAILED: InvestigationList = { ...LIST, rows: [row('INV-9')], total: 1, totalAll: 41 };
  const viewChip = (name: RegExp) =>
    within(screen.getByTestId('list-toolbar-views')).getByRole('button', { name });

  it('shows the dim rows, not the rows of the old view, until the read of the new view lands', async () => {
    getNeedsYouCount.mockReturnValue(new Promise(() => {}));
    listInvestigations.mockResolvedValue(ALL);
    mount();
    expect(await screen.findByTestId('inv-name-INV-1')).toBeInTheDocument();

    // All to Failed, with the read held.
    const toFailed = deferred<InvestigationList>();
    listInvestigations.mockReturnValue(toFailed.promise);
    fireEvent.click(viewChip(/^Failed/));
    await waitFor(() => expect(screen.getByTestId('skeleton-rows')).toBeInTheDocument());
    expect(viewChip(/^Failed/).getAttribute('aria-pressed')).toBe('true');
    expect(screen.queryByTestId('inv-name-INV-1')).toBeNull();
    expect(screen.queryByText('Loading')).toBeNull();

    await act(async () => toFailed.resolve(FAILED));
    expect(await screen.findByTestId('inv-name-INV-9')).toBeInTheDocument();
    expect(screen.queryByTestId('skeleton-rows')).toBeNull();
    expect(screen.queryByTestId('inv-name-INV-1')).toBeNull();
  });

  it('NEGATIVE CONTROL: a held poll of the same view keeps its rows', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      getNeedsYouCount.mockReturnValue(new Promise(() => {}));
      listInvestigations.mockResolvedValue({ ...ALL, active: true });
      mount();
      expect(await screen.findByTestId('inv-name-INV-1')).toBeInTheDocument();
      const held = deferred<InvestigationList>();
      listInvestigations.mockReturnValue(held.promise);
      const calls = listInvestigations.mock.calls.length;
      await act(async () => {
        vi.advanceTimersByTime(10_500);
      });
      await waitFor(() => expect(listInvestigations.mock.calls.length).toBeGreaterThan(calls));
      expect(screen.getByTestId('inv-name-INV-1')).toBeInTheDocument();
      expect(screen.getByTestId('inv-name-INV-3')).toBeInTheDocument();
      expect(screen.queryByTestId('skeleton-rows')).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });
});
