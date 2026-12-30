// The owner mark of another person (P-09). One press on "Release from analyst2"
// released the group with no question, and the bulk "Assign to me" took each
// group of a colleague. Each press now names the owner that the page shows. The
// page asks first, and it asks again when the server names another owner.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../lib/toast';
import { utcStamp } from '../lib/timeRange';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getMe: vi.fn(),
  getAlertGroupEvents: vi.fn(),
  assignAlert: vi.fn(),
  getAutoTriageStatus: vi.fn(),
  listSavedViews: vi.fn(),
}));

import {
  ApiError,
  assignAlert,
  getAlertGroupEvents,
  getAlerts,
  getAutoTriageStatus,
  getMe,
  listSavedViews,
} from '../lib/api';
import { flushEffects } from '../test/flushEffects';
import { queueOf } from '../test/alertQueue';
import { ShellProvider } from '../shell/ShellContext';
import { Alerts } from './Alerts';

const AT = new Date(Date.now() - 3 * 3_600_000).toISOString();
const LATER = new Date(Date.now() - 60_000).toISOString();

const group = (n: number, o: Partial<AlertGroup> = {}): AlertGroup => ({
  id: `es-${n}`,
  name: `Rule ${n}`,
  kind: 'suricata',
  sev: 'high',
  count: 1,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  inherited: false,
  events: [],
  ...o,
});
const theirs = (n: number, owner = 'analyst2') => group(n, { owner, ownedAt: AT, state: 'owned' });
const refused = (owner: string | null, ownedAt: string | null = LATER) =>
  new ApiError('Another person owns it.', 409, 'owner_differs', { reason: 'owner_differs', owner, ownedAt });

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlertGroupEvents).mockResolvedValue([]);
  vi.mocked(getMe).mockResolvedValue({ username: 'analyst1', role: 'analyst', status: '' });
  vi.mocked(getAutoTriageStatus).mockResolvedValue({ active: false, total: 0, hunted: 0, skipped: 0, failed: 0 } as never);
  vi.mocked(listSavedViews).mockResolvedValue([]);
  vi.mocked(assignAlert).mockReset();
  vi.mocked(assignAlert).mockResolvedValue({ rule_name: 'x', owner: null });
});

async function open(groups: AlertGroup[]) {
  vi.mocked(getAlerts).mockResolvedValue(queueOf(groups));
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={['/alerts']}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
  await screen.findAllByText(groups[0].name);
  await waitFor(() => expect(getMe).toHaveBeenCalled());
  flushEffects();
}
const pressRow = async (n: number, name: RegExp) => {
  fireEvent.click(screen.getByRole('button', { name: `Show the events of Rule ${n}` }));
  fireEvent.click(await screen.findByRole('button', { name }));
};
const box = () => screen.findByTestId('owner-confirm');
const tick = (n: number) => fireEvent.click(screen.getByRole('checkbox', { name: `Select Rule ${n}` }));
const pressBulk = async () =>
  fireEvent.click(within(await screen.findByTestId('list-toolbar-selection')).getByRole('button', { name: 'Assign to me' }));

describe('the release of the group of a colleague', () => {
  it('asks first with the name and the time, and Cancel sends nothing', async () => {
    await open([theirs(1)]);
    await pressRow(1, /^Release from analyst2/);
    const ask = await box();
    expect(ask).toHaveTextContent(`analyst2 owns Rule 1 since ${utcStamp(AT)}. After the press, nobody owns the alert group.`);
    // The mark is in soc-ai alone.
    expect(ask).not.toHaveTextContent('Security Onion');
    const cancel = within(ask).getByRole('button', { name: 'Cancel' });
    expect(cancel).toHaveFocus();
    fireEvent.click(cancel);
    expect(screen.queryByTestId('owner-confirm')).toBeNull();
    expect(assignAlert).not.toHaveBeenCalled();
  });

  it('names the owner of the page in the request, after a yes', async () => {
    await open([theirs(1)]);
    await pressRow(1, /^Release from analyst2/);
    fireEvent.click(within(await box()).getByRole('button', { name: 'Release from analyst2' }));
    await waitFor(() => expect(vi.mocked(assignAlert).mock.calls).toEqual([['Rule 1', true, undefined, 'analyst2']]));
    expect(await screen.findByText('Released Rule 1.')).toBeTruthy();
  });

  it('asks again with the present owner when the server names another person', async () => {
    vi.mocked(assignAlert).mockRejectedValueOnce(refused('analyst3'));
    await open([group(1, { owner: 'analyst1', ownedAt: AT, state: 'owned' })]);
    await pressRow(1, /^Release Rule 1/);
    const ask = await box();
    expect(ask).toHaveTextContent(`analyst3 owns Rule 1 since ${utcStamp(LATER)}.`);
    expect(assignAlert).toHaveBeenCalledTimes(1);
    fireEvent.click(within(ask).getByRole('button', { name: 'Release from analyst3' }));
    await waitFor(() => expect(assignAlert).toHaveBeenCalledTimes(2));
    expect(vi.mocked(assignAlert).mock.calls[1]).toEqual(['Rule 1', true, undefined, 'analyst3']);
  });

  it('NEGATIVE CONTROL: the own group asks nothing', async () => {
    await open([group(1, { owner: 'analyst1', ownedAt: AT, state: 'owned' })]);
    await pressRow(1, /^Release Rule 1/);
    await waitFor(() => expect(assignAlert).toHaveBeenCalledWith('Rule 1', true, undefined, 'analyst1'));
    expect(screen.queryByTestId('owner-confirm')).toBeNull();
  });
});

describe('the take of a group', () => {
  it('sends null for a free group, and asks when a colleague took it first', async () => {
    vi.mocked(assignAlert).mockRejectedValueOnce(refused('analyst2'));
    await open([group(1)]);
    await pressRow(1, /^Assign Rule 1 to me/);
    const ask = await box();
    expect(vi.mocked(assignAlert).mock.calls).toEqual([['Rule 1', false, undefined, null]]);
    expect(ask).toHaveTextContent(`analyst2 owns Rule 1 since ${utcStamp(LATER)}. After the press, you own the alert group.`);
    fireEvent.click(within(ask).getByRole('button', { name: 'Assign to me' }));
    await waitFor(() => expect(assignAlert).toHaveBeenCalledTimes(2));
    expect(vi.mocked(assignAlert).mock.calls[1]).toEqual(['Rule 1', false, undefined, 'analyst2']);
  });
});

describe('Review and Done', () => {
  const mine = () => group(1, { owner: 'analyst1', ownedAt: AT, state: 'owned' });
  const press = (name: string) => fireEvent.click(screen.getByRole('button', { name }));

  it('names the owner of the page in the request, and asks nothing for the group of a colleague', async () => {
    await open([theirs(1)]);
    press('Review: Rule 1');
    press('Done: Rule 1');
    await waitFor(() => expect(assignAlert).toHaveBeenCalledTimes(2));
    expect(vi.mocked(assignAlert).mock.calls).toEqual([
      ['Rule 1', false, 'in_review', 'analyst2'],
      ['Rule 1', false, 'done', 'analyst2'],
    ]);
    expect(screen.queryByTestId('owner-confirm')).toBeNull();
  });

  it.each([
    ['Done: Rule 1', 'done', 'Mark as done', 'the alert group is done, and analyst2 still owns it.'],
    ['Review: Rule 1', 'in_review', 'Mark as in review', 'the alert group is in review, and analyst2 still owns it.'],
  ])('%s asks when the server names another owner', async (button, state, confirm, words) => {
    vi.mocked(assignAlert).mockRejectedValueOnce(refused('analyst2'));
    await open([mine()]);
    press(button);
    const ask = await box();
    expect(ask).toHaveTextContent(`analyst2 owns Rule 1 since ${utcStamp(LATER)}. After the press, ${words}`);
    expect(vi.mocked(assignAlert).mock.calls).toEqual([['Rule 1', false, state, 'analyst1']]);
    fireEvent.click(within(ask).getByRole('button', { name: confirm }));
    await waitFor(() => expect(assignAlert).toHaveBeenCalledTimes(2));
    expect(vi.mocked(assignAlert).mock.calls[1]).toEqual(['Rule 1', false, state, 'analyst2']);
  });

  it('says that nobody owns the group now, and asks nothing', async () => {
    vi.mocked(assignAlert).mockRejectedValueOnce(refused(null, null));
    await open([mine()]);
    press('Done: Rule 1');
    expect(await screen.findByText('Nobody owns Rule 1 now.')).toBeTruthy();
    expect(screen.queryByTestId('owner-confirm')).toBeNull();
  });
});

describe('the bulk Assign to me', () => {
  it('states the groups of colleagues, asks one time and names each owner', async () => {
    await open([theirs(1), theirs(2, 'analyst3'), group(3)]);
    [1, 2, 3].forEach(tick);
    await pressBulk();
    const ask = await box();
    expect(ask).toHaveTextContent('Take 2 alert groups of colleagues');
    expect(ask).toHaveTextContent(
      '2 of the 3 selected alert groups belong to colleagues: analyst2 owns 1, analyst3 owns 1. After the press, you own all 3.',
    );
    expect(assignAlert).not.toHaveBeenCalled();
    fireEvent.click(within(ask).getByRole('button', { name: 'Assign to me' }));
    await waitFor(() => expect(assignAlert).toHaveBeenCalledTimes(3));
    expect(vi.mocked(assignAlert).mock.calls.map((c) => [c[0], c[3]])).toEqual([
      ['Rule 1', 'analyst2'],
      ['Rule 2', 'analyst3'],
      ['Rule 3', null],
    ]);
    expect(screen.queryByTestId('owner-confirm')).toBeNull();
  });

  it('keeps a group that a colleague took in the meantime, and names the colleague', async () => {
    vi.mocked(assignAlert).mockImplementation((name) =>
      name === 'Rule 2' ? Promise.reject(refused('analyst2')) : Promise.resolve({ rule_name: name, owner: 'analyst1' }),
    );
    await open([group(1), group(2)]);
    [1, 2].forEach(tick);
    await pressBulk();
    expect(await screen.findByText(new RegExp(`Assigned 1 of 2 alert groups · 1 failed. analyst2 owns Rule 2 since ${utcStamp(LATER)}.`))).toBeTruthy();
    expect(screen.getByRole('checkbox', { name: 'Select Rule 2' })).toBeChecked();
    expect(assignAlert).toHaveBeenCalledTimes(2);
  });

  it('takes a group that lost its owner in the meantime, after the one question', async () => {
    vi.mocked(assignAlert).mockRejectedValueOnce(refused(null, null));
    await open([theirs(1)]);
    tick(1);
    await pressBulk();
    fireEvent.click(within(await box()).getByRole('button', { name: 'Assign to me' }));
    await waitFor(() => expect(vi.mocked(assignAlert).mock.calls.map((c) => c[3])).toEqual(['analyst2', null]));
    expect(await screen.findByText('Assigned 1 alert group to you')).toBeTruthy();
  });
});
