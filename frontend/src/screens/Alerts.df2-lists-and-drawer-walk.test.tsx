// Previous and Next of the drawer when the list has no row for the open
// investigation (second visual dogfood of 1.6.2, AL2-10 and CI2-14).
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, useNavigate } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AlertGroup } from '../lib/types';
import { ShellProvider } from '../shell/ShellContext';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getAlertGroupEvents: vi.fn().mockResolvedValue([]),
  getInvestigation: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'analyst', status: '' }),
}));
// The report of the drawer, with the acknowledge that reached each alert.
vi.mock('./Investigation', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./Investigation')>()),
  Investigation: ({ inv, onAcked, onReHunt }: {
    inv: { id: string; name: string; kind: string };
    onAcked?: (name: string, kind: string) => void;
    onReHunt?: (id: string) => void;
  }) => (
    <div data-testid="report" data-inv={inv.id}>
      <button onClick={() => onAcked?.(inv.name, inv.kind)}>Acknowledge in the drawer</button>
      <button onClick={() => onReHunt?.(`${inv.id}-again`)}>Again in the drawer</button>
    </div>
  ),
}));

import { getAlerts, getInvestigation } from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { flushEffects } from '../test/flushEffects';
import { Alerts, rowWalkFrom } from './Alerts';

const group = (n: number, over: Partial<AlertGroup> = {}): AlertGroup => ({
  id: `es-${n}`,
  name: `Rule ${n}`,
  kind: 'suricata',
  sev: 'high',
  count: 10 - n,
  verdict: 'false_positive',
  conf: 0.9,
  latest: '1m ago',
  inherited: false,
  events: [],
  invId: `inv-${n}`,
  ...over,
});
const FOUR = [group(1), group(2), group(3), group(4)];
const LEFT = 'This alert group left the list.';
const ABSENT = 'This alert group is not in the list of this page.';

/** The rule of an investigation id: "inv-2-old" is an older one of Rule 2. */
const ruleOf = (id: string) => `Rule ${id.split('-')[1]}`;

beforeEach(() => {
  vi.mocked(getInvestigation)
    .mockReset()
    .mockImplementation(async (id: string) => ({ id, status: 'complete', name: ruleOf(id), kind: 'suricata', actions: [] }) as never);
});

let go: (to: string | number) => void = () => {};
function Go() {
  const navigate = useNavigate();
  go = (to) => navigate(to as string);
  return null;
}

async function open(id: string, groups: AlertGroup[] = FOUR) {
  vi.mocked(getAlerts).mockReset().mockResolvedValue(queueOf(groups));
  render(
    <MemoryRouter initialEntries={[`/alerts?drawer=${id}`]}>
      <ShellProvider>
        <Alerts />
        <Go />
      </ShellProvider>
    </MemoryRouter>,
  );
  await waitFor(() => expect(rows().length).toBe(groups.length));
  await shows(id);
}
const rows = () => [...document.querySelectorAll<HTMLElement>('[data-group-key]')].map((r) => r.dataset.groupKey);
const shows = async (id: string) => {
  await waitFor(() => expect(screen.getByTestId('report').dataset.inv).toBe(id));
  flushEffects();
};
const prev = () => screen.getByTestId('drawer-prev');
const next = () => screen.getByTestId('drawer-next');
const place = () => screen.queryByTestId('drawer-position')?.textContent;
const press = async (el: HTMLElement) => {
  await act(async () => {
    fireEvent.click(el);
  });
  flushEffects();
};
const acknowledge = async (gone: number[]) => {
  vi.mocked(getAlerts).mockResolvedValue(queueOf(FOUR.filter((g) => !gone.includes(Number(g.name.slice(5))))));
  await press(screen.getByRole('button', { name: 'Acknowledge in the drawer' }));
  await waitFor(() => expect(rows().length).toBe(4 - gone.length));
  flushEffects();
};

describe('the drawer of an alert group that left the list (AL2-10)', () => {
  it('says so, and goes on from the place of the group', async () => {
    await open('inv-2');
    expect(place()).toBe('2 of 4');
    await acknowledge([2]);
    expect(place()).toBeUndefined();
    expect(screen.getByTestId('drawer-left-list').textContent).toBe(LEFT);
    expect(prev().title).toContain('Open the previous alert: Rule 1.');
    expect(next().title).toContain('Open the next alert: Rule 3.');
    await press(next());
    await shows('inv-3');
    expect(place()).toBe('2 of 3');
    expect(screen.queryByTestId('drawer-left-list')).toBeNull();
    // The next press opens another group, and never the same one again.
    await press(next());
    await shows('inv-4');
  });

  it.each([
    ['j', 'inv-3'],
    ['k', 'inv-1'],
  ])('goes on with the key %s', async (key, id) => {
    await open('inv-2');
    await acknowledge([2]);
    await act(async () => {
      fireEvent.keyDown(window, { key });
    });
    await shows(id);
  });

  it('passes the rows that left the list with it', async () => {
    await open('inv-2');
    await acknowledge([2, 3]);
    await press(next());
    await shows('inv-4');
  });

  it('gives the reason on a button with no row, and turns to no other side', async () => {
    await open('inv-4');
    await acknowledge([4]);
    expect(next()).toBeDisabled();
    expect(next()).toHaveAttribute('title', LEFT);
    expect(prev().title).toContain('Open the previous alert: Rule 3.');
  });

  it('keeps its place after Investigate again', async () => {
    await open('inv-2');
    await acknowledge([2]);
    await press(screen.getByRole('button', { name: 'Again in the drawer' }));
    await shows('inv-2-again');
    expect(screen.getByTestId('drawer-left-list')).toBeTruthy();
    await press(next());
    await shows('inv-3');
  });

  it('NEGATIVE CONTROL: the ends of the list keep their reasons', async () => {
    await open('inv-1');
    expect(prev()).toHaveAttribute('title', 'This is the first alert group of the list.');
    expect(screen.queryByTestId('drawer-left-list')).toBeNull();
  });
});

describe('the drawer of a link to an older investigation (CI2-14)', () => {
  it('finds the row of the rule', async () => {
    await open('inv-2-old');
    await waitFor(() => expect(place()).toBe('2 of 4'));
    await press(next());
    await shows('inv-3');
    expect(place()).toBe('3 of 4');
  });

  it('gives a true reason for a rule that is not in the list', async () => {
    await open('inv-9');
    await waitFor(() => expect(next()).toHaveAttribute('title', ABSENT));
    expect(prev()).toHaveAttribute('title', ABSENT);
    expect(next()).toBeDisabled();
    expect(prev()).toBeDisabled();
    expect(place()).toBeUndefined();
    expect(screen.queryByTestId('drawer-left-list')).toBeNull();
  });

  it('gives no reason before the read of the investigation', async () => {
    vi.mocked(getAlerts).mockReset().mockResolvedValue(queueOf(FOUR));
    vi.mocked(getInvestigation).mockReturnValue(new Promise(() => {}));
    render(
      <MemoryRouter initialEntries={['/alerts?drawer=inv-2-old']}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>,
    );
    await waitFor(() => expect(rows().length).toBe(4));
    expect(next()).toBeDisabled();
    expect(next()).not.toHaveAttribute('title');
  });

  it('reads the row of the new drawer after Back and after a link', async () => {
    await open('inv-2-old');
    await waitFor(() => expect(place()).toBe('2 of 4'));
    await press(next());
    await shows('inv-3');
    await act(async () => go('/alerts?drawer=inv-1-old'));
    await shows('inv-1-old');
    await waitFor(() => expect(place()).toBe('1 of 4'));
    await act(async () => go('/alerts?drawer=inv-9'));
    await shows('inv-9');
    await waitFor(() => expect(next()).toHaveAttribute('title', ABSENT));
    expect(place()).toBeUndefined();
  });
});

describe('Next never opens one alert group twice', () => {
  it('leaves a group with no investigation for a row whose verdict is of an earlier investigation', async () => {
    // The row shows the worst verdict of the window, so its drawer opens an
    // investigation that is not the newest one.
    const worst = group(3, { windowVerdict: 'true_positive', windowConf: 0.9, windowInvId: 'inv-3-worst' });
    await open('inv-1', [
      group(1, { verdict: 'true_positive', conf: 0.99 }),
      worst,
      group(4),
    ]);
    const order = rows();
    const at = order.indexOf('suricata:Rule 3');
    expect(at).toBeGreaterThanOrEqual(0);
    while (screen.getByTestId('report').dataset.inv !== 'inv-3-worst') await press(next());
    expect(place()).toBe(`${at + 1} of 3`);
  });

  it('passes two rows that share one investigation', async () => {
    await open('inv-1', [group(1), group(2, { invId: 'inv-1' }), group(3)]);
    expect(place()).toBe('1 of 3');
    await press(next());
    expect(place()).toBe('2 of 3');
    await press(next());
    await shows('inv-3');
  });

  it('goes from a group with no investigation to the next row', async () => {
    const none = group(1, { invId: undefined, verdict: 'untriaged', conf: null });
    const worst = group(2, { windowVerdict: 'needs_more_info', windowConf: 0.4, windowInvId: 'inv-2-worst' });
    await open('inv-3', [none, worst, group(3)]);
    while (!screen.queryByTestId('group-peek')) await press(rows().indexOf('suricata:Rule 1') < rows().indexOf('suricata:Rule 3') ? prev() : next());
    const at = rows().indexOf('suricata:Rule 1');
    const to = rows().indexOf('suricata:Rule 2');
    await press(to > at ? next() : prev());
    await shows('inv-2-worst');
    expect(place()).toBe(`${to + 1} of 3`);
  });
});

describe('rowWalkFrom', () => {
  it('takes the nearest row of the old order on each side', () => {
    const order = ['suricata:Rule 1', 'suricata:Rule 2', 'suricata:Rule 3', 'suricata:Rule 4'];
    const w = rowWalkFrom([group(4), group(1)], order, 'suricata:Rule 3');
    expect(w.prev?.name).toBe('Rule 1');
    expect(w.next?.name).toBe('Rule 4');
    expect(w.place).toBeNull();
  });
  it('gives nothing for a key that the order does not hold', () => {
    expect(rowWalkFrom(FOUR, ['suricata:Rule 1'], 'suricata:Rule 9')).toEqual({ prev: null, next: null, place: null });
  });
});
