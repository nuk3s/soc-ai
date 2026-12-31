// The panel "Scheduled hunts" of the Hunts page (visual dogfood of 1.6.2): who
// can change a schedule, the switch, the row in edit, the confirm of a delete,
// and the focus after each press.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const session = vi.hoisted(() => ({ me: null as null | { role: string } }));
vi.mock('../shell/Session', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../shell/Session')>()),
  useSession: () => ({ me: session.me }),
}));
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunts: vi.fn().mockResolvedValue([]),
  getHuntStats: vi.fn().mockResolvedValue([]),
  getHuntTemplates: vi.fn().mockResolvedValue([]),
  getHuntSchedules: vi.fn(),
  createHuntSchedule: vi.fn(),
  updateHuntSchedule: vi.fn(),
  deleteHuntSchedule: vi.fn(),
  listSavedViews: vi.fn().mockResolvedValue([]),
  getShadowHits: vi.fn().mockResolvedValue({ hits: [], unread: 0 }),
  getAnalytics: vi.fn().mockResolvedValue({ analytics: [], counts: {} }),
  getAnalyticHits: vi.fn().mockResolvedValue({ hits: [], counts: { all: 0, unread: 0, live: 0, shadow: 0 } }),
  getNeedsYou: vi.fn().mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0 }),
  getLeads: vi.fn().mockResolvedValue([]),
}));

import {
  ApiError,
  createHuntSchedule,
  deleteHuntSchedule,
  getHuntSchedules,
  updateHuntSchedule,
  type HuntSchedule,
} from '../lib/api';
import { DemoProvider } from '../lib/demo';
import { ShellProvider } from '../shell/ShellContext';
import { Hunts } from './Hunts';

const ONLY_ADMIN = 'Only an admin can add or change a schedule.';
let store: HuntSchedule[] = [];
const schedule = (id: number, objective: string, over: Partial<HuntSchedule> = {}): HuntSchedule => ({
  id,
  objective,
  intervalMinutes: 60,
  enabled: true,
  lastRunAt: null,
  createdBy: 'admin-1',
  createdAt: '2026-09-01T00:00:00+00:00',
  ...over,
});

async function open(role: string | null = 'admin') {
  session.me = role === null ? null : { role };
  render(
    <MemoryRouter initialEntries={['/hunts?tab=hunts']}>
      <DemoProvider demo={role === 'demo'}>
        <ShellProvider>
          <Hunts />
        </ShellProvider>
      </DemoProvider>
    </MemoryRouter>,
  );
  await screen.findByText(store.length ? store[0].objective : /^No scheduled hunts\./);
}
const rowOf = (id: number) => screen.getByTestId(`schedule-row-${id}`);
const field = () => screen.getByRole('textbox', { name: 'Hunt objective of the schedule' });
/** A press by the pointer or by a key gives the focus to the button first. */
const press = (el: HTMLElement) => {
  act(() => el.focus());
  fireEvent.click(el);
};

beforeEach(() => {
  store = [schedule(1, 'Sweep one'), schedule(2, 'Sweep two', { enabled: false }), schedule(3, 'Sweep three')];
  vi.mocked(getHuntSchedules).mockReset().mockImplementation(async () => ({
    schedules: [...store],
    masterSwitchEnabled: true,
  }));
  vi.mocked(createHuntSchedule).mockReset().mockImplementation(async (body) => {
    const made = schedule(9, body.objective);
    store = [made, ...store];
    return made;
  });
  vi.mocked(updateHuntSchedule).mockReset().mockImplementation(async (id, body) => {
    store = store.map((s) => (s.id === id ? { ...s, objective: body.objective ?? s.objective } : s));
    return store[0];
  });
  vi.mocked(deleteHuntSchedule).mockReset().mockImplementation(async (id) => {
    store = store.filter((s) => s.id !== id);
    return { deleted: true };
  });
});

describe('HHC-21: who can change a schedule', () => {
  it('shows an analyst the state as text, no control and no form', async () => {
    await open('analyst');
    expect(within(rowOf(1)).getByText('on')).toBeInTheDocument();
    expect(within(rowOf(2)).getByText('paused')).toBeInTheDocument();
    for (const id of [1, 2, 3]) {
      expect(within(rowOf(id)).queryAllByRole('button')).toEqual([]);
      expect(within(rowOf(id)).queryAllByRole('switch')).toEqual([]);
    }
    expect(screen.queryByPlaceholderText('New recurring hunt objective')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Add' })).toBeNull();
    expect(screen.getByText(ONLY_ADMIN)).toBeInTheDocument();
  });

  it('asks an analyst with an empty list to add nothing', async () => {
    store = [];
    await open('analyst');
    expect(screen.getByText('No scheduled hunts.')).toBeInTheDocument();
    expect(screen.getByText(ONLY_ADMIN)).toBeInTheDocument();
  });

  it.each([['admin'], ['demo'], [null]])('shows each control for the role %s', async (role) => {
    await open(role);
    for (const id of [1, 2, 3]) {
      expect(within(rowOf(id)).getByRole('button', { name: /^Edit schedule: / })).toBeInTheDocument();
      expect(within(rowOf(id)).getByRole('button', { name: /^Delete schedule: / })).toBeInTheDocument();
      expect(within(rowOf(id)).getByText(/^(on|paused)$/).closest('button')).not.toBeNull();
    }
    expect(screen.getByRole('button', { name: 'Add' })).toBeInTheDocument();
    expect(screen.queryByText(ONLY_ADMIN)).toBeNull();
  });
});

describe('HHC-35: the switch and the row in edit', () => {
  it('gives each state the role of a switch, with its value', async () => {
    await open();
    expect(within(rowOf(1)).getByRole('switch')).toHaveAttribute('aria-checked', 'true');
    expect(within(rowOf(2)).getByRole('switch')).toHaveAttribute('aria-checked', 'false');
  });

  it('keeps one name for the switch in each state', async () => {
    vi.mocked(updateHuntSchedule).mockImplementation(async (id, body) => {
      store = store.map((s) => (s.id === id ? { ...s, enabled: body.enabled ?? s.enabled } : s));
      return store[0];
    });
    await open();
    const control = () => within(rowOf(1)).getByRole('switch', { name: 'Schedule: Sweep one, every 1h' });
    expect(control()).toHaveAttribute('aria-checked', 'true');
    press(control());
    await waitFor(() => expect(control()).toHaveAttribute('aria-checked', 'false'));
    expect(within(rowOf(1)).getByText('paused')).toBeInTheDocument();
  });

  it('marks the row in edit only, and moves the focus to the objective', async () => {
    await open();
    expect(screen.queryByText('In edit')).toBeNull();
    press(within(rowOf(2)).getByRole('button', { name: /^Edit schedule: / }));
    expect(within(rowOf(2)).getByText('In edit')).toBeInTheDocument();
    expect(rowOf(2)).toHaveAttribute('data-editing', 'true');
    expect(screen.getAllByText('In edit')).toHaveLength(1);
    expect(rowOf(1)).not.toHaveAttribute('data-editing');
    expect(field()).toHaveFocus();
    expect(field()).toHaveValue('Sweep two');
  });
});

describe('HHC-35: the interval of the form in the words of the row', () => {
  const interval = () => screen.getByRole('spinbutton', { name: 'every min' });
  const words = () => screen.getByTestId('schedule-interval-words').textContent;

  it('follows the field, and the row keeps its words', async () => {
    store = [schedule(1, 'Sweep one', { intervalMinutes: 1440 })];
    await open();
    expect(words()).toBe(', the same as every 1h');
    press(within(rowOf(1)).getByRole('button', { name: /^Edit schedule: / }));
    expect(interval()).toHaveValue(1440);
    expect(words()).toBe(', the same as every 24h');
    expect(rowOf(1).textContent).toContain('every 24h');
    fireEvent.change(interval(), { target: { value: '90' } });
    expect(words()).toBe(', the same as every 1h 30m');
  });

  // Save writes the lowest interval for an empty or a low number.
  it.each(['', '5', '-30'])('states the interval that Save writes for "%s"', async (value) => {
    await open();
    fireEvent.change(interval(), { target: { value } });
    expect(words()).toBe(', the same as every 1h');
    fireEvent.change(field(), { target: { value: 'Sweep new' } });
    press(screen.getByRole('button', { name: 'Add' }));
    await waitFor(() =>
      expect(createHuntSchedule).toHaveBeenCalledWith(expect.objectContaining({ interval_minutes: 60 })),
    );
  });
});

describe('HHC-22: the confirm of a delete', () => {
  it('asks in words, with the focus on Cancel', async () => {
    await open();
    press(within(rowOf(1)).getByRole('button', { name: /^Delete schedule: / }));
    const row = within(rowOf(1));
    expect(row.getByText('Delete this schedule?')).toBeInTheDocument();
    expect(row.getByRole('button', { name: /^Confirm delete: Sweep one/ }).textContent).toBe('Delete');
    const cancel = row.getByRole('button', { name: /^Cancel delete: Sweep one/ });
    expect(cancel.textContent).toBe('Cancel');
    expect(cancel).toHaveFocus();
    expect(deleteHuntSchedule).not.toHaveBeenCalled();
  });
});

describe('obs-10: the focus after a press on a schedule', () => {
  const remove = async (id: number) => {
    press(within(rowOf(id)).getByRole('button', { name: /^Delete schedule: / }));
    press(within(rowOf(id)).getByRole('button', { name: /^Confirm delete: / }));
    await waitFor(() => expect(screen.queryByTestId(`schedule-row-${id}`)).toBeNull());
  };

  it('goes to the objective after Add', async () => {
    await open();
    fireEvent.change(field(), { target: { value: 'Sweep new' } });
    press(screen.getByRole('button', { name: 'Add' }));
    await screen.findByText('Sweep new');
    expect(field()).toHaveFocus();
    expect(field()).toHaveValue('');
  });

  it('goes to the objective after a refused Add, with the message', async () => {
    vi.mocked(createHuntSchedule).mockRejectedValue(new ApiError('This action needs the admin role.', 403));
    await open();
    fireEvent.change(field(), { target: { value: 'Sweep new' } });
    press(screen.getByRole('button', { name: 'Add' }));
    await screen.findByText('This action needs the admin role.');
    expect(field()).toHaveFocus();
    expect(field()).toHaveValue('Sweep new');
  });

  it.each([['Save'], ['Cancel']])('goes back to the pencil of the row after %s', async (button) => {
    await open();
    press(within(rowOf(2)).getByRole('button', { name: /^Edit schedule: / }));
    press(screen.getByRole('button', { name: button }));
    await waitFor(() => expect(within(rowOf(2)).getByRole('button', { name: /^Edit schedule: / })).toHaveFocus());
    // Save moves the focus before React renders the end of the edit. The same
    // render gives the form its Add button back.
    expect(await screen.findByRole('button', { name: 'Add' })).toBeInTheDocument();
    expect(screen.queryByText('In edit')).toBeNull();
  });

  it('goes to the next row after a delete, then to the row before, then to the panel', async () => {
    await open();
    await remove(2);
    expect(rowOf(3)).toHaveFocus();
    await remove(3);
    expect(rowOf(1)).toHaveFocus();
    await remove(1);
    await screen.findByText('No scheduled hunts. Add one below.');
    expect(document.getElementById('scheduled-hunts-body')).toHaveFocus();
  });

  it('goes back to Delete after a refused delete, with the message', async () => {
    vi.mocked(deleteHuntSchedule).mockRejectedValue(new ApiError('no', 403));
    await open();
    press(within(rowOf(1)).getByRole('button', { name: /^Delete schedule: / }));
    press(within(rowOf(1)).getByRole('button', { name: /^Confirm delete: / }));
    await screen.findByText('Only an admin can change schedules.');
    await waitFor(() =>
      expect(within(rowOf(1)).getByRole('button', { name: /^Delete schedule: / })).toHaveFocus(),
    );
  });

  it('takes the focus from no other control', async () => {
    let done = () => {};
    vi.mocked(createHuntSchedule).mockImplementation(
      () => new Promise((resolve) => (done = () => resolve(schedule(9, 'Sweep new')))),
    );
    await open();
    fireEvent.change(field(), { target: { value: 'Sweep new' } });
    press(screen.getByRole('button', { name: 'Add' }));
    const other = screen.getByRole('button', { name: 'New hunt' });
    act(() => other.focus());
    await act(async () => done());
    expect(field()).toHaveValue('');
    expect(other).toHaveFocus();
  });
});
