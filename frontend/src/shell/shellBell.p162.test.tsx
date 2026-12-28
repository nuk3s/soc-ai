// The bell, the marks of the menu and the breadcrumb of a machine (dogfood
// 2026-12-25: SS-03, SS-37, AL-34, WK-25, obs-5, CI-25).
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { useEffect } from 'react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const UP = { ok: true, detail: 'ok' };

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getNeedsYouCount: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'ana', role: 'admin', status: '' }),
  getAbout: vi.fn().mockRejectedValue(new Error('no about')),
  getWorkspaces: vi.fn().mockResolvedValue([]),
  getNotifications: vi.fn(),
  getHealth: vi.fn(),
  getPreflight: vi.fn(),
  markAllShadowHitsRead: vi.fn(),
}));
vi.mock('../lib/bulkApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/bulkApi')>()),
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
}));

import {
  getHealth,
  getNeedsYouCount,
  getNotifications,
  getPreflight,
  markAllShadowHitsRead,
  type NeedsYouCount,
} from '../lib/api';
import { executeBulk, previewBulk } from '../lib/bulkApi';
import { NeedsYouProvider } from '../lib/needsYou';
import { dismissNotification, resetNotificationSession } from '../lib/notifications';
import type { Notification } from '../lib/types';
import { ShellProvider, useShell } from './ShellContext';
import { Sidebar } from './Sidebar';
import { Topbar } from './Topbar';

const COUNT: NeedsYouCount = {
  campaigns: 1,
  leads_needing_decision: 2,
  unread_shadow_hits: 3,
  untriaged_groups: 9,
  needs_more_info: 0,
  pending_actions: 0,
  decisions: 27,
  threat_decisions: 18,
  housekeeping_decisions: 9,
  review: 3,
  investigations_waiting: 15,
  total: 30,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
};

const row = (id: string, tone: Notification['tone'], title = id): Notification =>
  ({ id, tone, title, when: '5m', href: null, at: new Date(Date.now() - 300_000).toISOString() }) as Notification;
const DOWN = row('dep-down:es:20261225', 'danger', 'Elasticsearch does not answer.');
const THREAT = row('inv-done:A', 'danger', 'Verdict true_positive: ET MALWARE A');
const FORMED = row('campaign:4', 'danger', 'A new campaign formed.');

const PREVIEW = {
  proposal_id: 1,
  token: 'tok',
  expires_at: '2099-01-01T00:00:00Z',
  count: 25,
  total: 25,
  cap: 2000,
  by_type: { notification: 25 },
  digest: 'd',
  sample: [],
  plans: [
    { verb: 'dismiss', applies: 25, alerts: null, alerts_known: true, writes_so: false, can_undo: true, skips: [], options: {} },
  ],
};
const PRESS = {
  press_id: 4, state: 'done', verb: 'dismiss', by: 'ana', at: '2026-12-25T09:00:00Z', reason: '', note: '',
  done: 25, count: 25, skipped: [], failed: [], held_back: 0, unconfirmed: 0, cause: null, can_undo: true,
  undo_of: null, alerts: 0, alerts_planned: null,
};

function mount(path = '/alerts', extra: React.ReactNode = null) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <ShellProvider>
        <NeedsYouProvider enabled>
          <Sidebar />
          <Routes>
            <Route path="*" element={<><Topbar />{extra}</>} />
          </Routes>
        </NeedsYouProvider>
      </ShellProvider>
    </MemoryRouter>,
  );
}

const bell = () => screen.getByRole('button', { name: /^Notifications/ });
const mark = () => screen.queryByTestId('notif-badge');
const panel = () => screen.getByRole('dialog', { name: 'Notifications' });

beforeEach(() => {
  localStorage.clear();
  resetNotificationSession();
  vi.mocked(getNeedsYouCount).mockReset().mockResolvedValue(COUNT);
  vi.mocked(getNotifications).mockReset().mockResolvedValue([THREAT, FORMED]);
  vi.mocked(getHealth).mockReset().mockResolvedValue({ es: UP, llm: UP, so: UP, pcap: null } as never);
  vi.mocked(getPreflight)
    .mockReset()
    .mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-12-25T00:00:00+00:00' });
  vi.mocked(previewBulk).mockReset().mockResolvedValue(PREVIEW as never);
  vi.mocked(executeBulk).mockReset().mockResolvedValue(PRESS as never);
  vi.mocked(markAllShadowHitsRead).mockReset().mockResolvedValue({ read: 3 });
});
afterEach(() => localStorage.clear());

// SS-03, decision D-30: the bell showed 18 over a page that said "No
// notification." The number was the count of the Needs you entry.
describe('the mark on the bell', () => {
  it('shows no number while decisions wait, and the name states them', async () => {
    mount();
    await waitFor(() => expect(bell()).toHaveAccessibleName('Notifications, 18 need you. 3 shadow hits to review'));
    await waitFor(() => expect(getNotifications).toHaveBeenCalled());
    expect(screen.getByTestId('sidebar-needs-you-total').textContent).toBe('18');
    expect(mark()).toBeNull();
  });

  it('shows a red "!" for a fault, also while decisions wait', async () => {
    vi.mocked(getNotifications).mockResolvedValue([DOWN, THREAT]);
    mount();
    await waitFor(() => expect(mark()?.textContent).toBe('!'));
    expect(mark()?.className).toContain('bg-danger');
    expect(bell()).toHaveAccessibleName('Notifications, 18 need you, 1 fault. 3 shadow hits to review');
  });

  it('counts an investigation that failed as a fault, and a hunt or a threat as none', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...COUNT, threat_decisions: 0, review: 0, unread_shadow_hits: 0 });
    vi.mocked(getNotifications).mockResolvedValue([
      THREAT,
      FORMED,
      row('hunt-done:7', 'danger'),
      row('inv-failed:B', 'danger'),
    ]);
    mount();
    await waitFor(() => expect(bell()).toHaveAccessibleName('Notifications, 1 fault'));
    expect(mark()?.textContent).toBe('!');
  });

  it('shows no number when soc-ai cannot read the count, and the name says so', async () => {
    vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('500'));
    mount();
    await waitFor(() => expect(bell()).toHaveAccessibleName('Notifications, could not read what needs you'));
    expect(mark()).toBeNull();
  });
});

// Review of the lane: 12 threats filled the 12 rows of the bell, and a fault
// behind them had no mark until a press of Show more.
describe('a fault that the first rows of the bell leave out', () => {
  const FIRST = Array.from({ length: 12 }, (_, i) => row(`inv-done:T${i}`, 'danger', `Verdict true_positive: T${i}`));
  const FAILED = row('inv-failed:B', 'danger', 'Triage failed, no verdict: B');
  const list = (rows: Notification[], more = false) => Object.assign([...rows], { more });
  const serve = (whole: () => Promise<Notification[]>) =>
    vi.mocked(getNotifications).mockImplementation((query) =>
      query?.limit === 200 ? whole() : Promise.resolve(list(FIRST, true)),
    );
  const wide = () => vi.mocked(getNotifications).mock.calls.filter(([q]) => q?.limit === 200);

  it('shows "!" and names the fault', async () => {
    serve(() => Promise.resolve(list([...FIRST, FAILED])));
    mount();
    await waitFor(() => expect(mark()?.textContent).toBe('!'));
    expect(bell()).toHaveAccessibleName('Notifications, 18 need you, 1 fault. 3 shadow hits to review');
    // The read holds the window and the filter of the list.
    const [query, window] = wide()[0];
    expect(query?.eventsOnly).toBe(true);
    expect(window?.since).toBeTruthy();
  });

  it('says in the panel that the fault is lower in the list, until the list holds it', async () => {
    serve(() => Promise.resolve(list([...FIRST, FAILED])));
    mount();
    await waitFor(() => expect(mark()).not.toBeNull());
    fireEvent.click(bell());
    expect(within(panel()).getByTestId('bell-faults-below').textContent).toBe(
      '1 fault is lower in the list. Select Show more to load it.',
    );
    vi.mocked(getNotifications).mockImplementation(() => Promise.resolve(list([...FIRST, FAILED])));
    fireEvent.click(within(panel()).getByRole('button', { name: 'Show more' }));
    await waitFor(() => expect(within(panel()).queryByTestId('bell-faults-below')).toBeNull());
    expect(mark()?.textContent).toBe('!');
  });

  it('states the exact number when the 200 rows hold the whole window', async () => {
    const failed = Array.from({ length: 5 }, (_, i) => row(`inv-failed:F${i}`, 'danger', `Triage failed, no verdict: F${i}`));
    vi.mocked(getNotifications).mockImplementation((query) =>
      Promise.resolve(
        query?.limit === 200
          ? Object.assign([...FIRST, ...failed], { more: false, faults: 5, faultsFloor: false })
          : Object.assign([...FIRST], { more: true, faults: 3, faultsFloor: true }),
      ),
    );
    mount();
    await waitFor(() =>
      expect(bell()).toHaveAccessibleName('Notifications, 18 need you, 5 faults. 3 shadow hits to review'),
    );
    // A dismissal on this page leaves the number at once.
    act(() => void dismissNotification('inv-failed:F0'));
    await waitFor(() =>
      expect(bell()).toHaveAccessibleName('Notifications, 18 need you, 4 faults. 3 shadow hits to review'),
    );
  });

  it('states a minimum when the server left a part of the window out', async () => {
    serve(() => Promise.resolve(list([...FIRST, FAILED], true)));
    mount();
    await waitFor(() =>
      expect(bell()).toHaveAccessibleName('Notifications, 18 need you, 1 or more faults. 3 shadow hits to review'),
    );
    fireEvent.click(bell());
    await waitFor(() =>
      expect(screen.getByTestId('notif-summary').textContent).toBe('12 loaded of 25+ notifications'),
    );
  });

  // The server lists 200 rows at most, so 200 threats hid the fault from that
  // read too (review 3 of shell-bell, SS-03).
  describe('and that the 200 rows of the server leave out too', () => {
    const MANY = Array.from({ length: 200 }, (_, i) => row(`inv-done:T${i}`, 'danger', `Verdict true_positive: T${i}`));
    const counted = (faults: number, faultsFloor = false) =>
      vi.mocked(getNotifications).mockImplementation((query) =>
        Promise.resolve(Object.assign(MANY.slice(0, query?.limit ?? 12), { more: true, faults, faultsFloor })),
      );

    it('shows "!" from the count of the server, and says how to reach the fault', async () => {
      counted(1);
      mount();
      await waitFor(() => expect(mark()?.textContent).toBe('!'));
      expect(bell()).toHaveAccessibleName('Notifications, 18 need you, 1 fault. 3 shadow hits to review');
      fireEvent.click(bell());
      await waitFor(() =>
        expect(within(panel()).getByTestId('bell-faults-beyond').textContent).toBe(
          '1 fault is after the 200 notifications that this list can load. Dismiss notifications to load it.',
        ),
      );
      // Show more does not load it, so no line says so.
      expect(within(panel()).queryByTestId('bell-faults-below')).toBeNull();
    });

    it('states a minimum when the server states one', async () => {
      counted(50, true);
      mount();
      await waitFor(() =>
        expect(bell()).toHaveAccessibleName('Notifications, 18 need you, 50 or more faults. 3 shadow hits to review'),
      );
    });

    // The read of 12 rows has a cap of 3 failed investigations, and the read of
    // 200 rows one of 50. The bell took the mark of the first read (review 1).
    it('takes the count of the 200 rows, whose limit is higher', async () => {
      vi.mocked(getNotifications).mockImplementation((query) =>
        Promise.resolve(
          Object.assign(MANY.slice(0, query?.limit ?? 12), {
            more: true,
            faults: query?.limit === 200 ? 5 : 3,
            faultsFloor: query?.limit !== 200,
          }),
        ),
      );
      mount();
      await waitFor(() =>
        expect(bell()).toHaveAccessibleName('Notifications, 18 need you, 5 faults. 3 shadow hits to review'),
      );
    });

    it('states a minimum when only the 200 rows state one', async () => {
      vi.mocked(getNotifications).mockImplementation((query) =>
        Promise.resolve(
          Object.assign(MANY.slice(0, query?.limit ?? 12), {
            more: true,
            faults: query?.limit === 200 ? 51 : 3,
            faultsFloor: true,
          }),
        ),
      );
      mount();
      await waitFor(() =>
        expect(bell()).toHaveAccessibleName('Notifications, 18 need you, 51 or more faults. 3 shadow hits to review'),
      );
    });

    it('NEGATIVE CONTROL: a count of 0 gives no mark', async () => {
      counted(0);
      mount();
      await waitFor(() => expect(wide()).toHaveLength(1));
      expect(mark()).toBeNull();
    });
  });

  it('offers no Show more that loads nothing, and does not call a cut window empty', async () => {
    vi.mocked(getNotifications).mockResolvedValue(list([], true));
    mount();
    fireEvent.click(bell());
    await waitFor(() =>
      expect(panel()).toHaveTextContent('No notification is loaded. More notifications can exist, but this list cannot load them.'),
    );
    expect(within(panel()).queryByRole('button', { name: 'Show more' })).toBeNull();
  });

  it('says that Show more loads notifications when the first rows are all dismissed', async () => {
    vi.mocked(getNotifications).mockImplementation((query) =>
      Promise.resolve(query?.limit === 200 ? list([FAILED]) : list([], true)),
    );
    mount();
    await waitFor(() => expect(mark()?.textContent).toBe('!'));
    fireEvent.click(bell());
    expect(panel()).toHaveTextContent('No notification is loaded. Select Show more to load more.');
    fireEvent.click(within(panel()).getByRole('button', { name: 'Show more' }));
    await waitFor(() => expect(panel()).toHaveTextContent('Triage failed, no verdict: B'));
    expect(within(panel()).queryByRole('button', { name: 'Show more' })).toBeNull();
  });

  it('keeps the mark and Show more while the read after a press is open', async () => {
    serve(() => Promise.resolve(list([...FIRST, FAILED], true)));
    mount();
    await waitFor(() => expect(mark()?.textContent).toBe('!'));
    fireEvent.click(bell());
    vi.mocked(getNotifications).mockImplementation(() => new Promise(() => {}));
    await act(async () => {
      fireEvent.click(within(panel()).getByRole('button', { name: 'Show more' }));
    });
    expect(mark()?.textContent).toBe('!');
    expect(within(panel()).getByRole('button', { name: 'Show more' })).toBeInTheDocument();
  });

  it('drops the mark after a dismissal of the fault', async () => {
    serve(() => Promise.resolve(list([...FIRST, FAILED])));
    mount();
    await waitFor(() => expect(mark()).not.toBeNull());
    act(() => dismissNotification(FAILED.id));
    await waitFor(() => expect(mark()).toBeNull());
  });

  it('NEGATIVE CONTROL: no fault in the window gives no mark', async () => {
    serve(() => Promise.resolve(list([...FIRST, FORMED])));
    mount();
    await waitFor(() => expect(wide()).toHaveLength(1));
    await waitFor(() => expect(bell()).toHaveAccessibleName('Notifications, 18 need you. 3 shadow hits to review'));
    expect(mark()).toBeNull();
  });

  it('NEGATIVE CONTROL: a whole list starts no second read', async () => {
    vi.mocked(getNotifications).mockResolvedValue(list([THREAT, DOWN]));
    mount();
    await waitFor(() => expect(mark()).not.toBeNull());
    expect(wide()).toHaveLength(0);
  });
});

// AL-34: the page said "43+ detections" and the menu said 49 with no mark.
describe('the count of the alert groups after an incomplete read', () => {
  it.each([
    ['the grid left a part out', { alert_incomplete: true }],
    ['the read stopped at the group limit', { alert_floor: true }],
  ])('prints the plus on the badge and on the line of the bell when %s', async (_, flag) => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...COUNT, ...flag });
    mount();
    await waitFor(() => expect(screen.getByTestId('sidebar-needs-you-alerts').textContent).toBe('9+'));
    expect(screen.getByTestId('sidebar-needs-you-alerts').closest('a')).toHaveAccessibleName(
      'Alerts, 9 or more need you',
    );
    act(() => bell().click());
    expect(screen.getByTestId('needs-you-part-untriaged_groups').textContent).toBe(
      '9+ alert groups have no verdict, last 7 days',
    );
    // The heading holds the alert groups too.
    expect(screen.getByTestId('needs-you-housekeeping-heading').textContent).toBe('Housekeeping9+');
    // The other parts hold no alert group.
    expect(screen.getByTestId('sidebar-needs-you-total').textContent).toBe('18');
  });

  it('NEGATIVE CONTROL: a whole read prints no plus', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...COUNT, alert_incomplete: false });
    mount();
    await waitFor(() => expect(screen.getByTestId('sidebar-needs-you-alerts').textContent).toBe('9'));
    expect(screen.getByTestId('sidebar-needs-you-alerts').closest('a')).toHaveAccessibleName('Alerts, 9 need you');
  });

  it('NEGATIVE CONTROL: a failed read stays unknown', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...COUNT,
      alert_incomplete: true,
      untriaged_groups: null,
      unknown: ['untriaged_groups'],
    });
    mount();
    await waitFor(() => expect(screen.getByTestId('sidebar-needs-you-alerts').textContent).toBe('?'));
  });
});

// CI-25, HHC-33: one form, "waits on you".
it('says that an action waits on you in the hover of Investigations', async () => {
  mount();
  await waitFor(() =>
    expect(screen.getByText('Investigations').closest('a')?.title).toContain('a recommended action that waits on you'),
  );
});

// SS-37, decision D-32: on the rail an amber "3" read as 3 items that wait.
describe('the system mark of the rail', () => {
  it('shows "!" and keeps the number in the name of the link', async () => {
    localStorage.setItem('soc-ai:navCollapsed', '1');
    vi.mocked(getPreflight).mockResolvedValue({
      status: 'amber', failing: 1, warned: 2, checked_at: '2026-12-25T00:00:00+00:00',
    } as never);
    mount();
    expect((await screen.findByTestId('sidebar-system-warnings')).textContent).toBe('!');
    expect(screen.getByRole('link', { name: 'Status, 3 system warnings' })).toBeInTheDocument();
  });
});

// obs-5: the press removed its own button, and the focus was on the body.
describe('the focus after a press in the bell panel', () => {
  const press = async (name: string | RegExp) => {
    mount();
    await waitFor(() => expect(getNotifications).toHaveBeenCalled());
    fireEvent.click(bell());
    const button = await within(panel()).findByRole<HTMLButtonElement>('button', { name });
    await waitFor(() => expect(button.disabled).toBe(false));
    button.focus();
    return button;
  };

  it.each([['Dismiss all 25 of the last 24 hours'], ['Mark 3 shadow hits read']])(
    'stays in the panel after "%s"',
    async (name) => {
      const button = await press(name);
      fireEvent.click(button);
      await waitFor(() => expect(panel()).toHaveFocus());
      // Escape still closes the panel and gives the focus to the bell.
      fireEvent.keyDown(panel(), { key: 'Escape' });
      expect(bell()).toHaveFocus();
    },
  );
});

// WK-25: "Hosts / machine" on the page of prn-01.corp.example.com at 390 px.
describe('the breadcrumb of a machine whose name does not fit', () => {
  const KEY = 'agent:0000-1';
  const NAME = 'prn-01.corp.example.com';
  function Name({ name }: { name: string | null }) {
    const { setCrumbName } = useShell();
    useEffect(() => setCrumbName(name ? { key: KEY, name } : null), [name, setCrumbName]);
    return null;
  }
  // jsdom has no layout: the bar overflows while its text holds the name.
  const narrow = (over: (text: string) => boolean) =>
    Object.defineProperty(HTMLElement.prototype, 'scrollWidth', {
      configurable: true,
      get(this: HTMLElement) {
        return this.dataset.testid === 'topbar' && over(this.textContent ?? '') ? 500 : 0;
      },
    });
  afterEach(() => {
    delete (HTMLElement.prototype as { scrollWidth?: number }).scrollWidth;
  });

  it('shows "Hosts" alone, and its hover text holds the name', async () => {
    narrow((text) => text.includes(NAME));
    mount(`/hosts/${encodeURIComponent(KEY)}`, <Name name={NAME} />);
    await waitFor(() => expect(screen.getByTestId('topbar-crumb').title).toBe(NAME));
    expect(screen.queryByTestId('topbar-crumb2')).toBeNull();
    expect(screen.getByTestId('topbar-breadcrumb').textContent).toBe('Hosts');
  });

  it('NEGATIVE CONTROL: a name that fits shows', async () => {
    narrow(() => false);
    mount(`/hosts/${encodeURIComponent(KEY)}`, <Name name={NAME} />);
    await waitFor(() => expect(screen.getByTestId('topbar-crumb2').textContent).toBe(NAME));
  });

  it('NEGATIVE CONTROL: with no name yet, the word stands for the raw key', async () => {
    mount(`/hosts/${encodeURIComponent(KEY)}`, <Name name={null} />);
    expect((await screen.findByTestId('topbar-crumb2')).textContent).toBe('machine');
  });
});
