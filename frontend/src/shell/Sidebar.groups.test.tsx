// The sidebar has seven entries (design refresh 2026-11-22): six pages of the
// analyst, then one Operations entry. The Operations entry opens Status, shows the
// count of system warnings and folds its pages. The groups were "Analyst" and
// "Operator" with a Dashboard entry, and a folded Operator group hid each
// failure (usability study 2026-11-22, E8). Regression coverage for: the
// seven entries and their order, pages folded by default, the chevron that
// shows them and stores the choice, the pages shown on a route of the group,
// the warning count, and the icon rail that hides no page.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getMe: vi.fn(() => Promise.resolve({ username: 'analyst', role: 'analyst', status: '' })),
  getAbout: vi.fn(() =>
    Promise.resolve({
      version: '1.2.8',
      repo_url: 'https://github.com/nuk3s/soc-ai',
      license: 'Apache-2.0',
      update_check_enabled: false,
    }),
  ),
  getNeedsYouCount: vi.fn(() => Promise.reject(new Error('not in this test'))),
  getHealth: vi.fn(),
  getPreflight: vi.fn(),
}));

import { ApiError, getHealth, getMe, getPreflight } from '../lib/api';
import { SessionProvider } from './Session';
import { ShellProvider } from './ShellContext';
import { Sidebar } from './Sidebar';

const NAV_KEY = 'soc-ai:navCollapsed';
const OPERATE_KEY = 'soc-ai:navOperateCollapsed';

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <ShellProvider>
        <Sidebar />
      </ShellProvider>
    </MemoryRouter>,
  );
}

const UP = { ok: true, detail: 'ok' };

beforeEach(() => {
  localStorage.clear();
  vi.mocked(getHealth).mockReset().mockResolvedValue({ es: UP, llm: UP, so: UP, pcap: null } as never);
  vi.mocked(getPreflight)
    .mockReset()
    .mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-11-22T00:00:00+00:00' });
});

describe('Sidebar entries of the operator', () => {
  it('shows seven entries in the order of the design, with the Operations pages folded', async () => {
    renderAt('/alerts');

    const operator = await screen.findByTestId('sidebar-operator');
    expect(operator.textContent).toBe('Operations');
    expect(operator.getAttribute('href')).toBe('/operate');
    // The count read fails in this file, so a badge reads "?". It is a part
    // of the text of its entry.
    const names = screen.getAllByRole('link').map((l) => l.textContent?.trim().replace(/\?$/, '') ?? '');
    expect(names.slice(0, 7)).toEqual(['Needs you', 'Campaigns', 'Alerts', 'Investigations', 'Hosts', 'Hunts', 'Operations']);
    // The Dashboard is gone, and the group heading with it.
    expect(screen.queryByRole('link', { name: 'Dashboard' })).toBeNull();
    expect(screen.queryByText('Analyst')).toBeNull();
    // The pages of the operator stay folded until the entry is opened.
    expect(screen.queryByRole('link', { name: 'Settings' })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Runbooks' })).not.toBeInTheDocument();
  });

  it('shows the Operations pages on a press of the chevron and stores the choice', async () => {
    renderAt('/alerts');

    const chevron = await screen.findByRole('button', { name: 'Show the Operations pages' });
    expect(screen.queryByRole('link', { name: 'Settings' })).not.toBeInTheDocument();

    fireEvent.click(chevron);

    expect(await screen.findByRole('link', { name: 'Settings' })).toBeInTheDocument();
    // The whole record of notifications is a page of the operator.
    expect(screen.getByRole('link', { name: 'Notifications' }).getAttribute('href')).toBe('/notifications');
    expect(localStorage.getItem(OPERATE_KEY)).toBe('0');
    expect(screen.getByRole('button', { name: 'Hide the Operations pages' })).toBeInTheDocument();
  });

  it('shows the Operations pages when the active route is one of them', async () => {
    renderAt('/config');

    // No press: the current page is a page of the group.
    expect(await screen.findByRole('link', { name: 'Settings' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Runbooks' })).toBeInTheDocument();
  });

  // E8: a folded group hid each failure. The entry states the count.
  it('counts the system warnings on the Operations entry, in the one link to Status', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      es: { ok: false, detail: 'connection refused' },
      llm: UP,
      so: UP,
      pcap: null,
    } as never);
    vi.mocked(getPreflight).mockResolvedValue({
      status: 'green',
      failing: 0,
      warned: 2,
      checked_at: '2026-11-22T00:00:00+00:00',
    });
    renderAt('/alerts');

    const mark = await screen.findByTestId('sidebar-system-warnings');
    // The 2 checks that warn stay in Setup health while the grid is down (D-33).
    expect(mark.textContent).toBe('1');
    // The mark is text of the entry (panel 1.6.2, O13).
    const operator = screen.getByTestId('sidebar-operator');
    expect(mark.closest('a')).toBe(operator);
    expect(operator.getAttribute('href')).toBe('/operate');
    expect(within(screen.getByRole('navigation')).getAllByRole('link').filter((l) => l.getAttribute('href') === '/operate')).toEqual([operator]);
    expect(operator).toHaveAccessibleName('Operations, 1 system warning');
    expect(operator.getAttribute('title')).toBe('Elasticsearch is not reachable. Setup health lists the checks that fail or warn.');
    expect(mark.getAttribute('aria-hidden')).toBe('true');
    expect(mark.getAttribute('title')).toBeNull();
    // The chevron folds the pages, so it stays out of the link.
    expect(operator.contains(screen.getByRole('button', { name: 'Show the Operations pages' }))).toBe(false);
    // A dependency that is down is a fault, so the mark is red, as the
    // health pill is (walk 2026-12-12).
    expect(mark.className).toContain('text-danger');
    expect(mark.className).not.toContain('text-warn');
    // The expanded entry keeps the triangle mark (shell-f15).
    expect(mark.querySelector('svg')).not.toBeNull();
  });

  // NEGATIVE CONTROL. No warning, no mark.
  it('shows no mark when each dependency answers and each check passes', async () => {
    renderAt('/alerts');
    await screen.findByTestId('sidebar-operator');
    await waitFor(() => expect(getPreflight).toHaveBeenCalled());
    expect(screen.queryByTestId('sidebar-system-warnings')).toBeNull();
  });

  it('NEGATIVE CONTROL: setup warnings with each dependency up keep the amber mark', async () => {
    vi.mocked(getHealth).mockResolvedValue({ es: UP, llm: UP, so: UP, pcap: null } as never);
    vi.mocked(getPreflight).mockResolvedValue({
      status: 'green',
      failing: 0,
      warned: 2,
      checked_at: '2026-11-22T00:00:00+00:00',
    });
    renderAt('/alerts');
    const mark = await screen.findByTestId('sidebar-system-warnings');
    expect(mark.textContent).toBe('2');
    expect(mark.className).toContain('text-warn');
    expect(mark.className).not.toContain('danger');
  });

  describe('icon rail', () => {
    beforeEach(() => {
      localStorage.setItem(NAV_KEY, '1');
    });

    it('shows all items regardless of group collapse', async () => {
      renderAt('/alerts');

      // The rail shows no label and no entry of the group.
      await waitFor(() => expect(screen.queryByText('Operations')).not.toBeInTheDocument());

      // Operate's own group-collapse state is still default-collapsed here,
      // yet every item — including the ones the group would otherwise fold —
      // renders as an icon-only link in the 64px rail.
      // The rail names each link (walk 3, shell-x14: the fast tip replaced
      // the native title on the rail).
      expect(screen.getByRole('link', { name: /^Settings/ })).toBeInTheDocument();
      expect(screen.getByRole('link', { name: /^Runbooks/ })).toBeInTheDocument();
      expect(screen.getByRole('link', { name: /^Backtest/ })).toBeInTheDocument();
      expect(screen.getByRole('link', { name: /^Status/ })).toBeInTheDocument();
    });

    // shell-f15 (review 2026-12-05): on the rail the system warning was a
    // bare triangle and a count that overlapped the wrench. It has the chip of
    // the count badges. It prints "!", because a number read as a work count
    // (dogfood 2026-12-25, SS-37, decision D-32).
    it('shows the system warnings as "!" in the chip of the rail', async () => {
      vi.mocked(getHealth).mockResolvedValue({
        es: { ok: false, detail: 'connection refused' },
        llm: UP,
        so: UP,
        pcap: null,
      } as never);
      vi.mocked(getPreflight).mockResolvedValue({
        status: 'green',
        failing: 0,
        warned: 2,
        checked_at: '2026-11-22T00:00:00+00:00',
      });
      renderAt('/alerts');
      const mark = await screen.findByTestId('sidebar-system-warnings');
      expect(mark.textContent).toBe('!');
      // One link to Status, and the mark is text of it (panel 1.6.2, O13).
      const status = screen.getByRole('link', { name: 'Status, 1 system warning' });
      expect(mark.closest('a')).toBe(status);
      expect(mark.getAttribute('aria-hidden')).toBe('true');
      expect(mark.getAttribute('title')).toBeNull();
      const cls = mark.className.split(/\s+/);
      // The grid is down: a fault, in red (walk 2026-12-12).
      for (const c of ['rounded-chip', 'px-0.5', 'text-micro', 'bg-danger/[0.08]', 'text-danger']) expect(cls).toContain(c);
      // NEGATIVE CONTROL: no triangle on the rail.
      expect(mark.querySelector('svg')).toBeNull();
      // The same wrapper and offset as the count badges.
      expect(mark.parentElement?.className).toContain('left-[calc(50%+3px)]');
    });
  });
});

describe('Sidebar entries', () => {
  // The bell opens the newest rows. The page of the whole record is a page
  // of the Operations entry, so it is in no row of the analyst entries.
  it('has no Notifications entry among the analyst entries', async () => {
    renderAt('/alerts');
    await screen.findByTestId('sidebar-operator');
    expect(screen.queryByRole('link', { name: 'Notifications' })).toBeNull();
  });

  // A lead lives on the Hunts page.
  it('marks Hunts active on a lead page', async () => {
    renderAt('/leads/18');
    const hunts = await screen.findByRole('link', { name: /^Hunts/ });
    expect(hunts.querySelector('span')?.getAttribute('style')).toContain('rgb(var(--accent))');
    // NEGATIVE CONTROL. Alerts is not lit on a lead page.
    const alerts = screen.getByRole('link', { name: /^Alerts/ });
    expect(alerts.querySelector('span')?.getAttribute('style')).not.toContain('rgb(var(--accent))');
  });

  // The campaign is the unit of work (owner, 2026-11-14). Campaigns has its
  // own item, directly after the queue, and the campaign pages light it.
  it('has a Campaigns item directly after Needs you, lit on the campaign pages', async () => {
    for (const at of ['/campaigns', '/campaigns/7']) {
      const { unmount } = renderAt(at);
      const campaigns = await screen.findByRole('link', { name: /^Campaigns/ });
      expect(campaigns).toHaveAttribute('href', '/campaigns');
      expect(campaigns.querySelector('span')?.getAttribute('style')).toContain('rgb(var(--accent))');
      const names = screen
        .getAllByRole('link')
        .map((l) => l.textContent?.trim() ?? '')
        .filter((t) => /^(Needs you|Campaigns|Alerts)/.test(t));
      expect(names.slice(0, 3).map((t) => t.match(/^(Needs you|Campaigns|Alerts)/)?.[1])).toEqual([
        'Needs you',
        'Campaigns',
        'Alerts',
      ]);
      // NEGATIVE CONTROL. Hunts and Hosts are not lit on a campaign page.
      const hunts = screen.getByRole('link', { name: /^Hunts/ });
      expect(hunts.querySelector('span')?.getAttribute('style')).not.toContain('rgb(var(--accent))');
      const hosts = screen.getByRole('link', { name: /^Hosts/ });
      expect(hosts.querySelector('span')?.getAttribute('style')).not.toContain('rgb(var(--accent))');
      unmount();
    }
  });

  it('does not light Campaigns on the Hunts page', async () => {
    renderAt('/hunts');
    const campaigns = await screen.findByRole('link', { name: /^Campaigns/ });
    expect(campaigns.querySelector('span')?.getAttribute('style')).not.toContain('rgb(var(--accent))');
  });

  it('reads the wordmark as soc-ai', async () => {
    renderAt('/alerts');
    await screen.findByTestId('sidebar-operator');
    expect(screen.getByText((_, el) => el?.textContent === 'soc-ai' && el.className.includes('font-mono'))).toBeTruthy();
  });
});

// Walk 3 (2026-12-06, shell-x14): the collapsed rail showed a label only
// through the slow native title, so the wrench (Status) and the gear
// (Settings) were a guess. A tip with the label shows on hover and on focus.
describe('the label tip of the collapsed rail', () => {
  it('shows the label of an entry on hover and on focus, and hides it after', async () => {
    localStorage.setItem(NAV_KEY, '1');
    renderAt('/needs-you');
    const link = await screen.findByRole('link', { name: /^Hosts/ });
    expect(screen.queryByTestId('rail-tip')).toBeNull();
    fireEvent.mouseEnter(link);
    expect((await screen.findByTestId('rail-tip')).textContent).toBe('Hosts');
    fireEvent.mouseLeave(link);
    await waitFor(() => expect(screen.queryByTestId('rail-tip')).toBeNull());
    fireEvent.focus(link);
    expect((await screen.findByTestId('rail-tip')).textContent).toBe('Hosts');
  });

  // NEGATIVE CONTROL: the wide sidebar shows each label, so no tip shows.
  it('shows no tip in the wide sidebar', async () => {
    renderAt('/needs-you');
    const link = await screen.findByRole('link', { name: /^Hosts/ });
    fireEvent.mouseEnter(link);
    fireEvent.focus(link);
    expect(screen.queryByTestId('rail-tip')).toBeNull();
  });
});

// Item O11 of the panel on 1.6.2: an analyst saw "Settings" in the menu, and
// the page then refused the read. The warning mark counted setup checks that
// only an admin can read or repair.
describe('the Operations group for a role', () => {
  const twoSetupWarnings = {
    status: 'green',
    failing: 0,
    warned: 2,
    checked_at: '2026-11-22T00:00:00+00:00',
  } as const;

  function renderAs(role: string) {
    vi.mocked(getMe).mockResolvedValue({ username: 'casey', role, status: '' } as never);
    return render(
      <MemoryRouter initialEntries={['/operate']}>
        <SessionProvider>
          <ShellProvider>
            <Sidebar />
          </ShellProvider>
        </SessionProvider>
      </MemoryRouter>,
    );
  }
  // The version line shows after /me and /about, so the role is known then.
  const settled = () => screen.findByRole('link', { name: /^About soc-ai/ });

  afterEach(() => {
    vi.mocked(getMe).mockReset().mockResolvedValue({ username: 'analyst', role: 'analyst', status: '' } as never);
  });

  it.each([
    ['the open group', '0'],
    ['the rail', '1'],
  ])('shows no Settings entry to an analyst in %s, and keeps the other pages', async (_, rail) => {
    localStorage.setItem(NAV_KEY, rail);
    renderAs('analyst');
    await settled();
    expect(screen.getByRole('link', { name: /^Runbooks/ })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /^Backtest/ })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /^Settings/ })).toBeNull();
  });

  it.each(['admin', 'demo'])('NEGATIVE CONTROL: keeps the Settings entry for the role %s', async (role) => {
    renderAs(role);
    await settled();
    expect(screen.getByRole('link', { name: 'Settings' })).toHaveAttribute('href', '/config');
  });

  it('NEGATIVE CONTROL: keeps the Settings entry when the /me read fails', async () => {
    // The role is unknown, and the visitor can be an admin.
    vi.mocked(getMe).mockRejectedValue(new ApiError('The server failed.', 500));
    render(
      <MemoryRouter initialEntries={['/operate']}>
        <SessionProvider>
          <ShellProvider>
            <Sidebar />
          </ShellProvider>
        </SessionProvider>
      </MemoryRouter>,
    );
    await settled();
    expect(screen.getByRole('link', { name: 'Settings' })).toBeInTheDocument();
  });

  it('counts no setup check for an analyst', async () => {
    vi.mocked(getPreflight).mockResolvedValue(twoSetupWarnings);
    renderAs('analyst');
    await settled();
    // The hover text states the read, so the answers are in.
    await waitFor(() =>
      expect(screen.getByTestId('sidebar-operator').getAttribute('title')).toBe('Each dependency answers.'),
    );
    expect(screen.queryByTestId('sidebar-system-warnings')).toBeNull();
  });

  it('counts a dependency that is down for an analyst, and names only that', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      es: { ok: false, detail: 'connection refused' },
      llm: UP,
      so: UP,
      pcap: null,
    } as never);
    vi.mocked(getPreflight).mockResolvedValue(twoSetupWarnings);
    renderAs('analyst');
    const mark = await screen.findByTestId('sidebar-system-warnings');
    await waitFor(() => expect(mark.textContent).toBe('1'));
    expect(screen.getByTestId('sidebar-operator').getAttribute('title')).toBe('Elasticsearch is not reachable.');
    expect(mark.className).toContain('text-danger');
  });

  it('NEGATIVE CONTROL: counts the setup checks for an admin', async () => {
    vi.mocked(getPreflight).mockResolvedValue(twoSetupWarnings);
    renderAs('admin');
    const mark = await screen.findByTestId('sidebar-system-warnings');
    expect(mark.textContent).toBe('2');
  });
});
