// The sidebar has seven entries (design refresh 2026-11-22): six pages of the
// analyst, then one Operator entry. The Operator entry opens Status, shows the
// count of system warnings and folds its pages. The groups were "Analyst" and
// "Operator" with a Dashboard entry, and a folded Operator group hid each
// failure (usability study 2026-11-22, E8). Regression coverage for: the
// seven entries and their order, pages folded by default, the chevron that
// shows them and stores the choice, the pages shown on a route of the group,
// the warning count, and the icon rail that hides no page.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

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

import { getHealth, getPreflight } from '../lib/api';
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
  it('shows seven entries in the order of the design, with the Operator pages folded', async () => {
    renderAt('/alerts');

    const operator = await screen.findByTestId('sidebar-operator');
    expect(operator.textContent).toBe('Operator');
    expect(operator.getAttribute('href')).toBe('/operate');
    // The count read fails in this file, so each badge reads "?". A badge is
    // a link of its own and no entry.
    const names = screen
      .getAllByRole('link')
      .map((l) => l.textContent?.trim() ?? '')
      .filter((t) => t !== '?');
    expect(names.slice(0, 7)).toEqual(['Needs you', 'Campaigns', 'Alerts', 'Investigations', 'Hosts', 'Hunts', 'Operator']);
    // The Dashboard is gone, and the group heading with it.
    expect(screen.queryByRole('link', { name: 'Dashboard' })).toBeNull();
    expect(screen.queryByText('Analyst')).toBeNull();
    // The pages of the operator stay folded until the entry is opened.
    expect(screen.queryByRole('link', { name: 'Settings' })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Runbooks' })).not.toBeInTheDocument();
  });

  it('shows the Operator pages on a press of the chevron and stores the choice', async () => {
    renderAt('/alerts');

    const chevron = await screen.findByRole('button', { name: 'Show the Operator pages' });
    expect(screen.queryByRole('link', { name: 'Settings' })).not.toBeInTheDocument();

    fireEvent.click(chevron);

    expect(await screen.findByRole('link', { name: 'Settings' })).toBeInTheDocument();
    // The whole record of notifications is a page of the operator.
    expect(screen.getByRole('link', { name: 'Notifications' }).getAttribute('href')).toBe('/notifications');
    expect(localStorage.getItem(OPERATE_KEY)).toBe('0');
    expect(screen.getByRole('button', { name: 'Hide the Operator pages' })).toBeInTheDocument();
  });

  it('shows the Operator pages when the active route is one of them', async () => {
    renderAt('/config');

    // No press: the current page is a page of the group.
    expect(await screen.findByRole('link', { name: 'Settings' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Runbooks' })).toBeInTheDocument();
  });

  // E8: a folded group hid each failure. The entry states the count.
  it('counts the system warnings on the Operator entry, and links the count to Status', async () => {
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
    expect(mark.textContent).toBe('3');
    expect(mark.getAttribute('href')).toBe('/operate');
    expect(mark.getAttribute('aria-label')).toBe('3 system warnings. Open Status.');
    expect(mark.getAttribute('title')).toBe(
      'The grid is not reachable. 2 setup checks warn. Select the mark to open Status.',
    );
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
      await waitFor(() => expect(screen.queryByText('Operator')).not.toBeInTheDocument());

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
    // bare triangle and a count that overlapped the wrench. It is now the
    // count badge of every other rail entry.
    it('shows the system warnings as the count badge of the rail', async () => {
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
      expect(mark.textContent).toBe('3');
      expect(mark.getAttribute('aria-label')).toBe('3 system warnings. Open Status.');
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
  // of the Operator entry, so it is in no row of the analyst entries.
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
