// The badges on the Alerts, Investigations and Hunts items count what waits on
// the analyst. Each badge is a part of the one needs-you count that the
// Dashboard tile and the bell state, so the badges add up to that number. At
// zero there is no badge: a standing "0" teaches the eye to skip the spot where
// the number will be. A failed read is not a zero.
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getMe: vi.fn(() => Promise.resolve({ username: 'analyst', role: 'analyst', status: '' })),
  getAbout: vi.fn(() =>
    Promise.resolve({
      version: '1.5.1',
      repo_url: 'https://github.com/nuk3s/soc-ai',
      license: 'Apache-2.0',
      update_check_enabled: false,
    }),
  ),
  getNeedsYouCount: vi.fn(),
}));

import { emitNeedsYouChanged, getNeedsYouCount, type NeedsYouCount } from '../lib/api';
import { ShellProvider } from './ShellContext';
import { Sidebar } from './Sidebar';

function count(parts: Partial<NeedsYouCount>): NeedsYouCount {
  const base: NeedsYouCount = {
    leads_needing_decision: 0,
    unread_shadow_hits: 0,
    untriaged_groups: 0,
    needs_more_info: 0,
    pending_actions: 0,
    total: 0,
    unknown: [],
    alert_window: '7d',
    verdict_window: '30d',
    alert_floor: false,
    ...parts,
  };
  const keys = [
    'leads_needing_decision',
    'unread_shadow_hits',
    'untriaged_groups',
    'needs_more_info',
    'pending_actions',
  ] as const;
  base.total = keys.reduce((sum, k) => sum + (base[k] ?? 0), 0);
  return base;
}

function mount() {
  return render(
    <MemoryRouter initialEntries={['/alerts']}>
      <ShellProvider>
        <Sidebar />
      </ShellProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  localStorage.clear();
  vi.mocked(getNeedsYouCount).mockReset();
});

// Production review 2026-11-12 (ui-core 4 and 7): the Hunts badge said 241
// for 233 unread hits and 8 leads, and the Investigations badge said 39 over a
// list of 64 other rows. Each badge now counts decisions and is a link to the
// list it counts. The hits have a grey badge of their own.
describe('Sidebar needs-you badges', () => {
  it('counts the leads on the Hunts item, and names the hits in the hover text', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(
      count({ unread_shadow_hits: 236, leads_needing_decision: 1 }),
    );
    mount();
    const badge = await screen.findByTestId('sidebar-needs-you');
    expect(badge.textContent).toBe('1');
    expect(badge.getAttribute('title')).toBe(
      'Leads that wait on a decision. Select the badge to open them in Needs you.',
    );
    // QU3: a decision badge opens the queue with its type filter.
    expect(badge.getAttribute('href')).toBe('/needs-you?type=lead');
    expect(badge.getAttribute('data-tone')).toBe('waits');
    // Review N2: Hunts showed "1 236" with no words. The hits have no badge.
    // Their words are in the hover text and in the name of the entry.
    expect(screen.queryByTestId('sidebar-review-hits')).toBeNull();
    const link = screen.getByText('Hunts').closest('a')!;
    expect(link.getAttribute('title')).toBe('Hunts. 236 shadow hits to review.');
    expect(link).toHaveAccessibleName('Hunts, 1 needs you, 236 shadow hits to review');
    // The badges sit beside the nav link. A link in a link is no link.
    expect(link.contains(badge)).toBe(false);
  });

  it('shows one badge at most on each entry', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...count({ unread_shadow_hits: 5, leads_needing_decision: 2 }),
      rules_waiting: 6,
    });
    mount();
    await screen.findByTestId('sidebar-needs-you');
    for (const label of ['Needs you', 'Campaigns', 'Alerts', 'Investigations', 'Hosts', 'Hunts']) {
      const row = screen.getByText(label).closest('a')!.parentElement!;
      expect(row.querySelectorAll('[data-tone]').length).toBeLessThanOrEqual(1);
    }
    expect(screen.queryByTestId('sidebar-needs-you-rules')).toBeNull();
    expect(screen.getByText('Needs you').closest('a')!.getAttribute('title')).toBe(
      'Needs you. 6 rules with open false positives.',
    );
  });

  it('shows no badge on Hunts when only hits wait', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(count({ unread_shadow_hits: 236 }));
    mount();
    await waitFor(() =>
      expect(screen.getByText('Hunts').closest('a')!.getAttribute('title')).toBe('Hunts. 236 shadow hits to review.'),
    );
    expect(screen.queryByTestId('sidebar-review-hits')).toBeNull();
    expect(screen.queryByTestId('sidebar-needs-you')).toBeNull();
  });

  it('NEGATIVE CONTROL: an entry with no review count keeps its label as the hover text', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(count({ leads_needing_decision: 2 }));
    mount();
    await screen.findByTestId('sidebar-needs-you');
    expect(screen.getByText('Hunts').closest('a')!.getAttribute('title')).toBe('Hunts');
  });

  it('counts alert groups with no verdict on the Alerts item, with the window', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(count({ untriaged_groups: 3 }));
    mount();
    const badge = await screen.findByTestId('sidebar-needs-you-alerts');
    expect(badge.textContent).toBe('3');
    expect(badge.getAttribute('title')).toBe(
      'Alert groups with no verdict in the last 7 days. The count hides acknowledged groups. Select the badge to open them in Needs you.',
    );
    expect(badge.getAttribute('href')).toBe('/needs-you?type=alerts');
  });

  it('counts the runs of the Needs you view on the Investigations item, and opens it', async () => {
    // Two runs: one needs more info, one holds two actions.
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...count({ needs_more_info: 1, pending_actions: 2 }),
      investigations_waiting: 2,
    });
    mount();
    const badge = await screen.findByTestId('sidebar-needs-you-investigations');
    expect(badge.textContent).toBe('2');
    expect(badge.getAttribute('href')).toBe('/needs-you?type=investigation');
    // Negative control: a window of days keeps its number of days.
    expect(badge.getAttribute('title')).toContain('waits for you, in the last 30 days.');
  });

  it('states the scope of the Investigations badge in words when the window is all', async () => {
    // Round 3 part 2, P3: the tooltip read "in the last all".
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...count({ needs_more_info: 1 }),
      investigations_waiting: 1,
      verdict_window: 'all',
    });
    mount();
    const title = (await screen.findByTestId('sidebar-needs-you-investigations')).getAttribute('title') ?? '';
    expect(title).toContain('waits for you, at any age.');
    expect(title).not.toContain('the last all');
  });

  it('sums the two parts on an older server that sends no run count', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(count({ needs_more_info: 2, pending_actions: 1 }));
    mount();
    expect((await screen.findByTestId('sidebar-needs-you-investigations')).textContent).toBe('3');
  });

  it('counts the campaigns with no decision on the Campaigns item, and opens them', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...count({}), campaigns: 2, decisions: 2 });
    mount();
    const badge = await screen.findByTestId('sidebar-needs-you-campaigns');
    expect(badge.textContent).toBe('2');
    // The badge counts the campaigns with no decision, the list of the queue
    // and the filter "Waits on you" of the Campaigns list.
    expect(badge.getAttribute('href')).toBe('/needs-you?type=campaign');
    expect(badge.getAttribute('title')).toBe(
      'Campaigns that wait on your decision, at any age. Select the badge to open them in Needs you.',
    );
    expect(badge.getAttribute('data-tone')).toBe('waits');
    expect(screen.getByText('Campaigns').closest('a')!.contains(badge)).toBe(false);
  });

  it('shows no Campaigns badge for an older server, and an unknown mark for a failed part', async () => {
    // NEGATIVE CONTROL. An older server sends no part: no badge, never "?".
    vi.mocked(getNeedsYouCount).mockResolvedValue(count({ leads_needing_decision: 1 }));
    const { unmount } = mount();
    await screen.findByTestId('sidebar-needs-you');
    expect(screen.queryByTestId('sidebar-needs-you-campaigns')).toBeNull();
    unmount();
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...count({}), campaigns: null, unknown: ['campaigns'] });
    mount();
    expect((await screen.findByTestId('sidebar-needs-you-campaigns')).textContent).toBe('?');
  });

  it('shows no badge at zero', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(count({}));
    mount();
    await waitFor(() => expect(getNeedsYouCount).toHaveBeenCalled());
    expect(screen.queryByTestId('sidebar-needs-you')).toBeNull();
    expect(screen.queryByTestId('sidebar-needs-you-alerts')).toBeNull();
    expect(screen.queryByTestId('sidebar-needs-you-investigations')).toBeNull();
  });

  // A failed read is not a zero. The badge went away on a 503 and the nav read
  // exactly like a quiet day.
  it('marks a failed read with a question mark, never with nothing', async () => {
    vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('503'));
    mount();
    const badge = await screen.findByTestId('sidebar-needs-you');
    expect(badge.textContent).toBe('?');
    expect(badge.getAttribute('title')).toBe('Could not read what needs you. Open the page to try again.');
    expect(screen.getByTestId('sidebar-needs-you-alerts').textContent).toBe('?');
  });

  // Walk 3 (2026-12-06, shell-x4): a failed read drew one "?" for each badge
  // of an item, so Hunts read "? ?". One item shows one unknown mark.
  it('shows one unknown mark for each item after a failed read', async () => {
    vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('500'));
    mount();
    const hunts = await screen.findByTestId('sidebar-needs-you');
    expect(hunts.textContent).toBe('?');
    expect(screen.queryByTestId('sidebar-review-hits')).toBeNull();
    expect(hunts.parentElement!.textContent).toBe('?');
  });

  // NEGATIVE CONTROL: the counts that soc-ai did read stay beside the mark.
  it('keeps a read count beside the one unknown mark of an item', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...count({ unread_shadow_hits: 4 }),
      leads_needing_decision: null,
      unknown: ['leads_needing_decision'],
    });
    mount();
    expect((await screen.findByTestId('sidebar-needs-you')).textContent).toBe('?');
    // The read count of hits stays in the hover text (review N2).
    expect(screen.getByText('Hunts').closest('a')!.getAttribute('title')).toBe('Hunts. 4 shadow hits to review.');
  });

  // One part unknown: only its badge says so. The grid was down and the other
  // four parts came from the database.
  it('marks only the part the server could not read', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...count({ leads_needing_decision: 1 }),
      untriaged_groups: null,
      unknown: ['untriaged_groups'],
    });
    mount();
    expect((await screen.findByTestId('sidebar-needs-you-alerts')).textContent).toBe('?');
    expect(screen.getByTestId('sidebar-needs-you').textContent).toBe('1');
  });

  it('counts again when a hit is read or a lead changes', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(
      count({ unread_shadow_hits: 2, leads_needing_decision: 2 }),
    );
    mount();
    await screen.findByTestId('sidebar-needs-you');
    vi.mocked(getNeedsYouCount).mockResolvedValue(
      count({ unread_shadow_hits: 1, leads_needing_decision: 3 }),
    );
    emitNeedsYouChanged();
    await waitFor(() => expect(screen.getByTestId('sidebar-needs-you').textContent).toBe('3'));
    expect(screen.getByText('Hunts').closest('a')!.getAttribute('title')).toBe('Hunts. 1 shadow hit to review.');
  });
});

// Dogfood 2026-10-19 R1-D17. The collapsed rail hid every badge, so a rail
// with 34 things waiting read like a quiet day.
describe('Sidebar needs-you badges on the collapsed rail', () => {
  it('keeps a compact count on the icon and names it on the link', async () => {
    localStorage.setItem('soc-ai:navCollapsed', '1');
    vi.mocked(getNeedsYouCount).mockResolvedValue(count({ untriaged_groups: 5, leads_needing_decision: 140 }));
    mount();
    const alerts = await screen.findByTestId('sidebar-needs-you-alerts');
    expect(alerts.textContent).toBe('5');
    expect(screen.getByRole('link', { name: 'Alerts, 5 need you' })).toBeTruthy();
    expect(alerts.getAttribute('aria-label')).toBe('5 need you in Alerts');
    const hunts = screen.getByTestId('sidebar-needs-you');
    expect(hunts.textContent).toBe('99+');
    expect(screen.getByRole('link', { name: 'Hunts, 140 need you' })).toBeTruthy();
    // A zero part shows nothing on the rail either.
    expect(screen.queryByTestId('sidebar-needs-you-investigations')).toBeNull();
  });

  // Review 2026-12-05, system-21: the rail keeps the group structure.
  it('draws a divider above the Operator icons on the collapsed rail only', async () => {
    localStorage.setItem('soc-ai:navCollapsed', '1');
    vi.mocked(getNeedsYouCount).mockResolvedValue(count({}));
    const view = mount();
    expect(await screen.findAllByTestId('rail-divider')).toHaveLength(1);
    view.unmount();
    localStorage.setItem('soc-ai:navCollapsed', '0');
    mount();
    await screen.findAllByRole('link');
    expect(screen.queryByTestId('rail-divider')).toBeNull();
  });

  it('shows the decision badge on the rail and names the hits on the link', async () => {
    localStorage.setItem('soc-ai:navCollapsed', '1');
    vi.mocked(getNeedsYouCount).mockResolvedValue(count({ leads_needing_decision: 1, unread_shadow_hits: 236 }));
    mount();
    expect((await screen.findByTestId('sidebar-needs-you')).textContent).toBe('1');
    expect(screen.queryByTestId('sidebar-review-hits')).toBeNull();
    expect(
      screen.getByRole('link', { name: 'Hunts, 1 needs you, 236 shadow hits to review' }),
    ).toBeTruthy();
  });

  it('marks an unknown part on the collapsed rail', async () => {
    localStorage.setItem('soc-ai:navCollapsed', '1');
    vi.mocked(getNeedsYouCount).mockResolvedValue(count({ untriaged_groups: null, unknown: ['untriaged_groups'] }));
    mount();
    const alerts = await screen.findByTestId('sidebar-needs-you-alerts');
    expect(alerts.textContent).toBe('?');
    expect(screen.getByRole('link', { name: 'Alerts, could not count what needs you' })).toBeTruthy();
  });
});

// NY4 (dogfood 2026-11-17). The one list has the first entry of the sidebar,
// and its badge states the number of the top bar.
describe('Sidebar Needs you entry', () => {
  it('is the first entry and states the decision count', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...count({ leads_needing_decision: 1, untriaged_groups: 9, unread_shadow_hits: 40 }),
      campaigns: 2,
      investigations_waiting: 3,
      decisions: 15,
    });
    mount();
    const badge = await screen.findByTestId('sidebar-needs-you-total');
    expect(badge.textContent).toBe('15');
    expect(badge.getAttribute('href')).toBe('/needs-you');
    const names = screen.getAllByRole('link').map((l) => l.textContent ?? '');
    // The first link of the nav list is the queue: the home page.
    expect(names.findIndex((t) => t === 'Needs you')).toBeLessThan(names.findIndex((t) => t === 'Campaigns'));
    expect(names).not.toContain('Dashboard');
    // The nav link carries the count of its badge in its name, because the
    // badge takes no Tab stop (review 2026-12-06, shell-w9).
    expect(screen.getByRole('link', { name: 'Needs you, 15 decisions wait on you' }).getAttribute('href')).toBe('/needs-you');
  });

  // NEGATIVE CONTROL. A part that soc-ai could not read leaves a floor: "+".
  it('marks a floor with a plus', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...count({ leads_needing_decision: 1 }),
      untriaged_groups: null,
      unknown: ['untriaged_groups'],
      decisions: 1,
    });
    mount();
    expect((await screen.findByTestId('sidebar-needs-you-total')).textContent).toBe('1+');
  });
});


// Review 2026-12-06, shell-w9. Each badge was a Tab stop of its own beside
// its nav link, so the Tab key took 22 presses to reach the page.
describe('Sidebar badges and the Tab key', () => {
  it('takes no Tab stop for a badge and names the count on the nav link', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(count({ untriaged_groups: 5 }));
    mount();
    const alerts = await screen.findByTestId('sidebar-needs-you-alerts');
    expect(alerts.getAttribute('tabindex')).toBe('-1');
    // The wide sidebar names the count on the nav link, as the rail does.
    const link = screen.getByRole('link', { name: 'Alerts, 5 need you' });
    expect(link.getAttribute('href')).toBe('/alerts');
    expect(link.getAttribute('tabindex')).toBeNull();
    // Negative control: an entry with no badge keeps its plain name.
    const hosts = screen.getByRole('link', { name: 'Hosts' });
    expect(hosts.getAttribute('aria-label')).toBeNull();
  });
});
