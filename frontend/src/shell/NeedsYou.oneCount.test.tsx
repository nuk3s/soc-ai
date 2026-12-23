// One "Needs you" count everywhere (dogfood 2026-10-06). The landing page said
// "queue clear" while 11 leads waited, the bell said "None need attention", and
// only the Hunts badge knew. The home page, the sidebar badges and the bell
// now read one provider. This test seeds one item of each part and reads the
// same decision count on all three surfaces. The unread shadow hit is review
// work, and every surface states it apart (production review 2026-11-12).
import { act, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getNeedsYouCount: vi.fn(),
  // The shell.
  getMe: vi.fn().mockResolvedValue({ username: 'ana', role: 'analyst', status: '' }),
  getAbout: vi.fn().mockResolvedValue({
    version: '1.5.2',
    repo_url: 'https://github.com/nuk3s/soc-ai',
    license: 'Apache-2.0',
    update_check_enabled: false,
  }),
  getWorkspaces: vi.fn().mockResolvedValue([]),
  getNotifications: vi.fn(),
  getHealth: vi.fn().mockResolvedValue({
    es: { ok: true, detail: 'ok' },
    llm: { ok: true, detail: 'ok' },
    so: { ok: true, detail: 'ok' },
    pcap: null,
  }),
  // The queue page and its situation strip.
  getAlerts: vi.fn().mockResolvedValue({ groups: [], truncated: false, other_docs: 0 }),
  getPreflight: vi.fn().mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-10-06T00:00:00+00:00' }),
  getGridGaps: vi.fn().mockResolvedValue({ gaps: [] }),
  getNeedsYouItems: vi.fn(),
  getRuleDecisions: vi.fn().mockResolvedValue({ standing: [], leftOpen: [] }),
}));

import { getNeedsYouCount, getNeedsYouItems, getNotifications, type NeedsYouCount } from '../lib/api';
import { NeedsYouProvider } from '../lib/needsYou';
import { NeedsYou } from '../screens/NeedsYou';
import { ShellProvider } from './ShellContext';
import { Sidebar } from './Sidebar';
import { Topbar } from './Topbar';

/** One item of each part, as GET /needs-you answers it. */
const ONE_OF_EACH: NeedsYouCount = {
  leads_needing_decision: 1,
  unread_shadow_hits: 1,
  untriaged_groups: 1,
  needs_more_info: 1,
  pending_actions: 1,
  decisions: 4,
  threat_decisions: 3,
  housekeeping_decisions: 1,
  review: 1,
  investigations_waiting: 2,
  total: 5,
  unknown: [],
  alert_window: '7d',
  verdict_window: '30d',
  alert_floor: false,
};

function mount() {
  return render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ShellProvider>
        <NeedsYouProvider enabled>
          <Sidebar />
          <Topbar />
          <NeedsYou />
        </NeedsYouProvider>
      </ShellProvider>
    </MemoryRouter>,
  );
}

const badge = (testId: string) => Number(screen.getByTestId(testId).textContent);

beforeEach(() => {
  localStorage.clear();
  vi.mocked(getNeedsYouCount).mockReset();
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 4, unknown: [] });
  vi.mocked(getNotifications).mockResolvedValue([
    { id: 'lead:18', tone: 'warn', title: 'Lead 18 formed on host-a: rare process', when: '3d', href: '/leads/18' },
    { id: 'shadow-hit:4', tone: 'warn', title: 'Shadow hit: rare logon on host-a', when: '1h', href: '/hunts?hits=unread' },
    { id: 'hunt-done:7', tone: 'accent', title: 'Hunt finished: no threat found. Sweep', when: '2h', href: '/hunts/7' },
  ]);
});

// The Dashboard tile was the third surface until the design refresh of
// 2026-11-22. The home page is the queue now, and its header states the two
// parts of the same count.
describe('One needs-you count on the home page, the badges and the bell', () => {
  it('reads the same total on all three surfaces', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(ONE_OF_EACH);
    mount();

    // The home page: the two parts of the count add up to the decisions.
    await waitFor(() => expect(screen.getByTestId('needs-you-total').textContent).toBe('4 decisions wait on you.'));
    const threat = Number(screen.getByTestId('needs-you-count-threat').textContent!.match(/^\d+/)![0]);
    const housekeeping = Number(screen.getByTestId('needs-you-count-housekeeping').textContent!.match(/^\d+/)![0]);
    expect(threat + housekeeping).toBe(4);

    // The badges: the threat decisions on Needs you (bulk plan, decision
    // 41), Alerts 1, Investigations 2 and Hunts 1 lead. The hit shows no
    // badge: its words are in the hover text of Hunts (review N2).
    expect(badge('sidebar-needs-you-total')).toBe(3);
    expect(screen.queryByTestId('sidebar-needs-you-rules')).toBeNull();
    expect(badge('sidebar-needs-you-alerts')).toBe(1);
    expect(badge('sidebar-needs-you-investigations')).toBe(2);
    expect(badge('sidebar-needs-you')).toBe(1);
    expect(screen.queryByTestId('sidebar-review-hits')).toBeNull();
    expect(screen.getByText('Hunts').closest('a')!.getAttribute('title')).toBe('Hunts. 1 shadow hit to review.');

    // The bell: the badge states the threat decisions, as the sidebar does.
    // The heading of the panel states the same number. The block of the
    // parts names each part, the housekeeping too. The header states the
    // other rows (walk 2 2026-12-06, shell-w7; integration 2026-12-15).
    await waitFor(() => expect(screen.getByTestId('notif-badge').textContent).toBe('3'));
    act(() => screen.getByRole('button', { name: /^Notifications/ }).click());
    expect(screen.getByTestId('needs-you-page-link').textContent).toBe('Needs you3');
    expect(screen.getByTestId('notif-summary').textContent).toBe('1 notification');
    expect(screen.getByTestId('needs-you-review').textContent).toBe('1 shadow hit to review, all unread');

    // One read feeds all three. Three surfaces that poll apart could each
    // catch a different moment.
    expect(getNeedsYouCount).toHaveBeenCalledTimes(1);
  });

  // NEGATIVE CONTROL. With nothing waiting, no surface claims work.
  it('says nothing needs you on every surface when every part is zero', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...ONE_OF_EACH,
      leads_needing_decision: 0,
      unread_shadow_hits: 0,
      untriaged_groups: 0,
      needs_more_info: 0,
      pending_actions: 0,
      decisions: 0,
      threat_decisions: 0,
      housekeeping_decisions: 0,
      review: 0,
      investigations_waiting: 0,
      total: 0,
    });
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0, unknown: [] });
    vi.mocked(getNotifications).mockResolvedValue([]);
    mount();
    await waitFor(() => expect(screen.getByTestId('needs-you-total').textContent).toBe('0 decisions wait on you.'));
    expect(await screen.findByText('Nothing needs you.')).toBeTruthy();
    // No red on a zero: red is a threat that waits. The part counts hide
    // when no part holds items: the sentence states the 0 (seams
    // 2026-12-06, S7).
    expect(screen.queryByTestId('needs-you-parts')).toBeNull();
    expect(screen.getByTestId('needs-you-total').innerHTML).not.toContain('text-danger');
    expect(screen.queryByTestId('sidebar-needs-you-total')).toBeNull();
    expect(screen.queryByTestId('sidebar-needs-you')).toBeNull();
    expect(screen.queryByTestId('sidebar-needs-you-alerts')).toBeNull();
    expect(screen.queryByTestId('sidebar-needs-you-investigations')).toBeNull();
    expect(screen.queryByTestId('notif-badge')).toBeNull();
  });

  // NEGATIVE CONTROL. 236 unread hits and no decision: no surface takes the
  // decision color, and the review surfaces still state the hits.
  it('keeps the hits out of the count on every surface', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...ONE_OF_EACH,
      leads_needing_decision: 0,
      unread_shadow_hits: 236,
      untriaged_groups: 0,
      needs_more_info: 0,
      pending_actions: 0,
      decisions: 0,
      threat_decisions: 0,
      housekeeping_decisions: 0,
      review: 236,
      investigations_waiting: 0,
      total: 236,
    });
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0, unknown: [] });
    vi.mocked(getNotifications).mockResolvedValue([]);
    mount();
    await waitFor(() => expect(screen.getByTestId('needs-you-total').textContent).toBe('0 decisions wait on you.'));
    expect(screen.queryByTestId('notif-badge')).toBeNull();
    expect(screen.queryByTestId('sidebar-needs-you')).toBeNull();
    expect(screen.queryByTestId('sidebar-review-hits')).toBeNull();
    expect(screen.getByText('Hunts').closest('a')!.getAttribute('title')).toBe('Hunts. 236 shadow hits to review.');
    expect(screen.getByRole('button', { name: /^Notifications/ }).getAttribute('aria-label')).toBe(
      'Notifications. 236 shadow hits to review',
    );
  });
});
