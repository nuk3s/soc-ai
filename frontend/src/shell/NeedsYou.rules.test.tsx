// The rule part of the one needs-you count in the shell (round 3, RC1). The
// rules with open false positives are one part of the count, and the bell and
// the sidebar state the same sum. The line of the bell reads "N rules wait on
// your decision" and opens the Needs you page with the filter Rules.
//
// The file held the Dashboard tile too, and the design refresh deleted it with
// that page. The bell and the sidebar stayed, so their assertions are back
// (design refresh review, R29 and R31).
import { act, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getNeedsYouCount: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'ana', role: 'analyst', status: '' }),
  getAbout: vi.fn().mockResolvedValue({
    version: '1.5.2',
    repo_url: 'https://github.com/nuk3s/soc-ai',
    license: 'Apache-2.0',
    update_check_enabled: false,
  }),
  getWorkspaces: vi.fn().mockResolvedValue([]),
  getNotifications: vi.fn().mockResolvedValue([]),
  getHealth: vi.fn().mockResolvedValue({
    es: { ok: true, detail: 'ok' },
    llm: { ok: true, detail: 'ok' },
    so: { ok: true, detail: 'ok' },
    pcap: null,
  }),
  getPreflight: vi.fn().mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-11-22T00:00:00+00:00' }),
}));

import { getNeedsYouCount, type NeedsYouCount } from '../lib/api';
import { NeedsYouProvider } from '../lib/needsYou';
import { ShellProvider } from './ShellContext';
import { Sidebar } from './Sidebar';
import { Topbar } from './Topbar';

/** One item of each part, as an older server answers GET /needs-you: no
 *  rule part. */
const ONE_OF_EACH: NeedsYouCount = {
  leads_needing_decision: 1,
  unread_shadow_hits: 1,
  untriaged_groups: 1,
  needs_more_info: 1,
  pending_actions: 1,
  decisions: 4,
  review: 1,
  investigations_waiting: 2,
  total: 5,
  unknown: [],
  alert_window: '7d',
  verdict_window: '30d',
  alert_floor: false,
};

const WITH_RULES: NeedsYouCount = { ...ONE_OF_EACH, rules_waiting: 3, decisions: 7, total: 8 };

function mount() {
  return render(
    <MemoryRouter initialEntries={['/alerts']}>
      <ShellProvider>
        <NeedsYouProvider enabled>
          <Sidebar />
          <Topbar />
        </NeedsYouProvider>
      </ShellProvider>
    </MemoryRouter>,
  );
}

/** The name of the bell states the count. The bell shows no number (D-30). */
const bellName = () => screen.getByRole('button', { name: /^Notifications/ }).getAttribute('aria-label') ?? '';

/** Open the bell and wait for its decision lines. */
async function openBell() {
  await waitFor(() => expect(bellName()).toMatch(/need you/));
  act(() => screen.getByRole('button', { name: /^Notifications/ }).click());
}

beforeEach(() => {
  localStorage.clear();
  vi.mocked(getNeedsYouCount).mockReset();
});

describe('The rule part of the one needs-you count in the shell', () => {
  it('states the rule line in the bell, and the same sum in its name and in the sidebar', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(WITH_RULES);
    mount();
    await waitFor(() => expect(bellName()).toContain('7 need you'));
    expect(screen.getByTestId('sidebar-needs-you-total').textContent).toBe('7');
    await openBell();
    const part = await screen.findByTestId('needs-you-part-rules_waiting');
    expect(part.textContent).toBe('3 rules wait on your decision, at any age');
    expect(within(part).getByRole('link')).toHaveAttribute('href', '/needs-you?type=rule');
  });

  it('says one rule in the singular', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...WITH_RULES, rules_waiting: 1, decisions: 5, total: 6 });
    mount();
    await openBell();
    expect((await screen.findByTestId('needs-you-part-rules_waiting')).textContent).toBe(
      '1 rule waits on your decision, at any age',
    );
  });

  it('keeps the line of a rule part that the server could not count, and marks the count a floor', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...WITH_RULES,
      rules_waiting: null,
      decisions: 4,
      unknown: ['rules_waiting'],
    });
    mount();
    await waitFor(() => expect(bellName()).toContain('4 or more need you'));
    expect(screen.getByTestId('sidebar-needs-you-total').textContent).toBe('4+');
    await openBell();
    expect((await screen.findByTestId('needs-you-part-rules_waiting')).textContent).toBe(
      'Could not count the rules with open false positives.',
    );
  });

  // NEGATIVE CONTROL: an older server sends no rule part. The bell shows no
  // rule line, and no surface marks a floor.
  it('shows no rule line for an older server', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(ONE_OF_EACH);
    mount();
    await waitFor(() => expect(bellName()).toContain('4 need you'));
    expect(screen.getByTestId('sidebar-needs-you-total').textContent).toBe('4');
    await openBell();
    await screen.findByTestId('needs-you-part-investigations_waiting');
    expect(screen.queryByTestId('needs-you-part-rules_waiting')).toBeNull();
  });

  // NEGATIVE CONTROL: no rule waits. The line does not show.
  it('shows no rule line when no rule waits', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...WITH_RULES, rules_waiting: 0, decisions: 4, total: 5 });
    mount();
    await waitFor(() => expect(bellName()).toContain('4 need you'));
    await openBell();
    await screen.findByTestId('needs-you-part-investigations_waiting');
    expect(screen.queryByTestId('needs-you-part-rules_waiting')).toBeNull();
  });
});

// Review 2026-11-23, Y3: the Alerts read of the needs-you window stopped at
// the group limit of the grid. The bell line stated "200+ alert groups have
// no verdict", and the bell badge, the sidebar badges and the heading of the
// bell panel stated the sum of the alert groups with no "+".
describe('The group limit of the alert read in the shell', () => {
  const LIMITED: NeedsYouCount = { ...WITH_RULES, untriaged_groups: 200, decisions: 206, total: 207, alert_floor: true };

  it('marks each count that sums the alert groups as a floor', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(LIMITED);
    mount();
    await waitFor(() => expect(bellName()).toContain('206 or more need you'));
    expect(screen.getByRole('button', { name: /^Notifications/ })).toHaveAccessibleName(
      'Notifications, 206 or more need you. 1 shadow hit to review',
    );
    expect(screen.getByTestId('sidebar-needs-you-total').textContent).toBe('206+');
    expect(screen.getByTestId('sidebar-needs-you-alerts').textContent).toBe('200+');
    await openBell();
    expect((await screen.findByTestId('needs-you-page-link')).textContent).toBe('Needs you206+');
    expect(screen.getByTestId('needs-you-part-untriaged_groups').textContent).toMatch(/^200\+ alert groups have no verdict/);
    // NEGATIVE CONTROL: a part that the alert read does not feed states no mark.
    expect(screen.getByTestId('sidebar-needs-you-investigations').textContent).toBe('2');
    expect(screen.getByTestId('needs-you-part-rules_waiting').textContent).toBe('3 rules wait on your decision, at any age');
  });

  // NEGATIVE CONTROL: a whole alert read is an exact count.
  it('states each count with no mark when the alert read is whole', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...LIMITED, alert_floor: false });
    mount();
    await waitFor(() => expect(bellName()).toContain('206 need you'));
    expect(screen.getByRole('button', { name: /^Notifications/ })).toHaveAccessibleName(
      'Notifications, 206 need you. 1 shadow hit to review',
    );
    expect(screen.getByTestId('sidebar-needs-you-total').textContent).toBe('206');
    expect(screen.getByTestId('sidebar-needs-you-alerts').textContent).toBe('200');
    await openBell();
    expect((await screen.findByTestId('needs-you-page-link')).textContent).toBe('Needs you206');
  });

  // NEGATIVE CONTROL: an alert read that failed is unknown, and the other
  // parts make the floor. The badge of the alert groups states no "+".
  it('keeps the unknown mark of a failed alert read', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...LIMITED,
      untriaged_groups: null,
      decisions: 6,
      unknown: ['untriaged_groups'],
    });
    mount();
    await waitFor(() => expect(bellName()).toContain('6 or more need you'));
    expect(screen.getByTestId('sidebar-needs-you-alerts').textContent).toBe('?');
  });
});
