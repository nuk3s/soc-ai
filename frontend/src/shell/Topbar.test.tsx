// The Topbar mounts on every in-shell route and drives two of the app's
// hottest pollers: /notifications every 15s (four DB queries a call) and
// /health every 60s. Both used to be bare setIntervals — an analyst parking a
// handful of tabs over a weekend kept every one of them hitting the API around
// the clock. These pin the fix: no poll while the tab is hidden, and one
// immediate refresh on return to visible so the bell is current the moment the
// analyst looks again (the house guard, lib/useAsync.ts:118).
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { useEffect } from 'react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getWorkspaces: vi.fn(),
  getNotifications: vi.fn(),
  getHealth: vi.fn(),
  getNeedsYouCount: vi.fn(),
}));

// The Topbar calls useNavigate() to follow a notification — stub it so a test
// can assert the target. MemoryRouter below stays real.
const navigateMock = vi.fn();
vi.mock('react-router-dom', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-router-dom')>()),
  useNavigate: () => navigateMock,
}));

import {
  ApiError,
  RequestTimeoutError,
  emitHealthChanged,
  emitHealthSuspect,
  emitNeedsYouChanged,
  getHealth,
  getNeedsYouCount,
  getNotifications,
  getWorkspaces,
  type NeedsYouCount,
} from '../lib/api';
import { SECOND_CLOCK_OFF, reloadSecondClock, setSecondClock } from '../lib/clock';
import { SystemStateProvider } from '../lib/systemState';
import { ShellProvider, useShell } from './ShellContext';
import { HEALTH_LATE_MS, HEALTH_POLL_MS } from '../lib/systemState';
import { BELL_READ_FAILED, HEALTH_CHECK_FAILED_LABEL, HEALTH_FAILED_LABEL, HEALTH_RETRY_MS, HUNT_CRUMB_CHARS, Topbar, healthFailure, notificationSummary } from './Topbar';
import { ago, localTitle } from '../lib/timeRange';

const NOTIF_MS = 15_000;

/** A needs-you answer with the given total, split over the leads. */
const needsYou = (total: number, extra: Partial<NeedsYouCount> = {}): NeedsYouCount => ({
  leads_needing_decision: total,
  unread_shadow_hits: 0,
  untriaged_groups: 0,
  needs_more_info: 0,
  pending_actions: 0,
  total,
  unknown: [],
  alert_window: '7d',
  verdict_window: '30d',
  alert_floor: false,
  ...extra,
});

// happy-dom derives document.hidden from visibilityState; shadow it with a
// mutable getter so a test can park and un-park the tab.
let hidden = false;

/** Advance the clock (firing the pollers) AND settle the promise chains. */
const tick = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
/** Settle already-resolved promises without moving the clock. */
const flush = () => tick(0);
/** The bell. Its name carries the count, so match the prefix. */
const bell = () => screen.getByRole('button', { name: /^Notifications/ });

/** Toggle tab visibility and dispatch the event the effects listen for. */
const setHidden = (v: boolean) => {
  hidden = v;
  act(() => {
    document.dispatchEvent(new Event('visibilitychange'));
  });
};

const mount = () =>
  render(
    <MemoryRouter>
      <ShellProvider>
        <Topbar />
      </ShellProvider>
    </MemoryRouter>,
  );

beforeEach(() => {
  vi.clearAllMocks(); // call history is per-test — don't carry counts across
  vi.useFakeTimers();
  hidden = false;
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => hidden });
  vi.mocked(getWorkspaces).mockResolvedValue([]);
  vi.mocked(getNotifications).mockResolvedValue([]);
  // No count to read: the bell falls back to its own danger and warn rows.
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('503'));
  vi.mocked(getHealth).mockResolvedValue({
    es: { ok: true, detail: 'ok' },
    llm: { ok: true, detail: 'ok' },
    so: { ok: true, detail: 'ok' },
    pcap: null,
  });
});

afterEach(() => {
  vi.useRealTimers();
});

describe('Topbar pollers respect tab visibility', () => {
  it('stops polling notifications and health while the tab is hidden', async () => {
    mount();
    await flush();
    // One immediate load of each on mount.
    expect(getNotifications).toHaveBeenCalledTimes(1);
    expect(getHealth).toHaveBeenCalledTimes(1);

    setHidden(true); // going hidden must not itself fetch
    await flush();
    expect(getNotifications).toHaveBeenCalledTimes(1);
    expect(getHealth).toHaveBeenCalledTimes(1);

    // 20 notification intervals (and several health intervals) pass with the
    // tab backgrounded — not one poll fires.
    await tick(NOTIF_MS * 20);
    expect(getNotifications).toHaveBeenCalledTimes(1);
    expect(getHealth).toHaveBeenCalledTimes(1);
  });

  it('refreshes once on return to visible and resumes the live poll', async () => {
    mount();
    await flush();
    setHidden(true);
    await tick(NOTIF_MS * 3);
    expect(getNotifications).toHaveBeenCalledTimes(1);

    // Coming back to the tab re-reads both surfaces immediately, without
    // waiting out an interval.
    setHidden(false);
    await flush();
    expect(getNotifications).toHaveBeenCalledTimes(2);
    expect(getHealth).toHaveBeenCalledTimes(2);

    // …and the 15s notifications poll is live again.
    await tick(NOTIF_MS);
    expect(getNotifications).toHaveBeenCalledTimes(3);
  });
});

// The pill is the product's one always-on trust indicator, and it used to cover
// Elasticsearch and the model gateway only. Every acknowledge, escalate and case
// write travels the Security Onion API, so with that API hung the pill said
// "connected" on the same screen as a setup-health card reporting a Security
// Onion timeout (dogfood 2026-09-07, D1).
describe('Topbar health pill covers every upstream it claims', () => {
  it('does not say connected while the Security Onion API is down', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      es: { ok: true, detail: 'ok' },
      llm: { ok: true, detail: 'ok' },
      so: { ok: false, detail: 'the API took the request but did not answer in time' },
      pcap: null,
    });
    const { getByTitle } = mount();
    await flush();
    const pill = getByTitle('Dependencies');
    expect(pill.textContent).not.toContain('connected');
    // A dependency that does not answer is down. "Degraded" is for one that
    // answers late or in part (dogfood 2026-10-19, H1-D8).
    expect(pill.textContent).toContain('1 down');
  });

  it('lists Security Onion as its own row in the dropdown', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      es: { ok: true, detail: 'ok' },
      llm: { ok: true, detail: 'ok' },
      so: { ok: false, detail: 'so.example.com — /api/info answered HTTP 403' },
      pcap: null,
    });
    const { getByTitle, getByText } = mount();
    await flush();
    act(() => {
      getByTitle('Dependencies').click();
    });
    expect(getByText('Security Onion')).toBeTruthy();
    expect(getByText(/answered HTTP 403/)).toBeTruthy();
  });

  // Review 2026-12-12, round 3, state F: with the documented grant, soc-ai
  // cannot read the shard count, and before the first write it does not know
  // whether the grid takes an audit record. The pill read green "connected".
  it('does not say connected while the audit trail is unknown', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      es: { ok: true, detail: 'ok' },
      llm: { ok: true, detail: 'ok' },
      so: { ok: true, detail: 'ok' },
      pcap: null,
      audit: { ok: false, detail: 'soc-ai has written no audit record since it started.', kind: 'unknown' },
    });
    const { getByTitle, getByText } = mount();
    await flush();
    const pill = getByTitle('Dependencies');
    expect(pill.textContent).not.toContain('connected');
    expect(pill.textContent).not.toContain('down');
    expect(pill.textContent).toContain('1 unknown');
    act(() => {
      pill.click();
    });
    const row = getByText('Audit trail').closest('div') as HTMLElement;
    expect(row.textContent).toContain('unknown');
    expect(row.textContent).not.toContain('up');
  });

  // Walk 2026-12-13, state 4b: after a manual acknowledge that Security Onion
  // refused, the pill on the same page read green "connected" beside the red
  // card for up to 60 s. A write answer asks for a new read at once.
  it('reads health again when a write answers, before its next poll', async () => {
    const { getByTitle } = mount();
    await flush();
    expect(getByTitle('Dependencies').textContent).toContain('connected');
    vi.mocked(getHealth).mockResolvedValue({
      es: { ok: true, detail: 'ok' },
      llm: { ok: true, detail: 'ok' },
      so: { ok: false, state: 'degraded', kind: 'writes_refused', detail: 'Security Onion did not accept an acknowledge.' },
      pcap: null,
    } as never);
    act(() => emitHealthChanged());
    await flush();
    expect(getHealth).toHaveBeenCalledTimes(2);
    expect(getByTitle('Dependencies').textContent).toContain('1 degraded');
  });

  it('still says connected when every upstream is healthy', async () => {
    const { getByTitle } = mount();
    await flush();
    expect(getByTitle('Dependencies').textContent).toContain('connected');
  });
});

// The name and the panel of the bell state the needs-you count, and its mark is
// a red "!" for a fault only (decision D-30, 2026-12-25). The bell counted its own rows, with a 24 h window on
// leads and only shadow leads in warn, and said "None need attention" while 10
// leads waited (dogfood 2026-10-06).
describe('Topbar bell states the needs-you count', () => {
  const hunts = Array.from({ length: 8 }, (_, i) => ({
    id: `hunt-done:${i}`,
    tone: 'accent' as const,
    title: `Hunt finished: no threat found. Sweep ${i}`,
    when: '1h',
    href: `/hunts/${i}`,
  }));
  const leads = [
    { id: 'lead:18', tone: 'warn' as const, title: 'Lead 18 formed on host-a: rare process', when: '3d', href: '/leads/18' },
    { id: 'lead-more', tone: 'warn' as const, title: '10 more leads are open. Open Hunts to decide.', when: '', href: '/hunts#leads', dismissible: false },
  ];

  it('states the needs-you total in its name and in its panel, and no number on the bell', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(needsYou(11));
    vi.mocked(getNotifications).mockResolvedValue([...leads, ...hunts]);
    const { container } = mount();
    await flush();
    expect(container.querySelector('[data-testid="notif-badge"]')).toBeNull();
    act(() => bell().click());
    // The block of the parts states the count under the header. The header
    // states the other rows only (shell-w7).
    expect(screen.getByTestId('notif-summary').textContent).toBe('8 notifications');
    expect(within(screen.getByTestId('needs-you-block')).getByTestId('needs-you-page-link')).toHaveTextContent('Needs you11');
    expect(bell()).toHaveAccessibleName('Notifications, 11 need you');
  });

  // NEGATIVE CONTROL. Accent rows alone, with nothing waiting, light nothing.
  it('does not badge when nothing needs the analyst and no row is urgent', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(needsYou(0));
    vi.mocked(getNotifications).mockResolvedValue(hunts);
    const { container } = mount();
    await flush();
    expect(container.querySelector('[data-testid="notif-badge"]')).toBeNull();
    act(() => bell().click());
    expect(screen.getByTestId('notif-summary').textContent).toBe('Nothing needs you · 8 notifications');
  });

  it('still lights the bell for a fault when nothing needs the analyst', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(needsYou(0));
    vi.mocked(getNotifications).mockResolvedValue([
      { id: 'dep-down:es:20261006', tone: 'danger', title: 'Elasticsearch not answering.', when: '2m', href: null },
    ]);
    const { container } = mount();
    await flush();
    expect(container.querySelector('[data-testid="notif-badge"]')?.textContent).toBe('!');
    expect(container.querySelector('[data-testid="notif-badge"]')?.className).toContain('bg-danger');
    expect(bell()).toHaveAccessibleName('Notifications, 1 fault');
  });

  it('marks a count that misses a part the server could not read', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(
      needsYou(4, { untriaged_groups: null, unknown: ['untriaged_groups'] }),
    );
    mount();
    await flush();
    expect(bell()).toHaveAccessibleName('Notifications, 4 or more need you');
  });

  it('says that the count cannot be read, and counts no row in its place', async () => {
    vi.mocked(getNotifications).mockResolvedValue([
      { id: 'inv-done:1', tone: 'accent', title: 'Verdict false_positive: ET INFO X', when: '2m', href: null },
      { id: 'inv-done:2', tone: 'danger', title: 'Verdict true_positive: ET MALWARE Z', when: '3m', href: null },
      { id: 'hunt-done:3', tone: 'warn', title: 'Hunt finished, 2 threat findings: sweep', when: '4m', href: null },
    ]);
    const { container } = mount();
    await flush();
    expect(container.querySelector('[data-testid="notif-badge"]')).toBeNull();
    expect(bell()).toHaveAccessibleName('Notifications, could not read what needs you');
    act(() => bell().click());
    expect(screen.getByTestId('notif-summary').textContent).toBe('Could not read what needs you · 3 notifications');
  });

  // Walk 3 2026-12-06, decide-x8: while the count loaded, the badge showed a
  // red "2" from the rows and then an amber "13". The fallback is for a
  // failed read only.
  it('shows no badge while the count loads, and no red tone', async () => {
    vi.mocked(getNeedsYouCount).mockReturnValue(new Promise(() => {}));
    vi.mocked(getNotifications).mockResolvedValue([
      { id: 'inv-done:2', tone: 'danger', title: 'Verdict true_positive: ET MALWARE Z', when: '3m', href: null },
      { id: 'hunt-done:3', tone: 'warn', title: 'Hunt finished, 2 threat findings: sweep', when: '4m', href: null },
    ]);
    const { container } = mount();
    await flush();
    expect(getNotifications).toHaveBeenCalled();
    expect(container.querySelector('[data-testid="notif-badge"]')).toBeNull();
    expect(bell().getAttribute('aria-label')).toBe('Notifications');
  });
});

// The bell holds a notice per unread shadow hit. An analyst who read a hit on
// the Hunts page watched the strip and the sidebar move and the bell stand
// still for up to 15 s, so one number read two ways on one screen. The bell
// reads the list again the moment a hit is read or a lead changes.
describe('Topbar bell follows a hit that was read', () => {
  it('reads the notifications again when what needs the analyst changes', async () => {
    mount();
    await flush();
    expect(getNotifications).toHaveBeenCalledTimes(1);

    act(() => {
      emitNeedsYouChanged();
    });
    await flush();
    expect(getNotifications).toHaveBeenCalledTimes(2);
  });
});

// The bell is the app's primary alerting affordance, and each row in its
// dropdown was a div with an onClick: Tab landed on every row's Dismiss and on
// "View all", never on the row, so the one thing a keyboard user could do to a
// true-positive notice from the bell was make it disappear.
describe('Topbar notification rows are reachable from the keyboard', () => {
  const truePositive = {
    id: 'inv:1',
    tone: 'danger' as const,
    title: 'Verdict true_positive: ET MALWARE Z',
    when: 'now',
    href: '/investigation/INV-1',
  };

  it('renders a row with somewhere to go as a button that navigates there', async () => {
    vi.mocked(getNotifications).mockResolvedValue([truePositive]);
    mount();
    await flush();
    act(() => {
      bell().click();
    });

    // A button is in the Tab order and fires on Enter and Space; a div with an
    // onClick is neither, so the role query alone is the keyboard contract.
    const row = screen.getByRole('button', { name: /true positive: ET MALWARE Z/i });
    act(() => {
      row.focus();
    });
    expect(document.activeElement).toBe(row);
    fireEvent.click(row);
    expect(navigateMock).toHaveBeenCalledWith('/investigation/INV-1');
  });

  it('keeps Dismiss a separate target and leaves a row with nowhere to go inert', async () => {
    vi.mocked(getNotifications).mockResolvedValue([
      truePositive,
      { id: 'dep:es', tone: 'warn', title: 'Elasticsearch unreachable', when: '3m', href: null },
    ]);
    mount();
    await flush();
    act(() => {
      bell().click();
    });

    expect(screen.queryByRole('button', { name: /Elasticsearch unreachable/ })).toBeNull();
    expect(screen.getByText('Elasticsearch unreachable')).toBeTruthy();

    fireEvent.click(screen.getAllByLabelText('Dismiss')[0]);
    expect(navigateMock).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: /true positive: ET MALWARE Z/i })).toBeNull();
  });

  it('opens once from a click on the row outside the text, and Dismiss does not open it', async () => {
    // The keyboard fix made the body a button. A mouse user who clicks the
    // tone dot or the row padding must still get the old whole-row
    // behaviour, and the body click bubbling to the row must not open it
    // twice.
    // A fresh id: the test above dismissed inv:1, and a dismissal lives in
    // local storage across tests.
    const rowNotice = { ...truePositive, id: 'inv:2', href: '/investigation/INV-2' };
    vi.mocked(getNotifications).mockResolvedValue([rowNotice]);
    mount();
    await flush();
    act(() => {
      bell().click();
    });

    const body = screen.getByRole('button', { name: /true positive: ET MALWARE Z/i });
    const row = body.parentElement!;
    fireEvent.click(row);
    expect(navigateMock).toHaveBeenCalledTimes(1);
    expect(navigateMock).toHaveBeenCalledWith('/investigation/INV-2');

    // Opening closed the dropdown. Open it again: Dismiss sits inside the
    // row, and its click must not bubble into a second navigation.
    act(() => {
      bell().click();
    });
    fireEvent.click(screen.getAllByLabelText('Dismiss')[0]);
    expect(navigateMock).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('button', { name: /true positive: ET MALWARE Z/i })).toBeNull();
  });
});

// The bell and the health pill ignored Escape and a click on the page. Their
// click-catcher sat inside the blurred top bar, which clipped it to the bar, so
// only a click on the bar closed them. The open panel also covered "Clear all"
// and "Test LLM" (D5, D6, RC9, RD6, RD8).
describe('Topbar dropdowns close like the account menu', () => {
  const notices = [
    { id: 'inv:9', tone: 'danger' as const, title: 'Verdict true_positive: ET MALWARE Q', when: 'now', href: '/investigation/INV-9' },
    { id: 'inv:10', tone: 'warn' as const, title: 'Investigation needs more information', when: '2m', href: '/investigation/INV-10' },
    { id: 'inv:11', tone: 'accent' as const, title: 'Verdict false_positive: ET INFO R', when: '5m', href: '/investigation/INV-11' },
  ];

  beforeEach(() => {
    localStorage.clear();
    vi.mocked(getWorkspaces).mockResolvedValue([]);
    vi.mocked(getNotifications).mockResolvedValue(notices);
    vi.mocked(getHealth).mockResolvedValue({
      es: { ok: true, detail: 'ok' },
      llm: { ok: true, detail: 'ok' },
    } as never);
  });

  it('names the count on the bell and states its state', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(needsYou(2));
    mount();
    await flush();
    const b = screen.getByRole('button', { name: 'Notifications, 2 need you' });
    expect(b).toHaveAttribute('aria-haspopup', 'dialog');
    expect(b).toHaveAttribute('aria-expanded', 'false');
    act(() => b.click());
    expect(b).toHaveAttribute('aria-expanded', 'true');
    // The name states the needs-you count and the panel shows three other
    // rows: the header says so.
    expect(screen.getByTestId('notif-summary').textContent).toBe('3 notifications');
  });

  it('closes the bell on Escape and gives focus back to the bell', async () => {
    mount();
    await flush();
    act(() => bell().click());
    expect(screen.getByRole('dialog', { name: 'Notifications' })).toBeTruthy();
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('dialog', { name: 'Notifications' })).toBeNull();
    expect(document.activeElement).toBe(bell());
  });

  it('closes the bell on a click on the page, and leaves no layer over the page', async () => {
    const { container } = render(<button type="button">Clear all</button>);
    mount();
    await flush();
    act(() => bell().click());
    // Nothing fixed and full-screen may cover the page under the panel.
    expect(document.querySelector('.fixed.inset-0')).toBeNull();
    const clearAll = within(container).getByRole('button', { name: 'Clear all' });
    fireEvent.mouseDown(clearAll);
    expect(screen.queryByRole('dialog', { name: 'Notifications' })).toBeNull();
  });

  it('keeps the bell open on a click inside its panel', async () => {
    mount();
    await flush();
    act(() => bell().click());
    fireEvent.mouseDown(screen.getByRole('dialog', { name: 'Notifications' }));
    expect(screen.getByRole('dialog', { name: 'Notifications' })).toBeTruthy();
  });

  it('closes the health popover on Escape and on a page click', async () => {
    mount();
    await flush();
    const pill = screen.getByRole('button', { name: /connected/ });
    expect(pill).toHaveAttribute('aria-haspopup', 'dialog');
    act(() => pill.click());
    expect(pill).toHaveAttribute('aria-expanded', 'true');
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('dialog', { name: 'Dependencies' })).toBeNull();
    act(() => pill.click());
    fireEvent.mouseDown(document.body);
    expect(screen.queryByRole('dialog', { name: 'Dependencies' })).toBeNull();
  });

  it('puts the bell panel before Help in the Tab order', async () => {
    mount();
    await flush();
    act(() => bell().click());
    const panel = screen.getByRole('dialog', { name: 'Notifications' });
    const help = screen.getByRole('button', { name: 'Help' });
    // DOCUMENT_POSITION_FOLLOWING: the argument comes after the reference.
    expect(bell().compareDocumentPosition(panel) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(panel.compareDocumentPosition(help) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });
});

describe('notificationSummary', () => {
  it('states the needs-you count beside the other rows', () => {
    expect(notificationSummary(11, 8)).toBe('11 need you · 8 notifications');
    expect(notificationSummary(1, 1)).toBe('1 needs you · 1 notification');
    expect(notificationSummary(0, 4)).toBe('Nothing needs you · 4 notifications');
    expect(notificationSummary(3, 0)).toBe('3 need you');
    expect(notificationSummary(1, 0, true)).toBe('1+ need you');
    expect(notificationSummary(null, 2)).toBe('Could not read what needs you · 2 notifications');
    expect(notificationSummary(undefined, 0)).toBe('Reading what needs you');
  });

  // Walk 2 2026-12-06, shell-w7: the panel stated "12 need you" and "Needs
  // you 12" one line apart.
  it('states the other rows only when the block of the parts states the count', () => {
    expect(notificationSummary(12, 2, false, true)).toBe('2 notifications');
    expect(notificationSummary(12, 0, false, true)).toBe('');
    // NEGATIVE CONTROL: a count that the panel does not show stays.
    expect(notificationSummary(12, 2, false, false)).toBe('12 need you · 2 notifications');
    expect(notificationSummary(null, 2, false, true)).toBe('Could not read what needs you · 2 notifications');
    expect(notificationSummary(0, 1, true, true)).toBe('Could not count what needs you · 1 notification');
  });
});

// The avatar for a workspace named by its address showed the first digit, which
// read as a count (RD15).
describe('Workspace avatar', () => {
  const healthy = { es: { ok: true, detail: '' }, llm: { ok: true, detail: '' } } as never;

  it('shows a glyph for an address-named workspace', async () => {
    vi.mocked(getWorkspaces).mockResolvedValue([
      { name: '192.0.2.46', env: 'prod' },
      { name: 'soc-west', env: 'lab' },
    ] as never);
    vi.mocked(getNotifications).mockResolvedValue([]);
    vi.mocked(getHealth).mockResolvedValue(healthy);
    mount();
    await flush();
    // The avatar box holds the glyph and no digit.
    expect(screen.getByTestId('ws-glyph-ip').parentElement!.textContent).toBe('');
  });

  it('keeps the first letter for a named workspace', async () => {
    vi.mocked(getWorkspaces).mockResolvedValue([
      { name: 'soc-east', env: 'prod' },
      { name: 'soc-west', env: 'lab' },
    ] as never);
    vi.mocked(getNotifications).mockResolvedValue([]);
    vi.mocked(getHealth).mockResolvedValue(healthy);
    mount();
    await flush();
    expect(screen.queryByTestId('ws-glyph-ip')).toBeNull();
    expect(screen.getByTitle('Switch workspace').textContent).toBe('Ssoc-east');
  });

  // One workspace has nothing to switch to. The chip showed a bare grid
  // address that read as a page name (dogfood 2026-10-06).
  it('shows no workspace chip when one workspace exists', async () => {
    vi.mocked(getWorkspaces).mockResolvedValue([{ name: '192.0.2.46', env: 'prod' }] as never);
    vi.mocked(getNotifications).mockResolvedValue([]);
    vi.mocked(getHealth).mockResolvedValue(healthy);
    mount();
    await flush();
    expect(screen.queryByTitle('Current workspace')).toBeNull();
    expect(screen.queryByTitle('Switch workspace')).toBeNull();
    expect(screen.queryByText('192.0.2.46')).toBeNull();
  });
});

// The help button opened the command palette, and the guide had no link in
// the console (dogfood 2026-10-06). The guide is now an item of the "?" menu,
// beside the tours and the keyboard shortcuts.
describe('Topbar help', () => {
  it('opens the guide in a new tab from the help menu', async () => {
    mount();
    await flush();
    act(() => screen.getByRole('button', { name: 'Help' }).click());
    const help = screen.getByRole('menuitem', { name: 'Open the guide on the docs site' });
    expect(help.getAttribute('href')).toBe('https://nuk3s.github.io/soc-ai/WEBUI_GUIDE/');
    expect(help.getAttribute('target')).toBe('_blank');
  });

  it('carries the anchors of the welcome tour', async () => {
    mount();
    await flush();
    for (const anchor of ['search', 'bell', 'help']) {
      expect(document.querySelector(`[data-tour="${anchor}"]`), anchor).not.toBeNull();
    }
  });
});

// Breadcrumbs for the pages that had none (dogfood 2026-10-06).
describe('Topbar breadcrumbs', () => {
  const at = (path: string) =>
    render(
      <MemoryRouter initialEntries={[path]}>
        <ShellProvider>
          <Topbar />
        </ShellProvider>
      </MemoryRouter>,
    );
  const crumbText = () => screen.getByTestId('topbar-crumb').textContent;

  it('reads Hunts / Lead 18 on a lead page', async () => {
    at('/leads/18');
    await flush();
    expect(crumbText()).toBe('Hunts');
    expect(screen.getByTestId('topbar-crumb2').textContent).toBe('Lead 18');
  });

  it('reads Status on the status page and Settings on the settings page', async () => {
    at('/operate');
    await flush();
    expect(crumbText()).toBe('Status');
    cleanupAndAt('/config');
    await flush();
    expect(crumbText()).toBe('Settings');
  });

  it('reads Hosts / <value> on an entity page', async () => {
    at('/entity/198.51.100.7');
    await flush();
    expect(crumbText()).toBe('Hosts');
    expect(screen.getByTestId('topbar-crumb2').textContent).toBe('198.51.100.7');
  });

  function cleanupAndAt(path: string) {
    cleanup();
    at(path);
  }
});

// The machine page read "agent:<uuid>" in the top bar over a page titled with
// the machine name (range dogfood 2026-10-05, C5). The top bar shows the name
// the page reports, and the key rides in the tooltip only.
describe('Topbar breadcrumb on a machine page', () => {
  const KEY = 'agent:9c53d823-8137-47c0-b78e-38e2314e5dcd';

  function NameSetter({ name }: { name: { key: string; name: string } | null }) {
    const { setCrumbName } = useShell();
    useEffect(() => setCrumbName(name), [name, setCrumbName]);
    return null;
  }

  const mountAt = (path: string, name: { key: string; name: string } | null) =>
    render(
      <MemoryRouter initialEntries={[path]}>
        <ShellProvider>
          <Routes>
            <Route
              path="/hosts/:key"
              element={
                <>
                  <Topbar />
                  <NameSetter name={name} />
                </>
              }
            />
            <Route path="/investigation/:id" element={<Topbar />} />
            <Route
              path="/hunts/:id"
              element={
                <>
                  <Topbar />
                  <NameSetter name={name} />
                </>
              }
            />
          </Routes>
        </ShellProvider>
      </MemoryRouter>,
    );

  it('shows the machine name and keeps the key in the tooltip', async () => {
    mountAt(`/hosts/${encodeURIComponent(KEY)}`, { key: KEY, name: 'web-01' });
    await flush();
    const crumb = screen.getByTestId('topbar-crumb2');
    expect(crumb.textContent).toBe('web-01');
    expect(crumb.getAttribute('title')).toBe(KEY);
  });

  it('shows no raw key before the name arrives', async () => {
    mountAt(`/hosts/${encodeURIComponent(KEY)}`, null);
    await flush();
    const crumb = screen.getByTestId('topbar-crumb2');
    expect(crumb.textContent).toBe('machine');
    expect(crumb.textContent).not.toContain('agent:');
    expect(crumb.getAttribute('title')).toBe(KEY);
  });

  it('ignores a name reported for another key', async () => {
    mountAt(`/hosts/${encodeURIComponent(KEY)}`, { key: 'agent:other', name: 'db-02' });
    await flush();
    expect(screen.getByTestId('topbar-crumb2').textContent).toBe('machine');
  });

  // N10: at 1100 px the id of an investigation wrapped onto five lines. The
  // id stays on one line, and the search field gives way. Round 3, T1: the
  // box of the breadcrumb shrank under the id, and the search field covered
  // its end. tests/browser/test_page_widths.py proves the boxes in a real
  // browser. This test holds the classes that the proof depends on.
  it('keeps the id on one line and lets the search field give way', async () => {
    mountAt('/hosts/01M44S6F4JPXDCK7FC19KVS0D9', null);
    await flush();
    const crumb = screen.getByTestId('topbar-crumb2');
    expect(crumb.className).toContain('whitespace-nowrap');
    expect(crumb.className).toContain('flex-none');
    expect(crumb.className).not.toContain('break-words');
    const trail = screen.getByTestId('topbar-breadcrumb');
    expect(trail.className).toContain('flex-none');
    expect(trail.className).not.toContain('min-w-0');
    const search = screen.getByTestId('topbar-search');
    expect(search.className).toContain('shrink-[1000000]');
    expect(search.className).toContain('topbar-search');
    expect(search.className).not.toContain('flex-none');
    // The words hide by the width of the field, never by the viewport.
    expect(screen.getByTestId('topbar-search-words').className).toContain('topbar-search-words');
    expect(screen.getByTestId('topbar-search-words').className).not.toMatch(/\bhidden\b|xl:/);
    expect(screen.getByTestId('topbar-search-key').className).toContain('topbar-search-key');
  });

  it('lets a machine name wrap whole beside the full search words', async () => {
    // Negative control: a name is no id. It wraps, and only a name lets the
    // box of the breadcrumb shrink.
    mountAt(`/hosts/${encodeURIComponent(KEY)}`, { key: KEY, name: 'web-01' });
    await flush();
    expect(screen.getByTestId('topbar-crumb2').className).toContain('break-words');
    expect(screen.getByTestId('topbar-breadcrumb').className).toContain('min-w-0');
    // Round 4, C5: the box of a name gives way only after the search field.
    // Seams 2026-12-06, S5: a shrink under 1 left a long name at its width
    // after the search field hit its minimum, so the name has a shrink of 1
    // and the search field a shrink of one million.
    const trailClasses = screen.getByTestId('topbar-breadcrumb').className.split(/\s+/);
    expect(trailClasses).toContain('shrink');
    expect(trailClasses.some((c) => /^shrink-\[0?\./.test(c))).toBe(false);
    expect(screen.getByTestId('topbar-search-words').classList.contains('hidden')).toBe(false);
  });

  it('keeps the id of a page that is not a machine page', async () => {
    mountAt('/hosts/01M44S6F4JPXDCK7FC19KVS0D9', null);
    await flush();
    const crumb = screen.getByTestId('topbar-crumb2');
    expect(crumb.textContent).toBe('01M44S6F4JPXDCK7FC19KVS0D9');
    expect(crumb.getAttribute('title')).toBeNull();
  });

  // Walk 4 (2026-12-07, shell-y3): the bar repeated the whole title of the
  // object above the h1 that states it. The bar states the list and the
  // short name of the object. An investigation states the list alone.
  it('states the list alone on an investigation page', async () => {
    mountAt('/investigation/01M44S6F4JPXDCK7FC19KVS0D9', { key: '01M44S6F4JPXDCK7FC19KVS0D9', name: 'ET EXPLOIT Apache ActiveMQ' });
    await flush();
    expect(screen.getByTestId('topbar-crumb').textContent).toBe('Investigations');
    expect(screen.queryByTestId('topbar-crumb2')).toBeNull();
    expect(screen.getByTestId('topbar-breadcrumb').textContent).not.toContain('ActiveMQ');
  });

  // Walk 5, 2026-12-06, hunt-objects-z1: every hunt page read "Hunts / Hunt".
  it('states the short name of a hunt and keeps the name in the hover text', async () => {
    mountAt('/hunts/01HUNT', { key: '01HUNT', name: 'Lead 8 hunt: 10.1.10.41' });
    await flush();
    const crumb = screen.getByTestId('topbar-crumb2');
    expect(crumb.textContent).toBe('Lead 8 hunt: 10.1.10.41');
    expect(crumb.className).not.toContain('font-mono');
    expect(crumb.getAttribute('title')).toBe('Lead 8 hunt: 10.1.10.41');
  });

  it('states the short name of 40 characters', async () => {
    const name = 'A'.repeat(HUNT_CRUMB_CHARS);
    mountAt('/hunts/01HUNT', { key: '01HUNT', name });
    await flush();
    expect(screen.getByTestId('topbar-crumb2').textContent).toBe(name);
  });

  // NEGATIVE CONTROL: a longer name is a title sentence. The bar states
  // "Hunt", and the hover text holds the name.
  it('states Hunt for a hunt name longer than 40 characters', async () => {
    const name = 'Sweep the network for a beacon to an external address';
    expect(name.length).toBeGreaterThan(HUNT_CRUMB_CHARS);
    mountAt('/hunts/01HUNT', { key: '01HUNT', name });
    await flush();
    expect(screen.getByTestId('topbar-crumb2').textContent).toBe('Hunt');
    expect(screen.getByTestId('topbar-crumb2').getAttribute('title')).toBe(name);
  });

  // NEGATIVE CONTROL: a host page keeps the host name, its short name.
  it('keeps the host name on a host page', async () => {
    mountAt(`/hosts/${encodeURIComponent(KEY)}`, { key: KEY, name: 'web-01' });
    await flush();
    expect(screen.getByTestId('topbar-crumb2').textContent).toBe('web-01');
  });
});

// Dogfood 2026-11-17, AB4: the pill read "unreachable" for up to 60 seconds
// while the health route answered in under 0.1 second. One failed read set
// the state until the next poll, and the word named nothing.
describe('Topbar health pill: one retry before a failure', () => {
  const healthy = {
    es: { ok: true, detail: 'ok' },
    llm: { ok: true, detail: 'ok' },
    so: { ok: true, detail: 'ok' },
    pcap: null,
  };
  const pill = () => screen.getByRole('button', { name: /^(Dependencies|connected|checking|soc-ai)/ });

  it('reads once more after a failed read and shows no failure when the retry answers', async () => {
    vi.mocked(getHealth).mockRejectedValueOnce(new Error('Network error')).mockResolvedValue(healthy);
    mount();
    await flush();
    expect(screen.queryByText(HEALTH_FAILED_LABEL)).toBeNull();
    await tick(HEALTH_RETRY_MS);
    expect(getHealth).toHaveBeenCalledTimes(2);
    expect(screen.getByText('connected')).toBeTruthy();
    expect(screen.queryByText(HEALTH_FAILED_LABEL)).toBeNull();
    // NEGATIVE CONTROL of the rule below: "connected" takes no room of the
    // second clock.
    expect(screen.getByTestId('topbar').getAttribute('data-health-long')).toBeNull();
  });

  it('marks a long health label, so that the second clock gives its room (round 4)', async () => {
    // "soc-ai does not answer" is longer than "connected". With a second
    // clock the bar had no room for both at 1100 px (index.css hides the
    // second clock of the bar on this mark; its panel keeps it).
    vi.mocked(getHealth).mockRejectedValue(new RequestTimeoutError(20_000));
    mount();
    await flush();
    await tick(HEALTH_RETRY_MS);
    expect(screen.getByText(HEALTH_FAILED_LABEL)).toBeTruthy();
    expect(screen.getByTestId('topbar').getAttribute('data-health-long')).toBe('on');
  });

  it('names soc-ai and the reason after two failed reads', async () => {
    // NEGATIVE CONTROL: a real outage still shows. The retry delays it by
    // one short wait and does not hide it.
    vi.mocked(getHealth).mockRejectedValue(new RequestTimeoutError(20_000));
    mount();
    await flush();
    await tick(HEALTH_RETRY_MS);
    expect(screen.getByText(HEALTH_FAILED_LABEL)).toBeTruthy();
    fireEvent.click(pill());
    expect(screen.getByTestId('health-failed').textContent).toBe(
      'soc-ai does not answer. Two reads got no answer in 20 s. The console reads it again in 15 seconds.',
    );
  });

  // Panel of 1.6.2, M12: "connected" stood for up to 65 s over a page whose
  // reads failed.
  it('leaves "connected" within 5 s of a failed page read', async () => {
    vi.mocked(getHealth).mockResolvedValue(healthy);
    mount();
    await flush();
    expect(screen.getByText('connected')).toBeTruthy();
    vi.mocked(getHealth).mockRejectedValue(new Error('Network error'));
    act(() => emitHealthSuspect());
    await tick(5_000);
    expect(screen.getByText(HEALTH_FAILED_LABEL)).toBeTruthy();
    expect(screen.queryByText('connected')).toBeNull();
  });

  // Panel of 1.6.2, M12, remainder: soc-ai took the call and gave no answer, and
  // the pill said "connected" for up to 105 s.
  const held = () => new Promise<never>(() => {});
  it.each([
    ['holds the read', () => vi.mocked(getHealth).mockImplementation(held)],
    [
      'drops one read and holds the next',
      () => vi.mocked(getHealth).mockRejectedValueOnce(new Error('Network error')).mockImplementation(held),
    ],
    ['refuses each read', () => vi.mocked(getHealth).mockRejectedValue(new Error('Network error'))],
  ])('leaves "connected" within 20 s when soc-ai %s', async (_name, stop) => {
    vi.mocked(getHealth).mockResolvedValue(healthy);
    mount();
    await flush();
    fireEvent.click(pill());
    expect(screen.getByText('connected')).toBeTruthy();
    // The fault starts directly after a good read: the longest wait.
    stop();
    await tick(20_000);
    expect(screen.queryByText('connected')).toBeNull();
    // An older "up" is no state of now.
    expect(screen.queryByText('Elasticsearch')).toBeNull();
  });

  it('says "checking" for a held read and "connected" when the answer comes late', async () => {
    vi.mocked(getHealth).mockResolvedValue(healthy);
    mount();
    await flush();
    let end: (h: never) => void = () => {};
    vi.mocked(getHealth).mockImplementationOnce(() => new Promise((r) => { end = r as never; }));
    await tick(HEALTH_POLL_MS + HEALTH_LATE_MS - 1);
    expect(screen.getByText('connected')).toBeTruthy();
    await tick(1);
    expect(screen.getByText('checking')).toBeTruthy();
    // A slow probe is not an outage of soc-ai.
    expect(screen.queryByText(HEALTH_FAILED_LABEL)).toBeNull();
    end(healthy as never);
    await flush();
    expect(screen.getByText('connected')).toBeTruthy();
  });

  it('NEGATIVE CONTROL: one dropped read does not move the pill', async () => {
    vi.mocked(getHealth).mockResolvedValue(healthy);
    mount();
    await flush();
    vi.mocked(getHealth).mockRejectedValueOnce(new Error('Network error'));
    for (let at = 0; at < HEALTH_POLL_MS + HEALTH_RETRY_MS + 1_000; at += 1_000) {
      await tick(1_000);
      expect(screen.getByText('connected')).toBeTruthy();
    }
    expect(getHealth).toHaveBeenCalledTimes(3);
  });

  it('lists no dependency while the health read has failed', async () => {
    vi.mocked(getHealth).mockResolvedValue(healthy);
    mount();
    await flush();
    fireEvent.click(pill());
    // NEGATIVE CONTROL: the rows show for a good read.
    expect(screen.getByText('Elasticsearch')).toBeTruthy();
    vi.mocked(getHealth).mockRejectedValue(new Error('Network error'));
    act(() => emitHealthSuspect());
    await tick(HEALTH_RETRY_MS);
    // An older "ok" is no state of now.
    expect(screen.getByTestId('health-failed')).toBeTruthy();
    expect(screen.queryByText('Elasticsearch')).toBeNull();
  });

  it('shares the one health read of the shell', async () => {
    vi.mocked(getHealth).mockResolvedValue(healthy);
    render(
      <MemoryRouter>
        <SystemStateProvider enabled>
          <ShellProvider>
            <Topbar />
          </ShellProvider>
        </SystemStateProvider>
      </MemoryRouter>,
    );
    await flush();
    expect(screen.getByText('connected')).toBeTruthy();
    expect(getHealth).toHaveBeenCalledTimes(1);
  });

  // Review 1 of the lane shell-health: the pill said "soc-ai does not answer"
  // over "soc-ai answered two reads with HTTP 502." A proxy answers 502, 503 or
  // 504 for a soc-ai that is stopped.
  it.each([
    [new ApiError('Bad gateway', 502), HEALTH_FAILED_LABEL, 'soc-ai does not answer. Two reads got HTTP 502.'],
    [new ApiError('Unavailable', 503), HEALTH_FAILED_LABEL, 'soc-ai does not answer. Two reads got HTTP 503.'],
    [new ApiError('Timeout', 504), HEALTH_FAILED_LABEL, 'soc-ai does not answer. Two reads got HTTP 504.'],
    [new RequestTimeoutError(20_000), HEALTH_FAILED_LABEL, 'soc-ai does not answer. Two reads got no answer in 20 s.'],
    [new Error('Network error'), HEALTH_FAILED_LABEL, 'soc-ai does not answer. The browser could not reach it on two reads.'],
    [new ApiError('Server error', 500), HEALTH_CHECK_FAILED_LABEL, 'The health check failed. Two reads got HTTP 500.'],
    [new ApiError('Too many', 429), HEALTH_CHECK_FAILED_LABEL, 'The health check failed. Two reads got HTTP 429.'],
    // A page of a proxy in place of the JSON answer.
    [new SyntaxError('Unexpected token <'), HEALTH_CHECK_FAILED_LABEL, 'The health check failed. The console could not read the answers to two reads.'],
  ])('says the same on the pill, in its hover text and in its panel: %s', async (error, label, sentence) => {
    vi.mocked(getHealth).mockRejectedValue(error);
    mount();
    await flush();
    await tick(HEALTH_RETRY_MS);
    const button = screen.getByText(label).closest('button') as HTMLElement;
    expect(button.getAttribute('title')).toBe(`Dependencies. ${sentence}`);
    expect(button.querySelector('span')?.getAttribute('style')).toContain('--danger');
    expect(screen.getByTestId('topbar').getAttribute('data-health-long')).toBe('on');
    fireEvent.click(button);
    expect(screen.getByTestId('health-failed').textContent).toBe(`${sentence} The console reads it again in 15 seconds.`);
    expect(healthFailure(error)).toBe(sentence);
  });
});

// Round 4, C1: the top bar states the time now in UTC. The clock sits after
// the search field, so the search field gives way first and the clock stays.
describe('Topbar clock', () => {
  it('states the time in UTC between the search field and the health pill', async () => {
    vi.setSystemTime(new Date('2026-11-19T14:32:10Z'));
    mount();
    await flush();
    const clock = screen.getByTestId('topbar-clock');
    expect(screen.getByTestId('topbar-clock-utc').textContent).toBe('14:32 UTC');
    expect(clock.className).toContain('flex-none');
    const search = screen.getByTestId('topbar-search');
    const pill = screen.getByRole('button', { name: /connected/ });
    expect(search.compareDocumentPosition(clock) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(clock.compareDocumentPosition(pill) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    await tick(60_000);
    expect(screen.getByTestId('topbar-clock-utc').textContent).toBe('14:33 UTC');
  });

  // Round 4, C5: the bar is a container, so its parts give way by the room
  // of the bar. tests/browser/test_topbar_clock.py proves the boxes at
  // 1100 px. This test holds the hooks that the rules of index.css read.
  it('marks the bar as a container and states when the second clock takes room', async () => {
    mount();
    await flush();
    const bar = screen.getByTestId('topbar');
    expect(bar.className).toContain('topbar');
    expect(bar.getAttribute('data-second-clock')).toBeNull();
    act(() => setSecondClock({ mode: 'zone', zone: 'Asia/Tokyo' }));
    expect(bar.getAttribute('data-second-clock')).toBe('on');
    expect(screen.getByTestId('topbar-clock-second').className).toContain('topbar-clock-second');
    // The clocks never shrink. The search field gives way.
    expect(screen.getByTestId('topbar-clock').className).toContain('flex-none');
    expect(screen.getByTestId('topbar-clock-button').className).toContain('whitespace-nowrap');
    expect(screen.getByTestId('topbar-search').className).toContain('shrink-[1000000]');
    act(() => setSecondClock(SECOND_CLOCK_OFF));
    expect(bar.getAttribute('data-second-clock')).toBeNull();
  });

  // Round 4, C3: storage that is off breaks nothing of the bar.
  it('renders the bar and its clock when storage throws', async () => {
    const refuse = () => {
      throw new DOMException('The storage is off.', 'SecurityError');
    };
    const spies = [
      vi.spyOn(Storage.prototype, 'getItem').mockImplementation(refuse),
      vi.spyOn(Storage.prototype, 'setItem').mockImplementation(refuse),
    ];
    try {
      reloadSecondClock();
      vi.setSystemTime(new Date('2026-11-19T14:32:10Z'));
      mount();
      await flush();
      expect(screen.getByTestId('topbar-clock-utc').textContent).toBe('14:32 UTC');
      expect(screen.queryByTestId('topbar-clock-second')).toBeNull();
      expect(screen.getByTestId('topbar-search')).toBeTruthy();
      expect(bell()).toBeTruthy();
    } finally {
      for (const spy of spies) spy.mockRestore();
      reloadSecondClock();
    }
  });
});

// Review 2026-12-06, decide-f6: the bell listed "9h ago", and the
// Notifications page stated the same items in UTC. Every time of the console
// is in UTC (owner decision). The age stays in the hover text.
describe('the time of a bell row', () => {
  it('states the UTC time in mono, with the age and the local time in the hover', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(needsYou(0));
    vi.mocked(getNotifications).mockResolvedValue([
      { id: 'inv:1', tone: 'accent', title: 'Verdict false_positive: ET INFO X', when: '9h', at: '2026-12-06T00:20:00Z', href: null },
      { id: 'inv:2', tone: 'accent', title: 'Verdict false_positive: ET INFO Y', when: '2m', href: null },
    ]);
    mount();
    await flush();
    act(() => bell().click());
    const at = screen.getByTestId('notification-at');
    expect(at).toHaveTextContent('2026-12-06 00:20 UTC');
    expect(at.className).toContain('font-mono');
    expect(at.getAttribute('title')).toBe(`${ago('2026-12-06T00:20:00Z')}. ${localTitle('2026-12-06T00:20:00Z')}`);
    // NEGATIVE CONTROL: a row with no time keeps its relative age in sans.
    expect(screen.getAllByTestId('notification-at')).toHaveLength(1);
    expect(screen.getByText('2m ago').className).not.toContain('font-mono');
  });
});

// Walk 3 2026-12-06, decide-x9: a failed read of the events showed "No other
// notifications.", an unknown shown as zero.
describe('the bell panel after a failed read of the events', () => {
  it('states the failure in place of "No other notifications."', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      leads_needing_decision: 1, campaigns: 0, unread_shadow_hits: 0, untriaged_groups: 0, needs_more_info: 0,
      pending_actions: 0, investigations_waiting: 0, decisions: 1, review: 0, total: 1, unknown: [],
    } as never);
    vi.mocked(getNotifications).mockRejectedValue(new Error('500'));
    mount();
    await flush();
    act(() => bell().click());
    expect(screen.getByText(BELL_READ_FAILED)).toBeInTheDocument();
    expect(screen.queryByText('No other notifications.')).toBeNull();
  });

  it('NEGATIVE CONTROL: a good read with no event keeps "No other notifications."', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      leads_needing_decision: 1, campaigns: 0, unread_shadow_hits: 0, untriaged_groups: 0, needs_more_info: 0,
      pending_actions: 0, investigations_waiting: 0, decisions: 1, review: 0, total: 1, unknown: [],
    } as never);
    vi.mocked(getNotifications).mockResolvedValue([]);
    mount();
    await flush();
    act(() => bell().click());
    expect(screen.getByText('No other notifications.')).toBeInTheDocument();
    expect(screen.queryByText(BELL_READ_FAILED)).toBeNull();
  });
});

// Dogfood 2026-12-25, SS-16: the panel printed the raw error as its only line,
// with other names, another order and other state words than Status.
describe('the health panel shows the rows of Status', () => {
  const down = {
    es: { ok: false, detail: 'the grid could not be reached: ClientOSError([Errno 104])', kind: 'refused' },
    llm: { ok: false, detail: 'ConnectError: All connection attempts failed' },
    so: { ok: true, detail: 'https://so.example: /api/info 200 OK', elapsed_ms: 7 },
    pcap: null,
    audit: { ok: false, detail: 'The last 2 audit writes failed.', kind: 'failing' },
  };
  const open = async (health: unknown) => {
    vi.mocked(getHealth).mockResolvedValue(health as never);
    mount();
    await flush();
    act(() => screen.getByTitle('Dependencies').click());
    return screen.getByRole('dialog', { name: 'Dependencies' });
  };

  it('uses the names, the order, the states and the sentences of Status', async () => {
    const panel = await open(down);
    const rows = within(panel).getAllByTestId('health-row');
    expect(rows.map((r) => r.querySelector('[data-part="name"]')?.textContent)).toEqual([
      'Security Onion',
      'Elasticsearch',
      'Model gateway',
      'Audit trail',
    ]);
    expect(rows.map((r) => r.querySelector('[data-part="state"]')?.textContent)).toEqual(['up', 'down', 'down', 'down']);
    expect(rows[1].textContent).toContain('soc-ai cannot read alerts or investigate until Elasticsearch answers.');
    // The sentence is above the error text, and the error text is smaller.
    const lines = [...rows[1].querySelectorAll('[data-part="reason"], [data-part="detail"]')];
    expect(lines.map((l) => l.textContent)).toEqual([
      'soc-ai cannot connect to it.',
      'the grid could not be reached: ClientOSError([Errno 104])',
    ]);
    expect(rows[0].textContent).toContain('It answered in 7 ms.');
    expect(rows[2].textContent).toContain(
      'soc-ai cannot investigate, hunt or answer a question until the model gateway answers.',
    );
    expect(panel.textContent).not.toMatch(/Upstream|Grid:|pcap_enabled/);
  });

  it('keeps the row of the sensor PCAP while PCAP is on', async () => {
    const probe = 'timed out on the connection to 192.0.2.5. The sensor may be down.';
    const panel = await open({ ...down, pcap: { ok: false, detail: probe } });
    const last = within(panel).getAllByTestId('health-row').slice(-1)[0];
    expect(last.textContent).toContain('Sensor PCAP');
    expect(last.querySelector('[data-part="state"]')?.textContent).toBe('down');
    // A sentence first and the text of the probe below it, as in each other row.
    expect(last.querySelector('[data-part="reason"]')?.textContent).toBe('soc-ai cannot read packets from the sensor.');
    expect(last.querySelector('[data-part="detail"]')?.textContent).toBe(probe);
  });

  it('shows no text of the probe while the sensor PCAP is up', async () => {
    const panel = await open({ ...down, pcap: { ok: true, detail: 'the sensor is reachable: tcpdump version 4.99' } });
    const last = within(panel).getAllByTestId('health-row').slice(-1)[0];
    expect(last.querySelector('[data-part="reason"]')?.textContent).toBe('It answers.');
    expect(last.querySelector('[data-part="detail"]')).toBeNull();
  });

  it('shows no row for a dependency that an older server does not report', async () => {
    const panel = await open({ es: down.so, llm: down.so, pcap: null });
    expect(within(panel).getAllByTestId('health-row')).toHaveLength(2);
  });

  // SS-18: a dependency that is down was red, and soc-ai itself was amber.
  it('makes the dot red when soc-ai does not answer', async () => {
    vi.mocked(getHealth).mockRejectedValue(new Error('Network error'));
    mount();
    await flush();
    await tick(HEALTH_RETRY_MS);
    const pill = screen.getByText('soc-ai does not answer').closest('button') as HTMLElement;
    expect(pill.querySelector('span')?.getAttribute('style')).toContain('--danger');
  });
});
