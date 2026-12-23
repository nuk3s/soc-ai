// Notifications joins the list family (dogfood B2, 2026-08-12).
//
// It sits in the same nav group as Alerts, Investigations, Hunts and Hosts, all
// four of which now open with the shared ListToolbar — a chip row over a facet
// row. Notifications had neither, so the round read as having forgotten it.
//
// These tests pin the two things that adoption has to be true for: the toolbar
// really is the SHARED one (same testids the siblings render, so a change to the
// component reaches here too), and every control on it filters real rows. A
// facet that filters nothing is decoration, and decoration is what the screen
// was already accused of.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// Hoisted: `vi.mock`'s factory runs before module-level consts are initialised.
const { ROWS, navigate } = vi.hoisted(() => ({
  navigate: vi.fn(),
  ROWS: [
  // system · danger — a standing dependency outage, no href
  {
    id: 'dep-down:es:20260812120000',
    tone: 'danger',
    title: 'Security Onion / Elasticsearch unreachable — investigations degraded',
    when: '3m',
    href: null,
  },
  // host · warn — a dossier disagreement
  {
    id: 'dossier-conflict:10.0.0.14:hostname:2',
    tone: 'warn',
    title: 'Dossier conflict on 10.0.0.14 — hostname: telemetry disagrees',
    when: '1h',
    href: '/entity/10.0.0.14',
  },
  // investigation · accent — in flight
  {
    id: 'inv:INV-1',
    tone: 'accent',
    title: 'Investigating: ET SCAN Suspicious inbound to mySQL port 3306',
    when: '2m',
    href: '/investigation/INV-1',
  },
  // investigation · danger — a true positive
  {
    id: 'inv-done:INV-2',
    tone: 'danger',
    title: 'Verdict true_positive: ET MALWARE Beacon Observed',
    when: '9m',
    href: '/investigation/INV-2',
  },
  // hunt · warn — finished with findings
  {
    id: 'hunt-done:HUNT-1',
    tone: 'warn',
    title: 'Hunt finished — 3 findings: beaconing from the finance subnet',
    when: '20m',
    href: '/hunts/HUNT-1',
  },
  ],
}));

vi.mock('react-router-dom', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-router-dom')>()),
  useNavigate: () => navigate,
}));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getNotifications: vi.fn().mockResolvedValue(ROWS),
  // Nothing waits on the analyst, so Dismiss all has only the events.
  getNeedsYouCount: vi.fn().mockResolvedValue({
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
  }),
  markAllShadowHitsRead: vi.fn().mockResolvedValue({ read: 0 }),
}));

// The presses of the dismissal go to the bulk routes. The preview answers
// with the count of the dismissible ids it took.
vi.mock('../lib/bulkApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/bulkApi')>()),
  previewBulk: vi.fn(async (req: { ids?: unknown[] }) => ({
    proposal_id: 1,
    token: 'tok',
    expires_at: '2026-12-15T10:15:00Z',
    count: req.ids?.length ?? 1,
    total: req.ids?.length ?? 1,
    cap: 2000,
    by_type: { notification: 1 },
    digest: 'd',
    sample: [],
    plans: [
      {
        verb: 'dismiss',
        applies: req.ids?.length ?? 1,
        alerts: null,
        alerts_known: true,
        writes_so: false,
        can_undo: true,
        skips: [],
        options: {},
      },
    ],
  })),
  executeBulk: vi.fn(async () => ({
    press_id: 1,
    state: 'done',
    verb: 'dismiss',
    by: 'casey',
    at: '2026-12-15T10:00:00Z',
    reason: '',
    note: '',
    done: 1,
    skipped: [],
    failed: [],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    remaining: 0,
    count: 1,
    total: 1,
    alerts: 0,
    alerts_planned: null,
    can_undo: true,
    undo_of: null,
    undone_at: null,
    undone_by: null,
  })),
}));

import { executeBulk, previewBulk } from '../lib/bulkApi';
import { getDismissed, resetNotificationSession } from '../lib/notifications';
import { TONE_URGENT } from '../lib/tooltips';
import { Notifications } from './Notifications';

beforeEach(() => resetNotificationSession());

function renderNotifications() {
  return render(
    <MemoryRouter>
      <Notifications />
    </MemoryRouter>,
  );
}

/** Dismiss all asks once: press it, then confirm. The trigger waits for the
 *  count, which says how many shadow hits it reads. */
async function dismissAllRows() {
  await screen.findByText('Nothing needs you.');
  // The label states N after the preview of the window answers: wait for it.
  fireEvent.click(await screen.findByRole('button', { name: /^Dismiss (all \d+|1) in this window$/ }));
  await waitFor(() => expect(executeBulk).toHaveBeenCalled());
}

/** The visible notification titles, in order. */
function visibleTitles(): string[] {
  return screen
    .getAllByTestId('notification-row')
    .map((r) => r.querySelector('[data-testid="notification-title"]')?.textContent ?? '');
}

describe('Notifications — the shared list toolbar', () => {
  beforeEach(() => {
    localStorage.clear();
    navigate.mockClear();
  });
  afterEach(() => localStorage.clear());

  it('renders the same chip row and facet row its siblings do', async () => {
    renderNotifications();
    await screen.findByText(/ET SCAN Suspicious inbound/);
    // Same testid Alerts/Investigations/Hunts/Hosts get from ListToolbar — this
    // is the shared component, not a lookalike.
    const chips = screen.getByTestId('list-toolbar-views');
    // The chips are notification types. "Views" over them read as saved
    // views (dogfood 2026-10-19, R1 STE 16).
    expect(within(chips).getByText('Types')).toBeTruthy();
    expect(within(chips).queryByText('Views')).toBeNull();
    expect(within(chips).getByRole('button', { name: /^All/ })).toBeTruthy();
    // …and the screen's own facet, rendered as the toolbar's children.
    expect(screen.getByRole('button', { name: /Urgency/ })).toBeTruthy();
  });

  it('offers no search box — a notification title is a generated sentence', () => {
    // Deliberate divergence from Investigations/Alerts: there is nothing here to
    // search that the two facets and a 12-row cap do not already reach.
    renderNotifications();
    expect(screen.queryByRole('searchbox')).toBeNull();
  });

  it('counts each kind on its chip and filters the list to it', async () => {
    renderNotifications();
    await screen.findByText(/ET SCAN Suspicious inbound/);
    expect(visibleTitles()).toHaveLength(5);

    const investigations = screen.getByRole('button', { name: /Investigations/ });
    expect(investigations.textContent).toContain('2');
    fireEvent.click(investigations);

    await waitFor(() => expect(visibleTitles()).toHaveLength(2));
    expect(visibleTitles().join(' ')).toContain('ET SCAN Suspicious inbound');
    expect(visibleTitles().join(' ')).toContain('ET MALWARE Beacon Observed');
    expect(visibleTitles().join(' ')).not.toContain('Hunt finished');
  });

  it('filters to hunts, to hosts and back to everything', async () => {
    renderNotifications();
    await screen.findByText(/ET SCAN Suspicious inbound/);

    fireEvent.click(screen.getByRole('button', { name: /^Hunting/ }));
    await waitFor(() => expect(visibleTitles()).toHaveLength(1));
    expect(visibleTitles()[0]).toContain('Hunt finished');

    fireEvent.click(screen.getByRole('button', { name: /^Hosts/ }));
    await waitFor(() => expect(visibleTitles()).toHaveLength(1));
    expect(visibleTitles()[0]).toContain('Dossier conflict');

    fireEvent.click(screen.getByRole('button', { name: /^All/ }));
    await waitFor(() => expect(visibleTitles()).toHaveLength(5));
  });

  it('marks the active kind chip pressed and leaves the others unpressed', async () => {
    renderNotifications();
    await screen.findByText(/ET SCAN Suspicious inbound/);
    expect(screen.getByRole('button', { name: /^All/ })).toHaveAttribute('aria-pressed', 'true');

    fireEvent.click(screen.getByRole('button', { name: /^Hunting/ }));
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /^Hunting/ })).toHaveAttribute('aria-pressed', 'true'),
    );
    expect(screen.getByRole('button', { name: /^All/ })).toHaveAttribute('aria-pressed', 'false');
  });

  it('filters by urgency, the axis the row dot already draws', async () => {
    renderNotifications();
    await screen.findByText(/ET SCAN Suspicious inbound/);

    fireEvent.click(screen.getByRole('button', { name: /Urgency/ }));
    fireEvent.click(screen.getByText('Urgent'));

    // Only the two danger-toned rows survive — one system, one investigation.
    await waitFor(() => expect(visibleTitles()).toHaveLength(2));
    expect(visibleTitles().join(' ')).toContain('Elasticsearch unreachable');
    expect(visibleTitles().join(' ')).toContain('ET MALWARE Beacon Observed');
  });

  it('combines the kind chip with the urgency facet', async () => {
    renderNotifications();
    await screen.findByText(/ET SCAN Suspicious inbound/);

    fireEvent.click(screen.getByRole('button', { name: /Investigations/ }));
    fireEvent.click(screen.getByRole('button', { name: /Urgency/ }));
    fireEvent.click(screen.getByText('Informational'));

    // Of the two investigations only the in-flight one is accent-toned.
    await waitFor(() => expect(visibleTitles()).toHaveLength(1));
    expect(visibleTitles()[0]).toContain('ET SCAN Suspicious inbound');
  });

  it('re-counts the kind chips under the urgency facet, so a count is a promise', async () => {
    // Press a chip reading "2" and you get two rows — which means the count has
    // to respect the facet beside it. The chip stays on the row at zero rather
    // than vanishing: "no urgent hunts" is the answer, not the absence of one.
    renderNotifications();
    await screen.findByText(/ET SCAN Suspicious inbound/);
    expect(screen.getByRole('button', { name: /Investigations/ }).textContent).toContain('2');

    fireEvent.click(screen.getByRole('button', { name: /Urgency/ }));
    fireEvent.click(screen.getByText('Urgent'));

    await waitFor(() =>
      expect(screen.getByRole('button', { name: /Investigations/ }).textContent).toContain('1'),
    );
    expect(screen.getByRole('button', { name: /^Hunting/ }).textContent).toContain('0');
    expect(screen.getByRole('button', { name: /^All/ }).textContent).toContain('2');

    fireEvent.click(screen.getByRole('button', { name: /Investigations/ }));
    await waitFor(() => expect(visibleTitles()).toHaveLength(1));
  });

  it('says so — and offers a way out — when the filters match nothing', async () => {
    renderNotifications();
    await screen.findByText(/ET SCAN Suspicious inbound/);

    fireEvent.click(screen.getByRole('button', { name: /^Hunting/ }));
    fireEvent.click(screen.getByRole('button', { name: /Urgency/ }));
    fireEvent.click(screen.getByText('Urgent'));

    await waitFor(() => expect(screen.queryAllByTestId('notification-row')).toHaveLength(0));
    // NOT the "No active notifications." empty state — five notifications are
    // active; the filters are what is hiding them.
    expect(screen.queryByTestId('notifications-empty-read')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /show all notifications/i }));
    await waitFor(() => expect(screen.queryAllByTestId('notification-row')).toHaveLength(5));
  });

  it('groups the rows by kind while more than one kind is on screen', async () => {
    renderNotifications();
    await screen.findByText(/ET SCAN Suspicious inbound/);
    const headings = screen.getAllByTestId('notification-group').map((h) => h.textContent);
    expect(headings).toEqual(['System', 'Hosts', 'Investigations', 'Hunting']);

    // One kind on screen needs no headers — they would only repeat the chip.
    fireEvent.click(screen.getByRole('button', { name: /Investigations/ }));
    await waitFor(() => expect(screen.queryAllByTestId('notification-group')).toHaveLength(0));
  });
});

describe('Notifications — behaviour the toolbar must not have changed', () => {
  beforeEach(() => {
    localStorage.clear();
    navigate.mockClear();
  });
  afterEach(() => localStorage.clear());

  // A link goes to a page. The whole row carried the click, so the address of
  // a hunt could not be read, copied or opened in a tab.
  it('still deep-links a row to its investigation or hunt', async () => {
    renderNotifications();
    await screen.findByText(/ET SCAN Suspicious inbound/);
    const link = screen.getByRole('link', { name: /Hunt finished — 3 findings/ });
    expect(link.getAttribute('href')).toBe('/hunts/HUNT-1');
    const row = link.closest('[data-testid="notification-row"]')!;
    expect(row.getAttribute('class')).not.toContain('cursor-pointer');
  });

  it('does not navigate for a row with no destination', async () => {
    renderNotifications();
    await screen.findByText(/Elasticsearch unreachable/);
    expect(screen.queryByRole('link', { name: /Elasticsearch unreachable/ })).toBeNull();
    fireEvent.click(screen.getByText(/Elasticsearch unreachable/));
    expect(navigate).not.toHaveBeenCalled();
  });

  // The dot is the one axis that cuts across kinds. It said nothing.
  it('states what the urgency dot means', async () => {
    renderNotifications();
    await screen.findByText(/Elasticsearch unreachable/);
    const row = screen
      .getAllByTestId('notification-row')
      .find((r) => r.textContent?.includes('Elasticsearch unreachable'))!;
    expect(within(row).getByTestId('notification-tone').getAttribute('title')).toBe(TONE_URGENT);
  });

  it('still dismisses one row without dismissing its neighbours', async () => {
    renderNotifications();
    await screen.findByText(/ET SCAN Suspicious inbound/);
    const row = screen
      .getAllByTestId('notification-row')
      .find((r) => r.textContent?.includes('Hunt finished'))!;
    fireEvent.click(within(row).getByRole('button', { name: /dismiss/i }));

    await waitFor(() => expect(screen.queryByText(/Hunt finished/)).toBeNull());
    expect(screen.getByText(/ET SCAN Suspicious inbound/)).toBeTruthy();
    // The dismissed id is what the Topbar bell reads to keep its badge honest,
    // and the press sends it to the server.
    expect(getDismissed()).toContain('hunt-done:HUNT-1');
    await waitFor(() =>
      expect(vi.mocked(previewBulk).mock.calls.some((c) => JSON.stringify(c[0]).includes('hunt-done:HUNT-1'))).toBe(
        true,
      ),
    );
  });

  it('Dismiss all hides rows the active filter is hiding, not just the visible ones', async () => {
    // Dismiss all (once "Clear all") means every active notification, and the
    // count beside it is unfiltered too. Narrowing it to the filtered subset
    // would leave rows behind that this screen claims it just dismissed.
    renderNotifications();
    await screen.findByText(/ET SCAN Suspicious inbound/);
    fireEvent.click(screen.getByRole('button', { name: /^Hunting/ }));
    await waitFor(() => expect(visibleTitles()).toHaveLength(1));

    await dismissAllRows();
    expect(await screen.findByTestId('notifications-empty-read')).toHaveTextContent(/^Read at \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC\.$/);
    // The press takes the window, and every row of the list hides.
    expect(getDismissed().size).toBe(ROWS.length);
  });
});

// The header promised investigations only, over a list that also carries
// shadow hits, leads and finished hunts (dogfood 2026-09-17).
describe('Notifications — what the header says the list holds', () => {
  beforeEach(() => localStorage.clear());
  afterEach(() => localStorage.clear());

  it('names the real contents and counts them', async () => {
    const api = await import('../lib/api');
    vi.mocked(api.getNotifications).mockResolvedValue(ROWS as never);
    const { container } = renderNotifications();
    await screen.findByText(/ET SCAN Suspicious inbound/);
    // Only the types on the list, each with its count (D3).
    expect(container.textContent).toContain(
      '5 notifications: 1 system notice, 1 host disagreement, 1 running investigation, 1 completed investigation and 1 finished hunt. Finished investigations and hunts cover the last 24 hours.',
    );
    expect(container.textContent).not.toMatch(/shadow hit|lead/);
  });

  it('groups a row under the group the API named for it', async () => {
    // A shadow hit was the example here. The Needs-you block counts the
    // shadow hits now, so the list holds an analytic hold, a hunting row whose
    // id prefix alone would file it under System.
    const api = await import('../lib/api');
    vi.mocked(api.getNotifications).mockResolvedValue([
      { ...ROWS[0], group: 'hunting', id: 'analytic-held:1', title: 'soc-ai moved a quiet spec to shadow.' },
      ROWS[2],
    ] as never);
    renderNotifications();
    await screen.findByText(/moved a quiet spec to shadow/);
    const headers = screen.getAllByTestId('notification-group').map((h) => h.textContent);
    expect(headers).toContain('Hunting');
    expect(headers).toContain('Investigations');
  });
});

describe('Notifications — row timestamp', () => {
  beforeEach(() => localStorage.clear());
  afterEach(() => localStorage.clear());

  it('reads "now" for a sub-minute row, never "now ago"', async () => {
    // The backend's _ago() returns the WORD "now" under 60s, so the row's
    // unconditional " ago" produced "now ago" on every fresh notification —
    // which is most of them, on a screen whose whole point is what just
    // happened. The Topbar bell shows the same rows and already said "just
    // now"; the two surfaces now share one formatter (F61).
    const api = await import('../lib/api');
    vi.mocked(api.getNotifications).mockResolvedValueOnce([
      { id: 'inv:INV-9', tone: 'accent', title: 'Investigating: ET SCAN fresh', when: 'now', href: null },
    ] as never);
    renderNotifications();
    expect(await screen.findByText('now')).toBeTruthy();
    expect(screen.queryByText('now ago')).toBeNull();
  });
});

describe('Notifications: a finding that must not be silenceable', () => {
  // A broken audit chain is a standing entry, and it has to be dismissible or
  // it raises an uncleaable danger notification every day. But a record whose
  // content no longer matches its own hash is someone changing the record of a
  // decision, and there is no version of that which should go away because
  // somebody clicked an X, least of all "Dismiss all", which would sweep it up
  // with the routine rows in one pass. The server marks those rows
  // undismissible; the screen has to honour it.
  const rows = [
    {
      id: 'audit-chain-break:content_altered|2026-09-07T08:00:00Z|1',
      tone: 'danger',
      title: 'Audit trail broken (content_altered): 1 record no longer matches its own hash',
      when: '2h',
      href: '/config',
      dismissible: false,
    },
    {
      id: 'inv-done:INV-3',
      tone: 'danger',
      title: 'Verdict true_positive: ET MALWARE Beacon Observed',
      when: '9m',
      href: '/investigation/INV-3',
    },
  ];

  beforeEach(() => localStorage.clear());
  afterEach(() => localStorage.clear());

  it('renders the row with no dismiss control, and Dismiss all steps over it', async () => {
    const api = await import('../lib/api');
    vi.mocked(api.getNotifications).mockResolvedValue(rows as never);
    renderNotifications();
    await screen.findByText(/Audit trail broken/);

    // Two rows, one dismiss control: the ordinary one.
    expect(visibleTitles()).toHaveLength(2);
    expect(screen.getAllByRole('button', { name: 'Dismiss' })).toHaveLength(1);

    await dismissAllRows();
    await waitFor(() => expect(visibleTitles()).toHaveLength(1));
    expect(visibleTitles()[0]).toContain('Audit trail broken');
    expect([...getDismissed()]).toEqual(['inv-done:INV-3']);
  });
});

// A lead sat under the HUNTING heading and counted on the "System 1" chip, and
// a failed triage sat on "System" while "Investigations" held verdicts only
// (D7, RD7). The chip and the heading now read one field. The leads moved to
// the Needs-you block on 2026-10-14, so an analytic hold, a hunting row by its
// wire group only, carries the check.
describe('Notifications: chips and headings agree', () => {
  beforeEach(() => localStorage.clear());
  afterEach(() => localStorage.clear());

  it('files a hunting row under Hunting and a failed triage under Investigations', async () => {
    const api = await import('../lib/api');
    vi.mocked(api.getNotifications).mockResolvedValue([
      ROWS[0],
      { id: 'inv-failed:INV-7', tone: 'danger', title: 'Triage failed, no verdict: ET X', when: '4m', href: '/investigation/INV-7' },
      { id: 'analytic-held:15', tone: 'warn', title: 'soc-ai moved Beaconing to shadow.', when: '6m', href: '/hunts?tab=analytics', group: 'hunting' },
    ] as never);
    renderNotifications();
    await screen.findByText(/moved Beaconing to shadow/);
    const headings = screen.getAllByTestId('notification-group').map((h) => h.textContent);
    expect(headings).toEqual(['System', 'Investigations', 'Hunting']);
    expect(screen.getByRole('button', { name: /^System/ }).textContent).toContain('1');
    expect(screen.getByRole('button', { name: /^Investigations/ }).textContent).toContain('1');

    fireEvent.click(screen.getByRole('button', { name: /^Hunting/ }));
    await waitFor(() => expect(visibleTitles()).toEqual([expect.stringContaining('moved Beaconing to shadow')]));
    fireEvent.click(screen.getByRole('button', { name: /^Investigations/ }));
    await waitFor(() => expect(visibleTitles()).toEqual([expect.stringContaining('Triage failed')]));
  });
});
