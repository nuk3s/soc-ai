// The item of the alert groups under the page window of Needs you (lane D2).
// The server reads the groups of the window, capped at 30 days, and states
// the count in `count` of the item. The heading of the group and of the age
// group read that count. With no window the item has no `count`, and the
// headings read the 7 days of the one needs-you count.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getNeedsYouItems: vi.fn(),
    getNeedsYouCount: vi.fn(),
    getAlerts: vi.fn(),
    getHealth: vi.fn(),
    getPreflight: vi.fn(),
    getGridGaps: vi.fn().mockResolvedValue({ gaps: [] }),
    getRuleDecisions: vi.fn().mockResolvedValue({ standing: [], leftOpen: [] }),
  };
});
import {
  getAlerts,
  getHealth,
  getNeedsYouCount,
  getNeedsYouItems,
  getPreflight,
  type NeedsYouCount,
  type NeedsYouItem,
} from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { NeedsYou } from './NeedsYou';

const NOW = new Date('2026-11-22T12:00:00Z');
const UP = { status: 'up', detail: '' };

const COUNT: NeedsYouCount = {
  leads_needing_decision: 0,
  campaigns: 0,
  unread_shadow_hits: 0,
  untriaged_groups: 200,
  needs_more_info: 0,
  pending_actions: 0,
  investigations_waiting: 0,
  rules_waiting: 0,
  decisions: 200,
  threat_decisions: 0,
  housekeeping_decisions: 200,
  review: 0,
  total: 200,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: true,
};

const WINDOW_ALERTS: NeedsYouItem = {
  type: 'alerts',
  id: 'alerts',
  title: 'Alert groups with no verdict',
  detail: '5 alert groups have no verdict in the last 24 hours.',
  since: null,
  href: '/alerts?range=24h&verdict=untriaged',
  stage: null,
  verdict: 'untriaged',
  why: '5 alert groups have no verdict in the last 24 hours.',
  action: { label: 'Set a verdict on each group', writes: 'An investigation stores a verdict in soc-ai.' },
  part: 'housekeeping',
  ageGroup: 'week',
  count: 5,
};

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(NOW);
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockReset().mockResolvedValue(COUNT);
  vi.mocked(getAlerts).mockReset().mockResolvedValue(queueOf([]));
  vi.mocked(getHealth).mockReset().mockResolvedValue({ es: UP, llm: UP, so: UP, pcap: null } as never);
  vi.mocked(getPreflight)
    .mockReset()
    .mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-11-22T11:00:00+00:00' });
});

describe('Needs you: the alert groups of the page window', () => {
  it('states the count of the window in the headings, and the window in the row', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [WINDOW_ALERTS],
      total: 200,
      matching: 5,
      counts_by_type: { investigation: 0, rule: 0, lead: 0, campaign: 0, alert_group: 5 },
      unknown: [],
    });
    render(
      <MemoryRouter initialEntries={['/needs-you?range=24h']}>
        <NeedsYou />
      </MemoryRouter>,
    );
    await screen.findAllByTestId('needs-you-item');
    const part = screen.getByRole('region', { name: 'Housekeeping' });
    // The number is the window. The 200 groups of the 7 day read are no
    // count of the window.
    expect(within(part).getByRole('region', { name: 'Alert groups with no verdict' })).not.toHaveTextContent(
      '200',
    );
    expect(screen.getByText(/5 alert groups have no verdict in the last 24 hours\./)).toBeTruthy();
  });
});

// Review of lane H 2026-12-15: the floor mark of the alert groups read the
// floor of the 7 day read of GET /needs-you. Under a page window the item
// counts its own window, and states its own floor in `floor`.
describe('Needs you: the floor of the alert groups of the page window', () => {
  const mountWindow = async (item: NeedsYouItem, count: NeedsYouCount) => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(count);
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [item],
      total: 200,
      matching: item.count ?? 0,
      counts_by_type: { investigation: 0, rule: 0, lead: 0, campaign: 0, alert_group: item.count ?? 0 },
      unknown: [],
    });
    render(
      <MemoryRouter initialEntries={['/needs-you?range=24h']}>
        <NeedsYou />
      </MemoryRouter>,
    );
    await screen.findAllByTestId('needs-you-item');
    // The chip and the header read the list after the count read lands.
    await screen.findByText(/of (at least )?200 items/);
  };

  it('states an exact count of the window with no mark when the 7 day read is a floor', async () => {
    await mountWindow({ ...WINDOW_ALERTS, floor: false } as NeedsYouItem, COUNT);
    const group = screen.getByRole('region', { name: 'Alert groups with no verdict' });
    expect(within(group).getByTestId('needs-you-group-heading').textContent).not.toContain('+');
    expect(screen.getByTestId('needs-you-filter-alerts').textContent).toBe('Alert groups5');
    // The total is the whole queue with the 7 day read, so it stays a floor.
    expect(screen.getByTestId('needs-you-total').textContent).toBe('5 of at least 200 items, in the last 24 hours.');
  });

  it('marks the count of the window as a floor when the read of the window is a floor', async () => {
    // NEGATIVE CONTROL of the case above: the 7 day read is exact, and the
    // read of the window stopped at the group limit.
    await mountWindow(
      {
        ...WINDOW_ALERTS,
        why: 'At least 12 alert groups have no verdict in the last 24 hours.',
        count: 12,
        floor: true,
      } as NeedsYouItem,
      { ...COUNT, alert_floor: false },
    );
    const group = screen.getByRole('region', { name: 'Alert groups with no verdict' });
    expect(within(group).getByTestId('needs-you-group-heading').textContent).toBe('Alert groups with no verdict · 12+');
    expect(screen.getByTestId('needs-you-filter-alerts').textContent).toBe('Alert groups12+');
    expect(screen.getByTestId('needs-you-total').textContent).toBe('At least 12 of 200 items, in the last 24 hours.');
  });
});

// Review of lane H 2026-12-15: the cap sentence stood in `detail` only, and
// the row prints `why`. Under "older than 30 days" the item counted 30 days,
// and no text on screen said that a cap cut the window. The server now puts
// the sentence in `why` too (tests/test_needs_you_alert_window.py).
describe('Needs you: the cap of the alert groups is on screen', () => {
  const CAP = 'The item counts at most the last 30 days of the window.';
  const line = '12 alert groups have no verdict from 2026-09-23 12:00 UTC to 2026-10-23 12:00 UTC.';
  const CAPPED: NeedsYouItem = {
    ...WINDOW_ALERTS,
    detail: `${line} ${CAP}`,
    why: `${line} ${CAP}`,
    href: '/alerts?range=custom&from=2026-09-23T12:00:00Z&to=2026-10-23T12:00:00Z&verdict=untriaged',
    ageGroup: 'older',
    count: 12,
  };

  it('states the cap in the row of a capped item', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [CAPPED],
      total: 200,
      matching: 12,
      counts_by_type: { investigation: 0, rule: 0, lead: 0, campaign: 0, alert_group: 12 },
      unknown: [],
    });
    render(
      <MemoryRouter initialEntries={['/needs-you?range=older:30d']}>
        <NeedsYou />
      </MemoryRouter>,
    );
    const row = await screen.findByTestId('needs-you-item');
    expect(row).toHaveTextContent(line);
    expect(row).toHaveTextContent(CAP);
  });
});

// Integrated review 2026-12-15: under 30 days the list counted 60 groups of
// the window, and the total counted the 4 groups of the 7 days of the badge.
// The header read "62 of 6 items". The server now sends `window_total`, the
// whole with the groups of the window, and the header states that whole.
describe('Needs you: the whole of the header under a page window', () => {
  const mountMonth = async (route: string, matching: number, windowTotal: number | undefined) => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...COUNT, alert_floor: false });
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [{ ...WINDOW_ALERTS, count: 60, floor: false } as NeedsYouItem],
      total: 6,
      matching,
      window_total: windowTotal,
      counts_by_type: { investigation: matching - 60, rule: 0, lead: 0, campaign: 0, alert_group: 60 },
      unknown: [],
    });
    render(
      <MemoryRouter initialEntries={[route]}>
        <NeedsYou />
      </MemoryRouter>,
    );
    await screen.findAllByTestId('needs-you-item');
  };

  it('states the whole with the groups of the window', async () => {
    await mountMonth('/needs-you?range=30d', 62, 62);
    expect((await screen.findByTestId('needs-you-total')).textContent).toBe('62 of 62 items, in the last 30 days.');
  });

  it('never states a part larger than the whole', async () => {
    await mountMonth('/needs-you?range=older:30d', 60, 62);
    const text = (await screen.findByTestId('needs-you-total')).textContent ?? '';
    expect(text).toMatch(/^60 of 62 items, /);
  });
});

// Review 2 E4: with the type filter "investigation" and a window, the header
// read "15 of 20 items, in the last 24 hours." over 5 rows. `matching`
// counted every type. The header now counts the type of the filter.
describe('Needs you: the header under a type filter', () => {
  const INV = (id: string): NeedsYouItem =>
    ({
      type: 'investigation',
      id,
      title: `Investigation ${id}`,
      detail: '',
      since: '2026-11-22T10:00:00Z',
      href: `/investigation/${id}`,
      stage: null,
      verdict: 'true_positive',
      why: '',
      action: null,
      part: 'threat',
      ageGroup: 'week',
    }) as unknown as NeedsYouItem;

  it('counts the rows of the type of the filter, out of the whole of the window', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...COUNT, alert_floor: false });
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [INV('A'), INV('B'), INV('C'), INV('D'), INV('E'), { ...WINDOW_ALERTS, count: 10, floor: false } as NeedsYouItem],
      total: 20,
      matching: 15,
      window_total: 20,
      counts_by_type: { investigation: 5, rule: 0, lead: 0, campaign: 0, alert_group: 10 },
      unknown: [],
    });
    render(
      <MemoryRouter initialEntries={['/needs-you?type=investigation&range=24h']}>
        <NeedsYou />
      </MemoryRouter>,
    );
    expect(await screen.findAllByTestId('needs-you-item')).toHaveLength(5);
    expect((await screen.findByTestId('needs-you-total')).textContent).toBe(
      '5 of 20 items, of the type investigation, in the last 24 hours.',
    );
  });
});

// Panel 1.6.2, M2: the row of the alert groups named no severity and no rule,
// so a High malware alert read as housekeeping.
describe('Needs you: the severity of the alert groups', () => {
  const mountItem = async (item: NeedsYouItem) => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [item],
      total: 200,
      matching: 5,
      counts_by_type: { investigation: 0, rule: 0, lead: 0, campaign: 0, alert_group: 5 },
      unknown: [],
    });
    render(
      <MemoryRouter initialEntries={['/needs-you?range=24h']}>
        <NeedsYou />
      </MemoryRouter>,
    );
    return (await screen.findAllByTestId('needs-you-item'))[0];
  };

  it('shows the severity, the title and the names of the rules', async () => {
    const row = await mountItem({
      ...WINDOW_ALERTS,
      severity: 'high',
      title: '1 alert group of High severity has no verdict',
      why: '5 alert groups have no verdict in the last 24 hours. The most severe: ET MALWARE Test CnC Checkin.',
    });
    expect(row).toHaveTextContent('1 alert group of High severity has no verdict');
    expect(row).toHaveTextContent('The most severe: ET MALWARE Test CnC Checkin.');
    expect(within(row).getByText('High')).toBeTruthy();
  });

  it('shows no severity on a row with no severe group (negative control)', async () => {
    const row = await mountItem(WINDOW_ALERTS);
    expect(within(row).queryByText('High')).toBeNull();
  });
});
