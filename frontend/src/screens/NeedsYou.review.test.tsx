// Needs you: the fixes of the lane B review (2026-12-15).
//
// Each test holds the failure mode that the review found, and each one has
// a positive control where the behaviour must stay.
//
//   - The row button of a rule states the count of the plan, and a plan of
//     another count writes nothing.
//   - A plan that takes nothing states the reason of its first skip.
//   - The bar of the banner keeps its press when the rule strip leaves.
//   - The list of an earlier window shows no row under the new window.
//   - The empty list, the part counts and the floor obey the filter.
//   - The timeline has no mark of a hidden rule row.
//   - A jump keeps the time filter.
//   - The `seen` of a rule row is the window of the read of the row.
//   - The line of the old items names only the type of the filter.

import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getNeedsYouItems: vi.fn(),
    getNeedsYouCount: vi.fn(),
    // The read of the list with a reason goes through apiRequest.
    apiRequest: vi.fn((path: string, ...rest: unknown[]) =>
      path.startsWith('/needs-you/items')
        ? Promise.resolve(listAnswer.current)
        : (actual.apiRequest as (...a: unknown[]) => Promise<unknown>)(path, ...rest),
    ),
  };
});

const listAnswer = vi.hoisted(() => ({ current: null as unknown }));

const bulk = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
  listBulkPresses: vi.fn(),
}));
vi.mock('../lib/bulkApi', () => bulk);

import { NeedsYou } from './NeedsYou';
import { emitNeedsYouChanged, getNeedsYouCount, getNeedsYouItems, type NeedsYouCount, type NeedsYouItem } from '../lib/api';
import type { BulkPlan, BulkPress, BulkPreview, BulkPreviewRequest } from '../lib/bulkApi';
import type { NeedsYouList } from '../lib/needsYouItems';
import { ToastProvider } from '../lib/toast';
import { RULE_FEED_HOLD, RULE_NOTHING_OPEN, RULE_ON_TRUE_POSITIVE, RULE_WEAK_ONLY } from '../components/queue/NeedsYouRules';

const INV: NeedsYouItem = {
  type: 'investigation',
  id: 'inv-1',
  title: 'ET SCAN probe',
  detail: 'The verdict needs more info.',
  since: '2026-10-01T00:00:00Z',
  href: '/investigation/inv-1',
  verdict: 'needs_more_info',
  eventAt: '2026-10-01T00:00:00Z',
  why: 'The verdict needs more info.',
  action: { label: 'Open the investigation', writes: 'Nothing.' },
  part: 'threat',
  ageGroup: 'older',
  canCloseNoVerdict: true,
};
const INV2: NeedsYouItem = { ...INV, id: 'inv-2', title: 'ET SCAN probe 2', href: '/investigation/inv-2' };
const RULE = {
  type: 'rule',
  id: 'RVQgVVNFUl9BR0VOVFMgU3RlYW0',
  title: 'ET USER_AGENTS Steam',
  detail: '523 open false positives.',
  since: '2026-09-01T00:00:00Z',
  href: '/needs-you/rule/RVQgVVNFUl9BR0VOVFMgU3RlYW0',
  verdict: 'false_positive',
  eventAt: '2026-10-10T00:00:00Z',
  count: 523,
  confident: 520,
  weak: 3,
  acknowledges: 520,
  why: 'soc-ai holds the acknowledge of 523 false positives of this rule.',
  action: { label: 'Decide on the rule', writes: 'Acknowledge writes to Security Onion.' },
  part: 'housekeeping',
  ageGroup: 'older',
} as NeedsYouItem;
const COUNT = {
  leads_needing_decision: 0,
  campaigns: 0,
  unread_shadow_hits: 0,
  untriaged_groups: 0,
  needs_more_info: 31,
  pending_actions: 0,
  investigations_waiting: 31,
  rules_waiting: 106,
  decisions: 137,
  threat_decisions: 31,
  housekeeping_decisions: 106,
  review: 0,
  total: 137,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
} as unknown as NeedsYouCount;
const FACTS = {
  rules: 1,
  false_positives: 523,
  top_rules: 1,
  top_share: 100,
  reasons: { high_stakes: 136, auto_ack_failed: 387, confident: 520, weak: 3 },
  auto_ack_failed: { alerts: 387, rules: 5, first: '2026-12-08T01:00:00Z', last: '2026-12-13T04:29:00Z' },
};
const LIST: NeedsYouList = {
  items: [INV, INV2, RULE],
  total: 137,
  matching: 137,
  counts_by_type: { investigation: 31, rule: 106, lead: 0, campaign: 0, alert_group: 0 },
  unknown: [],
  rule_facts: FACTS,
  older: { days: 30, until: '2026-11-15T00:00:00Z', investigations: 21, false_positives: 1207 },
};
const EMPTY: NeedsYouList = {
  items: [],
  total: 137,
  matching: 0,
  counts_by_type: { investigation: 0, rule: 0, lead: 0, campaign: 0, alert_group: 0 },
  unknown: [],
  rule_facts: { rules: 0, false_positives: 0, top_rules: 0, top_share: 0, reasons: {}, auto_ack_failed: null },
  older: null,
};

function plan(verb: BulkPlan['verb'], applies: number, extra: Partial<BulkPlan> = {}): BulkPlan {
  return {
    verb,
    applies,
    alerts: null,
    alerts_known: true,
    writes_so: verb === 'acknowledge',
    can_undo: verb !== 'acknowledge',
    skips: [],
    options: {},
    ...extra,
  };
}

function preview(plans: BulkPlan[], extra: Partial<BulkPreview> = {}): BulkPreview {
  return {
    proposal_id: 1,
    token: 'tok-1',
    expires_at: '2026-12-15T10:15:00Z',
    count: 5,
    total: 5,
    cap: 2000,
    by_type: { rule: 5 },
    digest: 'd',
    sample: [],
    plans,
    ...extra,
  };
}

const PRESS: BulkPress = {
  press_id: 9,
  state: 'running',
  verb: 'acknowledge',
  by: 'casey',
  at: '2026-12-15T10:00:00Z',
  reason: '',
  note: '',
  done: 0,
  skipped: [],
  failed: [],
  held_back: 0,
  unconfirmed: 0,
  cause: null,
  remaining: 5,
  count: 5,
  total: 5,
  alerts: 0,
  alerts_planned: 387,
  can_undo: false,
  undo_of: null,
  undone_at: null,
  undone_by: null,
};

function Where() {
  const loc = useLocation();
  return <div data-testid="where">{loc.pathname + loc.search}</div>;
}

function mount(path = '/needs-you') {
  return render(
    <ToastProvider>
      <MemoryRouter initialEntries={[path]}>
        <NeedsYou />
        <Where />
      </MemoryRouter>
    </ToastProvider>,
  );
}

const previews = () => bulk.previewBulk.mock.calls.map((c) => c[0] as BulkPreviewRequest);
const reads = () => vi.mocked(getNeedsYouItems).mock.calls.map((c) => (c[0] ?? {}) as { since?: string; until?: string });

/** The preview of a press on one rule row, and the preview of every other bar. */
function rulePreview(rowPlan: BulkPlan) {
  bulk.previewBulk.mockImplementation((req: BulkPreviewRequest) =>
    Promise.resolve(
      req.filter?.rules?.length
        ? preview([rowPlan], { count: 1, total: 1, by_type: { rule: 1 } })
        : preview([plan('acknowledge', 5, { alerts: 387 })]),
    ),
  );
}

async function openRules() {
  await screen.findAllByTestId('needs-you-item');
  act(() => screen.getByTestId('needs-you-rules-show').click());
}

beforeEach(() => {
  for (const fn of Object.values(bulk)) fn.mockReset();
  bulk.previewBulk.mockResolvedValue(preview([plan('acknowledge', 5, { alerts: 387 })]));
  vi.mocked(getNeedsYouItems).mockReset().mockResolvedValue(LIST as never);
  listAnswer.current = LIST;
  vi.mocked(getNeedsYouCount).mockReset().mockResolvedValue(COUNT);
});

afterEach(() => {
  vi.useRealTimers();
});

describe('the row button of a rule', () => {
  it('states the count of the plan of the server, not the checked evidence', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ ...LIST, items: [INV, { ...RULE, acknowledges: 1 }] } as never);
    mount();
    await openRules();
    expect(screen.getByTestId('needs-you-rule-ack').textContent).toBe('Acknowledge 1 false positive');
  });

  it('writes nothing when the plan takes another count, and states the new count', async () => {
    rulePreview(plan('acknowledge', 1, { alerts: 1 }));
    bulk.executeBulk.mockResolvedValue({ ...PRESS, state: 'done', done: 1, alerts: 1 });
    mount();
    await openRules();
    const button = screen.getByTestId('needs-you-rule-ack');
    expect(button.textContent).toBe('Acknowledge 520 false positives');
    fireEvent.click(button);
    const line = await screen.findByTestId('needs-you-rule-ack-line');
    expect(line.textContent).toContain('One press acknowledges 1 alert in Security Onion.');
    expect(bulk.executeBulk).not.toHaveBeenCalled();
    expect(screen.getByTestId('needs-you-rule-ack').textContent).toBe('Acknowledge 1 alert');
    // The next press acts on the count that the label now states.
    fireEvent.click(screen.getByTestId('needs-you-rule-ack'));
    await waitFor(() => expect(bulk.executeBulk).toHaveBeenCalledTimes(1));
  });

  it('presses at once when the plan takes the count of the label', async () => {
    rulePreview(plan('acknowledge', 1, { alerts: 520 }));
    bulk.executeBulk.mockResolvedValue({ ...PRESS, state: 'done', done: 1, alerts: 520 });
    mount();
    await openRules();
    fireEvent.click(screen.getByTestId('needs-you-rule-ack'));
    await waitFor(() => expect(bulk.executeBulk).toHaveBeenCalledTimes(1));
  });

  it('states the reason of the first skip of an empty plan', async () => {
    rulePreview(plan('acknowledge', 0, { alerts: 0, skips: [{ reason: 'nothing_open', count: 1 }] }));
    mount();
    await openRules();
    fireEvent.click(screen.getByTestId('needs-you-rule-ack'));
    const line = await screen.findByTestId('needs-you-rule-ack-line');
    expect(line.textContent).toBe(RULE_NOTHING_OPEN);
    expect(bulk.executeBulk).not.toHaveBeenCalled();
  });

  it('keeps the line of weak evidence for the skip weak_only', async () => {
    rulePreview(plan('acknowledge', 0, { alerts: 0, skips: [{ reason: 'weak_only', count: 1 }] }));
    mount();
    await openRules();
    fireEvent.click(screen.getByTestId('needs-you-rule-ack'));
    expect((await screen.findByTestId('needs-you-rule-ack-line')).textContent).toBe(RULE_WEAK_ONLY);
  });

  it('names the feed hit for the skip rule_feed_hold', async () => {
    rulePreview(plan('acknowledge', 0, { alerts: 0, skips: [{ reason: 'rule_feed_hold', count: 1 }] }));
    mount();
    await openRules();
    fireEvent.click(screen.getByTestId('needs-you-rule-ack'));
    expect((await screen.findByTestId('needs-you-rule-ack-line')).textContent).toBe(RULE_FEED_HOLD);
  });

  it('names the true positive when the checked evidence is all on its machines', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ ...LIST, items: [INV, { ...RULE, acknowledges: 0 }] } as never);
    mount();
    await openRules();
    const button = screen.getByTestId('needs-you-rule-ack') as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    expect(button.title).toBe(RULE_ON_TRUE_POSITIVE);
  });
});

describe('the banner of the failed automatic acknowledges', () => {
  it('keeps its press when a type chip hides the rule strip', async () => {
    bulk.executeBulk.mockResolvedValue(PRESS);
    bulk.getBulkPress.mockResolvedValue({ ...PRESS, state: 'running', done: 2, alerts: 150 });
    mount();
    const banner = await screen.findByTestId('needs-you-auto-ack-banner');
    await waitFor(() =>
      expect(within(banner).getByTestId('bulk-acknowledge').textContent).toBe('Acknowledge 5 rules · 387 alerts'),
    );
    fireEvent.click(within(banner).getByTestId('bulk-acknowledge'));
    await waitFor(() => expect(screen.queryByTestId('bulk-stop')).toBeTruthy());
    fireEvent.click(screen.getByTestId('needs-you-filter-investigation'));
    await waitFor(() => expect(screen.queryByTestId('needs-you-auto-ack-banner')).toBeNull());
    // The bar of the press stays on screen with its Stop, and it polls.
    expect(screen.getByTestId('needs-you-auto-ack-bar')).toBeTruthy();
    expect(within(screen.getByTestId('needs-you-auto-ack-bar')).getByTestId('bulk-stop')).toBeTruthy();
    await waitFor(() => expect(bulk.getBulkPress).toHaveBeenCalled(), { timeout: 5000 });
  }, 15000);

  it('shows no bar under a type filter while no press works', async () => {
    mount('/needs-you?type=investigation');
    await screen.findAllByTestId('needs-you-item');
    expect(screen.queryByTestId('needs-you-auto-ack-banner')).toBeNull();
    expect(within(screen.getByTestId('needs-you-auto-ack-bar')).queryByTestId('bulk-acknowledge')).toBeNull();
  });
});

describe('the time filter', () => {
  it('shows no row of the earlier window while the read of the new window works', async () => {
    mount();
    await openRules();
    expect(screen.getAllByTestId('needs-you-item').length).toBe(3);
    vi.mocked(getNeedsYouItems).mockImplementation(() => new Promise(() => {}));
    fireEvent.click(screen.getByTestId('needs-you-older-show'));
    await waitFor(() => expect(screen.getByTestId('where').textContent).toContain('range=older'));
    expect(screen.queryAllByTestId('needs-you-item')).toHaveLength(0);
    expect(screen.queryByTestId('needs-you-rule-ack')).toBeNull();
    expect(screen.getByText('Reading what needs you')).toBeTruthy();
  });

  it('states the error when the read of the new window fails', async () => {
    mount();
    await screen.findAllByTestId('needs-you-item');
    vi.mocked(getNeedsYouItems).mockRejectedValue(new Error('The read failed.'));
    fireEvent.click(screen.getByTestId('needs-you-older-show'));
    await waitFor(() => expect(screen.queryAllByTestId('needs-you-item')).toHaveLength(0));
    expect(await screen.findByText(/what needs you/i)).toBeTruthy();
  });

  it('states the filter in the empty list and offers every item', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue(EMPTY as never);
    mount('/needs-you?range=24h&type=investigation');
    await waitFor(() => expect(screen.getByTestId('needs-you-total').textContent).toContain('of 137'));
    const panel = screen.getByTestId('needs-you-empty-read').parentElement!;
    expect(panel.textContent).toContain('No item matches the filter.');
    expect(panel.textContent).not.toContain('No investigation waits on you.');
    fireEvent.click(screen.getByTestId('needs-you-filter-clear'));
    await waitFor(() => expect(screen.getByTestId('where').textContent).toBe('/needs-you?type=investigation'));
  });

  it('keeps the empty sentence of a type at all time', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ ...EMPTY, older: null } as never);
    mount('/needs-you?type=investigation');
    await waitFor(() => expect(screen.getByTestId('needs-you-empty-read')).toBeTruthy());
    expect(screen.getByTestId('needs-you-empty-read').parentElement!.textContent).toContain('No investigation waits on you.');
    expect(screen.queryByTestId('needs-you-filter-clear')).toBeNull();
  });

  it('counts the two parts under the filter', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      ...LIST,
      items: [INV, RULE],
      matching: 9,
      counts_by_type: { investigation: 4, rule: 5, lead: 0, campaign: 0, alert_group: 0 },
      older: null,
    } as never);
    mount('/needs-you?range=older:30d');
    await screen.findAllByTestId('needs-you-item');
    const parts = screen.getByTestId('needs-you-parts').textContent ?? '';
    expect(parts).toContain('4');
    expect(parts).toContain('5');
    expect(parts).not.toContain('31');
    expect(parts).not.toContain('106');
  });

  it('marks the floor and names the unread type under the filter', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      ...LIST,
      items: [RULE],
      total: 106,
      matching: 9,
      unknown: ['investigation'],
      older: null,
    } as never);
    mount('/needs-you?range=older:30d');
    await screen.findAllByTestId('needs-you-item');
    expect(screen.getByTestId('needs-you-total').textContent).toBe(
      'At least 9 of at least 106 items, older than 30 days.',
    );
    expect(screen.getByTestId('needs-you-unread').textContent).toContain('investigations');
  });

  it('drops the reason with a chip of a type that has no reason', async () => {
    mount('/needs-you?reason=weak');
    await screen.findAllByTestId('needs-you-item');
    expect(screen.getByTestId('needs-you-filter-investigation').getAttribute('href')).toBe('/needs-you?type=investigation');
    expect(screen.getByTestId('needs-you-filter-rule').getAttribute('href')).toBe('/needs-you?reason=weak&type=rule');
  });
});

describe('the marks and the jumps', () => {
  it('opens the closed rule section when a mark of a rule is pressed, then goes to the row', async () => {
    const scrolled: string[] = [];
    const proto = Element.prototype as unknown as { scrollIntoView: () => void };
    const before = proto.scrollIntoView;
    proto.scrollIntoView = function (this: HTMLElement) {
      scrolled.push(this.id);
    };
    try {
      mount();
      await screen.findAllByTestId('needs-you-item');
      expect(screen.getByTestId('needs-you-rules-show')).toBeTruthy();
      const mark = screen
        .getAllByTestId('queue-timeline-mark')
        .find((m) => (m.getAttribute('aria-label') ?? '').includes('ET USER_AGENTS Steam'))!;
      fireEvent.click(mark);
      await waitFor(() => expect(screen.queryByTestId('needs-you-rules-show')).toBeNull());
      const row = screen.getAllByTestId('needs-you-item').find((r) => r.dataset.type === 'rule')!;
      expect(row.closest('[hidden]')).toBeNull();
      await waitFor(() => expect(scrolled.some((id) => id.startsWith('queue-rule-'))).toBe(true));
    } finally {
      proto.scrollIntoView = before;
    }
  });

  it('goes to a row of a shown section at once', async () => {
    const scrolled: string[] = [];
    const proto = Element.prototype as unknown as { scrollIntoView: () => void };
    const before = proto.scrollIntoView;
    proto.scrollIntoView = function (this: HTMLElement) {
      scrolled.push(this.id);
    };
    try {
      mount();
      await screen.findAllByTestId('needs-you-item');
      const mark = screen
        .getAllByTestId('queue-timeline-mark')
        .find((m) => (m.getAttribute('aria-label') ?? '').includes('ET SCAN probe 2'))!;
      fireEvent.click(mark);
      expect(scrolled).toContain('queue-investigation-inv-2');
      expect(screen.getByTestId('needs-you-rules-show')).toBeTruthy();
    } finally {
      proto.scrollIntoView = before;
    }
  });

  it('keeps the time filter when a jump leaves the type filter', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ ...LIST, matching: 30, older: null } as never);
    mount('/needs-you?type=investigation&range=older:30d');
    await screen.findAllByTestId('needs-you-item');
    fireEvent.click(screen.getByTestId('needs-you-count-housekeeping'));
    await waitFor(() => expect(screen.getByTestId('where').textContent).not.toContain('type='));
    expect(screen.getByTestId('where').textContent).toBe('/needs-you?range=older%3A30d');
  });
});

describe('the window of a rule row', () => {
  it('is the window of the read of the row', async () => {
    const T0 = Date.parse('2026-12-15T00:00:00Z');
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(T0);
    mount('/needs-you?range=24h');
    await openRules();
    vi.setSystemTime(T0 + 6 * 3600_000);
    act(() => emitNeedsYouChanged());
    await waitFor(() => expect(reads()[reads().length - 1]?.since).toBe('2026-12-14T06:00:00.000Z'));
    await waitFor(() => expect(vi.mocked(getNeedsYouItems).mock.results.length).toBe(reads().length));
    const row = screen.getAllByTestId('needs-you-item').find((r) => r.dataset.type === 'rule')!;
    fireEvent.click(within(row).getByTestId('needs-you-select'));
    await waitFor(() => expect(previews().some((p) => p.ids)).toBe(true));
    const withIds = previews().filter((p) => p.ids);
    const seen = withIds[withIds.length - 1].ids![0].seen;
    expect(seen).toBe('w|2026-12-14T06:00:00.000Z||');
  });
});

describe('the line of the old items', () => {
  it('names nothing under a type that it does not count', async () => {
    mount('/needs-you?type=campaign');
    await waitFor(() => expect(vi.mocked(getNeedsYouItems)).toHaveBeenCalled());
    await screen.findByTestId('needs-you-total');
    expect(screen.queryByTestId('needs-you-older')).toBeNull();
  });

  it('names only the investigations under the filter Investigations', async () => {
    mount('/needs-you?type=investigation');
    const line = await screen.findByTestId('needs-you-older');
    expect(line.textContent).toContain('21 investigations are older than 30 days.');
    expect(line.textContent).not.toContain('false positives');
  });

  it('names both at every type', async () => {
    mount();
    const line = await screen.findByTestId('needs-you-older');
    expect(line.textContent).toContain('21 investigations and 1,207 open false positives are older than 30 days.');
  });
});
