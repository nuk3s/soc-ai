// The counts of Needs you agree on one screen (panel of 1.6.2, M13). The
// sentence read the list and the type chips read the shell count, and the two
// reads can be 60 s apart: "1 threat decision and 54 housekeeping decisions"
// stood beside a count of 13. The bulk offer read "Select all 31" beside a
// menu number of 29, and it did not name the 2 rules.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getNeedsYouCount: vi.fn(),
  getNeedsYouItems: vi.fn(),
  markHandled: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'ana', role: 'analyst', status: '' }),
  getAbout: vi.fn().mockResolvedValue({ version: '1.6.3', repo_url: '', license: '', update_check_enabled: false }),
  getWorkspaces: vi.fn().mockResolvedValue([]),
  getNotifications: vi.fn().mockResolvedValue([]),
  getHealth: vi.fn().mockResolvedValue({
    es: { ok: true, detail: 'ok' },
    llm: { ok: true, detail: 'ok' },
    so: { ok: true, detail: 'ok' },
    pcap: null,
  }),
  getAlerts: vi.fn().mockResolvedValue({ groups: [], truncated: false, other_docs: 0 }),
  getPreflight: vi.fn().mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-12-24T00:00:00+00:00' }),
  getGridGaps: vi.fn().mockResolvedValue({ gaps: [] }),
  getRuleDecisions: vi.fn().mockResolvedValue({ standing: [], leftOpen: [] }),
}));
const bulk = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
  listBulkPresses: vi.fn(),
}));
vi.mock('../lib/bulkApi', () => bulk);

import { getNeedsYouCount, getNeedsYouItems, markHandled, type NeedsYouCount, type NeedsYouItem } from '../lib/api';
import { NeedsYouProvider } from '../lib/needsYou';
import type { NeedsYouList } from '../lib/needsYouItems';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';
import { Sidebar } from '../shell/Sidebar';
import { NeedsYou } from './NeedsYou';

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
  part: 'threat',
  ageGroup: 'older',
};
const RULE: NeedsYouItem = {
  type: 'rule',
  id: 'rule-1',
  title: 'ET POLICY Example Client',
  detail: '3 open false positives.',
  since: '2026-10-01T00:00:00Z',
  href: '/needs-you/rule/rule-1',
  verdict: 'false_positive',
  eventAt: '2026-10-01T00:00:00Z',
  count: 3,
  confident: 3,
  weak: 0,
  part: 'housekeeping',
  ageGroup: 'older',
};

/** The shell count of a number of investigations and rules. */
const countOf = (investigations: number, rules: number): NeedsYouCount => ({
  leads_needing_decision: 0,
  campaigns: 0,
  unread_shadow_hits: 0,
  untriaged_groups: 0,
  needs_more_info: investigations,
  pending_actions: 0,
  investigations_waiting: investigations,
  rules_waiting: rules,
  decisions: investigations + rules,
  threat_decisions: investigations,
  housekeeping_decisions: rules,
  review: 0,
  total: investigations + rules,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
});
const listOf = (investigations: number, rules: number, extra: Partial<NeedsYouList> = {}): NeedsYouList => ({
  items: [INV, RULE],
  total: investigations + rules,
  matching: investigations + rules,
  counts_by_type: { investigation: investigations, rule: rules, lead: 0, campaign: 0, alert_group: 0 },
  unknown: [],
  older: null,
  ...extra,
});

function mount(path = '/needs-you') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <ShellProvider>
        <ToastProvider>
          <NeedsYouProvider enabled>
            <Sidebar />
            <NeedsYou />
          </NeedsYouProvider>
        </ToastProvider>
      </ShellProvider>
    </MemoryRouter>,
  );
}

const reads = () => vi.mocked(getNeedsYouCount).mock.calls.length + vi.mocked(getNeedsYouItems).mock.calls.length;
const pass = (ms: number) => act(async () => void (await vi.advanceTimersByTimeAsync(ms)));

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  localStorage.clear();
  sessionStorage.clear();
  for (const fn of Object.values(bulk)) fn.mockReset();
  bulk.previewBulk.mockReturnValue(new Promise(() => {}));
  bulk.listBulkPresses.mockResolvedValue({ rows: [] });
  vi.mocked(getNeedsYouCount).mockReset().mockResolvedValue(countOf(13, 54));
  vi.mocked(getNeedsYouItems).mockReset().mockResolvedValue(listOf(1, 54));
});
afterEach(() => {
  vi.useRealTimers();
});

describe('Needs you: one source for the counts of the page', () => {
  it('states the count of the list in the sentence and in the type chips', async () => {
    mount();
    await screen.findAllByTestId('needs-you-item');
    await waitFor(() => expect(screen.getByTestId('sidebar-needs-you-total').textContent).toBe('13'));
    expect(screen.getByTestId('needs-you-total').textContent).toBe(
      '1 threat decision and 54 housekeeping decisions wait on you.',
    );
    expect(screen.getByTestId('needs-you-filter-investigation').textContent).toBe('Investigations1');
    expect(screen.getByTestId('needs-you-filter-rule').textContent).toBe('Rules54');
    // The sentence states each part once. No second count stands beside it.
    expect(screen.queryByTestId('needs-you-parts')).toBeNull();
  });

  it('shows an unknown count on the chip of a type that the list could not read', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue(listOf(1, 54, { unknown: ['lead'] }));
    mount();
    await screen.findAllByTestId('needs-you-item');
    // The menu shows the same mark (visual dogfood 2026-12-25, NY-25).
    expect(screen.getByTestId('needs-you-filter-lead').textContent).toBe('Leads?');
  });
});

describe('Needs you: the page and the menu come into step', () => {
  it('reads the older of the two again once, and the menu then agrees', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValueOnce(countOf(13, 54)).mockResolvedValue(countOf(1, 54));
    // The list lands after the count, so the count is the older read.
    vi.mocked(getNeedsYouItems).mockImplementation(
      () => new Promise((resolve) => window.setTimeout(() => resolve(listOf(1, 54)), 1000)),
    );
    mount();
    await pass(1100);
    await screen.findAllByTestId('needs-you-item');
    expect(screen.getByTestId('sidebar-needs-you-total').textContent).toBe('13');
    await pass(10_000);
    expect(getNeedsYouCount).toHaveBeenCalledTimes(2);
    expect(getNeedsYouItems).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('sidebar-needs-you-total').textContent).toBe('1');
  });

  // The panel of 1.6.2 saw this direction: a sentence of 1 beside a count of 13.
  it('reads the list again once when the list is the older of the two, and the sentence then agrees', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValueOnce(listOf(1, 54)).mockResolvedValue(listOf(13, 54));
    // The count lands after the list, so the list is the older read.
    vi.mocked(getNeedsYouCount).mockImplementation(
      () => new Promise((resolve) => window.setTimeout(() => resolve(countOf(13, 54)), 1000)),
    );
    mount();
    await pass(100);
    await screen.findAllByTestId('needs-you-item');
    await pass(1100);
    expect(screen.getByTestId('sidebar-needs-you-total').textContent).toBe('13');
    expect(screen.getByTestId('needs-you-total').textContent).toBe(
      '1 threat decision and 54 housekeeping decisions wait on you.',
    );
    await pass(10_000);
    expect(getNeedsYouItems).toHaveBeenCalledTimes(2);
    expect(getNeedsYouCount).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('needs-you-total').textContent).toBe(
      '13 threat decisions and 54 housekeeping decisions wait on you.',
    );
  });

  it('causes at most one extra read in 60 s when the two always differ', async () => {
    mount();
    await screen.findAllByTestId('needs-you-item');
    const before = reads();
    await pass(50_000);
    expect(reads() - before).toBe(1);
  });

  it('NEGATIVE CONTROL: causes no extra read when the two agree', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(countOf(1, 54));
    mount();
    await screen.findAllByTestId('needs-you-item');
    const before = reads();
    await pass(50_000);
    expect(reads() - before).toBe(0);
  });

  it('NEGATIVE CONTROL: causes no extra read under a page window, where the two counts differ in scope', async () => {
    mount('/needs-you?range=older:30d');
    await screen.findAllByTestId('needs-you-item');
    const before = reads();
    await pass(50_000);
    expect(reads() - before).toBe(0);
  });

  it('reads the list again when the tab becomes visible, at most once in 60 s', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(countOf(1, 54));
    mount();
    await screen.findAllByTestId('needs-you-item');
    expect(getNeedsYouItems).toHaveBeenCalledTimes(1);
    act(() => void document.dispatchEvent(new Event('visibilitychange')));
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    act(() => void document.dispatchEvent(new Event('visibilitychange')));
    await pass(1000);
    expect(getNeedsYouItems).toHaveBeenCalledTimes(2);
  });
});

describe('Needs you: the bulk offer names its scope', () => {
  const tick = async () => {
    await screen.findAllByTestId('needs-you-item');
    fireEvent.click(screen.getAllByTestId('needs-you-select')[0]);
    return screen.findByTestId('select-all-matching');
  };

  it.each([
    [29, 2, 'Select all 31: 29 threat decisions and 2 rules', 'All 31 are selected: 29 threat decisions and 2 rules.'],
    [29, 0, 'Select all 29 threat decisions', 'All 29 threat decisions are selected.'],
    [0, 2, 'Select all 2 rules', 'All 2 rules are selected.'],
    [30, 1, 'Select all 31: 30 threat decisions and 1 rule', 'All 31 are selected: 30 threat decisions and 1 rule.'],
  ])('with no filter: %i threats and %i rules', async (threats, rules, offer, selected) => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(countOf(threats, rules));
    vi.mocked(getNeedsYouItems).mockResolvedValue(listOf(threats, rules));
    mount();
    const button = await tick();
    expect(button.textContent).toBe(offer);
    fireEvent.click(button);
    await waitFor(() => expect(screen.getByTestId('list-toolbar-selection')).toHaveTextContent(selected));
    expect(screen.getByTestId('list-toolbar-selection')).not.toHaveTextContent('match the filter');
  });

  // The offer needs two items. A later read can leave one of them while the
  // press on the whole list still stands.
  it.each([
    [0, 1, '1 rule is selected.'],
    [1, 0, '1 threat decision is selected.'],
    [0, 2, 'All 2 rules are selected.'],
    [2, 0, 'All 2 threat decisions are selected.'],
  ])('after a later read of %i threats and %i rules', async (threats, rules, selected) => {
    const first: [number, number] = threats > 0 ? [3, 0] : [0, 3];
    vi.mocked(getNeedsYouCount).mockResolvedValueOnce(countOf(...first)).mockResolvedValue(countOf(threats, rules));
    vi.mocked(getNeedsYouItems).mockResolvedValueOnce(listOf(...first)).mockResolvedValue(listOf(threats, rules));
    mount();
    fireEvent.click(await tick());
    expect(screen.getByTestId('list-toolbar-selection')).toHaveTextContent(/^All 3 /);
    await pass(130_000);
    expect(screen.getByTestId('list-toolbar-selection').querySelector('span')?.textContent).toBe(selected);
  });

  // The press sends a filter with no type, so the server takes a type that
  // the list could not read. The offer must not name the read types only.
  it.each([['rule'], ['lead'], ['campaign'], ['investigation']] as const)(
    'names no scope when the list could not read the type %s',
    async (type) => {
      const rules = type === 'rule' ? 0 : 2;
      vi.mocked(getNeedsYouCount).mockResolvedValue(countOf(29, rules));
      vi.mocked(getNeedsYouItems).mockResolvedValue(listOf(29, rules, { unknown: [type] }));
      mount();
      const button = await tick();
      expect(button.textContent).toMatch(/^Select all that match the filter, at least \d+$/);
      fireEvent.click(button);
      await waitFor(() => expect(screen.getByTestId('list-toolbar-selection')).toHaveTextContent(/At least \d+ items that match the filter are selected\./));
      expect(screen.getByTestId('list-toolbar-selection')).not.toHaveTextContent('threat decisions');
    },
  );

  it('NEGATIVE CONTROL: unread alert groups keep the scope, because the press takes no group', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(countOf(29, 2));
    vi.mocked(getNeedsYouItems).mockResolvedValue(listOf(29, 2, { unknown: ['alerts'] }));
    mount();
    expect((await tick()).textContent).toBe('Select all 31: 29 threat decisions and 2 rules');
  });

  // The sentence and the menu drop at the press, and the offer kept the
  // number of the read until the next list read landed.
  it('leaves out a row that this tab decided, before the next read lands', async () => {
    const tp: NeedsYouItem = {
      ...INV,
      id: 'run-tp',
      verdict: 'true_positive',
      action: { label: 'Mark as handled', writes: 'soc-ai stores your name and the time.' },
      canMarkHandled: true,
    };
    vi.mocked(getNeedsYouCount).mockResolvedValue(countOf(29, 2));
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce(listOf(29, 2, { items: [tp, INV, RULE] }))
      .mockReturnValue(new Promise(() => {}));
    vi.mocked(markHandled).mockResolvedValue({ needsYouHandled: 'casey marked this investigation as handled.', canUndoHandled: true } as never);
    mount();
    await screen.findAllByTestId('needs-you-item');
    fireEvent.click(screen.getByRole('button', { name: /^Mark as handled: / }));
    await waitFor(() =>
      expect(screen.getByTestId('needs-you-total').textContent).toBe('28 threat decisions and 2 housekeeping decisions wait on you.'),
    );
    expect(screen.getByTestId('needs-you-filter-investigation').textContent).toBe('Investigations28');
    fireEvent.click(screen.getAllByTestId('needs-you-select')[1]);
    expect((await screen.findByTestId('select-all-matching')).textContent).toBe(
      'Select all 30: 28 threat decisions and 2 rules',
    );
  });

  it('NEGATIVE CONTROL: a page window keeps the words of the filter', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue(listOf(29, 2));
    mount('/needs-you?range=older:30d');
    const button = await tick();
    expect(button.textContent).toBe('Select all 31 that match the filter');
    fireEvent.click(button);
    await waitFor(() =>
      expect(screen.getByTestId('list-toolbar-selection')).toHaveTextContent('All 31 items that match the filter are selected.'),
    );
  });
});
