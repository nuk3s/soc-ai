// Needs you: the time filter, the selection and the bulk bar (bulk plan,
// lane B).
//
// Each button label equals the label of the plan of the server
// (lib/bulkWords.bulkLabel of the preview), never a count of the console.
// "Select all N that match the filter" sends the filter of the page with the
// window of the page, not the ids. A rule row sends the window of the page in
// `seen`. The header states "30 items, older than 30 days." under the
// filter, and the line of the old items offers the filter at all time.
//
// The negative controls: a press of the row button of a rule sends the
// filter of its one rule, and the label of the bar follows the server when
// the server counts other numbers than the rows of the page.

import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn() };
});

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
import type { BulkPlan, BulkPreview, BulkPreviewRequest } from '../lib/bulkApi';
import { bulkLabel } from '../lib/bulkWords';
import { IN_BAR, ON_PRESS } from '../lib/needsYouButtons';
import type { NeedsYouList } from '../lib/needsYouItems';
import { ToastProvider } from '../lib/toast';
import { forbiddenWords } from '../test/analystWords';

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

const RULE: NeedsYouItem = {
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
  why: 'soc-ai holds the acknowledge of 523 false positives of this rule.',
  action: { label: 'Decide on the rule', writes: 'Acknowledge writes to Security Onion.' },
  part: 'housekeeping',
  ageGroup: 'older',
};

const COUNT: NeedsYouCount = {
  leads_needing_decision: 0,
  campaigns: 0,
  unread_shadow_hits: 0,
  untriaged_groups: 0,
  needs_more_info: 2,
  pending_actions: 0,
  investigations_waiting: 2,
  rules_waiting: 1,
  decisions: 3,
  threat_decisions: 2,
  housekeeping_decisions: 1,
  review: 0,
  total: 3,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
};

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
  counts_by_type: { investigation: 2, rule: 1, lead: 0, campaign: 0, alert_group: 0 },
  unknown: [],
  rule_facts: FACTS,
  older: { days: 30, until: '2026-11-15T00:00:00Z', investigations: 21, false_positives: 1207 },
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
    count: 2,
    total: 2,
    cap: 2000,
    by_type: { investigation: 1, rule: 1 },
    digest: 'd',
    sample: [],
    plans,
    ...extra,
  };
}

// The answers of the server for each kind of preview.
const SELECTION = preview([
  plan('acknowledge', 1, { alerts: 520 }),
  plan('dismiss', 2),
  plan('archive', 2),
]);
const MATCHING = preview([plan('archive', 30), plan('dismiss', 19)], {
  count: 30,
  total: 30,
  by_type: { investigation: 21, rule: 9 },
});
const BANNER = preview([plan('acknowledge', 5, { alerts: 387 })], { count: 5, total: 5, by_type: { rule: 5 } });
const ONE_RULE = preview([plan('acknowledge', 1, { alerts: 520 })], { count: 1, total: 1, by_type: { rule: 1 } });

function answerOf(req: BulkPreviewRequest): BulkPreview {
  const f = req.filter;
  if (f?.reasons?.includes('auto_ack_failed')) return BANNER;
  if (f?.rules?.length) return ONE_RULE;
  if (f) return MATCHING;
  return SELECTION;
}

function mount(path = '/needs-you') {
  return render(
    <ToastProvider>
      <MemoryRouter initialEntries={[path]}>
        <NeedsYou />
      </MemoryRouter>
    </ToastProvider>,
  );
}

function lastOf<T>(rows: readonly T[]): T {
  return rows[rows.length - 1];
}

function previews(): BulkPreviewRequest[] {
  return bulk.previewBulk.mock.calls.map((c) => c[0] as BulkPreviewRequest);
}

beforeEach(() => {
  for (const fn of Object.values(bulk)) fn.mockReset();
  bulk.previewBulk.mockImplementation((req: BulkPreviewRequest) => Promise.resolve(answerOf(req)));
  vi.mocked(getNeedsYouItems).mockReset().mockResolvedValue(LIST);
  vi.mocked(getNeedsYouCount).mockReset().mockResolvedValue(COUNT);
});

/** The main bulk bar of the page, not the bar of the banner. */
async function mainBar() {
  const box = await screen.findByTestId('needs-you-bulk');
  return within(await within(box).findByTestId('bulk-bar'));
}

describe('Needs you: the line of the old records', () => {
  const one = { days: 30, until: '2026-11-15T00:00:00Z', investigations: 1, false_positives: 0 };

  it('says "Show it." for one record', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ ...LIST, older: one });
    mount('/needs-you?range=all');
    expect((await screen.findByTestId('needs-you-older-show')).textContent).toBe('Show it.');
  });

  it('NEGATIVE CONTROL: says "Show them." for more records', async () => {
    mount('/needs-you?range=all');
    expect((await screen.findByTestId('needs-you-older-show')).textContent).toBe('Show them.');
  });
});

describe('Needs you: the bulk bar', () => {
  it('states each label of the server plan for a selection of rows', async () => {
    mount();
    await screen.findAllByTestId('needs-you-item');
    // The rule section is closed by default: open it to select the rule.
    act(() => screen.getByTestId('needs-you-rules-show').click());
    const boxes = screen.getAllByTestId('needs-you-select');
    const row = (type: string) =>
      screen.getAllByTestId('needs-you-item').find((r) => r.dataset.type === type)!;
    fireEvent.click(within(row('investigation')).getByTestId('needs-you-select'));
    fireEvent.click(within(row('rule')).getByTestId('needs-you-select'));
    expect(boxes.length).toBe(3);

    const bar = await mainBar();
    await waitFor(() =>
      expect(bar.getByTestId('bulk-acknowledge')).toHaveTextContent(
        bulkLabel('acknowledge', SELECTION.plans[0], { byType: SELECTION.by_type, total: 2, count: 2 }),
      ),
    );
    expect(bar.getByTestId('bulk-acknowledge').textContent).toBe('Acknowledge 1 item · 520 alerts');
    expect(bar.getByTestId('bulk-dismiss').textContent).toBe('Dismiss 2 items');
    expect(bar.getByTestId('bulk-archive').textContent).toBe('Archive 2 items');
    // The rows go as ids. The rule is its name, with the window of the page.
    const last = lastOf(previews());
    expect(last.scope).toBe('needs_you');
    expect(last.filter).toBeUndefined();
    expect(last.ids).toEqual([
      { type: 'investigation', id: 'inv-1' },
      { type: 'rule', id: 'ET USER_AGENTS Steam', seen: 'w|||' },
    ]);
    // The line under the bar states what the rule verbs leave in Security Onion.
    expect(screen.getByTestId('needs-you-bulk-note')).toHaveTextContent(
      'Archive and Dismiss of a rule write nothing to Security Onion.',
    );
  });

  // Dogfood 2026-12-25, WK-16: the two boxes were the 13 px boxes of the browser.
  it('draws the console checkbox on a row and on a group, with the mixed state', async () => {
    mount();
    await screen.findAllByTestId('needs-you-item');
    const boxes = () => screen.getAllByTestId('needs-you-select');
    const group = () => screen.getAllByTestId('needs-you-group-select')[0];
    expect(boxes()[0].tagName).toBe('BUTTON');
    expect(boxes()[0]).toHaveAttribute('role', 'checkbox');
    expect(group().tagName).toBe('BUTTON');
    expect(group()).toHaveAttribute('aria-checked', 'false');
    // One of two rows: a part of the group.
    fireEvent.click(boxes()[0]);
    expect(boxes()[0]).toBeChecked();
    expect(group()).toBePartiallyChecked();
    fireEvent.click(group());
    expect(group()).toBeChecked();
    expect(boxes()[1]).toBeChecked();
    // NEGATIVE CONTROL: a second press clears the group.
    fireEvent.click(group());
    expect(boxes()[0]).not.toBeChecked();
  });

  // Recheck of round 2, WALK-08: the offer came only after the sixth group
  // box. Needs you has no box in a head line, so one tick offers it.
  it('offers "Select all that match the filter" after the first tick', async () => {
    const filtered: NeedsYouList = {
      ...LIST,
      matching: 30,
      counts_by_type: { investigation: 21, rule: 9, lead: 0, campaign: 0, alert_group: 0 },
      older: null,
    };
    vi.mocked(getNeedsYouItems).mockResolvedValue(filtered);
    mount('/needs-you?range=older:30d');
    await screen.findAllByTestId('needs-you-item');
    expect(screen.queryByTestId('select-all-matching')).toBeNull();
    fireEvent.click(screen.getAllByTestId('needs-you-select')[0]);
    const all = await screen.findByTestId('select-all-matching');
    expect(all.textContent).toBe('Select all 30 that match the filter');
  });

  it('sends the filter of the page for "Select all that match the filter"', async () => {
    const filtered: NeedsYouList = {
      ...LIST,
      matching: 30,
      counts_by_type: { investigation: 21, rule: 9, lead: 0, campaign: 0, alert_group: 0 },
      older: null,
    };
    vi.mocked(getNeedsYouItems).mockResolvedValue(filtered);
    mount('/needs-you?range=older:30d');
    await screen.findAllByTestId('needs-you-item');
    // The header states the sum of the chips (decision E-04 of 2026-12-27).
    expect(screen.getByTestId('needs-you-total').textContent).toBe('30 items, older than 30 days.');
    // The read sent the window of the page.
    const opts = lastOf(vi.mocked(getNeedsYouItems).mock.calls)?.[0];
    expect(opts?.until).toBeTruthy();
    expect(opts?.since).toBeUndefined();

    act(() => screen.getByTestId('needs-you-rules-show').click());
    for (const box of screen.getAllByTestId('needs-you-select')) fireEvent.click(box);
    const all = await screen.findByTestId('select-all-matching');
    expect(all.textContent).toBe('Select all 30 that match the filter');
    fireEvent.click(all);
    await waitFor(() =>
      expect(screen.getByTestId('list-toolbar-selection')).toHaveTextContent(
        'All 30 items that match the filter are selected.',
      ),
    );

    const bar = await mainBar();
    await waitFor(() => expect(bar.getByTestId('bulk-archive').textContent).toBe('Archive 30 items'));
    const last = lastOf(previews());
    expect(last.ids).toBeUndefined();
    // The span preset goes as a span: the server freezes it from its clock.
    expect(last.filter).toEqual({ older_than_days: 30 });
  });

  // Integration 2026-12-15 (lane C, review item 9): the filter press takes no
  // alert group, so the count of the strip leaves the groups out, and the
  // filter names no type alert_group.
  it('counts no alert group in "Select all that match the filter"', async () => {
    const all: NeedsYouList = {
      ...LIST,
      matching: 34,
      counts_by_type: { investigation: 21, rule: 9, lead: 0, campaign: 0, alert_group: 4 },
    };
    vi.mocked(getNeedsYouItems).mockResolvedValue(all);
    mount('/needs-you');
    await screen.findAllByTestId('needs-you-item');
    act(() => screen.getByTestId('needs-you-rules-show').click());
    for (const box of screen.getAllByTestId('needs-you-select')) fireEvent.click(box);
    const offer = await screen.findByTestId('select-all-matching');
    // The header counts the alert groups, and the press takes none. The
    // strip names its scope, so its 30 and the 34 of the list agree
    // (integration 2026-12-15). With no filter the strip names the types that
    // the press takes (panel of 1.6.2, M13).
    expect(offer.textContent).toBe('Select all 30: 21 threat decisions and 9 rules');
    fireEvent.click(offer);
    await waitFor(() =>
      expect(screen.getByTestId('list-toolbar-selection')).toHaveTextContent(
        'All 30 are selected: 21 threat decisions and 9 rules.',
      ),
    );
    const bar = await mainBar();
    await waitFor(() => expect(bar.getByTestId('bulk-archive').textContent).toBe('Archive 30 items'));
    const last = lastOf(previews());
    expect(last.filter?.types).toBeUndefined();
  });

  it('names the check boxes under a page window with alert groups', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      ...LIST,
      matching: 34,
      counts_by_type: { investigation: 21, rule: 9, lead: 0, campaign: 0, alert_group: 4 },
    });
    mount('/needs-you?range=older:30d');
    await screen.findAllByTestId('needs-you-item');
    fireEvent.click(screen.getAllByTestId('needs-you-select')[0]);
    const offer = await screen.findByTestId('select-all-matching');
    expect(offer.textContent).toBe('Select all 30 that match the filter');
    fireEvent.click(offer);
    await waitFor(() =>
      expect(screen.getByTestId('list-toolbar-selection')).toHaveTextContent(
        'All 30 items with a check box that match the filter are selected.',
      ),
    );
  });

  it('presses the row button of a rule with the filter of the one rule', async () => {
    bulk.executeBulk.mockResolvedValue({
      press_id: 9,
      state: 'done',
      verb: 'acknowledge',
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
      alerts: 520,
      alerts_planned: 520,
      can_undo: false,
      undo_of: null,
      undone_at: null,
      undone_by: null,
    });
    mount();
    await screen.findAllByTestId('needs-you-item');
    act(() => screen.getByTestId('needs-you-rules-show').click());
    const button = screen.getByTestId('needs-you-rule-ack');
    expect(button.textContent).toBe('Acknowledge 520 false positives');
    fireEvent.click(button);
    await waitFor(() => expect(bulk.executeBulk).toHaveBeenCalled());
    const req = previews().find((r) => r.filter?.rules?.length)!;
    expect(req.filter).toEqual({ types: ['rule'], rules: ['ET USER_AGENTS Steam'] });
    // One press, no confirm: the expected count is the plan of the server.
    expect(bulk.executeBulk).toHaveBeenCalledWith({ token: 'tok-1', verb: 'acknowledge', expected: 1 });
  });

  it('states the banner of the failed automatic acknowledges with the label of the server', async () => {
    mount();
    const banner = await screen.findByTestId('needs-you-auto-ack-banner');
    expect(banner).toHaveTextContent(
      '387 automatic acknowledges failed from 2026-12-08 to 2026-12-13. soc-ai does not try them again.',
    );
    await waitFor(() =>
      expect(within(banner).getByTestId('bulk-acknowledge').textContent).toBe('Acknowledge 5 rules · 387 alerts'),
    );
    const req = previews().find((r) => r.filter?.reasons?.length)!;
    expect(req.filter).toEqual({ types: ['rule'], reasons: ['auto_ack_failed'] });
  });

  it('offers the old items at all time, and the press sets the filter', async () => {
    mount();
    const line = await screen.findByTestId('needs-you-older');
    expect(line.textContent).toBe(
      '21 investigations and 1,207 open false positives are older than 30 days. Show them.',
    );
    fireEvent.click(screen.getByTestId('needs-you-older-show'));
    await waitFor(() => expect(lastOf(vi.mocked(getNeedsYouItems).mock.calls)?.[0]?.until).toBeTruthy());
  });

  it('states the summary row and the reason chips of the closed rule section', async () => {
    mount();
    expect((await screen.findByTestId('needs-you-rule-summary')).textContent).toBe('1 rule, 523 open false positives.');
    expect(screen.getByTestId('needs-you-reason-auto_ack_failed').textContent).toBe('Automatic acknowledge failed387');
    expect(screen.getByTestId('needs-you-reason-high_stakes').textContent).toBe('High, critical, malware or exploit136');
    // NEGATIVE CONTROL: a reason with no false positive has no chip.
    expect(screen.queryByTestId('needs-you-reason-auto_ack_off')).toBeNull();
  });

  it('cuts no text and holds no banned word', async () => {
    const { container } = mount();
    await screen.findAllByTestId('needs-you-item');
    expect(forbiddenWords(container)).toEqual([]);
    expect(container.textContent).not.toMatch(/\.\.\.|…|—|–/);
  });
});

// Dogfood 2026-12-16: after a reload Needs you showed no trace of a bulk
// press and no undo, and the page made no read of GET /bulk/presses.
describe('Needs you: the fold of the bulk presses', () => {
  it('reads the presses of 7 days and offers Undo after a reload', async () => {
    bulk.listBulkPresses.mockResolvedValue({
      rows: [
        {
          press_id: 4,
          state: 'done',
          verb: 'archive',
          by: 'admin',
          at: '2026-12-16T01:20:00Z',
          reason: 'old_no_action',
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
        },
      ],
    });
    mount();
    const fold = await screen.findByTestId('needs-you-presses');
    expect(bulk.listBulkPresses).toHaveBeenCalled();
    expect(within(fold).getByTestId('needs-you-press').textContent).toContain('admin · Archived 1 item.');
    expect(within(fold).getByRole('button', { name: /^Undo: .*Archived 1 item\./ })).toBeTruthy();
  });
});

// The fold "What the buttons do" had no entry for "Select all" and for the
// Undo of a press. These tests read the buttons of the page itself, so a new
// button with no entry fails them.
describe('Needs you: the fold of the buttons and the bar', () => {
  const PRESS = {
    press_id: 4, state: 'done', verb: 'archive', by: 'admin', at: new Date().toISOString(), reason: 'old_no_action',
    note: '', done: 1, skipped: [], failed: [], held_back: 0, unconfirmed: 0, cause: null, remaining: 0, count: 1,
    total: 1, alerts: 0, alerts_planned: null, can_undo: true, undo_of: null, undone_at: null, undone_by: null,
  };
  const labels = (place: string) =>
    within(screen.getByLabelText(`What the buttons do: ${place}`)).getAllByRole('term').map((t) => t.textContent!);
  const barButtons = () =>
    within(screen.getByTestId('needs-you-bulk')).getAllByRole('button').map((b) => b.textContent!.trim());
  /** The buttons of the bar that no entry names. */
  const unnamed = () => barButtons().filter((b) => !labels(IN_BAR).some((l) => b.includes(l)));
  const openFold = () => fireEvent.click(screen.getByRole('button', { name: 'What the buttons do' }));

  it('names each button of the open bar, with "Select all"', async () => {
    mount();
    fireEvent.click(await screen.findByRole('checkbox', { name: /^Select ET SCAN probe 2/ }));
    openFold();
    await waitFor(() => expect(barButtons().length).toBe(5));
    expect(barButtons().some((b) => b.startsWith('Select all 3'))).toBe(true);
    expect(unnamed()).toEqual([]);
  });

  it('names no "Select all" when the list holds one item', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [INV], total: 1, matching: 1 });
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...COUNT, investigations_waiting: 1, needs_more_info: 1, rules_waiting: 0, decisions: 1, threat_decisions: 1, housekeeping_decisions: 0, total: 1 });
    mount();
    fireEvent.click(await screen.findByRole('checkbox', { name: /^Select ET SCAN probe/ }));
    openFold();
    expect(labels(IN_BAR)).not.toContain('Select all');
    expect(unnamed()).toEqual([]);
  });

  it('names the button of the selected rows that the page does not show', async () => {
    mount();
    fireEvent.click(await screen.findByRole('checkbox', { name: /^Select ET SCAN probe 2/ }));
    openFold();
    expect(labels(IN_BAR)).not.toContain('not on this page');
    vi.mocked(getNeedsYouItems).mockResolvedValue({ ...LIST, items: [INV, RULE] });
    act(() => emitNeedsYouChanged());
    await waitFor(() => expect(barButtons()).toContain('1 not on this page'));
    expect(unnamed()).toEqual([]);
  });

  it('names the Undo of a press while a line offers it', async () => {
    bulk.listBulkPresses.mockResolvedValue({ rows: [PRESS] });
    mount();
    await screen.findByTestId('needs-you-presses');
    openFold();
    await waitFor(() => expect(labels(ON_PRESS)).toEqual(['Undo']));
  });

  it('names no Undo of a press when no line offers it', async () => {
    bulk.listBulkPresses.mockResolvedValue({ rows: [{ ...PRESS, verb: 'acknowledge', can_undo: false }] });
    mount();
    await screen.findByTestId('needs-you-presses');
    openFold();
    expect(screen.queryByText(ON_PRESS)).toBeNull();
  });
});
