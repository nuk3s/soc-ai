// The rules with open false positives on the Needs you page (round 3, RC1).
// soc-ai gives a false positive verdict and a guard holds the automatic
// acknowledge. The row of the rule states the facts of one decision for the
// whole rule: the verdict, the count of each group, the severity, the
// machines, the span of the events, why it waits and what the action writes.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn() };
});
import { getNeedsYouCount, getNeedsYouItems, type NeedsYouCount, type NeedsYouItem } from '../lib/api';
import { waitAge } from '../lib/needsYouItems';
import { forbiddenWords } from '../test/analystWords';

const NOW = new Date('2026-11-14T12:00:00Z');

const RULE: NeedsYouItem = {
  type: 'rule',
  id: 'RVQgUE9MSUNZIEV4YW1wbGUgVExTIGNsaWVudA',
  title: 'ET POLICY Example TLS client',
  detail: 'soc-ai holds the acknowledge of 471 false positives of this rule.',
  verdict: 'false_positive',
  confidence: 0.82,
  impact: null,
  severity: 'high',
  machines: [
    { name: 'ws-1', address: '192.0.2.10' },
    { name: 'web-1', address: '198.51.100.7' },
  ],
  machinesMore: 3,
  eventAt: '2026-11-14T09:00:00Z',
  since: '2026-10-01T00:00:00Z',
  count: 471,
  confident: 470,
  weak: 1,
  why: 'soc-ai holds the acknowledge of 471 false positives of this rule. The rule is high stakes.',
  action: {
    label: 'Decide on the rule',
    writes: 'The rule page states what each decision writes before the press.',
  },
  href: '/needs-you/rule/RVQgUE9MSUNZIEV4YW1wbGUgVExTIGNsaWVudA',
};

const OTHER: NeedsYouItem = {
  type: 'investigation',
  id: 'inv-nmi',
  title: 'ET POLICY SSH session',
  detail: 'The verdict needs more info.',
  since: '2026-11-12T09:00:00Z',
  href: '/investigation/inv-nmi',
  verdict: 'needs_more_info',
};

const ALERTS: NeedsYouItem = {
  type: 'alerts',
  id: 'alerts',
  title: 'Alert groups with no verdict',
  detail: '9 alert groups have no verdict in the last 7 days.',
  since: '2026-11-08T03:00:00Z',
  href: '/alerts?range=7d&verdict=untriaged',
};

const COUNT: NeedsYouCount = {
  leads_needing_decision: 0,
  campaigns: 0,
  unread_shadow_hits: 0,
  untriaged_groups: 9,
  needs_more_info: 1,
  pending_actions: 0,
  investigations_waiting: 1,
  rules_waiting: 1,
  decisions: 11,
  review: 0,
  total: 11,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
};

function mount(path = '/needs-you') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <NeedsYou />
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(NOW);
  vi.mocked(getNeedsYouItems).mockReset().mockResolvedValue({ items: [OTHER, RULE, ALERTS], total: 11 });
  vi.mocked(getNeedsYouCount).mockReset().mockResolvedValue(COUNT);
});

describe('Needs you: the rules with open false positives', () => {
  it('puts the rules in their own group after the other investigations and before the alert groups', async () => {
    mount();
    const headings = await screen.findAllByTestId('needs-you-group-heading');
    expect(headings.map((h) => h.textContent)).toEqual([
      'Other investigations',
      'Rules with open false positives',
      'Alert groups with no verdict',
    ]);
    expect(screen.getByTestId('needs-you-scope')).toHaveTextContent(
      'other investigations, rules with open false positives, then alert groups.',
    );
  });

  // M10: the wait starts when the item appears. The span starts at the oldest event.
  it('states the span from the oldest event and the wait from its own start', async () => {
    const item: NeedsYouItem = { ...RULE, since: '2026-11-14T08:00:00Z', oldestEventAt: '2026-10-01T00:00:00Z' };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [item], total: 1 });
    mount();
    const row = (await screen.findAllByTestId('needs-you-item')).find((r) => r.dataset.type === 'rule')!;
    expect(within(row).getByTestId('needs-you-rule-span')).toHaveTextContent(
      'Events from 2026-10-01 00:00 UTC to 2026-11-14 09:00 UTC',
    );
    expect(row).toHaveTextContent(waitAge(item.since)!.text);
    expect(row).not.toHaveTextContent(waitAge('2026-10-01T00:00:00Z')!.text);
  });

  it('prepares the row of a rule with the facts of the decision', async () => {
    mount();
    // The rule section is closed by default (bulk plan, decision 44). One
    // press shows its rows.
    const show = await screen.findByTestId('needs-you-rules-show');
    const hidden = (await screen.findAllByTestId('needs-you-item')).find((r) => r.dataset.type === 'rule')!;
    expect(hidden.closest('ol')).toHaveAttribute('hidden');
    act(() => show.click());
    const row = (await screen.findAllByTestId('needs-you-item')).find((r) => r.dataset.type === 'rule')!;
    expect(row.closest('ol')).not.toHaveAttribute('hidden');
    // The group heading names the type (finding queue-6).
    expect(within(row).queryByTestId('needs-you-item-type')).toBeNull();
    expect(row.closest('section[data-group]')).toHaveAttribute('data-group', 'rule');
    expect(within(row).getByTestId('needs-you-item-title')).toHaveTextContent('ET POLICY Example TLS client');
    // The marks lead: the verdict with the median confidence, and the severity.
    const marks = within(row).getByTestId('needs-you-item-marks');
    expect(marks).toHaveTextContent('False positive');
    expect(marks).toHaveTextContent('0.82');
    expect(marks).toHaveTextContent(/high/i);
    // The count of each group, as one graphic and in words.
    expect(within(row).getByTestId('needs-you-rule-count')).toHaveTextContent(
      '471 investigations: 470 with checked evidence, 1 with weak evidence',
    );
    expect(within(row).getByTestId('needs-you-rule-split')).toHaveAttribute(
      'aria-label',
      '471 investigations: 470 with checked evidence, 1 with weak evidence',
    );
    expect(within(row).getByTestId('needs-you-rule-span')).toHaveTextContent(
      'Events from 2026-10-01 00:00 UTC to 2026-11-14 09:00 UTC',
    );
    expect(within(row).getAllByTestId('needs-you-machine')).toHaveLength(2);
    expect(within(row).getByTestId('needs-you-machines-more')).toHaveTextContent('3 more machines');
    expect(within(row).getByTestId('needs-you-item-detail')).toHaveTextContent('The rule is high stakes.');
    // The step is the link to the rule page, and its hover text states the
    // writes. The row names no button that it does not hold (finding queue-4).
    const step = within(row).getByTestId('needs-you-item-action');
    expect(step).toHaveTextContent('Decide on the rule');
    expect(step).toHaveAttribute('title', 'The rule page states what each decision writes before the press.');
    expect(step).toHaveAttribute('href', RULE.href);
    // The row button of the rule is the primary control: one press
    // acknowledges the false positives with checked evidence (bulk plan,
    // decision 44). The page of the rule holds the other decisions.
    expect(step).toHaveAttribute('data-variant', 'secondary');
    const ack = within(row).getByTestId('needs-you-rule-ack');
    expect(ack).toHaveTextContent('Acknowledge 470 false positives');
    expect(ack).toHaveAttribute('data-variant', 'primary');
    expect(within(row).getByTestId('needs-you-item-age')).toHaveTextContent('Waits for 44 days');
    // The headline is the link to the rule.
    const link = within(row).getByRole('link', { name: 'ET POLICY Example TLS client' });
    expect(link).toHaveAttribute('href', RULE.href);
  });

  // Review F3: the line of a rule names the hold and the two groups with no
  // help. The hover states what they mean.
  it('states the meaning of the hold and the two groups on a hover of the line of a rule', async () => {
    mount('/needs-you?type=rule');
    const row = (await screen.findAllByTestId('needs-you-item')).find((r) => r.dataset.type === 'rule')!;
    const title = within(row).getByTestId('needs-you-item-detail').getAttribute('title') ?? '';
    expect(title).toContain('soc-ai holds the acknowledge.');
    expect(title).toContain('Checked evidence means');
    expect(title).toContain('Weak evidence means');
    // NEGATIVE CONTROL: the line of another item has no such hover.
    const other = (await screen.findAllByTestId('needs-you-item')).find((r) => r.dataset.type !== 'rule');
    if (other) expect(within(other).queryByTestId('needs-you-item-detail')?.getAttribute('title') ?? null).toBeNull();
  });

  // NEGATIVE CONTROL: the row states the count of the server. A console sum
  // of the two groups would read 4 here.
  it('states the count of the server, also when the groups do not add up to it', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [{ ...RULE, count: 5, confident: 3, weak: 1 }],
      total: 1,
    });
    mount();
    const count = await screen.findByTestId('needs-you-rule-count');
    expect(count).toHaveTextContent('5 investigations: 3 with checked evidence, 1 with weak evidence');
  });

  it('names no weak group for a rule with no weak evidence', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [{ ...RULE, count: 12, confident: 12, weak: 0 }],
      total: 1,
    });
    mount();
    const count = await screen.findByTestId('needs-you-rule-count');
    expect(count.textContent).toBe('12 investigations: 12 with checked evidence');
    expect(screen.getByTestId('needs-you-rule-split').querySelectorAll('rect')).toHaveLength(1);
  });

  it('offers the type filter Rules with the count of the rules, and the filter shows the rules only', async () => {
    mount('/needs-you?type=rule');
    const chip = await screen.findByTestId('needs-you-filter-rule');
    expect(chip).toHaveTextContent('Rules');
    expect(chip).toHaveAttribute('href', '/needs-you?type=rule');
    expect(chip).toHaveAttribute('aria-current', 'page');
    expect(await screen.findByText('1', { selector: '[data-testid="needs-you-filter-rule"] span' })).toBeTruthy();
    // The chip takes the count of the top bar, which can land before the list.
    const rows = await screen.findAllByTestId('needs-you-item');
    expect(rows.map((r) => r.dataset.type)).toEqual(['rule']);
  });

  it('states that no rule waits under the filter Rules', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [OTHER], total: 1 });
    mount('/needs-you?type=rule');
    expect(await screen.findByText('No rule with open false positives waits on you.')).toBeInTheDocument();
  });

  it('cuts no text and holds no banned word', async () => {
    const { container } = mount();
    await screen.findByTestId('needs-you-rule-count');
    expect(container.querySelector('.truncate, [class*="line-clamp"], .text-ellipsis')).toBeNull();
    expect(forbiddenWords(container)).toEqual([]);
    expect(container.textContent).not.toMatch(/\bkinds?\b/i);
  });
});

// The box "Rules with open false positives" stood above the threats, and the
// list held a group with the same title and a second button "Show the rules"
// (panel of 1.6.2, O4). The summary now stands once, at the head of
// Housekeeping, before the age sections: its counts hold rules of every age.
describe('Needs you: the summary of the rules', () => {
  const TITLE = 'Rules with open false positives';
  const FACTS = {
    rules: 2,
    false_positives: 474,
    top_rules: 2,
    top_share: 100,
    reasons: { high_stakes: 471, weak: 3 },
    auto_ack_failed: null,
  };
  const WEEK_RULE: NeedsYouItem = { ...RULE, part: 'housekeeping', ageGroup: 'week' };
  const OLD_RULE: NeedsYouItem = {
    ...RULE,
    id: 'rule-old',
    title: 'ET INFO Example agent',
    href: '/needs-you/rule/rule-old',
    part: 'housekeeping',
    ageGroup: 'older',
    count: 3,
    confident: 0,
    weak: 3,
  };
  const serve = (items: NeedsYouItem[], facts: Partial<typeof FACTS> = {}) =>
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items, total: items.length, unknown: [], rule_facts: { ...FACTS, ...facts } });
  /** The elements of a title that no hidden part holds. */
  const shown = (els: HTMLElement[]) => els.filter((el) => !el.closest('[hidden]'));
  const titles = () => shown(screen.queryAllByRole('heading', { name: TITLE, hidden: true }));
  const buttons = () => shown(screen.queryAllByRole('button', { name: /^(Show|Hide) the rules$/, hidden: true }));
  const ruleRows = () => screen.getAllByTestId('needs-you-item').filter((r) => r.dataset.type === 'rule');

  it('states the title and the button once, after the threats and outside both age sections', async () => {
    serve([OTHER, WEEK_RULE, ALERTS, OLD_RULE]);
    mount();
    await screen.findAllByTestId('needs-you-item');
    expect(titles()).toHaveLength(1);
    expect(buttons()).toHaveLength(1);
    const summary = screen.getByTestId('needs-you-rule-summary');
    expect(summary.textContent).toBe('2 rules, 474 open false positives.');
    expect(summary.closest('section[data-age]')).toBeNull();
    expect(summary.closest('section[data-part]')).toHaveAttribute('data-part', 'housekeeping');
    const threat = screen.getAllByTestId('needs-you-item').find((r) => r.dataset.type === 'investigation')!;
    expect(threat.compareDocumentPosition(summary) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // An age section that holds closed rules only does not show. Its rows stay
    // in the page, so a jump finds them.
    expect(ruleRows()).toHaveLength(2);
    const housekeeping = screen.getByRole('region', { name: 'Housekeeping' });
    expect(within(housekeeping).queryByRole('region', { name: 'Older' })).toBeNull();
    // NEGATIVE CONTROL: the age section with the alert groups shows.
    const week = within(housekeeping).getByRole('region', { name: 'This week' });
    // The heading counts what it shows: the 9 alert groups, then the rule too.
    await waitFor(() => expect(within(week).getByTestId('needs-you-age-heading').textContent).toBe('This week · 9'));
    fireEvent.click(buttons()[0]);
    expect(within(week).getByTestId('needs-you-age-heading').textContent).toBe('This week · 10');
  });

  it('shows and hides the rules of both ages with the one button', async () => {
    serve([OTHER, WEEK_RULE, ALERTS, OLD_RULE]);
    mount();
    const button = await screen.findByTestId('needs-you-rules-show');
    expect(button).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(button);
    expect(button).toHaveTextContent('Hide the rules');
    expect(button).toHaveAttribute('aria-expanded', 'true');
    expect(shown(ruleRows())).toHaveLength(2);
    expect(buttons()).toHaveLength(1);
    fireEvent.click(button);
    expect(button).toHaveTextContent('Show the rules');
    expect(shown(ruleRows())).toHaveLength(0);
  });

  // The open rules showed the title a second time, 100 px under the first
  // (visual dogfood 2026-12-25, NY-07).
  it('shows the title once with the rules open, and the check box keeps its name', async () => {
    serve([OTHER, WEEK_RULE, ALERTS, OLD_RULE]);
    mount();
    fireEvent.click(await screen.findByTestId('needs-you-rules-show'));
    const inView = titles().filter((t) => !t.closest('.sr-only'));
    expect(inView.map((t) => t.tagName)).toEqual(['H3']);
    const boxes = screen.getAllByRole('checkbox', { name: /^Select every row of the group: Rules with open false positives/ });
    expect(boxes).toHaveLength(2);
    // A short label stands beside each box.
    for (const box of boxes) expect(box.closest('div')).toHaveTextContent(/Select the rules$/);
    // NEGATIVE CONTROL: the other groups keep their heading in view.
    expect(screen.getByRole('heading', { name: 'Alert groups with no verdict' }).closest('.sr-only')).toBeNull();
  });

  // Panel of 1.6.2, L5: the button opened the rows about 3,250 px down, and
  // the page did not move.
  it('goes to the first rule at the press, and the row takes the focus', async () => {
    const proto = Element.prototype as unknown as { scrollIntoView: () => void };
    const before = proto.scrollIntoView;
    const scrolled: string[] = [];
    proto.scrollIntoView = function (this: HTMLElement) {
      scrolled.push(this.id);
    };
    try {
      serve([OTHER, WEEK_RULE, ALERTS, OLD_RULE]);
      mount();
      const button = await screen.findByTestId('needs-you-rules-show');
      fireEvent.click(button);
      const [first] = ruleRows();
      await waitFor(() => expect(document.activeElement).toBe(first));
      expect(first.closest('[hidden]')).toBeNull();
      expect(scrolled).toEqual([first.id]);
      // NEGATIVE CONTROL: the press that hides the rules moves nothing.
      fireEvent.click(button);
      await waitFor(() => expect(shown(ruleRows())).toHaveLength(0));
      expect(scrolled).toEqual([first.id]);
    } finally {
      proto.scrollIntoView = before;
    }
  });

  it('shows no button where the rules are always open', async () => {
    serve([OTHER, WEEK_RULE]);
    mount('/needs-you?type=rule');
    await screen.findByTestId('needs-you-rule-summary');
    expect(buttons()).toHaveLength(0);
    expect(shown(ruleRows())).toHaveLength(1);
  });

  it('states the summary once after the list when the list holds no rule', async () => {
    serve([OTHER, ALERTS]);
    mount();
    const summary = await screen.findByTestId('needs-you-rule-summary');
    expect(titles()).toHaveLength(1);
    expect(buttons()).toHaveLength(0);
    const rows = screen.getAllByTestId('needs-you-item');
    expect(rows[rows.length - 1].compareDocumentPosition(summary) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('keeps the chip of a reason with no item, so a press clears it', async () => {
    serve([], { rules: 0, false_positives: 0, reasons: { high_stakes: 0, weak: 0 } });
    mount('/needs-you?reason=weak');
    const chip = await screen.findByTestId('needs-you-reason-weak');
    fireEvent.click(chip);
    await waitFor(() => expect(screen.queryByTestId('needs-you-reason-weak')).toBeNull());
  });

  it('NEGATIVE CONTROL: a server with no facts keeps the heading and the button of the group', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [OTHER, WEEK_RULE, ALERTS], total: 3 });
    mount();
    fireEvent.click(await screen.findByTestId('needs-you-rules-show'));
    expect(titles()).toHaveLength(1);
    expect(shown(ruleRows())).toHaveLength(1);
    expect(screen.queryByTestId('needs-you-rule-summary')).toBeNull();
  });
});
