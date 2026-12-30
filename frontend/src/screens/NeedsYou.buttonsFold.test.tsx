// Plan 1.7.0-rc2, P-06: the sentence of each button stood under each row. One
// fold at the first heading lists each button that the page shows.
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';
import { IN_BAR, ON_BANNER, ON_OLDER, ON_RECEIPT, ON_RULES, needsYouPageButtons } from '../lib/needsYouButtons';
import { ToastProvider } from '../lib/toast';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn(), getLeads: vi.fn(), getActionScope: vi.fn() };
});
import { getActionScope, getLeads, getNeedsYouCount, getNeedsYouItems, type Lead, type NeedsYouItem, type NeedsYouItems } from '../lib/api';

const base = (id: string, over: Partial<NeedsYouItem>): NeedsYouItem => ({
  type: 'investigation',
  id,
  title: `ET SCAN Example ${id}`,
  detail: 'The item waits.',
  since: new Date().toISOString(),
  href: `/investigation/${id}`,
  part: 'threat',
  ageGroup: 'week',
  ...over,
});
const action = (id: string, type: string) => ({
  investigationId: id,
  index: 0,
  actionId: `a-${id}`,
  type,
  label: 'x',
  writes: 'Opens a case in Security Onion.',
  target: `ET SCAN Example ${id}`,
  targetType: 'alert',
  alertCount: 1,
  alertCountFromScope: false,
  executable: true,
  reason: null,
});
const TP = base('tp', { verdict: 'true_positive', severity: 'high', actions: [action('tp', 'escalate')] });
const DECIDE = { label: 'Decide on the verdict', writes: 'soc-ai stores the verdict. Nothing goes to Security Onion.' };
const NMI = base('nmi', { verdict: 'needs_more_info', severity: 'high', action: DECIDE, canCloseNoVerdict: true });
const CAMPAIGN = base('7', {
  type: 'campaign',
  title: 'ws-1 against db-1',
  href: '/campaigns/7',
  action: { label: 'Decide on the campaign', writes: 'soc-ai stores the decision.' },
});
const LEAD = base('4', { type: 'lead', title: 'Lead 4', href: '/leads/4' });
const RECORD = {
  id: 4,
  status: 'open',
  hunt_id: 'h-4',
  hunt_status: 'complete',
  hunt_outcome: 'no_answer',
  entities: [['host', '192.0.2.10']],
  observations: [],
  kinds: ['alert'],
} as unknown as Lead;

async function show(items: NeedsYouItem[], read: Partial<NeedsYouItems> = {}, path = '/needs-you') {
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items, total: items.length, ...read });
  render(
    <MemoryRouter initialEntries={[path]}>
      <ToastProvider>
        <NeedsYou />
      </ToastProvider>
    </MemoryRouter>,
  );
  await screen.findAllByTestId('needs-you-item');
}
const labels = () => screen.getAllByRole('term').map((t) => t.textContent);

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
  vi.mocked(getActionScope).mockReturnValue(new Promise(() => {}));
  vi.mocked(getLeads).mockResolvedValue([RECORD]);
});
afterEach(cleanup);

describe('the fold "What the buttons do"', () => {
  it('stands one time, closed, on the line of the first heading', async () => {
    await show([TP, NMI]);
    const button = screen.getByRole('button', { name: 'What the buttons do' });
    expect(button).toHaveAttribute('aria-expanded', 'false');
    const heading = screen.getByRole('heading', { level: 2, name: 'Threat decisions' });
    expect(within(screen.getByTestId('buttons-fold')).getByRole('heading')).toBe(heading);
    // No row states the write on screen.
    expect(screen.getByTestId('waiting-action-consequence')).toHaveClass('sr-only');
  });

  it('lists each button of the rows on the page', async () => {
    await show([TP, NMI, CAMPAIGN, LEAD]);
    await screen.findByRole('button', { name: /^Hunt again/ });
    fireEvent.click(screen.getByRole('button', { name: 'What the buttons do' }));
    const help = labels();
    // Each control of each row has its entry, by the first words of its name.
    const controls = screen
      .getAllByTestId('needs-you-item')
      .flatMap((row) => [...row.querySelectorAll('[role="group"] button, [role="group"] a, [data-testid="needs-you-item-expand"]')])
      .map((c) => c.textContent!.trim());
    expect(controls.length).toBeGreaterThan(8);
    for (const c of controls) expect(help).toContain(c);
    // NEGATIVE CONTROL: no entry for a button that the page does not hold.
    expect(help).not.toContain('Mark as handled');
    expect(help).not.toContain('Acknowledge this alert');
    // One entry covers the Dismiss of both types.
    const dismiss = screen.getAllByRole('definition')[help.indexOf('Dismiss')];
    expect(dismiss).toHaveTextContent('On an investigation, it closes the recommended action.');
    expect(dismiss).toHaveTextContent('On a lead, it asks for a reason and closes the lead.');
  });

  /** The labels of the list of one place. */
  const of = (place: string) =>
    within(screen.getByLabelText(`What the buttons do: ${place}`)).getAllByRole('term').map((t) => t.textContent);

  it('lists the buttons of the selection bar while a row has a box', async () => {
    await show([TP, NMI]);
    fireEvent.click(screen.getByRole('button', { name: 'What the buttons do' }));
    expect(of(IN_BAR)).toEqual(['Select all', 'Acknowledge', 'Dismiss', 'Archive', 'Stop', 'Clear']);
    // NEGATIVE CONTROL: no banner and no decision, so no entry for them.
    expect(screen.queryByText(ON_BANNER)).toBeNull();
    expect(screen.queryByText(ON_RECEIPT)).toBeNull();
    cleanup();
    // The row of the alert groups has no box.
    await show([base('alerts', { type: 'alerts', href: '/alerts', part: 'housekeeping', action: { label: 'Set a verdict', writes: 'It writes nothing.' } })]);
    fireEvent.click(screen.getByRole('button', { name: 'What the buttons do' }));
    expect(screen.queryByText(IN_BAR)).toBeNull();
  });

  // The fold had no entry for these two buttons. The test reads the buttons of
  // the page, so a new label with no entry fails it.
  const RULE = base('r', { type: 'rule', href: '/rules/r', part: 'housekeeping', count: 2 });
  const FACTS = {
    rules: 1, false_positives: 2, top_rules: 0, top_share: 0, reasons: { weak: 2 }, auto_ack_failed: null,
  };
  const OLDER = { days: 30, until: new Date(Date.now() - 30 * 86_400_000).toISOString(), investigations: 2, false_positives: 0 };
  const openFold = () => fireEvent.click(screen.getByRole('button', { name: 'What the buttons do' }));

  it('lists the button of the rules with the label of the page, closed and open', async () => {
    await show([TP, RULE], { rule_facts: FACTS });
    openFold();
    const button = screen.getByTestId('needs-you-rules-show');
    expect(button).toHaveTextContent('Show the rules');
    expect(of(ON_RULES)).toEqual([button.textContent]);
    fireEvent.click(button);
    expect(button).toHaveTextContent('Hide the rules');
    expect(of(ON_RULES)).toEqual([button.textContent]);
  });

  it('lists the button of the rules when the server sent no facts of the rules', async () => {
    await show([TP, RULE]);
    openFold();
    expect(of(ON_RULES)).toEqual([screen.getByTestId('needs-you-rules-show').textContent]);
    fireEvent.click(screen.getByTestId('needs-you-rules-show'));
    // The button is gone, and its entry with it.
    expect(screen.queryByTestId('needs-you-rules-show')).toBeNull();
    expect(screen.queryByText(ON_RULES)).toBeNull();
  });

  it('lists the button of the older items with the label of the page', async () => {
    for (const [investigations, label] of [[2, 'Show them.'], [1, 'Show it.']] as const) {
      await show([TP], { older: { ...OLDER, investigations } });
      openFold();
      expect(screen.getByTestId('needs-you-older-show')).toHaveTextContent(label);
      expect(of(ON_OLDER)).toEqual([label]);
      cleanup();
    }
  });

  it('NEGATIVE CONTROL: lists neither button when the page does not show it', async () => {
    await show([TP], { older: { ...OLDER, investigations: 0 } });
    openFold();
    expect(screen.queryByText(ON_RULES)).toBeNull();
    expect(screen.queryByText(ON_OLDER)).toBeNull();
    cleanup();
    // The filter Rules keeps the rules open, so the page has no button.
    await show([RULE], { rule_facts: FACTS }, '/needs-you?type=rule');
    openFold();
    expect(screen.queryByTestId('needs-you-rules-show')).toBeNull();
    expect(screen.queryByText(ON_RULES)).toBeNull();
  });

  it('lists the undo of each receipt on the page, and the button of the banner', () => {
    const help = needsYouPageButtons({
      banner: true,
      selectable: [],
      undos: [null, { kind: 'restore', investigationId: 'a', index: 0 }, { kind: 'handled', id: 'b' }, { kind: 'reopen-lead', id: '4' }],
    });
    expect(help.map((b) => [b.where, b.label])).toEqual([
      [ON_BANNER, 'Acknowledge'],
      [ON_BANNER, 'Stop'],
      [ON_RECEIPT, 'Undo the dismissal'],
      [ON_RECEIPT, 'Put back in Needs you'],
      [ON_RECEIPT, 'Reopen the lead'],
    ]);
    // The banner of a demo has one more button before its press.
    const demo = needsYouPageButtons({ banner: true, countFirst: true, selectable: [], undos: [] });
    expect(demo.map((b) => b.label)).toEqual(['Count the alerts', 'Acknowledge', 'Stop']);
    expect(needsYouPageButtons({ banner: false, selectable: [], undos: [null] })).toEqual([]);
  });

  it('keeps the confirm of Escalate, and its description', async () => {
    await show([TP]);
    const escalate = screen.getByRole('button', { name: /^Escalate to case/, description: /^Opens one Security Onion case/ });
    fireEvent.click(escalate);
    expect(await screen.findByTestId('waiting-action-confirm')).toHaveTextContent('soc-ai has no undo for this write.');
  });
});
