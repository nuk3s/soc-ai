// The rows of Alerts in the second repair wave of the visual dogfood of 1.6.2
// (lane alerts-rows). Each row states one true fact: the campaign and the lead
// of the verdict that it shows, a count that has a noun, and a write in
// progress.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import type { AutoTriageStatus } from '../lib/api';
import type { AlertEvent, AlertGroup, AlertSibling } from '../lib/types';
import { WIDE_TABLE_QUERY } from '../lib/useMediaQuery';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getMe: vi.fn(),
  getAlertGroupEvents: vi.fn(),
  escalateGroup: vi.fn(),
  getAutoTriageStatus: vi.fn(),
  startAutoTriage: vi.fn(),
  listSavedViews: vi.fn(),
}));

import {
  escalateGroup,
  getAlertGroupEvents,
  getAlerts,
  getAutoTriageStatus,
  getMe,
  listSavedViews,
  startAutoTriage,
} from '../lib/api';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';
import { queueOf } from '../test/alertQueue';
import { Alerts, ESCALATE_CAP, GroupPeek, escalateConfirmText, pressPlan } from './Alerts';
import { openViewMenu } from '../test/viewMenu';

const group = (over: Partial<AlertGroup> = {}): AlertGroup => ({
  id: 'es-1',
  name: 'Rule 1',
  kind: 'suricata',
  sev: 'high',
  count: 3,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  latestTs: new Date().toISOString(),
  inherited: false,
  events: [],
  ackedCount: 0,
  escalatedCount: 0,
  ...over,
});
/** A row whose newest investigation is a false positive and whose window
 *  verdict is an older true positive. */
const TWO_VERDICTS: Partial<AlertGroup> = {
  verdict: 'false_positive',
  conf: 0.9,
  invId: 'INV-NEW',
  windowVerdict: 'true_positive',
  windowConf: 0.8,
  windowInvId: 'INV-WORST',
};
const campaign = (id: number, title = `campaign ${id}`) =>
  ({ id, title, status: 'open', stage: null, differs: false, decision: null }) as never;
const IDLE = { active: false, total: 0, hunted: 0, skipped: 0, failed: 0 } as unknown as AutoTriageStatus;

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlertGroupEvents).mockResolvedValue([]);
  vi.mocked(getMe).mockResolvedValue({ username: 'analyst1', role: 'analyst', status: '' });
  vi.mocked(getAutoTriageStatus).mockResolvedValue(IDLE);
  vi.mocked(listSavedViews).mockResolvedValue([]);
});

async function row(over: Partial<AlertGroup> = {}): Promise<HTMLElement> {
  vi.mocked(getAlerts).mockResolvedValue(queueOf([group(over)]));
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={['/alerts']}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
  return screen.findByTestId('alert-row-es-1');
}

describe('AL2-01: the counts of the escalate question', () => {
  const lines = (groups: AlertGroup[]) => escalateConfirmText(groups, pressPlan(groups, groups, ESCALATE_CAP)).lines;
  const CAPPED = group({ id: 'a', name: 'Rule a', count: 40, verdict: 'true_positive' });
  const HANDLED = group({ id: 'b', name: 'Rule b', count: 6, ackedCount: 3, escalatedCount: 1 });
  const HELD = group({ id: 'c', name: 'Rule c', count: 1, verdict: 'true_positive', campaign: campaign(1) });

  it('states a count for each part, and the parts make the total', () => {
    const text = lines([CAPPED, HANDLED, HELD]);
    expect(text).toContain('1 campaign holds 1 alert of these alert groups. soc-ai opens no case for it.');
    const said = (re: RegExp) => Number(re.exec(text.join(' '))![1]);
    const total = said(/of the (\d+) alerts of 3 alert groups/);
    const parts = [
      said(/attach (\d+) of the/),
      said(/(\d+) alerts stay for another press/),
      said(/(\d+) alert is already on a case/),
      said(/(\d+) alerts are already acknowledged/),
      said(/campaign holds (\d+) alert/),
    ];
    expect(parts).toEqual([28, 15, 1, 2, 1]);
    expect(parts.reduce((a, n) => a + n, 0)).toBe(total);
  });

  it('counts the alerts of more campaigns', () => {
    const other = { ...HELD, id: 'd', name: 'Rule d', campaign: campaign(2) };
    expect(lines([CAPPED, HELD, other])).toContain(
      '2 campaigns hold 2 alerts of these alert groups. soc-ai opens no case for them.',
    );
  });

  it('says "at least" when a row cannot count the alerts of its campaign', () => {
    const some = group({ id: 'e', name: 'Rule e', count: 4, verdict: 'true_positive', campaign: campaign(1) });
    expect(lines([HELD, some])).toContain(
      '1 campaign holds at least 1 alert of these alert groups. soc-ai opens no case for those alerts.',
    );
    // NEGATIVE CONTROL: with no count at all, the line states none.
    expect(lines([CAPPED, some])).toContain(
      '1 campaign holds alerts of these alert groups. soc-ai opens no case for those alerts.',
    );
  });

  it('does not name a campaign whose alerts are all handled', () => {
    const done = { ...HELD, id: 'f', name: 'Rule f', ackedCount: 1, campaign: campaign(2) };
    expect(lines([CAPPED, HELD, done])).toContain(
      '1 campaign holds 1 alert of these alert groups. soc-ai opens no case for it.',
    );
  });
});

describe('P-08: the campaign of the verdict that the row shows', () => {
  it('shows the campaign of the window verdict', async () => {
    const r = await row({ ...TWO_VERDICTS, campaign: null, windowCampaign: campaign(3) });
    expect(within(r).getByTestId('alert-campaign-es-1').textContent).toContain('Campaign 3');
  });

  it('does not show the campaign of another investigation', async () => {
    const r = await row({ ...TWO_VERDICTS, campaign: campaign(4), windowCampaign: null });
    expect(within(r).queryByTestId('alert-campaign-es-1')).toBeNull();
  });

  it.each<[string, Partial<AlertGroup>]>([
    ['an older server sends no window campaign', { ...TWO_VERDICTS, campaign: campaign(4) }],
    [
      'the verdict comes from before the window',
      { verdict: 'true_positive', invId: 'INV-OLD', windowVerdict: null, windowInvId: null, campaign: campaign(4), windowCampaign: null },
    ],
  ])('NEGATIVE CONTROL: keeps the campaign of the newest investigation when %s', async (_why, over) => {
    const r = await row(over);
    expect(within(r).getByTestId('alert-campaign-es-1').textContent).toContain('Campaign 4');
  });

  const plan = (over: Partial<AlertGroup>) => {
    const g = group({ ...TWO_VERDICTS, ...over });
    return { g, p: pressPlan([g], [g], ESCALATE_CAP)! };
  };

  it('names the campaign of the window verdict in the escalate question', () => {
    const { g, p } = plan({ campaign: null, windowCampaign: campaign(3, 'web01 against db01') });
    expect(p).toMatchObject({ press: 3, held: 0, heldSome: true, campaigns: [{ id: 3, title: 'web01 against db01' }] });
    const { lines } = escalateConfirmText([g], p);
    expect(lines[0]).toContain('attach at most 3 of the 3 alerts of Rule 1.');
    expect(lines).toContain('The campaign web01 against db01 holds alerts of this alert group. soc-ai opens no case for them.');
  });

  it('names the two campaigns of a row with two', () => {
    const { g, p } = plan({ campaign: campaign(4), windowCampaign: campaign(3) });
    expect(p.campaigns.map((c) => c.id)).toEqual([4, 3]);
    expect(escalateConfirmText([g], p).lines).toContain(
      'The campaigns campaign 4, campaign 3 hold alerts of this alert group. soc-ai opens no case for them.',
    );
  });

  it('counts no held alert from the window campaign, because the one alert of the row can be another one', () => {
    const { g, p } = plan({ count: 1, campaign: null, windowCampaign: campaign(3) });
    expect(p).toMatchObject({ press: 1, held: 0, heldSome: true });
    expect(escalateConfirmText([g], p).lines[0]).toBe('Open at most 1 Security Onion case for the alert of Rule 1.');
  });

  it('NEGATIVE CONTROL: a campaign that does not hold its investigation is not in the question', () => {
    const differs = { ...(campaign(3) as object), differs: true } as never;
    expect(plan({ campaign: null, windowCampaign: differs }).p).toMatchObject({ heldSome: false, campaigns: [] });
  });
});

describe('AL-24: the head of the column with the sensor', () => {
  const ev: AlertEvent = { id: 'ev-1', src: '192.0.2.10', dst: '192.0.2.20', host: 'so-sensor', ts: new Date().toISOString() };

  it.each([
    ['suricata', 'Sensor'],
    ['notice', 'Sensor'],
    ['sigma', 'Host'],
    ['alert', 'Host'],
    ['unnamed', 'Host'],
  ] as const)('of a %s alert group says "%s"', async (kind, title) => {
    vi.mocked(getAlertGroupEvents).mockResolvedValue([ev]);
    fireEvent.click(await row({ kind }));
    const heads = Array.from((await screen.findByTestId('event-head')).children, (c) => c.textContent);
    expect(heads).toEqual(['', 'Time, UTC', 'Severity', 'Flow', title, 'Verdict', '']);
  });
});

describe('AL-25: the counts of the verdicts', () => {
  it('counts investigations, and the hover says what one covers', async () => {
    const r = await row({ ...TWO_VERDICTS, verdictCounts: { true_positive: 1, false_positive: 1 } });
    const line = within(r).getByTestId('verdict-mix-line');
    expect(line.textContent).toBe('Investigations: 1 true positive, 1 false positive');
    expect(line.title).toBe(
      'The verdict of the newest investigation of each alert in this window. ' +
        'One investigation can cover more alerts of this alert group.',
    );
  });
});

describe('AL2-03: an escalate in progress', () => {
  it('has a mark on its row until the answer', async () => {
    let answer: (v: unknown) => void = () => {};
    vi.mocked(escalateGroup).mockReturnValue(new Promise((r) => { answer = r; }) as never);
    const r = await row();
    // NEGATIVE CONTROL: no write, no mark.
    expect(within(r).queryByTestId('group-escalate-mark')).toBeNull();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Rule 1' }));
    const bar = await screen.findByTestId('list-toolbar-selection');
    fireEvent.click(within(bar).getByRole('button', { name: 'Escalate to cases' }));
    fireEvent.click(within(await screen.findByTestId('escalate-confirm')).getByRole('button', { name: /^Open/ }));
    const mark = await within(r).findByTestId('group-escalate-mark');
    expect(mark.textContent).toBe('Opening cases');
    expect(mark).toHaveAttribute('data-tone', 'info');
    expect(mark).toHaveAttribute('role', 'status');
    await act(async () => answer({ escalated: 3, failed: 0, total: 3, capped: false, cases: [] }));
    await waitFor(() => expect(within(r).queryByTestId('group-escalate-mark')).toBeNull());
  });
});

describe('AL2-04: the band of a sweep of a selection', () => {
  const HEAD = 'soc-ai investigates the selected alerts.';
  const batch = (over: Partial<AutoTriageStatus> = {}) =>
    ({ ...IDLE, active: true, total: 1, severities: [], ...over }) as AutoTriageStatus;
  const investigateSelection = async () => {
    await row();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Rule 1' }));
    const bar = await screen.findByTestId('list-toolbar-selection');
    fireEvent.click(within(bar).getByRole('button', { name: /Bulk Investigate/ }));
    return screen.findByTestId('bulk-investigate-progress');
  };

  it('names the selected alerts and no sweep, also before the first answer', async () => {
    let answer: (s: AutoTriageStatus) => void = () => {};
    vi.mocked(startAutoTriage).mockReturnValue(new Promise((r) => { answer = r; }));
    const head = await investigateSelection();
    expect(head.textContent).toBe(HEAD);
    await act(async () => answer(batch({ note: 'soc-ai investigates 1 selected alert.' })));
    expect(screen.getByTestId('bulk-investigate-band').textContent).toContain('0 of 1 alert investigated');
    expect(head.textContent).toBe(HEAD);
    expect(screen.getByText('soc-ai investigates 1 selected alert.')).toBeTruthy();
  });

  it('NEGATIVE CONTROL: the sweep of another person keeps its words after a press on a selection', async () => {
    vi.mocked(startAutoTriage).mockResolvedValue(batch({ note: 'already running' }));
    const head = await investigateSelection();
    await waitFor(() => expect(head.textContent).toBe('A sweep of Alerts is in progress.'));
  });
});

describe('AL2-05 and WK2-13: the flow line of a row', () => {
  const FLOW = { src: '192.0.2.10', dst: '198.51.100.7', srcCount: 1 };
  const sibling = (verdict: AlertSibling['verdict']) =>
    ({ name: 'Rule 2', kind: 'suricata', verdict, conf: 0.9, invId: 'INV-2' }) as AlertSibling;
  const who = async (over: Partial<AlertGroup>) => {
    const r = await row({ ...FLOW, ...over });
    openViewMenu();
    fireEvent.click(screen.getByRole('button', { name: /^Compact/ }));
    return within(r).getByTestId('group-who');
  };
  const TP = { verdict: 'true_positive', conf: 0.9, invId: 'INV-1' } as const;

  it('lets the compact line wrap when a warning stands beside the flow', async () => {
    const line = await who({ ...TP, siblings: [sibling('false_positive')], siblingCount: 1 });
    expect(within(line).getByTestId('same-flow-chip')).toHaveAttribute('data-tone', 'warning');
    expect(line.className).not.toContain('flex-nowrap');
  });

  // The text of the grey chip is a sentence too since E-02 (AL-20).
  it('lets the compact line wrap beside a neutral mark', async () => {
    const line = await who({ ...TP, siblings: [sibling('true_positive')], siblingCount: 1 });
    expect(within(line).getByTestId('same-flow-chip')).toHaveAttribute('data-tone', 'neutral');
    expect(line.className).not.toContain('flex-nowrap');
  });

  it('NEGATIVE CONTROL: keeps the compact line whole with no mark in a wide window', async () => {
    const media = vi.spyOn(window, 'matchMedia').mockImplementation(
      (query: string) =>
        ({ matches: query === WIDE_TABLE_QUERY, media: query, addEventListener: vi.fn(), removeEventListener: vi.fn() }) as unknown as MediaQueryList,
    );
    onTestFinished(() => media.mockRestore());
    const line = await who({ ...TP });
    expect(within(line).queryByTestId('same-flow-chip')).toBeNull();
    expect(line.className).toContain('flex-nowrap');
  });

  it('lets the compact line wrap in a narrow window', async () => {
    expect((await who({ ...TP })).className).not.toContain('flex-nowrap');
  });

  it.each([
    [2, '1 more source'],
    [6, '5 more sources'],
  ])('names what the count of the other sources counts: %i', async (srcCount, words) => {
    const line = await who({ srcCount });
    const count = within(line).getByText(words);
    expect(count.title).toBe(`The alert group holds ${srcCount} source addresses. Expand the row to see each event.`);
    // The words are longer than "+1", so the compact line can wrap.
    expect(line.className).not.toContain('flex-nowrap');
  });

  it('names the count in the drawer of the group too', () => {
    render(
      <MemoryRouter>
        <GroupPeek g={group({ ...FLOW, srcCount: 2 })} pending={false} onInvestigate={vi.fn()} />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('group-peek-more-sources').textContent).toBe('1 more source');
  });
});

describe('AL2-07: the mark of the work state', () => {
  it.each([
    ['in_review', 'In review', 'neutral'],
    ['done', 'Done', 'ok'],
  ] as const)('%s has the tone of a state and not of a verdict', async (state, words, tone) => {
    const r = await row({ verdict: 'needs_more_info', conf: 0.4, invId: 'INV-1', owner: 'analyst1', state });
    const chip = within(r).getByTestId('alert-state').querySelector('[data-triage-state]')!;
    expect(chip.textContent).toBe(words);
    expect(chip).toHaveAttribute('data-tone', tone);
  });
});

describe('AL-15: the name of a row of the list', () => {
  it('stands over the column and in the sort list, and the key of the sort stays', async () => {
    await row();
    const table = screen.getByTestId('alerts-table');
    fireEvent.click(within(table).getByText('Alert group'));
    expect(within(table).queryByText('Detection')).toBeNull();
    openViewMenu();
    const sort = screen.getByRole('option', { name: 'Alert group' }) as HTMLOptionElement;
    expect(sort.value).toBe('detection');
    expect((sort.parentElement as HTMLSelectElement).value).toBe('detection');
  });

  it('is not the name of an alert in the drawer of the group', () => {
    const feed = { events: [], loading: false, error: null, more: false, loadingMore: false, acks: {}, onRetry: vi.fn(), onMore: vi.fn() };
    render(
      <MemoryRouter>
        <GroupPeek g={group()} pending={false} onInvestigate={vi.fn()} feed={feed as never} />
      </MemoryRouter>,
    );
    expect(screen.getByText('The alerts')).toBeTruthy();
    expect(screen.queryByText('The events')).toBeNull();
  });
});

describe('X-21: the time of a delete', () => {
  const words = async (over: Partial<AlertGroup>) =>
    within(await row({ deletedBy: 'analyst1', ...over })).getByTestId('alert-deleted-es-1');

  it('stands after the name of the person', async () => {
    const at = new Date(Date.now() - 5 * 60_000 - 1000).toISOString();
    const note = await words({ deletedAt: at });
    expect(note.textContent).toBe('analyst1 deleted the investigation 5m ago');
    expect(note.querySelector('time')).toHaveAttribute('datetime', at);
  });

  it.each([[null], [undefined]])('NEGATIVE CONTROL: %s prints the name alone', async (deletedAt) => {
    expect((await words({ deletedAt })).textContent).toBe('analyst1 deleted the investigation');
  });
});
