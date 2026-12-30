// Round 3, Q3: a lead row on Needs you offered only "Decide on the lead". 7 of
// 12 items on the range were leads, so the decide loop and the keyboard loop
// stopped at each lead. The row now holds the decision line of the lead row
// of the Leads tab, with the same primary, the same Dismiss form and the
// same undo. Every address is a documentation address.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou, leadClosedWords, leadDismissedWords } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getNeedsYouItems: vi.fn(),
    getNeedsYouCount: vi.fn(),
    getLeads: vi.fn(),
    getLeadCounts: vi.fn(),
    getNeedsYou: vi.fn(),
    dismissLead: vi.fn(),
    reopenLead: vi.fn(),
    closeLeadAsPromoted: vi.fn(),
    keepLeadOpen: vi.fn(),
    huntLead: vi.fn(),
  };
});
import {
  closeLeadAsPromoted,
  dismissLead,
  emitNeedsYouChanged,
  getLeadCounts,
  getLeads,
  getNeedsYou,
  getNeedsYouCount,
  getNeedsYouItems,
  reopenLead,
  type Lead,
  type NeedsYouCount,
  type NeedsYouItem,
} from '../lib/api';
import { LeadsStrip } from '../components/LeadsStrip';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';
import { onRow } from '../test/rowNames';

const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

/** A lead record as the list route sends it. */
const lead = (over: Partial<Lead>): Lead => ({
  id: 16,
  status: 'open',
  formed_at: iso(3_600_000),
  updated_at: iso(3_600_000),
  entities: [['host', '192.0.2.30']],
  kinds: ['alert'],
  weight_at_formation: 0.93,
  scope_count: 1,
  hunt_id: null,
  hunt_status: null,
  hunt_count: 0,
  hunt_outcome: null,
  hunt_threat_count: 0,
  shadow: false,
  single_signal: false,
  observations: [],
  ...over,
});

const HUNTED: Partial<Lead> = {
  status: 'hunting',
  hunt_id: 'H16',
  hunt_status: 'complete',
  hunt_count: 1,
  hunt_outcome: 'threats',
  hunt_threat_count: 4,
};

const ASK = {
  investigation_id: 'inv-f2',
  hunt_id: 'H16',
  finding_ordinal: 1,
  finding_title: 'HTTP service runs id as root',
  promoted_by: 'avery',
  promoted_at: iso(3_600_000),
  status: 'complete',
  verdict: 'true_positive',
  confidence: 0.75,
};

/** The states of a lead that waits, with the primary of each. The primary
 *  comes from the one rule leadPrimary (lib/leadWords.ts) on both pages
 *  (seam X1). */
const STATES: { name: string; record: Lead; primary: string }[] = [
  { name: 'a lead with no hunt', record: lead({}), primary: 'Hunt this lead' },
  { name: 'a hunted lead', record: lead(HUNTED), primary: 'Read hunt' },
  { name: 'a lead that waits on a verdict', record: lead({ ...HUNTED, verdict_to_decide: ASK }), primary: 'Close the lead' },
  {
    name: 'a lead whose hunt gave no answer',
    record: lead({ ...HUNTED, hunt_outcome: 'no_answer', hunt_threat_count: 0 }),
    primary: 'Hunt again',
  },
  {
    name: 'a lead whose hunt left a gap',
    record: lead({ ...HUNTED, hunt_outcome: 'no_threat_gap', hunt_threat_count: 0 }),
    primary: 'Hunt again',
  },
  {
    name: 'a lead whose hunt could not run',
    record: lead({ ...HUNTED, hunt_status: 'error', hunt_outcome: null, hunt_threat_count: 0 }),
    primary: 'Hunt again',
  },
];

/** The words of the lead controls of a row, in the order of the page. */
const CONTROL_WORDS = new Set(['Hunt this lead', 'Read hunt', 'Hunt again', 'Dismiss', 'Close the lead', 'Keep the lead open']);
const controlsOf = (row: HTMLElement) =>
  [...row.querySelectorAll('button, a')]
    .map((el) => (el.textContent ?? '').trim())
    .filter((t) => CONTROL_WORDS.has(t));

const ITEM: NeedsYouItem = {
  type: 'lead',
  id: '16',
  title: 'Lead 16 on 192.0.2.30',
  detail: 'Observations: alert.',
  why: 'The hunt of the lead ended, and the lead has no decision.',
  since: '2026-11-10T09:00:00Z',
  href: '/leads/16',
  stage: null,
  machines: null,
  action: { label: 'Decide on the lead', writes: 'The lead page holds the decisions.' },
  part: 'threat',
  ageGroup: 'older',
};

const COUNT: NeedsYouCount = {
  leads_needing_decision: 1,
  campaigns: 0,
  unread_shadow_hits: 0,
  untriaged_groups: 0,
  needs_more_info: 0,
  pending_actions: 0,
  investigations_waiting: 0,
  rules_waiting: 0,
  decisions: 1,
  threat_decisions: 1,
  housekeeping_decisions: 0,
  review: 0,
  total: 1,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
};

function mountQueue() {
  return render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ShellProvider>
        <ToastProvider>
          <Routes>
            <Route path="/needs-you" element={<NeedsYou />} />
            <Route path="/leads/:id" element={<p>lead page</p>} />
          </Routes>
        </ToastProvider>
      </ShellProvider>
    </MemoryRouter>,
  );
}

const press = (key: string) => act(() => void fireEvent.keyDown(window, { key }));

/** The one primary control of a row, by its words. */
const primaryOf = (row: HTMLElement) => [...row.querySelectorAll('[data-variant="primary"]')].map((el) => el.textContent);

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockResolvedValue(COUNT);
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [ITEM], total: 1 });
  vi.mocked(getLeadCounts).mockRejectedValue(new Error('not asked'));
  vi.mocked(getNeedsYou).mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0, lead_auto_hunt: false } as never);
});

afterEach(() => {
  cleanup();
  sessionStorage.clear();
  for (const fn of [getNeedsYouItems, getNeedsYouCount, getLeads, getLeadCounts, getNeedsYou, dismissLead, reopenLead, closeLeadAsPromoted]) {
    vi.mocked(fn).mockReset();
  }
});

describe('the machine of a lead row on Needs you', () => {
  const address = lead({}).entities[0][1];
  const seen = { status: 'open' as const, hunt_id: null, machine_names: { [address]: 'jump01' } };

  it('names the host with the address after it, once, in the title and in the sentence', async () => {
    vi.mocked(getLeads).mockResolvedValue([lead(seen)]);
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [{ ...ITEM, machines: [{ name: 'jump01', address }] }],
      total: 1,
    });
    mountQueue();
    await waitFor(() => expect(screen.getByTestId('needs-you-item-title').textContent).toBe(`jump01 ${address} Lead 16`));
    expect(screen.getByTestId('needs-you-item-reason').textContent).toContain(` on jump01 at ${address}`);
    // The machine chip repeated the title.
    expect(screen.getByTestId('needs-you-item').textContent!.split(address)).toHaveLength(3);
  });

  it('NEGATIVE CONTROL: keeps the address of a machine with no host name', async () => {
    vi.mocked(getLeads).mockResolvedValue([lead({ ...seen, machine_names: {} })]);
    mountQueue();
    await waitFor(() => expect(screen.getByTestId('needs-you-item-title').textContent).toBe(`${address} Lead 16`));
    expect(screen.getByTestId('needs-you-item-reason').textContent).toContain(` on ${address}`);
  });
});

// Plan 1.7.0-rc2, P-08. The result of the hunt took the place of the reason of
// the server, so the row did not state what soc-ai observed.
describe('the reason of a lead row', () => {
  const REASON = 'jump01 opened a connection to a new external address on port 4443.';
  const reasonOf = (row: HTMLElement) => within(row).getByTestId('needs-you-item-reason').textContent;
  async function show(record: Partial<Lead>, item: Partial<NeedsYouItem> = {}) {
    vi.mocked(getLeads).mockResolvedValue([lead(record)]);
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [{ ...ITEM, ...item }], total: 1 });
    mountQueue();
    const [row] = await screen.findAllByTestId('needs-you-item');
    await within(row).findByTestId('lead-status');
    return row;
  }

  it('states what soc-ai observed, and keeps the result of the hunt in the chip and in the open row', async () => {
    const row = await show(HUNTED, { reasonShort: REASON, reasonShortLabel: 'why' });
    expect(reasonOf(row)).toBe(`Why: ${REASON}`);
    expect(within(row).getByTestId('lead-status')).toHaveTextContent('Threat found');
    fireEvent.click(within(row).getByRole('button', { name: /^Show the full reason/ }));
    expect(within(row).getByTestId('needs-you-item-detail-block')).toHaveTextContent('Hunt result: found a threat.');
  });

  it('states a long reason whole', async () => {
    const long = `${REASON.slice(0, -1)}, and no other machine of the network used that port in the last 30 days.`;
    expect(reasonOf(await show(HUNTED, { reasonShort: long, reasonShortLabel: 'why' }))).toBe(`Why: ${long}`);
  });

  it('NEGATIVE CONTROL: a reason that repeats the sentence of the wait gives way to the sentence of the Leads tab', async () => {
    const row = await show(HUNTED, { reasonShort: ITEM.why, reasonShortLabel: 'why' });
    expect(reasonOf(row)).toBe('Why: Hunt result: found a threat.');
  });

  it('NEGATIVE CONTROL: an older server sends no reason, and the row states the result of the hunt', async () => {
    expect(reasonOf(await show(HUNTED))).toBe('Why: Hunt result: found a threat.');
  });
});

describe('a lead on a host name', () => {
  it('names the machine once', async () => {
    vi.mocked(getLeads).mockResolvedValue([
      lead({ status: 'open', hunt_id: null, entities: [['host', 'dc-02']], machine_names: { 'dc-02': 'dc-02' } }),
    ]);
    mountQueue();
    await waitFor(() => expect(screen.getByTestId('needs-you-item-title').textContent).toBe('dc-02 Lead 16'));
  });
});

describe('a lead row on Needs you holds the decision line of the Leads tab', () => {
  it.each(STATES)('shows the primary of the Leads tab for $name', async ({ record, primary }) => {
    vi.mocked(getLeads).mockResolvedValue([record]);
    // The Leads tab of Hunts, for the same record.
    const tab = render(
      <MemoryRouter>
        <LeadsStrip status="all" />
      </MemoryRouter>,
    );
    const tabRow = await screen.findByTestId('lead-16');
    const tabPrimary = primaryOf(tabRow);
    const tabControls = controlsOf(tabRow);
    tab.unmount();
    expect(tabPrimary).toEqual([primary]);
    mountQueue();
    const [row] = await screen.findAllByTestId('needs-you-item');
    await waitFor(() => expect(primaryOf(row)).toEqual(tabPrimary));
    // The same controls in the same order as on the Leads tab.
    expect(controlsOf(row)).toEqual(tabControls);
    // The row offers Dismiss, and no link "Decide on the lead".
    expect(within(row).getByRole('button', { name: /^Dismiss: / })).toBeTruthy();
    expect(within(row).queryByTestId('needs-you-item-action')).toBeNull();
  });

  it('dismisses with the form of the Leads tab, holds the receipt with Reopen the lead, and moves every count at the press', async () => {
    const obs = { summary: null, occurrences: 1, born_at: null, first_seen_at: null, source: 'alert', shadow: false };
    vi.mocked(getLeads).mockResolvedValue([lead({ ...HUNTED, observations: [{ ...obs, kind: 'alert' }] as Lead['observations'] })]);
    vi.mocked(dismissLead).mockImplementation(async () => {
      emitNeedsYouChanged();
      return {} as never;
    });
    vi.mocked(reopenLead).mockImplementation(async () => {
      emitNeedsYouChanged();
      return {} as never;
    });
    // The reads after the write never land in this test: the counts move
    // by the press alone.
    mountQueue();
    const [row] = await screen.findAllByTestId('needs-you-item');
    await waitFor(() => expect(screen.getByTestId('needs-you-filter-lead')).toHaveTextContent('Leads1'));
    // The row shows Dismiss when the read of the lead record has landed.
    // Wait for it before the reads stop answering.
    const dismissButton = await within(row).findByRole('button', { name: /^Dismiss: / });
    // The lead states what formed it in a whole sentence (decide-y10).
    // The open row states it.
    const more = within(row).getByRole('button', { name: /^Show the full reason/ });
    fireEvent.click(more);
    expect(within(row).getByTestId('needs-you-item-detail')).toHaveTextContent(/^Formed from 1 alert\.$/);
    fireEvent.click(more);
    vi.mocked(getNeedsYouCount).mockReturnValue(new Promise(() => {}));
    vi.mocked(getNeedsYouItems).mockReturnValue(new Promise(() => {}));
    vi.mocked(getLeads).mockReturnValue(new Promise(() => {}));
    fireEvent.click(dismissButton);
    // The form names the threat that the hunt found, as on the Leads tab.
    expect(within(row).getByTestId('dismiss-threat-warning')).toHaveTextContent('The hunt of this lead found a threat.');
    // A caution is neutral text with a dim icon (walk 3 2026-12-06,
    // decide-x13; round 7, decide-triage-z8). Amber marks a thing that
    // waits on the analyst.
    expect(within(row).getByTestId('dismiss-threat-warning')).toHaveClass('text-text-2');
    expect(within(row).getByTestId('dismiss-threat-warning')).not.toHaveClass('text-warn');
    expect(within(row).getByTestId('dismiss-threat-warning').querySelector('svg')).toHaveClass('text-dim');
    expect(within(row).getByTestId('dismiss-threat-warning').querySelector('svg')).not.toHaveClass('text-warn');
    fireEvent.change(within(row).getByLabelText('Reason'), { target: { value: 'benign_repeat' } });
    fireEvent.click(within(row).getByRole('button', { name: onRow('Confirm dismiss') }));
    await waitFor(() => expect(dismissLead).toHaveBeenCalledWith(16, 'benign_repeat', undefined));
    const receipt = await within(row).findByTestId('needs-you-item-closed');
    // The line has the form of the other receipts: who, the write, the time.
    expect(receipt).toHaveTextContent(/You dismissed lead 16 at \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC\. Reason: /);
    // Seams Y2: the line names the time, so the receipt shows it once.
    expect(receipt.textContent?.match(/UTC/g)).toHaveLength(1);
    expect(row).toHaveAttribute('data-decided', 'true');
    // A decided lead row drops the line of what formed it.
    expect(within(row).queryByTestId('needs-you-item-expand')).toBeNull();
    // The page marks the count in an effect of the receipt render. The reads
    // never land, so only the press moves the counts.
    await waitFor(() => expect(screen.getByTestId('needs-you-filter-lead')).toHaveTextContent('Leads0'));
    expect(screen.getByTestId('needs-you-total')).toHaveTextContent('0 decisions wait on you.');
    // The undo of the Leads tab.
    fireEvent.click(within(receipt).getByRole('button', { name: onRow('Reopen the lead') }));
    await waitFor(() => expect(reopenLead).toHaveBeenCalledWith(16));
    await waitFor(() => expect(screen.getByTestId('needs-you-filter-lead')).toHaveTextContent('Leads1'));
    expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.');
  });

  it('closes the lead on the verdict and holds the receipt', async () => {
    vi.mocked(getLeads).mockResolvedValue([lead({ ...HUNTED, verdict_to_decide: ASK })]);
    vi.mocked(closeLeadAsPromoted).mockResolvedValue({} as never);
    mountQueue();
    const [row] = await screen.findAllByTestId('needs-you-item');
    fireEvent.click(await within(row).findByRole('button', { name: /^Close the lead: / }));
    await waitFor(() => expect(closeLeadAsPromoted).toHaveBeenCalledWith(16, 'inv-f2'));
    const receipt = await within(row).findByTestId('needs-you-item-closed');
    expect(receipt).toHaveTextContent(
      /You closed lead 16 on the verdict of its investigation at \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC\./,
    );
    expect(receipt.textContent?.match(/UTC/g)).toHaveLength(1);
    expect(within(receipt).getByRole('button', { name: onRow('Reopen the lead') })).toBeTruthy();
  });

  it('NEGATIVE CONTROL: a lead whose hunt answered keeps Read hunt as the primary, and Hunt again stays quiet', async () => {
    // The rule of seam X1 must not turn every hunted lead to Hunt again.
    vi.mocked(getLeads).mockResolvedValue([lead({ ...HUNTED, hunt_outcome: 'clean', hunt_threat_count: 0 })]);
    mountQueue();
    const [row] = await screen.findAllByTestId('needs-you-item');
    await waitFor(() => expect(primaryOf(row)).toEqual(['Read hunt']));
    expect(within(row).getByRole('button', { name: /^Hunt again: / })).toHaveAttribute('data-variant', 'quiet');
    expect(controlsOf(row)).toEqual(['Read hunt', 'Dismiss', 'Hunt again']);
  });

  it('NEGATIVE CONTROL: a lead of a campaign waits on its campaign, and its row holds no decision', async () => {
    vi.mocked(getLeads).mockResolvedValue([
      lead({ ...HUNTED, campaign: { id: 4, title: '192.0.2.30 against 192.0.2.31', status: 'open', stage: null, differs: false } }),
    ]);
    mountQueue();
    const [row] = await screen.findAllByTestId('needs-you-item');
    fireEvent.click(await within(row).findByRole('button', { name: /^Show the full reason/ }));
    // The row has the button before the lead record arrives, and the record
    // holds the name of the campaign.
    await waitFor(() =>
      expect(within(row).getByTestId('needs-you-item-detail-block')).toHaveTextContent('192.0.2.30 against 192.0.2.31'),
    );
    expect(within(row).queryAllByRole('button').map((b) => b.textContent)).toEqual(['Hide the full reason']);
    expect(primaryOf(row)).toEqual([]);
  });
});

describe('the row keys on a lead row', () => {
  it('opens the Dismiss form with d and writes nothing, and opens the lead with o', async () => {
    vi.mocked(getLeads).mockResolvedValue([lead(HUNTED)]);
    mountQueue();
    const [row] = await screen.findAllByTestId('needs-you-item');
    await within(row).findByRole('button', { name: /^Dismiss: / });
    press('j');
    press('d');
    expect(within(row).getByLabelText('Reason')).toBeTruthy();
    expect(dismissLead).not.toHaveBeenCalled();
    // NEGATIVE CONTROL: h finds no step on a lead and states so.
    fireEvent.click(within(row).getByRole('button', { name: onRow('Cancel') }));
    press('h');
    expect(within(row).getByRole('status')).toHaveTextContent('The key h marks an investigation as handled. Open the lead to decide.');
    press('o');
    expect(await screen.findByText('lead page')).toBeTruthy();
  });
});

// Walk 2 2026-12-06, decide-w10: the lead receipts said "You dismissed lead
// 23." beside "anonymous marked this investigation as handled at ...".
describe('the receipt lines of a lead row', () => {
  it('name the user and the time in UTC, as the other receipts do', () => {
    expect(leadDismissedWords(23, 'benign_repeat', 'casey', '2026-12-06T13:14:00Z')).toMatch(
      /^casey dismissed lead 23 at 2026-12-06 13:14 UTC\. Reason: .+\.$/,
    );
    expect(leadClosedWords(23, 'casey', '2026-12-06T13:14:00Z')).toBe(
      'casey closed lead 23 on the verdict of its investigation at 2026-12-06 13:14 UTC.',
    );
  });

  it('NEGATIVE CONTROL: with no user name the line says You', () => {
    expect(leadClosedWords(23, null, '2026-12-06T13:14:00Z')).toMatch(/^You closed lead 23 /);
    expect(leadDismissedWords(23, 'benign_repeat', undefined, '2026-12-06T13:14:00Z')).toMatch(/^You dismissed lead 23 /);
  });
});
