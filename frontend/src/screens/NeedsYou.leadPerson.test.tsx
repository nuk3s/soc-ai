// Dogfood 2026-12-25, NY-06, for a lead. The server answers a Dismiss, a Close
// and a Reopen of a lead that a colleague decided first with the stored
// record, as a success. The receipt then named this analyst for the decision
// of the colleague. Every address is a documentation address.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const session = vi.hoisted(() => ({ me: null as { username: string } | null }));
vi.mock('../shell/Session', async () => {
  const actual = await vi.importActual<typeof import('../shell/Session')>('../shell/Session');
  return { ...actual, useSession: () => ({ status: 'ready', me: session.me, refresh: () => {} }) };
});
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
  };
});
import {
  closeLeadAsPromoted,
  dismissLead,
  getLeadCounts,
  getLeads,
  getNeedsYou,
  getNeedsYouCount,
  getNeedsYouItems,
  reopenLead,
  type Lead,
  type NeedsYouItem,
} from '../lib/api';
import { LeadsStrip } from '../components/LeadsStrip';
import { ToastProvider } from '../lib/toast';
import { leadCountsOf } from '../test/leadCounts';
import { onRow } from '../test/rowNames';
import { NeedsYou } from './NeedsYou';

const FIRST = '2026-11-22T10:05:00';
const FIRST_UTC = '2026-11-22 10:05 UTC';

const LEAD: Lead = {
  id: 16,
  status: 'hunting',
  formed_at: '2026-11-22T09:00:00',
  updated_at: '2026-11-22T09:00:00',
  entities: [['host', '192.0.2.30']],
  kinds: ['alert'],
  weight_at_formation: 0.93,
  scope_count: 1,
  hunt_id: 'H16',
  hunt_status: 'complete',
  hunt_count: 1,
  hunt_outcome: 'threats',
  hunt_threat_count: 1,
  shadow: false,
  single_signal: false,
  observations: [],
};
const ASKS: Lead = {
  ...LEAD,
  verdict_to_decide: {
    investigation_id: 'inv-16',
    hunt_id: 'H16',
    finding_ordinal: 1,
    finding_title: 'HTTP service runs id as root',
    promoted_by: 'avery',
    promoted_at: FIRST,
    status: 'complete',
    verdict: 'true_positive',
    confidence: 0.75,
  },
} as Lead;

const ITEM: NeedsYouItem = {
  type: 'lead',
  id: '16',
  title: 'Lead 16 on 192.0.2.30',
  detail: 'Observations: alert.',
  why: 'The hunt of the lead ended, and the lead has no decision.',
  since: FIRST,
  href: '/leads/16',
  stage: null,
  machines: null,
  action: { label: 'Decide on the lead', writes: 'The lead page holds the decisions.' },
  part: 'threat',
  ageGroup: 'older',
};

const decision = (action: string, by: string | null, over: object = {}) => ({
  action,
  at: FIRST,
  by,
  reason: null,
  note: null,
  hunt_id: null,
  investigation_id: null,
  ...over,
});
const dismissed = (by: string | null, reason = 'known_change') => ({
  ...LEAD,
  status: 'dismissed',
  dismissed_by: by,
  dismissed_at: FIRST,
  dismissed_reason: reason,
  decisions: [decision('dismissed', by, { reason })],
});
const promoted = (by: string | null) => ({
  ...LEAD,
  status: 'promoted',
  investigation_id: 'inv-16',
  decisions: [decision('promoted', by, { investigation_id: 'inv-16' })],
});

const PAGES = {
  'Needs you': { ui: <NeedsYou />, row: 'needs-you-item', receipt: 'needs-you-item-closed' },
  'the Leads tab': { ui: <LeadsStrip paramBound />, row: 'lead-16', receipt: 'lead-receipt-16' },
} as const;
type PageName = keyof typeof PAGES;
const NAMES = Object.keys(PAGES) as PageName[];

function mount(page: PageName, search = '') {
  return render(
    <ToastProvider>
      <MemoryRouter initialEntries={[`/${search}`]}>
        <Routes>
          <Route path="/" element={PAGES[page].ui} />
        </Routes>
      </MemoryRouter>
    </ToastProvider>,
  );
}

async function openRow(page: PageName, record: Lead) {
  vi.mocked(getLeads).mockResolvedValue([record]);
  mount(page);
  const row = await screen.findByTestId(PAGES[page].row);
  await within(row).findByRole('button', { name: onRow('Dismiss') });
  return row;
}

/** Dismiss with the reason "A benign repeat", and return the receipt. */
async function dismiss(page: PageName) {
  const row = await openRow(page, LEAD);
  fireEvent.click(within(row).getByRole('button', { name: onRow('Dismiss') }));
  fireEvent.change(within(row).getByRole('combobox'), { target: { value: 'benign_repeat' } });
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0 });
  fireEvent.click(within(row).getByRole('button', { name: onRow('Confirm dismiss') }));
  return screen.findByTestId(PAGES[page].receipt);
}

async function close(page: PageName) {
  const row = await openRow(page, ASKS);
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0 });
  fireEvent.click(within(row).getByRole('button', { name: onRow('Close the lead') }));
  return screen.findByTestId(PAGES[page].receipt);
}

beforeEach(() => {
  sessionStorage.clear();
  localStorage.clear();
  session.me = { username: 'casey' };
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
  vi.mocked(getNeedsYou).mockRejectedValue(new Error('not read'));
  vi.mocked(getLeadCounts).mockImplementation(async () => leadCountsOf(() => 1));
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [ITEM], total: 1 });
});

afterEach(() => {
  cleanup();
  session.me = null;
  vi.clearAllMocks();
});

describe.each(NAMES)('the person on the receipt of a lead, on %s', (page) => {
  it('names the colleague, the time and the reason of the dismissal that stands', async () => {
    vi.mocked(dismissLead).mockResolvedValue(dismissed('avery') as never);
    const receipt = await dismiss(page);
    expect(receipt).toHaveTextContent(`avery dismissed lead 16 at ${FIRST_UTC}. Reason: A known change.`);
    expect(receipt).not.toHaveTextContent('casey');
    expect(receipt).not.toHaveTextContent('benign repeat');
    // The decision of the colleague has the same way back.
    expect(within(receipt).getByRole('button', { name: onRow('Reopen the lead') })).toBeInTheDocument();
  });

  it('names the colleague who closed the lead on the verdict', async () => {
    vi.mocked(closeLeadAsPromoted).mockResolvedValue(promoted('avery') as never);
    const receipt = await close(page);
    expect(receipt).toHaveTextContent(`avery closed lead 16 on the verdict of its investigation at ${FIRST_UTC}.`);
    expect(receipt).not.toHaveTextContent('casey');
  });

  it('names soc-ai and an API token in words', async () => {
    // The pair that the server writes when a campaign closes its leads.
    vi.mocked(dismissLead).mockResolvedValue(dismissed('system:campaign', 'campaign_closed') as never);
    expect(await dismiss(page)).toHaveTextContent(
      `soc-ai dismissed lead 16 at ${FIRST_UTC}. Reason: An analyst closed the campaign.`,
    );
    cleanup();
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [ITEM], total: 1 });
    vi.mocked(dismissLead).mockResolvedValue(dismissed('token:nightly') as never);
    expect(await dismiss(page)).toHaveTextContent('API token nightly dismissed lead 16');
  });

  // Review of the lane, round 1: soc-ai closed the lead after a clean hunt
  // while the form was open, and the receipt printed "Reason: hunt_clean."
  it('states the close by the hunt in words, with no stored code', async () => {
    vi.mocked(dismissLead).mockResolvedValue({
      ...dismissed('auto-hunt', 'hunt_clean'),
      decisions: [decision('closed_by_hunt', 'auto-hunt', { reason: 'hunt_clean', hunt_id: 'H16' })],
    } as never);
    const receipt = await dismiss(page);
    expect(receipt).toHaveTextContent(`soc-ai closed lead 16 at ${FIRST_UTC}. Its hunt found no threat.`);
    expect(receipt).not.toHaveTextContent('hunt_clean');
    expect(receipt).not.toHaveTextContent('dismissed');
    expect(within(receipt).getByRole('button', { name: onRow('Reopen the lead') })).toBeInTheDocument();
  });

  it('names no person when the record names none', async () => {
    vi.mocked(dismissLead).mockResolvedValue(dismissed(null) as never);
    const receipt = await dismiss(page);
    expect(receipt).toHaveTextContent('An analyst dismissed lead 16');
    expect(receipt).not.toHaveTextContent('casey');
  });

  it('NEGATIVE CONTROL: names this analyst for the own dismissal', async () => {
    vi.mocked(dismissLead).mockResolvedValue(dismissed('casey', 'benign_repeat') as never);
    expect(await dismiss(page)).toHaveTextContent(
      /casey dismissed lead 16 at \d{4}-\d\d-\d\d \d\d:\d\d UTC\. Reason: A benign repeat\./,
    );
  });
});

describe('the fold of Needs you after a reload', () => {
  const reloaded = async () => {
    const reads = vi.mocked(getNeedsYouItems).mock.calls.length;
    cleanup();
    mount('Needs you');
    await waitFor(() => expect(vi.mocked(getNeedsYouItems).mock.calls.length).toBeGreaterThan(reads));
    await act(async () => {
      await Promise.resolve();
    });
  };

  it('keeps no receipt of the decision of a colleague', async () => {
    vi.mocked(dismissLead).mockResolvedValue(dismissed('avery') as never);
    await dismiss('Needs you');
    await reloaded();
    expect(screen.queryByTestId('needs-you-decided-receipt')).toBeNull();
  });

  it('NEGATIVE CONTROL: keeps the receipt of the own decision', async () => {
    vi.mocked(dismissLead).mockResolvedValue(dismissed('casey') as never);
    await dismiss('Needs you');
    await reloaded();
    expect(await screen.findByTestId('needs-you-decided-receipt')).toHaveTextContent('casey dismissed lead 16');
  });
});

describe('the receipt of a reopen on the Leads tab', () => {
  it('names the colleague who reopened the lead first', async () => {
    vi.mocked(getLeads).mockResolvedValue([dismissed('avery') as never]);
    vi.mocked(reopenLead).mockResolvedValue({
      ...LEAD,
      decisions: [decision('dismissed', 'avery'), decision('reopened', 'blake')],
    } as never);
    mount('the Leads tab', '?leads=closed');
    const row = await screen.findByTestId('lead-16');
    fireEvent.click(within(row).getByRole('button', { name: onRow('Reopen') }));
    expect(await screen.findByTestId('lead-receipt-16')).toHaveTextContent(`blake reopened lead 16 at ${FIRST_UTC}.`);
  });
});
