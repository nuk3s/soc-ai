import { act, fireEvent, render, screen, within, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getNeedsYouItems: vi.fn(),
    getNeedsYouCount: vi.fn(),
    // The line of a system fault and the grid gap strip of the home page.
    getHealth: vi.fn().mockResolvedValue({
      es: { ok: true, detail: 'ok' },
      llm: { ok: true, detail: 'ok' },
      so: { ok: true, detail: 'ok' },
      pcap: null,
    }),
    getPreflight: vi.fn().mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-11-14T00:00:00+00:00' }),
    getGridGaps: vi.fn().mockResolvedValue({ gaps: [] }),
    // The records of the lead items: the lead list of Hunts.
    getLeads: vi.fn().mockResolvedValue([]),
  };
});
import {
  ApiError,
  emitNeedsYouChanged,
  getLeads,
  getNeedsYouCount,
  getNeedsYouItems,
  type Lead,
  type NeedsYouCount,
  type NeedsYouItems,
  type NeedsYouItem,
} from '../lib/api';
import { forbiddenWords } from '../test/analystWords';
import { leadHuntResult, leadRowSentence } from '../lib/leadWords';
import { withLocalTime } from '../lib/timeRange';

const NOW = new Date('2026-11-14T12:00:00Z');

const ITEMS: NeedsYouItems = {
  total: 14,
  items: [
    {
      type: 'campaign',
      id: '7',
      title: 'actor-a against web-1',
      detail: 'The campaign reached Action on the target and waits on your decision.',
      since: '2026-10-01T00:00:00Z',
      href: '/campaigns/7',
      stage: 'action',
    },
    {
      type: 'campaign',
      id: '9',
      title: 'scanner-2 against db-1',
      detail: 'The campaign waits on your decision.',
      since: '2026-11-11T00:00:00Z',
      href: '/campaigns/9',
      stage: 'attempt',
    },
    {
      type: 'investigation',
      id: 'run-nmi',
      title: 'ET POLICY SSH session',
      detail: 'The verdict needs more info.',
      since: '2026-11-12T09:00:00Z',
      href: '/investigation/run-nmi',
      stage: null,
    },
    {
      type: 'lead',
      id: '18',
      title: 'Beacon from mail-1 to 203.0.113.9',
      detail: 'The lead waits on a decision.',
      since: '2026-11-10T09:00:00Z',
      href: '/leads/18',
      stage: null,
    },
    {
      type: 'alerts',
      id: 'alerts',
      title: 'Alert groups with no verdict',
      detail: '9 alert groups have no verdict in the last 7 days.',
      since: '2026-11-08T03:00:00Z',
      href: '/alerts?range=7d&verdict=untriaged',
      stage: null,
    },
  ],
};

const PREPARED = {
  type: 'investigation' as const,
  id: 'run-tp',
  title: 'ET EXPLOIT Example Upload Request',
  detail: '1 recommended action waits.',
  since: '2026-11-14T10:00:00Z',
  href: '/investigation/run-tp',
  stage: null,
  verdict: 'true_positive',
  confidence: 0.85,
  impact: 'succeeded' as const,
  severity: 'high' as const,
  machines: [
    { name: 'ws-1', address: '192.0.2.10' },
    { name: null, address: '198.51.100.7' },
  ],
  machinesMore: 2,
  eventAt: '2026-11-14T09:00:00Z',
  why: '1 recommended action waits for a person.',
  action: { label: 'Escalate to case', writes: 'Opens a case in Security Onion.' },
};

const COUNT: NeedsYouCount = {
  leads_needing_decision: 1,
  campaigns: 2,
  unread_shadow_hits: 0,
  untriaged_groups: 9,
  needs_more_info: 1,
  pending_actions: 0,
  investigations_waiting: 1,
  decisions: 13,
  review: 0,
  total: 13,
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
  vi.mocked(getNeedsYouItems).mockReset().mockResolvedValue(ITEMS);
  vi.mocked(getNeedsYouCount).mockReset().mockResolvedValue(COUNT);
  vi.mocked(getLeads).mockReset().mockResolvedValue([]);
});

describe('NeedsYou', () => {
  it('keeps the order of the server, the most important first, and states the order', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    // The server orders the list (needs_you_facts.order_key). The page sorted
    // each type by its oldest item, and the live lead was the last row.
    expect(rows.map((r) => within(r).getByTestId('needs-you-item-title').textContent)).toEqual(
      ITEMS.items.map((i) => i.title),
    );
    expect(screen.getByTestId('needs-you-scope')).toHaveTextContent(
      'In each part, the items of this week come first, then the older items.',
    );
    expect(screen.getByTestId('needs-you-scope')).toHaveTextContent(
      'the most important come first: campaigns, true positives, leads, other investigations, rules with open false positives, then alert groups.',
    );
  });

  it('states the total of the top bar with its scope', async () => {
    mount();
    expect(await screen.findByTestId('needs-you-total')).toHaveTextContent('14 decisions wait on you.');
    expect(screen.getByTestId('needs-you-scope')).toHaveTextContent('at any age');
  });

  // Dogfood 2026-12-16: the plan asks for a header sentence with both
  // numbers. The header stated the sum only.
  it('states the threat decisions and the housekeeping decisions in one sentence', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      ...ITEMS,
      total: 14,
      matching: 14,
      counts_by_type: { campaign: 2, investigation: 2, lead: 1, rule: 0, alert_group: 9 },
    });
    mount();
    expect(await screen.findByTestId('needs-you-total')).toHaveTextContent(
      '5 threat decisions and 9 housekeeping decisions wait on you.',
    );
  });

  it('NEGATIVE CONTROL: a list of threat decisions only states the total', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      ...ITEMS,
      items: ITEMS.items.filter((i) => i.type !== 'alerts'),
      total: 5,
      matching: 5,
      counts_by_type: { campaign: 2, investigation: 2, lead: 1, rule: 0, alert_group: 0 },
    });
    mount();
    expect(await screen.findByTestId('needs-you-total')).toHaveTextContent(/^5 decisions wait on you\.$/);
  });

  it('gives each row its type, a graphic, why it waits, its age and one link', async () => {
    mount();
    const [old, recent, inv] = await screen.findAllByTestId('needs-you-item');
    // The group heading names the type: the row repeats it no more (finding
    // queue-6).
    expect(within(old).queryByTestId('needs-you-item-type')).toBeNull();
    expect(old.closest('section[data-group]')).toHaveAttribute('data-group', 'campaign');
    // The graphic of a campaign is its stage chip. The stage meter left the
    // row: the chip states the stage once (seam X5).
    expect(within(old).getByTestId('campaign-stage')).toHaveAttribute('data-stage', 'action');
    expect(within(old).queryByTestId('stage-meter')).toBeNull();
    expect(within(old).getByTestId('needs-you-item-detail')).toHaveTextContent(
      'The campaign reached Action on the target and waits on your decision.',
    );
    // One phrase for the wait on the whole page. Past 30 days the age takes the
    // warning color.
    expect(within(old).getByTestId('needs-you-item-age')).toHaveTextContent('Waits for 44 days');
    expect(within(old).getByTestId('needs-you-item-age')).toHaveAttribute('data-old', 'true');
    expect(within(recent).getByTestId('needs-you-item-age')).toHaveTextContent('Waits for 3 days');
    // The headline is the one link to the object (Row, design system
    // 2026-12-05): no separate open button.
    const links = within(old).getAllByRole('link');
    expect(links).toHaveLength(1);
    expect(links[0]).toHaveAttribute('href', '/campaigns/7');
    expect(links[0]).toHaveTextContent('actor-a against web-1');
    expect(within(inv).queryByTestId('stage-meter')).toBeNull();
    expect(within(inv).getAllByRole('link')[0]).toHaveAttribute('href', '/investigation/run-nmi');
  });

  it('cuts no text and holds no banned word', async () => {
    const { container } = mount();
    await screen.findAllByTestId('needs-you-item');
    expect(container.querySelector('.truncate, [class*="line-clamp"], .text-ellipsis')).toBeNull();
    expect(forbiddenWords(container)).toEqual([]);
    expect(container.textContent).not.toMatch(/\bkinds?\b/i);
  });

  it('shows the long detail of an investigation beyond the authorization whole', async () => {
    // The server writes the alarm as the first sentence of `detail`.
    const detail =
      'Beyond the authorization of the campaign actor-a and 203.0.113.50 against web-1, db-1 and the file server of the branch office. ' +
      '2 actions wait on your decision: block the source address at the firewall and acknowledge the alerts in Security Onion.';
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [{ ...ITEMS.items.find((i) => i.type === 'investigation')!, id: 'run-beyond', detail }],
      total: 1,
    });
    const { container } = mount();
    const row = await screen.findByTestId('needs-you-item');
    const shown = within(row).getByTestId('needs-you-item-detail');
    expect(shown.textContent).toBe(detail);
    expect(shown.className).toContain('break-words');
    // NEGATIVE CONTROL: nothing on the row cuts the text.
    expect(container.querySelector('.truncate, [class*="line-clamp"], .text-ellipsis, .whitespace-nowrap [data-testid="needs-you-item-detail"]')).toBeNull();
  });

  it('states that nothing needs the analyst', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0 });
    mount();
    expect(await screen.findByText('Nothing needs you.')).toBeInTheDocument();
    expect(screen.queryByTestId('needs-you-unread')).toBeNull();
  });

  // The top bar marks a part that soc-ai could not read with "+". The heading
  // states the same floor and names the types it could not read.
  it('states a floor and names each type that soc-ai could not read', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ ...ITEMS, unknown: ['campaign', 'alerts'] });
    mount();
    expect(await screen.findByTestId('needs-you-total')).toHaveTextContent('At least 14 decisions wait on you.');
    expect(screen.getByTestId('needs-you-unread')).toHaveTextContent(
      'soc-ai could not read the campaigns and the alert groups.',
    );
  });

  // NEGATIVE CONTROL. A floor of zero is no "Nothing needs you" heading.
  it('states no zero count when soc-ai could not read a type', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0, unknown: ['investigation'] });
    mount();
    expect(await screen.findByTestId('needs-you-total')).toHaveTextContent('soc-ai could not count what needs you.');
    expect(screen.getByTestId('needs-you-unread')).toHaveTextContent('soc-ai could not read the investigations.');
    expect(screen.queryByText('Nothing needs you.')).toBeNull();
    expect(screen.getByText('The list holds no item that soc-ai could read.')).toBeInTheDocument();
  });

  it('states a failed read with a Retry, never an empty list', async () => {
    vi.mocked(getNeedsYouItems).mockRejectedValue(new ApiError('Service unavailable', 503));
    mount();
    expect(await screen.findByRole('button', { name: /retry/i })).toBeInTheDocument();
    expect(screen.queryByText('Nothing needs you.')).toBeNull();
  });

  // NY3. The row is prepared for the decision: the marks lead, then the
  // title, the machines, the action in words and the wait.
  it('leads each row with the verdict and the impact, and names the machines and the action', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [PREPARED], total: 1 });
    mount();
    const row = await screen.findByTestId('needs-you-item');
    const marks = within(row).getByTestId('needs-you-item-marks');
    expect(marks).toHaveTextContent('True positive');
    expect(within(marks).getByTestId('impact-chip')).toHaveAttribute('data-impact', 'succeeded');
    expect(within(marks).getByTestId('severity-tag')).toHaveTextContent('High');
    // The confidence states its word, on a line of its own under the
    // severity: a bare "High 0.85" read as a severity score (decide-f8).
    const confidence = within(marks).getByTestId('needs-you-item-confidence');
    expect(confidence).toHaveTextContent(/^Confidence 0\.85$/);
    expect(within(marks).getByTestId('severity-tag').parentElement).toBe(confidence.parentElement);
    // The marks come before the title.
    const title = within(row).getByTestId('needs-you-item-title');
    expect(marks.compareDocumentPosition(title) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    const chips = within(row).getAllByTestId('needs-you-machine');
    expect(chips.map((c) => c.textContent)).toEqual(['ws-1 192.0.2.10', '198.51.100.7']);
    expect(chips[1]).toHaveAttribute('title', 'soc-ai holds no name for this machine. Address: 198.51.100.7.');
    expect(within(row).getByTestId('needs-you-machines-more')).toHaveTextContent('2 more machines');
    // An older server lists no action that the row can execute: the step is
    // the link to the place of the step, and its hover text states the write
    // (finding queue-4).
    const step = within(row).getByTestId('needs-you-item-action');
    expect(step).toHaveTextContent('Escalate to case');
    expect(step).toHaveAttribute('href', PREPARED.href);
    expect(step).toHaveAttribute('title', 'Opens a case in Security Onion.');
    // The step of an investigation has the frame (NY-27). NEGATIVE CONTROL: it
    // is not the primary, which a campaign row and a rule row take (decide-w9).
    expect(step).toHaveAttribute('data-variant', 'secondary');
    expect(within(row).getByTestId('needs-you-item-detail')).toHaveTextContent('1 recommended action waits for a person.');
    expect(within(row).getByTestId('needs-you-item-age')).toHaveTextContent('Waits for 2 hours');
    // An older server lists no action that the row can execute. The row then
    // holds the link of the headline and the link of the step, and one button
    // that shows the evidence. No button writes.
    expect(within(row).getAllByRole('link')).toHaveLength(2);
    expect(within(row).getAllByRole('button').map((b) => b.textContent)).toEqual(['Show the evidence']);
  });

  // QU1. The row held the verdict and no reason (usability study 2026-11-22, B27).
  it('leads the text of a row with the bottom line of the verdict', async () => {
    const headline = 'ws-1 uploaded a web shell to 198.51.100.7, and the upload succeeded.';
    const lead = ITEMS.items.find((i) => i.type === 'lead')!;
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [{ ...PREPARED, headline }, lead], total: 2 });
    mount();
    const [row, leadRow] = await screen.findAllByTestId('needs-you-item');
    const shown = within(row).getByTestId('needs-you-item-headline');
    expect(shown).toHaveTextContent(headline);
    const title = within(row).getByTestId('needs-you-item-title');
    // The bottom line leads, and the rule name follows it (design refresh 2026-11-22).
    expect(shown.compareDocumentPosition(title) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // NEGATIVE CONTROL: an item with no verdict shows no headline.
    expect(within(leadRow).queryByTestId('needs-you-item-headline')).toBeNull();
  });

  it('states the earlier decision and the new facts of a campaign that opened again (SD3)', async () => {
    const reopened = {
      type: 'campaign' as const,
      id: '2',
      title: 'actor-a against web-1',
      detail: 'Stage reached: Action on the target. 1,118 alert events.',
      since: '2026-11-14T08:02:00Z',
      href: '/campaigns/2',
      stage: 'action' as const,
      verdict: 'true_positive',
      machines: [
        { name: 'actor-a', address: '192.0.2.10' },
        { name: null, address: '198.51.100.20' },
      ],
      machinesMore: 3,
      why: 'Opened again on 2026-11-14 08:02 UTC by new activity. casey closed it on 2026-11-12: Test that is over.',
      newFacts:
        'New: 5 true positive investigations and 1 false positive from actor-a, 2026-11-14 07:55 to 08:12 UTC. An authorization holds 3.',
      action: { label: 'Decide on the campaign', writes: 'soc-ai stores the decision.' },
    };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [reopened, ITEMS.items[1]], total: 2 });
    mount();
    const [row, other] = await screen.findAllByTestId('needs-you-item');
    expect(within(row).getByTestId('needs-you-item-detail')).toHaveTextContent(reopened.why);
    expect(within(row).getByTestId('needs-you-item-new')).toHaveTextContent(reopened.newFacts);
    // The machine that acted again comes first, in sight.
    expect(within(row).getAllByTestId('needs-you-machine')[0]).toHaveTextContent('actor-a');
    expect(forbiddenWords(row)).toEqual([]);
    // NEGATIVE CONTROL: a campaign that never had a decision states no new facts.
    expect(within(other).queryByTestId('needs-you-item-new')).toBeNull();
    // Seam X5: the stage chip states the stage once. The row holds no stage
    // meter, and the detail drops the same sentence and keeps the count.
    expect(within(row).getByTestId('campaign-stage')).toHaveTextContent('Action on the target');
    expect(within(row).queryByRole('img', { name: /^Stage reached/ })).toBeNull();
    expect(within(row).getByTestId('needs-you-item-extra')).toHaveTextContent(/^1,118 alert events\.$/);
    expect(row.textContent?.split('Action on the target').length).toBe(2);
    // The step of a campaign is the primary control of the row (decide-w9).
    const step = within(row).getByTestId('needs-you-item-action');
    expect(step).toHaveTextContent('Decide on the campaign');
    expect(step).toHaveAttribute('data-variant', 'primary');
    expect(step).toHaveAttribute('href', reopened.href);
  });

  it('NEGATIVE CONTROL: a campaign row with no stage chip keeps the stage sentence', async () => {
    const noStage = {
      type: 'campaign' as const,
      id: '3',
      title: 'actor-b against web-2',
      detail: 'No stage is proven. 4 alert events.',
      since: '2026-11-14T08:02:00Z',
      href: '/campaigns/3',
      stage: null,
      why: 'The campaign waits on your decision.',
      action: { label: 'Decide on the campaign', writes: 'soc-ai stores the decision.' },
    };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [noStage], total: 1 });
    mount();
    const [row] = await screen.findAllByTestId('needs-you-item');
    expect(within(row).queryByTestId('campaign-stage')).toBeNull();
    expect(within(row).getByTestId('needs-you-item-extra')).toHaveTextContent('No stage is proven. 4 alert events.');
  });

  it('opens the item from the headline of the row', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [PREPARED], total: 1 });
    render(
      <MemoryRouter initialEntries={['/needs-you']}>
        <Routes>
          <Route path="/needs-you" element={<NeedsYou />} />
          <Route path="/investigation/:id" element={<p>investigation page</p>} />
        </Routes>
      </MemoryRouter>,
    );
    const row = await screen.findByTestId('needs-you-item');
    fireEvent.click(within(row).getAllByRole('link')[0]);
    expect(await screen.findByText('investigation page')).toBeInTheDocument();
  });

  it('opens the item from a press on the empty part of the row, and not from a control', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [PREPARED], total: 1 });
    render(
      <MemoryRouter initialEntries={['/needs-you']}>
        <Routes>
          <Route path="/needs-you" element={<NeedsYou />} />
          <Route path="/investigation/:id" element={<p>investigation page</p>} />
        </Routes>
      </MemoryRouter>,
    );
    const row = await screen.findByTestId('needs-you-item');
    // NEGATIVE CONTROL: the expand toggle is a control of the row.
    fireEvent.click(within(row).getByTestId('needs-you-item-expand'));
    expect(screen.queryByText('investigation page')).toBeNull();
    fireEvent.click(within(row).getByTestId('needs-you-item-age'));
    expect(await screen.findByText('investigation page')).toBeInTheDocument();
  });

  // NEGATIVE CONTROL. A value that soc-ai does not hold shows as unknown.
  it('shows an unknown value as unknown', async () => {
    const lead = {
      ...ITEMS.items.find((i) => i.type === 'lead')!,
      verdict: null,
      confidence: null,
      impact: null,
      severity: null,
      machines: null,
      machinesMore: 0,
      why: 'No hunt read the lead, and the lead has no decision.',
      action: { label: 'Hunt the lead', writes: 'soc-ai starts a hunt. Nothing goes to Security Onion.' },
    };
    const tp = { ...PREPARED, impact: null, severity: null, confidence: null };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [tp, lead], total: 2 });
    mount();
    const [tpRow, leadRow] = await screen.findAllByTestId('needs-you-item');
    // A true positive that states no impact reads "Impact unknown".
    expect(within(tpRow).getByTestId('impact-chip')).toHaveTextContent('Impact unknown');
    // A severity that soc-ai does not hold shows no mark: "Impact unknown"
    // over a bare "Unknown" stated nothing (walk 3 2026-12-06, decide-x6).
    expect(within(tpRow).queryByTestId('severity-tag')).toBeNull();
    // NEGATIVE CONTROL: a verdict with no confidence states no confidence line.
    expect(within(tpRow).queryByTestId('needs-you-item-confidence')).toBeNull();
    // A lead holds no verdict, no impact and no severity: its row shows no
    // mark. "No verdict" and "Unknown" on each lead row stated nothing.
    expect(within(leadRow).queryByTestId('needs-you-item-marks')).toBeNull();
    expect(within(leadRow).queryByTestId('impact-chip')).toBeNull();
    expect(within(leadRow).queryByTestId('severity-tag')).toBeNull();
    expect(within(leadRow).getByTestId('needs-you-item-machines')).toHaveTextContent('No machine is on record.');
    // The observation types of a lead stay on the row under `why`.
    expect(within(leadRow).getByTestId('needs-you-item-extra')).toHaveTextContent('The lead waits on a decision.');
  });

  // OW5. A heading for each group, the event time that the order reads, a
  // direction only when the record holds a source and a target.
  it('states a heading for each group, in the order of the server', async () => {
    const tp2 = { ...PREPARED, id: 'run-tp-2', title: 'ET EXPLOIT Second Request' };
    const nmi = ITEMS.items.find((i) => i.id === 'run-nmi')!;
    const campaigns = ITEMS.items.filter((i) => i.type === 'campaign');
    const rest = ITEMS.items.filter((i) => i.type === 'lead' || i.type === 'alerts');
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [...campaigns, PREPARED, tp2, rest[0], nmi, rest[1]],
      total: 16,
    });
    mount();
    await screen.findAllByTestId('needs-you-item');
    // The two true positives have an event of today, the other items none:
    // the true positives lead the threat part under "This week" (QU2).
    expect(screen.getAllByTestId('needs-you-group-heading').map((h) => h.textContent)).toEqual([
      // The heading names the group. The filter chips and the header
      // state the counts (walk 2 2026-12-06, decide-w4).
      'True positive investigations',
      'Campaigns',
      'Leads',
      'Other investigations',
      'Alert groups with no verdict',
    ]);
  });

  // decide-w4: the group heading drops its count. A floor keeps it: the
  // heading states that the grid stopped at its group limit.
  it('NEGATIVE CONTROL: the heading of the alert groups keeps a floor count', async () => {
    vi.mocked(getNeedsYouCount).mockReset().mockResolvedValue({ ...COUNT, alert_floor: true });
    mount();
    await screen.findAllByTestId('needs-you-item');
    await waitFor(() =>
      expect(screen.getAllByTestId('needs-you-group-heading').map((h) => h.textContent)).toContain(
        'Alert groups with no verdict · 9+',
      ),
    );
    expect(screen.getAllByTestId('needs-you-group-heading').map((h) => h.textContent)).toContain('Campaigns');
  });

  // QU2. The queue has two parts and two age groups (usability study
  // 2026-11-22, B15: today sat under 139-day-old items).
  it('shows the two parts and in each part this week before the older items', async () => {
    const old = { ...PREPARED, id: 'run-old', title: 'ET EXPLOIT Old Request', ageGroup: 'older' as const, part: 'threat' as const };
    const fresh = { ...PREPARED, ageGroup: 'week' as const, part: 'threat' as const };
    const alerts = { ...ITEMS.items.find((i) => i.type === 'alerts')!, ageGroup: 'week' as const, part: 'housekeeping' as const };
    // The order of the server: this week first, the old item last.
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [fresh, alerts, old],
      total: 11,
      counts_by_type: { campaign: 0, investigation: 2, lead: 0, rule: 0, alert_group: 9 },
    });
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...COUNT, threat_decisions: 2, housekeeping_decisions: 9 });
    mount();
    await screen.findAllByTestId('needs-you-item');
    // The sentence states the two parts of the count.
    expect(screen.getByTestId('needs-you-total')).toHaveTextContent(
      '2 threat decisions and 9 housekeeping decisions wait on you.',
    );
    // The part heading names the part. The header states its count
    // (finding system-4).
    expect(screen.getAllByTestId('needs-you-part-heading').map((h) => h.textContent)).toEqual([
      'Threat decisions',
      'Housekeeping',
    ]);
    expect(screen.getAllByTestId('needs-you-age-heading').map((h) => h.textContent)).toEqual([
      'This week · 1',
      'Older · 1',
      // An empty age group is left out, and a part with one age group states
      // the age in a sentence with no second count (finding queue-7). The
      // bare word read as a control (decide-f9).
      'Each item has an event in the last 7 days.',
    ]);
    const threat = screen.getByRole('region', { name: 'Threat decisions' });
    expect(within(threat).getAllByTestId('needs-you-item-title').map((t) => t.textContent)).toEqual([
      PREPARED.title,
      'ET EXPLOIT Old Request',
    ]);
    // NEGATIVE CONTROL: the alert groups never sit in the threat part.
    expect(within(threat).queryByText('Alert groups with no verdict')).toBeNull();
  });

  it('places the items of an older server that sends no part by their type and their event', async () => {
    const fresh = { ...PREPARED };
    const old = { ...PREPARED, id: 'run-old', title: 'ET EXPLOIT Old Request', eventAt: '2026-10-01T00:00:00Z' };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [old, fresh], total: 2 });
    mount();
    await screen.findAllByTestId('needs-you-item');
    const week = screen.getByRole('region', { name: 'This week' });
    expect(within(week).getAllByTestId('needs-you-item-title').map((t) => t.textContent)).toEqual([PREPARED.title]);
    // An older server sends no count by type: the sentence states the total.
    expect(screen.getByTestId('needs-you-total').textContent).toBe('2 decisions wait on you.');
  });

  it('shows the time of the event that the order reads', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [PREPARED, { ...PREPARED, id: 'x', eventAt: null }], total: 2 });
    mount();
    const [row, unknown] = await screen.findAllByTestId('needs-you-item');
    // The time is data, in mono. The hover text names it.
    expect(within(row).getByTestId('needs-you-item-event')).toHaveTextContent('2026-11-14 09:00 UTC');
    expect(within(row).getByTestId('needs-you-item-event')).toHaveAttribute('title', withLocalTime('Event 2026-11-14 09:00 UTC'));
    expect(within(unknown).getByTestId('needs-you-item-event')).toHaveTextContent('Event time unknown');
  });

  it('names the time of a campaign row as its last activity (decide-y5)', async () => {
    const campaign: NeedsYouItem = {
      type: 'campaign',
      id: '7',
      title: 'actor-a against web-1',
      detail: '',
      since: '2026-11-14T08:02:00Z',
      eventAt: '2026-11-14T13:19:00Z',
      href: '/campaigns/7',
      stage: 'action' as const,
      verdict: 'true_positive',
      newFacts: 'No investigation of the campaign has an event after 2026-11-14 00:40 UTC.',
      action: { label: 'Decide on the campaign', writes: 'soc-ai stores the decision.' },
    };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [campaign, PREPARED], total: 2 });
    mount();
    const [row, other] = await screen.findAllByTestId('needs-you-item');
    const time = within(row).getByTestId('needs-you-item-event');
    expect(time).toHaveTextContent(/^Last activity2026-11-14 13:19 UTC$/);
    expect(time).toHaveAttribute('title', withLocalTime('Last activity 2026-11-14 13:19 UTC'));
    // The sentence states that nothing is new: normal weight.
    expect(within(row).getByTestId('needs-you-item-new')).not.toHaveClass('font-medium');
    // NEGATIVE CONTROL: an investigation row names its time "Event".
    expect(within(other).getByTestId('needs-you-item-event')).toHaveAttribute('title', withLocalTime('Event 2026-11-14 09:00 UTC'));
    expect(within(other).getByTestId('needs-you-item-event')).not.toHaveTextContent('Last activity');
  });

  // Dogfood 2026-12-16: a lead passes the window of the page on its newest
  // observation, and its row showed the wait from a reopen with no word for
  // the other time. The row now names the time that the filter reads.
  it('names the time of a lead row as its newest observation', async () => {
    const lead: NeedsYouItem = {
      type: 'lead',
      id: '9',
      title: 'Lead 9 on 10.99.0.40',
      detail: 'Observations: beacon.',
      since: '2026-12-16T01:00:00Z',
      eventAt: '2026-10-01T11:58:00Z',
      href: '/leads/9',
      stage: null,
    };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [lead, PREPARED], total: 2 });
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    const row = rows.find((r) => r.textContent?.includes('Lead 9 on 10.99.0.40'))!;
    const other = rows.find((r) => r !== row)!;
    const time = within(row).getByTestId('needs-you-item-event');
    expect(time).toHaveTextContent(/^Newest observation2026-10-01 11:58 UTC$/);
    expect(time).toHaveAttribute('title', withLocalTime('Newest observation 2026-10-01 11:58 UTC'));
    // NEGATIVE CONTROL: an investigation row names its time "Event".
    expect(within(other).getByTestId('needs-you-item-event')).not.toHaveTextContent('Newest observation');
  });

  it('shows a direction only when the record holds a source and a target', async () => {
    const pair = { ...PREPARED, machinesMore: 0, machinesDirected: true };
    const hosts = { ...PREPARED, id: 'run-hosts', machinesMore: 0, machinesDirected: false };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [pair, hosts], total: 2 });
    mount();
    const [directed, plain] = await screen.findAllByTestId('needs-you-item');
    expect(within(directed).getByTestId('needs-you-machines-arrow')).toBeTruthy();
    expect(within(directed).getAllByTestId('needs-you-machine')[0]).toHaveAttribute(
      'title',
      'Source. Name: ws-1. Address: 192.0.2.10.',
    );
    // NEGATIVE CONTROL: no pair on record, no arrow.
    expect(within(plain).queryByTestId('needs-you-machines-arrow')).toBeNull();
  });

  it('reads one impact chip for a true positive and none for a verdict that needs more info', async () => {
    const tp = { ...PREPARED, impact: null };
    const nmi = { ...PREPARED, id: 'run-nmi-2', verdict: 'needs_more_info', impact: 'attempted' as const };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [tp, nmi], total: 2 });
    mount();
    const [tpRow, nmiRow] = await screen.findAllByTestId('needs-you-item');
    expect(within(tpRow).getAllByTestId('impact-chip')).toHaveLength(1);
    expect(within(tpRow).getByTestId('impact-chip')).toHaveTextContent('Impact unknown');
    expect(within(nmiRow).queryByTestId('impact-chip')).toBeNull();
  });

  // NY4. A line of the Dashboard tile or of the bell opens the page with a
  // type filter. The chips state the parts of the one count.
  it('shows the items of the type filter and lights its chip', async () => {
    mount('/needs-you?type=campaign');
    const rows = await screen.findAllByTestId('needs-you-item');
    expect(rows.map((r) => r.getAttribute('data-type'))).toEqual(['campaign', 'campaign']);
    const chip = screen.getByTestId('needs-you-filter-campaign');
    expect(chip).toHaveAttribute('aria-current', 'page');
    expect(await within(chip).findByText('2')).toBeInTheDocument();
    expect(screen.getByTestId('needs-you-filter-alerts')).toHaveTextContent('Alert groups9');
    expect(screen.getByTestId('needs-you-filter-lead')).toHaveAttribute('href', '/needs-you?type=lead');
    // Review 2 E4: the heading counts the list of the type filter, out of
    // the number of the top bar. It read the whole queue over a list of 2.
    expect(screen.getByTestId('needs-you-total').textContent).toBe('2 of 14 items, of the type campaign.');
  });

  it('states an empty type in words', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: ITEMS.items.filter((i) => i.type !== 'lead'), total: 13 });
    mount('/needs-you?type=lead');
    expect(await screen.findByText('No lead waits on you.')).toBeInTheDocument();
    expect(screen.queryByTestId('needs-you-item')).toBeNull();
  });

  // NEGATIVE CONTROL. A filter value that is no type hides nothing.
  it('shows every item for a filter value that is no type', async () => {
    mount('/needs-you?type=shadow');
    expect(await screen.findAllByTestId('needs-you-item')).toHaveLength(ITEMS.items.length);
    expect(screen.getByRole('link', { name: 'Every type' })).toHaveAttribute('aria-current', 'page');
  });
});

// Review 2026-12-06, shell-f6 and decide-f10: the same lead had two row
// designs. On Needs you its state column was empty and its headline was the
// sentence "Lead 11 on 10.99.0.40". On Hunts it wore a state chip and its
// address in mono with a dim "Lead 11". The Needs you row now reads the
// record of the lead list and renders the same chip and the same headline.
describe('a lead row reads as on the lead list of Hunts', () => {
  const leadItem = (id: string, why: string) => ({
    type: 'lead' as const,
    id,
    title: `Lead ${id} on 192.0.2.40, 198.51.100.7`,
    detail: 'Observations: beacon.',
    since: '2026-11-10T09:00:00Z',
    href: `/leads/${id}`,
    stage: null,
    machines: null,
    why,
    action: { label: 'Decide on the lead', writes: 'The lead page holds the decisions.' },
    part: 'threat' as const,
    ageGroup: 'week' as const,
  });
  const record = (id: number, more: Partial<Lead>): Lead =>
    ({
      id,
      status: 'open',
      entities: [
        ['ip', '192.0.2.40'],
        ['ip', '198.51.100.7'],
      ],
      hunt_id: null,
      hunt_status: null,
      hunt_queued: false,
      kinds: ['beacon'],
      observations: [],
      ...more,
    }) as unknown as Lead;
  const REOPENED_WHY = 'Reopened. No hunt read the lead since the reopen, and the lead has no decision.';

  it('wears the state chip of the lead list and its headline form', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [leadItem('11', REOPENED_WHY), leadItem('12', 'The hunt of the lead ended, and the lead has no decision.')],
      total: 2,
    });
    vi.mocked(getLeads).mockResolvedValue([
      record(11, { reopened: true }),
      record(12, { hunt_id: 'h-12', hunt_status: 'complete', hunt_outcome: 'threat_found' }),
    ]);
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    await within(rows[0]).findByTestId('lead-status');
    expect(getLeads).toHaveBeenCalledWith('needs_decision', { limit: 200 });
    expect(within(rows[0]).getByTestId('lead-status')).toHaveTextContent('Reopened');
    expect(within(rows[1]).getByTestId('lead-status')).toHaveTextContent('Threat found');
    // The headline: the first entity in mono, then "Lead N".
    const head = within(rows[0]).getByTestId('needs-you-item-title');
    expect(head).toHaveTextContent('192.0.2.40 Lead 11');
    expect(head.querySelector('.font-mono')?.textContent).toBe('192.0.2.40');
    // Round 3, Q5: each lead row states the sentence of its row on the
    // Leads tab, so one lead reads the same on both pages. The server
    // sentence named a reopen while the chip stated a hunt outcome.
    const tab = (lead: Lead) => leadRowSentence(lead, leadHuntResult(lead));
    const eleven = record(11, { reopened: true });
    const twelve = record(12, { hunt_id: 'h-12', hunt_status: 'complete', hunt_outcome: 'threat_found' });
    expect(within(rows[0]).getByTestId('needs-you-item-detail')).toHaveTextContent(tab(eleven));
    expect(within(rows[1]).getByTestId('needs-you-item-detail')).toHaveTextContent(tab(twelve));
    expect(tab(twelve)).toMatch(/^Hunt result: /);
    // NEGATIVE CONTROL: the server sentence shows on no row with a record.
    expect(within(rows[0]).getByTestId('needs-you-item-detail')).not.toHaveTextContent('No hunt read the lead');
    expect(within(rows[1]).getByTestId('needs-you-item-detail')).not.toHaveTextContent('The hunt of the lead ended');
    // "No verdict" and "Unknown" never show on a lead row.
    expect(within(rows[0]).queryByTestId('needs-you-item-marks')).toBeNull();
  });

  it('shows no machine token that repeats the headline address, and keeps one that adds a name', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [
        { ...leadItem('11', REOPENED_WHY), machines: [{ name: null, address: '192.0.2.40' }] },
        { ...leadItem('12', REOPENED_WHY), machines: [{ name: 'mail-1', address: '192.0.2.40' }] },
      ],
      total: 2,
    });
    vi.mocked(getLeads).mockResolvedValue([record(11, { reopened: true }), record(12, { reopened: true })]);
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    await within(rows[0]).findByTestId('lead-status');
    expect(within(rows[0]).queryByTestId('needs-you-item-machines')).toBeNull();
    // NEGATIVE CONTROL: a token with a name adds a fact and stays.
    expect(within(rows[1]).getByTestId('needs-you-item-machines')).toHaveTextContent('mail-1 192.0.2.40');
  });

  it('NEGATIVE CONTROL: with no record the row keeps the empty column, the title and the sentence', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [leadItem('11', REOPENED_WHY)], total: 1 });
    vi.mocked(getLeads).mockRejectedValue(new Error('not read'));
    mount();
    const [row] = await screen.findAllByTestId('needs-you-item');
    await vi.waitFor(() => expect(getLeads).toHaveBeenCalled());
    expect(within(row).queryByTestId('lead-status')).toBeNull();
    expect(within(row).getByTestId('needs-you-item-title')).toHaveTextContent('Lead 11 on 192.0.2.40, 198.51.100.7');
    expect(within(row).getByTestId('needs-you-item-detail')).toHaveTextContent(REOPENED_WHY);
  });

  // Code review 2026-12-06, perf-r1: each list read, also the poll of each
  // minute, read the 23 KB lead list again.
  it('reads the lead records again only when the lead items change or the console writes', async () => {
    // The list polls with setInterval. waitFor polls with setInterval too, so
    // the test settles the promises by hand while the interval is fake.
    const settle = async () => {
      for (let i = 0; i < 10; i++) {
        await act(async () => {
          await Promise.resolve();
        });
      }
    };
    vi.useRealTimers();
    vi.useFakeTimers({ toFake: ['Date', 'setInterval', 'clearInterval'] });
    vi.setSystemTime(NOW);
    try {
      const one = { items: [leadItem('11', REOPENED_WHY)], total: 1 };
      vi.mocked(getNeedsYouItems).mockResolvedValue(one);
      vi.mocked(getLeads).mockResolvedValue([record(11, { reopened: true })]);
      mount();
      await settle();
      expect(screen.getAllByTestId('needs-you-item')).toHaveLength(1);
      expect(getLeads).toHaveBeenCalledTimes(1);
      // The poll of the list brings back the same lead items: no lead read.
      act(() => void vi.advanceTimersByTime(60_000));
      await settle();
      expect(getNeedsYouItems).toHaveBeenCalledTimes(2);
      expect(getLeads).toHaveBeenCalledTimes(1);
      // NEGATIVE CONTROL: a poll with a new lead item reads the records.
      vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [...one.items, leadItem('12', REOPENED_WHY)], total: 2 });
      act(() => void vi.advanceTimersByTime(60_000));
      await settle();
      expect(getNeedsYouItems).toHaveBeenCalledTimes(3);
      expect(getLeads).toHaveBeenCalledTimes(2);
      // NEGATIVE CONTROL: a write of the console reads the records.
      act(() => emitNeedsYouChanged());
      await settle();
      expect(getLeads).toHaveBeenCalledTimes(3);
    } finally {
      // The next test fakes the clock only.
      vi.useRealTimers();
    }
  });

  it('NEGATIVE CONTROL: a list with no lead reads no lead record', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [ITEMS.items[0]], total: 1 });
    mount();
    await screen.findAllByTestId('needs-you-item');
    expect(getLeads).not.toHaveBeenCalled();
  });
});

// Review 2026-12-06, decide-f14: a full-width divider stood between a row and
// its open evidence, and the evidence read as a new row with no chip.
describe('the open evidence of a row', () => {
  it('follows its row with no divider, in the column of the body', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [PREPARED], total: 1 });
    mount();
    const row = await screen.findByTestId('needs-you-item');
    fireEvent.click(within(row).getByTestId('needs-you-item-expand'));
    const block = within(row).getByTestId('needs-you-item-detail-block');
    expect(block.className).not.toMatch(/\bborder-t\b/);
    // The column of the check box counts too: the detail stood 40 px left of
    // the headline (dogfood 2026-12-25, NY-20).
    expect(block).toHaveClass('md:ml-10', 'md:pl-40');
    // NEGATIVE CONTROL: the rows keep the divider between them.
    expect(row.className).toMatch(/\bborder-t\b/);
  });
});

// Review 2026-12-06, decide-f9: "Threat decisions  Older" put a bare dim word
// with no count and no noun beside the part heading. It read as a control.
describe('the age of a part with one age group', () => {
  it('states the age in a sentence beside the part heading', async () => {
    const old = { ...PREPARED, ageGroup: 'older' as const, part: 'threat' as const };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [old], total: 1 });
    mount();
    await screen.findAllByTestId('needs-you-item');
    expect(screen.getAllByTestId('needs-you-age-heading').map((h) => h.textContent)).toEqual([
      'soc-ai holds no event of the last 7 days for these items.',
    ]);
    // NEGATIVE CONTROL: the region keeps the age word as its name.
    expect(screen.getByRole('region', { name: 'Older' })).toBeInTheDocument();
  });
});

// Review 2 B4: the row of a true positive beyond its authorization showed no
// tag. The server sent the fact in the detail, and the row hid it. The row
// now shows a tag from the authorization of the item.
describe('the authorization tag of a Needs you row', () => {
  const TP = {
    type: 'investigation' as const,
    id: 'run-jsp',
    title: 'ET WEB_SERVER JSP Webshell Command Execution',
    detail: 'Beyond the authorization of the campaign host-a against app-1. 1 recommended action waits.',
    since: '2026-11-12T09:00:00Z',
    href: '/investigation/run-jsp',
    stage: null,
    verdict: 'true_positive',
  };

  it('tags a row beyond its authorization and names the authorization in the hover', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [{ ...TP, authorization: { beyond: true, label: 'the campaign host-a against app-1' } }],
      total: 1,
    });
    mount();
    const row = (await screen.findAllByTestId('needs-you-item')).find((r) => r.dataset.type === 'investigation')!;
    const tag = within(row).getByTestId('needs-you-item-beyond');
    expect(tag).toHaveTextContent('Beyond the authorization');
    expect(tag).toHaveAttribute(
      'title',
      'This investigation is beyond the authorization of the campaign host-a against app-1. The authorization does not cover it.',
    );
  });

  it('NEGATIVE CONTROL: a row with no authorization has no tag', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP], total: 1 });
    mount();
    const row = (await screen.findAllByTestId('needs-you-item')).find((r) => r.dataset.type === 'investigation')!;
    expect(within(row).queryByTestId('needs-you-item-beyond')).toBeNull();
    expect(within(row).queryByTestId('needs-you-item-authorized')).toBeNull();
  });

  it('tags a row inside its authorization with the neutral tag Authorized', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [{ ...TP, authorization: { beyond: false, label: 'Test of app-1' } }],
      total: 1,
    });
    mount();
    const row = (await screen.findAllByTestId('needs-you-item')).find((r) => r.dataset.type === 'investigation')!;
    const tag = within(row).getByTestId('needs-you-item-authorized');
    expect(tag).toHaveTextContent('Authorized');
    expect(tag).toHaveAttribute('title', 'The authorization of Test of app-1 covers this investigation.');
    expect(within(row).queryByTestId('needs-you-item-beyond')).toBeNull();
  });
});
