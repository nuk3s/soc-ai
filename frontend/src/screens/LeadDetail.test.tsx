import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { LeadDetail } from './LeadDetail';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getLead: vi.fn(),
    getHunts: vi.fn(),
    huntLead: vi.fn(),
    dismissLead: vi.fn(),
    promoteLead: vi.fn(),
    reopenLead: vi.fn(),
    getEvent: vi.fn(),
  };
});
import { ApiError, getEvent, getHunts, getLead, huntLead, reopenLead } from '../lib/api';
import { emitChatActionDone } from '../lib/chatActions';
import {
  ACTION_REOPEN,
  CHIP_ONE_SIGNAL,
  CHIP_SWEEPS,
  DEFINE_LEAD,
  LEAD_LEGEND,
  STATUS_COMPLETE,
  STATUS_COMPLETE_ROW,
  WEIGHT_AT_FORMATION,
  WEIGHT_BY_TYPE,
  WEIGHT_NOW,
} from '../lib/tooltips';
import { ShellProvider } from '../shell/ShellContext';
import { utcStamp } from '../lib/timeRange';

const LEAD = {
  id: 12,
  status: 'open',
  formed_at: '2026-09-18T10:00:00Z',
  updated_at: null,
  entities: [['host', '10.1.2.3']],
  kinds: ['prior_no_baseline', 'off_hours'],
  weight_at_formation: 1.3,
  weight_now: 1.28,
  scope_count: 1,
  hunt_id: null,
  shadow: false,
  single_signal: false,
  dismissed_reason: null,
  dismissed_note: null,
  dismissed_by: null,
  dismissed_at: null,
  investigation_id: null,
  dismiss_reasons: ['expected_for_role', 'known_change', 'benign_repeat', 'bad_baseline', 'other'],
  observations: [
    {
      id: 1, kind: 'prior_no_baseline', spec_id: 'identity-4662-dcsync-nonmachine',
      summary: 'Directory replication requested by localuser, not a machine account',
      occurrences: 1, born_at: '2026-09-18T10:00:00Z', first_seen_at: '2026-09-18T10:00:00Z',
      source: 'catalog', shadow: false, weight_now: 1.0, birth_weight: 1.0,
      evidence: { sample_ids: ['7Kq2c1', '7Kq2c4'] },
    },
    {
      id: 2, kind: 'off_hours', spec_id: 'profile-activity-outside-measured-hours',
      summary: 'active around 03:00 UTC, outside the hours this host is normally active (14 events)',
      occurrences: 1, born_at: '2026-09-18T07:00:00Z', first_seen_at: '2026-09-18T07:00:00Z',
      source: 'profile', shadow: false, weight_now: 0.28, birth_weight: 0.3, evidence: null,
    },
  ],
};

const HUNT_ON_LEAD = {
  id: 'H-LEAD-1',
  objective: '[lead 12] Investigate 10.1.2.3. The lead formed from a finding and off hours.',
  kind: 'lead',
  status: 'complete',
  findingCount: 1,
  threatFindingCount: 1,
  outcome: 'threats',
  affectedHosts: 1,
  confidence: 0.8,
  startedBy: 'analyst',
  starter: 'lead',
  leadId: 12,
  when: '4m',
  ts: '2026-09-18T11:00:00Z',
  chatCount: 0,
};

/** One hunt on the lead as the server names it, with its answer. */
const HUNT_ROW = {
  id: 'H-LEAD-1',
  status: 'complete',
  outcome: 'clean',
  outcome_label: 'No threat observed',
  threat_findings: 0,
  steps: 17,
  elapsed_sec: 360,
  started_at: '2026-09-18T11:00:00Z',
  started_by: 'auto-hunt',
  answer: 'The two events are attribute writes. No replication right appears.',
  not_checked: ['DCE-RPC traffic. This grid has no zeek.dce_rpc data.'],
};

/** C2: the weights sit behind the Scoring toggle. Open it. */
async function openScoring() {
  fireEvent.click(await screen.findByRole('button', { name: 'Scoring' }));
}

function mount(at = '/leads/12') {
  return render(
    <MemoryRouter initialEntries={[at]}>
      <ShellProvider>
        <Routes>
          <Route path="/leads/:id" element={<LeadDetail />} />
        </Routes>
      </ShellProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.mocked(getLead).mockReset().mockResolvedValue(LEAD as never);
  vi.mocked(getHunts).mockReset().mockResolvedValue([]);
  vi.mocked(huntLead).mockReset().mockResolvedValue({ hunt_id: 'H-NEW' });
  vi.mocked(reopenLead).mockReset().mockResolvedValue(LEAD as never);
  vi.mocked(getEvent).mockReset().mockResolvedValue({
    id: '7Kq2c1',
    dataset: 'windows.security',
    timestamp: '2026-09-18T10:00:00Z',
    source: { winlog: { event_id: 4662 } },
  });
});

describe('LeadDetail', () => {
  it('shows the entity, both weights, and the timeline with evidence ids', async () => {
    mount();
    await waitFor(() => expect(screen.getByText('10.1.2.3')).toBeTruthy());
    await openScoring();
    expect(screen.getByText(/weight now 1\.28/)).toBeTruthy();
    expect(screen.getByText(/at formation 1\.30/)).toBeTruthy();
    expect(screen.getByText(/Directory replication requested by/)).toBeTruthy();
    expect(screen.getByText('7Kq2c1')).toBeTruthy();
    expect(screen.getByText('catalog')).toBeTruthy();
    // The analytic id on an observation opens the analytic.
    const link = screen.getByText('identity-4662-dcsync-nonmachine').closest('a');
    expect(link?.getAttribute('href')).toBe(
      '/hunts?tab=analytics&open=identity-4662-dcsync-nonmachine',
    );
  });

  // The meta line held both weights under one sentence, and that sentence
  // described the weight now. The number that never moves wore it too.
  it('gives each weight on the meta line its own sentence', async () => {
    mount();
    await openScoring();
    expect((await screen.findByText(/weight now 1\.28/)).getAttribute('title')).toBe(WEIGHT_NOW);
    expect(screen.getByText(/at formation 1\.30/).getAttribute('title')).toBe(WEIGHT_AT_FORMATION);
  });

  it('shows the weight per type against its cap and says when a type is saturated', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      kinds: ['novel_served_port'],
      weight_at_formation: 1.7,
      weight_now: 1.7,
      single_signal: true,
      weight_by_kind: [
        { kind: 'novel_served_port', kind_label: 'new served port', weight: 1.7, cap: 1.7, saturated: true },
      ],
    } as never);
    mount();
    await openScoring();
    const row = await screen.findByTestId('weight-kind-novel_served_port');
    expect(row.textContent).toBe('new served port 1.70 of 1.70, saturated');
    expect(row.getAttribute('title')).toBe(WEIGHT_BY_TYPE);
  });

  it('shows a type under its cap without the saturated word', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      weight_by_kind: [
        { kind: 'prior_no_baseline', kind_label: 'finding with no benign baseline', weight: 1.0, cap: 1.7, saturated: false },
        { kind: 'off_hours', kind_label: 'off hours', weight: 0.28, cap: 1.7, saturated: false },
      ],
    } as never);
    mount();
    await openScoring();
    const row = await screen.findByTestId('weight-kind-off_hours');
    expect(row.textContent).toBe('off hours 0.28 of 1.70');
  });

  it('states the sweep count and the first sighting as their own string on the timeline', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      observations: [
        {
          ...LEAD.observations[1],
          occurrences: 3,
          first_seen_at: new Date(Date.now() - 3 * 24 * 3_600_000).toISOString(),
        },
      ],
    } as never);
    mount();
    const row = await screen.findByTestId('observation-2');
    const seen = within(row).getByText('seen on 3 sweeps, first seen 3d ago');
    expect(seen.getAttribute('title')).toBe(CHIP_SWEEPS);
    expect(within(row).queryByText(/seen 3 times/)).toBeNull();
  });

  it('dates an observation by its event time and keeps the record time in the hover', async () => {
    // An age counts from the start of its minute. So the clock stands still
    // here: with a new minute before the render, 5m ago reads as 6m ago.
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-12-06T11:27:55Z'));
    onTestFinished(() => void vi.useRealTimers());
    const event = new Date(Date.now() - 20 * 3_600_000).toISOString();
    const recorded = new Date(Date.now() - 5 * 60_000).toISOString();
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      observations: [
        { ...LEAD.observations[1], born_at: recorded, observed_at: event },
        { ...LEAD.observations[0], id: 3, born_at: recorded, observed_at: null },
      ],
    } as never);
    mount();
    const dated = await screen.findByTestId('observation-time-2');
    // The row leads with its UTC time, then the age (round 3, H2).
    expect(dated.textContent).toBe(`${utcStamp(event)} · 20h ago`);
    // A row with one event time states it once: no "Event ... UTC." line.
    expect(screen.queryByTestId('observation-window-2')).toBeNull();
    expect(dated.getAttribute('title')).toMatch(/^Event time .+\. Recorded .+\.$/);
    // Negative control: no document time on record, so the row reads the
    // record time and says it has no event time.
    const recordOnly = screen.getByTestId('observation-time-3');
    expect(recordOnly.textContent).toBe(`${utcStamp(recorded)} · 5m ago`);
    expect(screen.getByTestId('observation-window-3').textContent).toMatch(/No document time is on record\.$/);
    expect(recordOnly.getAttribute('title')).toMatch(/No document time is on record\.$/);
  });

  // The observation carries its statistic and a query. The page states the
  // numbers and offers the query to the console, so the analyst and the hunt
  // read the departure and do not search for it again.
  it('states the statistic and offers the query to the console', async () => {
    const query = 'destination.ip:"192.0.2.45" AND destination.port:4444 | groupby source.ip';
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      observations: [
        {
          ...LEAD.observations[1],
          statistic: 'documents',
          statistic_value: 6,
          baseline_value: 2,
          document_ids: ['doc-a', 'doc-b'],
          rerun_query: query,
        },
        LEAD.observations[0],
      ],
    } as never);
    mount();
    const line = await screen.findByTestId('observation-statistic-2');
    expect(line.textContent).toBe(
      '6 events in the recent window. The set it is new to holds 2 values.',
    );
    const row = screen.getByTestId('observation-query-2');
    expect(within(row).getByText(query)).toBeTruthy();
    // W6: the link names the act. It starts a hunt, and it runs no query.
    const link = within(row).getByRole('link', { name: 'Hunt with this query' });
    expect(within(row).getByRole('button', { name: 'Copy query' })).toBeTruthy();
    const href = link.getAttribute('href') ?? '';
    expect(href.startsWith('/hunts?tab=hunts&new=1&objective=')).toBe(true);
    expect(decodeURIComponent(href.split('objective=')[1])).toContain(query);
    // The column ids lead the evidence chips.
    const evidence = screen.getByTestId('observation-2');
    expect(within(evidence).getByText('doc-a')).toBeTruthy();
    // Negative control: a row with no statistic and no query states neither.
    expect(screen.queryByTestId('observation-statistic-1')).toBeNull();
    expect(screen.queryByTestId('observation-query-1')).toBeNull();
  });

  // An alert verdict writes the observation, and an alert has no analytic. The
  // row linked its `spec_id` anyway, so `/hunts?tab=analytics&open=alert`
  // opened a drawer titled "alert / alert" reading "Could not read the
  // analytic". A link goes to a page; where there is nothing to open, the id is
  // text.
  it('leaves an observation with no analytic as text', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      observations: [{ ...LEAD.observations[0], spec_id: 'alert', analytic_exists: false }],
    } as never);
    mount();
    const id = await screen.findByText('alert');
    expect(id.closest('a')).toBeNull();
  });

  it('keeps the link when the server says nothing about the analytic', async () => {
    mount();
    const link = (await screen.findByText('identity-4662-dcsync-nonmachine')).closest('a');
    expect(link?.getAttribute('href')).toBe(
      '/hunts?tab=analytics&open=identity-4662-dcsync-nonmachine',
    );
  });

  // The three screens that render a kind held three copies of the map, so one
  // kind read "finding" here and "analytic matched" on the strip.
  it('reads every kind from the one table', async () => {
    mount();
    await waitFor(() =>
      expect(screen.getAllByText('no benign baseline').length).toBeGreaterThan(0),
    );
    expect(screen.getAllByText('off hours').length).toBeGreaterThan(0);
  });

  it('prefers the labels the API sends', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      kind_labels: ['directory replication', 'outside measured hours'],
    } as never);
    mount();
    await waitFor(() => expect(screen.getByText('directory replication')).toBeTruthy());
    expect(screen.getByText('outside measured hours')).toBeTruthy();
  });

  // The owner could not tell "Hunt" from "Promote" (2026-10-07). A lead
  // offers one verb. The hunt investigates what it finds.
  it('offers the two actions on a new lead', async () => {
    mount();
    await waitFor(() => expect(screen.getByRole('button', { name: 'Hunt this lead' })).toBeTruthy());
    expect(screen.getByRole('button', { name: 'Dismiss' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /Open an investigation|Promote/ })).toBeNull();
  });

  // The page uses the words the strip uses. "Start a hunt" here and "Hunt"
  // there read as two different acts on one lead.
  it('states the four states under the actions', async () => {
    mount();
    const legend = await screen.findByTestId('lead-legend');
    expect(legend.textContent).toBe(LEAD_LEGEND);
  });
});

// The page named one hunt, from `hunt_id`. A lead hunted twice showed the
// first hunt forever, and "Hunt this lead" started a third from a page that
// said nothing about the other two.
describe('LeadDetail hunts on the lead', () => {
  const SERVER_HUNTS = [
    {
      ...HUNT_ROW,
      id: 'H-LEAD-2',
      status: 'running',
      outcome: '',
      outcome_label: '',
      steps: 3,
      answer: '',
      not_checked: [],
    },
    HUNT_ROW,
  ];

  it('lists every hunt on the lead with its status and a link', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'hunting',
      hunt_id: 'H-LEAD-2',
      hunt_status: 'running',
      hunts: SERVER_HUNTS,
    } as never);
    mount();
    const panel = await screen.findByTestId('lead-hunts');
    const done = within(panel).getByRole('link', {
      name: 'Lead hunt · 17 steps · 6 min · 0 threat findings',
    });
    expect(done.getAttribute('href')).toBe('/hunts/H-LEAD-1');
    expect(within(panel).getByRole('link', { name: 'Lead hunt · 3 steps · running' })).toBeTruthy();
    expect(within(panel).getByText('Running')).toBeTruthy();
    // The status word states what it means. "complete" was the raw API word.
    // The sentence names the count this row carries, not the findings COLUMN:
    // this page has no columns, and the hunt list's sentence said it did.
    expect(within(panel).getByText('Complete').getAttribute('title')).toBe(STATUS_COMPLETE_ROW);
    expect(within(panel).getByText('Complete').getAttribute('title')).not.toBe(STATUS_COMPLETE);
  });

  // K5: the id said nothing an analyst can use. It stays in the hover only.
  it('labels a hunt by its type, steps, run time and threat findings, not by its id', async () => {
    vi.mocked(getLead).mockResolvedValue({ ...LEAD, status: 'hunting', hunts: SERVER_HUNTS } as never);
    mount();
    const panel = await screen.findByTestId('lead-hunts');
    expect(within(panel).queryByText('H-LEAD-1')).toBeNull();
    expect(within(panel).queryByText(/H-LEAD-2/)).toBeNull();
    const link = within(panel).getByRole('link', { name: /0 threat findings/ });
    expect(link.getAttribute('title')).toBe('Open hunt H-LEAD-1.');
  });

  // S3: one screen gave three statements about lead 8. The record states the
  // count and the newest answer in one line, and the pill names the worst.
  it('states how many hunts found a threat and what the newest found', async () => {
    const threat = { ...HUNT_ROW, outcome: 'threats', outcome_label: 'Threat findings', threat_findings: 2 };
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'hunting',
      hunt_id: 'H-LEAD-1',
      hunt_status: 'complete',
      hunt_outcome: 'clean',
      hunt_outcome_label: 'No threat observed',
      hunt_count: 4,
      hunt_threat_count: 3,
      hunts: [
        HUNT_ROW,
        { ...threat, id: 'H-3' },
        { ...threat, id: 'H-2' },
        { ...threat, id: 'H-1' },
      ],
    } as never);
    mount();
    const record = await screen.findByTestId('lead-hunt-record');
    // The found line states the newest hunt, so the record states the count
    // alone (round 3, H4).
    expect(record.textContent).toBe('3 of 4 hunts found a threat.');
    // The pill states two words; the whole sentence is in data-label
    // (review 2026-12-05, hunt-5).
    expect(screen.getByTestId('lead-status').textContent).toBe('Hunted · Earlier threat');
    expect(screen.getByTestId('lead-status').getAttribute('data-label')).toBe(
      'Hunted · An earlier hunt found a threat',
    );
  });

  // W5: the only hunt ran before two of the observations arrived.
  it('warns when observations are newer than the newest hunt', async () => {
    const hour = 3_600_000;
    const at = (h: number) => new Date(Date.now() - h * hour).toISOString();
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'hunting',
      hunt_id: 'H-LEAD-1',
      hunt_status: 'complete',
      hunts: [{ ...HUNT_ROW, started_at: at(17 * 24) }],
      observations: [
        { ...LEAD.observations[0], born_at: at(6) },
        { ...LEAD.observations[1], born_at: at(20) },
      ],
    } as never);
    mount();
    const line = await screen.findByTestId('lead-stale-hunt');
    expect(line.textContent).toBe(
      'The hunt ran 17 days ago. 2 observations are newer than the hunt. Hunt again to read them.',
    );
  });

  // Negative control: a closed lead offers no hunt, so it carries no warning.
  it('carries no stale-hunt warning on a closed lead', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'dismissed',
      dismissed_reason: 'lab_host',
      dismissed_by: 'alice',
      dismissed_at: new Date().toISOString(),
      hunts: [{ ...HUNT_ROW, started_at: '2026-01-01T00:00:00Z' }],
      observations: [{ ...LEAD.observations[0], born_at: new Date().toISOString() }],
    } as never);
    mount();
    await screen.findByTestId('lead-status');
    expect(screen.queryByTestId('lead-stale-hunt')).toBeNull();
  });

  // W3: the answer and the gap under each finished hunt.
  it('states the answer of each finished hunt and what it could not check', async () => {
    vi.mocked(getLead).mockResolvedValue({ ...LEAD, status: 'hunting', hunts: SERVER_HUNTS } as never);
    mount();
    const answer = await screen.findByTestId('lead-hunt-answer-H-LEAD-1');
    expect(answer.textContent).toBe(
      'Answer: The two events are attribute writes. No replication right appears.',
    );
    expect(screen.getByTestId('lead-hunt-gaps-H-LEAD-1').textContent).toBe(
      'Not checked: DCE-RPC traffic. This grid has no zeek.dce_rpc data.',
    );
    // Negative control: a running hunt has no answer to state.
    expect(screen.queryByTestId('lead-hunt-answer-H-LEAD-2')).toBeNull();
    expect(screen.queryByTestId('lead-hunt-gaps-H-LEAD-2')).toBeNull();
  });

  // The list answers the newest hundred lead hunts. An older lead's own hunt
  // sits outside that window, and the row the page built for it said
  // "Complete · 0 threat findings" whatever the hunt was doing. The lead
  // record states the status and the outcome, so the row reads those.
  it.each([
    ['running', 'Running'],
    // A stop with no step reads "Could not run", the words of the Hunts list,
    // the hunt page and the campaign fold (F5). The hover names the cause.
    ['error', 'Could not run'],
    ['interrupted', 'Could not run'],
  ])('states the lead\'s own %s hunt when the server sends no list', async (status, label) => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'hunting',
      hunt_id: 'H-OLD',
      hunt_status: status,
    } as never);
    mount();
    const panel = await screen.findByTestId('lead-hunts');
    expect(within(panel).getByRole('link', { name: 'Lead hunt' }).getAttribute('href')).toBe(
      '/hunts/H-OLD',
    );
    expect(within(panel).getByText(label)).toBeTruthy();
    expect(within(panel).queryByText('Complete')).toBeNull();
    expect(within(panel).queryByText(/threat finding/)).toBeNull();
  });

  // Dogfood 2026-11-17, b08: "14 steps · 3 min · Failed · Could not run" for
  // a hunt that ran 14 steps and then stopped.
  it('states a hunt that stopped after its steps in one chip', async () => {
    const stopped = {
      id: 'H-STOP',
      status: 'error',
      outcome: 'failed',
      outcome_label: 'Could not run',
      threat_findings: 0,
      steps: 14,
      elapsed_sec: 180,
      started_at: null,
      started_by: 'auto-hunt',
      answer: '',
      not_checked: [],
    };
    const empty = { ...stopped, id: 'H-NONE', steps: 0 };
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      hunt_id: 'H-STOP',
      hunt_status: 'error',
      hunts: [stopped, empty],
    } as never);
    mount();
    const panel = await screen.findByTestId('lead-hunts');
    expect(within(panel).getByTestId('lead-hunt-stopped-H-STOP').textContent).toBe(
      'Stopped with an error after 14 steps',
    );
    expect(within(panel).queryByTestId('lead-hunt-outcome-H-STOP')).toBeNull();
    // The negative control: a hunt with no step could not run. One chip
    // states it, so the row no longer reads "Failed · Could not run".
    expect(within(panel).getByTestId('lead-hunt-stopped-H-NONE').textContent).toBe('Could not run');
    expect(within(panel).queryByTestId('lead-hunt-outcome-H-NONE')).toBeNull();
    expect(within(panel).queryByText('Failed')).toBeNull();
  });

  it('carries the outcome, not a count it never read, on a finished hunt the list left out', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'hunting',
      hunt_id: 'H-OLD',
      hunt_status: 'complete',
      hunt_outcome: 'threats',
      hunt_outcome_label: 'Threat findings',
    } as never);
    mount();
    const panel = await screen.findByTestId('lead-hunts');
    expect(within(panel).getByText('Complete')).toBeTruthy();
    // The outcome in the words and the tone of lib/labels.ts.
    const chip = within(panel).getByTestId('lead-hunt-outcome-H-OLD');
    expect(chip.textContent).toBe('Threat found');
    expect(chip.getAttribute('data-tone')).toBe('threat');
    expect(within(panel).queryByText(/0 threat findings/)).toBeNull();
  });

  // A hunt is running, so the one act left is to follow it. The page offered
  // "Open the hunt", which reads as a second way to start one.
  it('links to the running hunt and offers nothing else', async () => {
    vi.mocked(getHunts).mockResolvedValue([HUNT_ON_LEAD as never]);
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'hunting',
      hunt_id: 'H-LEAD-1',
      hunt_status: 'running',
    } as never);
    mount();
    const link = await screen.findByRole('link', { name: 'View hunt' });
    expect(link.getAttribute('href')).toBe('/hunts/H-LEAD-1');
    expect(screen.queryByRole('button', { name: 'Hunt this lead' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Hunt again' })).toBeNull();
  });

  it('puts a second hunt behind a confirm that names the first', async () => {
    vi.mocked(getHunts).mockResolvedValue([HUNT_ON_LEAD as never]);
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'hunting',
      hunt_id: 'H-LEAD-1',
      hunt_status: 'complete',
    } as never);
    mount();
    fireEvent.click(await screen.findByRole('button', { name: 'Hunt again' }));
    // R3-I5: the confirm names the hunt on record and the close that follows.
    const confirm = screen.getByTestId('lead-hunt-again-confirm');
    expect(confirm.textContent).toMatch(/^This lead has a hunt( from .+ ago)?\. Read that hunt first\./);
    expect(confirm.textContent).toContain(
      'soc-ai closes the lead when the new hunt finds no threat, or when every threat finding of the hunt that names a machine, an address, a user or a domain has a verdict.',
    );
    expect(within(confirm).getByRole('link', { name: 'that hunt' }).getAttribute('href')).toBe(
      '/hunts/H-LEAD-1',
    );
    expect(huntLead).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Start another hunt' }));
    await waitFor(() => expect(huntLead).toHaveBeenCalledWith(12));
  });

  // Walk of the range 2026-11-23, F3: the lead hunt found no threat, and the
  // lead that an analyst reopened did not close. The confirm said it would.
  it('states the wait in the confirm of a lead that an analyst reopened', async () => {
    vi.mocked(getHunts).mockResolvedValue([HUNT_ON_LEAD as never]);
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'open',
      hunt_id: 'H-LEAD-1',
      hunt_status: 'complete',
      analyst_decides: true,
    } as never);
    mount();
    fireEvent.click(await screen.findByRole('button', { name: 'Hunt again' }));
    const confirm = screen.getByTestId('lead-hunt-again-confirm');
    expect(confirm.textContent).toContain(
      'After the new hunt, the lead waits on your decision. soc-ai does not close a lead that an analyst reopened.',
    );
    expect(confirm.textContent).not.toContain('soc-ai closes the lead');
  });

  // V1-H4: Escape did not close the Hunt again confirm.
  it('closes the Hunt again confirm on Escape', async () => {
    vi.mocked(getHunts).mockResolvedValue([HUNT_ON_LEAD as never]);
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'hunting',
      hunt_id: 'H-LEAD-1',
      hunt_status: 'complete',
    } as never);
    mount();
    const again = await screen.findByRole('button', { name: 'Hunt again' });
    fireEvent.click(again);
    const confirm = screen.getByTestId('lead-hunt-again-confirm');
    expect(confirm).toBeTruthy();
    expect(document.activeElement?.textContent).toBe('Cancel');
    fireEvent.keyDown(document.activeElement as Element, { key: 'Escape' });
    expect(screen.queryByTestId('lead-hunt-again-confirm')).toBeNull();
    // The confirm opened in place of the buttons, so the focus goes to the
    // Hunt again button that is back in the brief.
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Hunt again' }));
    expect(huntLead).not.toHaveBeenCalled();
  });
});

// A dismissal is a decision on the record. The page showed it only while the
// lead was still dismissed, so a reopened lead read as though nobody had ever
// looked at it.
describe('LeadDetail dismissal and reopen', () => {
  const DISMISSED = {
    ...LEAD,
    status: 'dismissed',
    dismissed_reason: 'expected_for_role',
    dismissed_note: 'the backup agent runs at 03:00',
    dismissed_by: 'alice',
    dismissed_at: '2026-09-18T12:00:00Z',
  };

  it('keeps the dismissal on the timeline after a reopen, and names the reopen', async () => {
    vi.mocked(getLead).mockResolvedValue({ ...DISMISSED, status: 'open' } as never);
    mount();
    const event = await screen.findByTestId('lead-dismissal');
    expect(event.textContent).toContain('by alice');
    expect(event.textContent).toContain('Expected for this role');
    expect(event.textContent).toContain('the backup agent runs at 03:00');
    expect(event.textContent).toContain('Reopened.');
  });

  // C9: after the dismiss, the page says what happens next, in the store's
  // own rule. No time window applies, so the line names none.
  it('states what the dismissal does next on a lead an analyst dismissed', async () => {
    vi.mocked(getLead).mockResolvedValue(DISMISSED as never);
    mount();
    // Round 3, H9: one receipt states the dismissal, and its hover states
    // what the dismissal does next.
    const line = await screen.findByTestId('lead-dismiss-effect');
    expect(line.getAttribute('title')).toBe(
      'The observations on this lead and their repeats form no new lead. ' +
        'A new observation on 10.1.2.3 can form a new lead.',
    );
    expect(line.getAttribute('title')).not.toMatch(/\d+ days/);
    const receipt = screen.getByTestId('lead-dismiss-receipt');
    // Seams Y2: the Leads tab, the lead page and Needs you state a
    // dismissal in one form: who, what, and when in UTC.
    expect(receipt.textContent).toMatch(/^alice dismissed lead \d+ at 2026-09-18 12:00 UTC\. Reason: Expected for this role\./);
    // The dismissal shows once in the brief: no wait sentence and no
    // reason in the meta line.
    expect(screen.queryByTestId('lead-wait-sentence')).toBeNull();
    expect(screen.queryByTestId('lead-closed-reason')).toBeNull();
  });

  // Negative control: a lead the hunt closed is not the analyst's dismissal,
  // and an open lead has no dismissal at all.
  it('says nothing of a dismissal on a lead the hunt closed or on an open lead', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...DISMISSED,
      dismissed_reason: 'hunt_clean',
      dismissed_by: 'auto-hunt',
    } as never);
    const first = mount();
    await screen.findByTestId('lead-status');
    expect(screen.queryByTestId('lead-dismiss-effect')).toBeNull();
    first.unmount();
    vi.mocked(getLead).mockResolvedValue(LEAD as never);
    mount();
    await screen.findByTestId('lead-status');
    expect(screen.queryByTestId('lead-dismiss-effect')).toBeNull();
  });

  it('does not claim a reopen while the lead is still dismissed', async () => {
    vi.mocked(getLead).mockResolvedValue(DISMISSED as never);
    mount();
    const event = await screen.findByTestId('lead-dismissal');
    expect(event.textContent).not.toContain('Reopened.');
  });

  it('offers only Reopen on a dismissed lead', async () => {
    vi.mocked(getLead).mockResolvedValue(DISMISSED as never);
    mount();
    await waitFor(() => expect(screen.getByRole('button', { name: 'Reopen the lead' })).toBeTruthy());
    expect(screen.queryByRole('button', { name: 'Reopen' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Hunt this lead' })).toBeNull();
    expect(screen.queryByRole('button', { name: /Open an investigation|Promote/ })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Dismiss' })).toBeNull();
  });

  it('reads a lead the hunt closed as Closed, names soc-ai, and offers Reopen', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'dismissed',
      hunt_id: 'H-LEAD-1',
      hunt_status: 'complete',
      hunt_outcome_label: 'No threat observed',
      dismissed_reason: 'hunt_clean',
      dismissed_by: 'auto-hunt',
      dismissed_at: new Date(Date.now() - 2 * 3_600_000).toISOString(),
    } as never);
    mount();
    const chip = await screen.findByTestId('lead-status');
    expect(chip.textContent).toBe('Closed · No threat');
    expect(chip.getAttribute('data-label')).toBe('Closed. The lead hunt found no threat.');
    expect(chip.getAttribute('data-tone')).toBe('ok');
    expect(screen.getByTestId('lead-closed-reason').textContent).toBe('closed by soc-ai');
    const event = screen.getByTestId('lead-dismissal');
    expect(event.textContent).toContain('by soc-ai. No threat found.');
    expect(event.textContent).not.toContain('auto-hunt');
    expect(event.textContent).not.toContain('hunt_clean');
    // L-H2: the close of soc-ai is a receipt: who, what, the UTC time and
    // the undo, as a dismissal is.
    const receipt = screen.getByTestId('lead-close-receipt');
    expect(receipt.textContent).toContain('soc-ai closed the lead. It waits on nothing.');
    expect(receipt.textContent).toMatch(/\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC/);
    expect(within(receipt).getByRole('button', { name: 'Reopen the lead' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Reopen' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Dismiss' })).toBeNull();
    // The form the analyst opens after a reopen still offers five reasons.
    expect(
      (screen.getByTestId('lead-dismissal').textContent ?? '').includes('Reopened.'),
    ).toBe(false);
  });

  // A promoted lead became an investigation. The page stated the work it
  // turned into in the meta line, under every other number.
  it('offers Reopen and the investigation on a promoted lead', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'promoted',
      investigation_id: 'INV-1',
    } as never);
    mount();
    // The close is one receipt, and its undo reopens the lead (hunt-x3).
    await waitFor(() => expect(screen.getByRole('button', { name: 'Reopen the lead' })).toBeTruthy());
    expect(
      screen.getByRole('link', { name: 'View investigation' }).getAttribute('href'),
    ).toBe('/investigation/INV-1');
    expect(screen.queryByRole('button', { name: 'Hunt this lead' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Dismiss' })).toBeNull();
  });

  // The lead kept the id of an investigation the store no longer holds, so the
  // link promised a page and landed on "No such investigation".
  it('says the investigation is gone rather than link to a page that is not there', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'promoted',
      investigation_id: 'INV-1',
      investigation_exists: false,
    } as never);
    mount();
    expect(await screen.findByText('The investigation no longer exists')).toBeTruthy();
    expect(screen.queryByRole('link', { name: 'View investigation' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Reopen the lead' })).toBeTruthy();
  });

  it('posts the reopen and reads the lead again', async () => {
    vi.mocked(getLead).mockResolvedValue(DISMISSED as never);
    mount();
    fireEvent.click(await screen.findByRole('button', { name: 'Reopen the lead' }));
    await waitFor(() => expect(reopenLead).toHaveBeenCalledWith(12));
    await waitFor(() => expect(vi.mocked(getLead).mock.calls.length).toBeGreaterThan(1));
  });
});

// "1 types · 1 entities named" is a header that cannot count to one, beside
// numbers an analyst is asked to trust.
describe('LeadDetail counting', () => {
  it('agrees with its own numbers at one', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      kinds: ['off_hours'],
      observations: [LEAD.observations[1]],
    } as never);
    mount();
    await openScoring();
    await waitFor(() => expect(screen.getByText(/1 type ·/)).toBeTruthy());
    // K6: the header counts hosts, not entities.
    expect(screen.getByText(/1 host$/)).toBeTruthy();
    expect(screen.queryByText(/entity named/)).toBeNull();
    expect(screen.getByText('1 observation')).toBeTruthy();
  });

  it('names the entities and drops the scope count', async () => {
    // F10: "1 with observations" sat beside "0 observations". The count read
    // scope_count, which is a formation number, not the timeline.
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      entities: [['host', '10.1.2.3'], ['host', '10.1.2.9']],
      scope_count: 1,
    } as never);
    mount();
    await openScoring();
    await waitFor(() => expect(screen.getByText(/2 hosts$/)).toBeTruthy());
    expect(screen.queryByText(/with observations/)).toBeNull();
  });

  it('says what formed a lead whose observations are gone', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      kinds: ['alert'],
      kind_labels: ['triaged alert'],
      observations: [],
    } as never);
    mount();
    const line = await screen.findByTestId('lead-no-observations');
    expect(line.textContent).toBe(
      'No observation remains on this lead. It formed from observations of the type triaged alert.',
    );
  });
});

// RH2, RH3: the lead kept one decision row. A dismiss after a reopen wrote
// over the first, a reopened lead read its old dismissal as current, and the
// promotion was on no timeline.
describe('LeadDetail decisions', () => {
  const DECISIONS = [
    { action: 'closed_by_hunt', at: '2026-09-20T10:00:00Z', by: 'auto-hunt', reason: 'hunt_clean', note: null, hunt_id: 'H-1', investigation_id: null },
    { action: 'reopened', at: '2026-09-21T10:00:00Z', by: 'ann', reason: null, note: null, hunt_id: null, investigation_id: null },
    { action: 'dismissed', at: '2026-09-22T10:00:00Z', by: 'bob', reason: 'benign_repeat', note: 'seen before', hunt_id: null, investigation_id: null },
    { action: 'reopened', at: '2026-09-23T10:00:00Z', by: 'cat', reason: null, note: null, hunt_id: null, investigation_id: null },
    { action: 'promoted', at: '2026-09-24T10:00:00Z', by: 'dan', reason: null, note: null, hunt_id: null, investigation_id: 'INV-9' },
  ];

  // C3: one order on the whole timeline, newest first.
  it('renders every decision newest first, and no stale dismissal in the header', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'promoted',
      investigation_id: 'INV-9',
      investigation_exists: true,
      decisions: DECISIONS,
    } as never);
    mount();
    const rows = await screen.findAllByTestId('lead-decision');
    expect(rows.map((r) => r.textContent)).toEqual([
      expect.stringContaining('dan opened an investigation on this lead.'),
      expect.stringContaining('Reopened by cat. The analyst put the lead back to decide again.'),
      expect.stringContaining('Dismissed by bob: A benign repeat. seen before.'),
      expect.stringContaining('Reopened by ann.'),
      expect.stringContaining('Closed by soc-ai. No threat found.'),
    ]);
    // The link names the act, and the id moves to the hover (hunt-20).
    const inv = within(rows[0]).getByRole('link', { name: 'View investigation' });
    expect(inv.getAttribute('href')).toBe('/investigation/INV-9');
    expect(inv.getAttribute('title')).toContain('INV-9');
    // K5: the link names the act, and the hunt id moves to the hover.
    const read = within(rows[4]).getByRole('link', { name: 'Read the hunt' });
    expect(read.getAttribute('href')).toBe('/hunts/H-1');
    expect(within(rows[4]).queryByText('H-1')).toBeNull();
    expect(screen.queryByTestId('lead-dismissal')).toBeNull();
    expect(screen.queryByTestId('lead-closed-reason')).toBeNull();
  });

  it('states why a finished hunt did not close the lead', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'hunting',
      hunt_id: 'H-2',
      hunt_status: 'complete',
      hunt_outcome_label: 'No threat observed',
      hold_reason: 'earlier_threat',
      hold_sentence: 'An earlier hunt found a threat.',
      decisions: [
        { action: 'held', at: '2026-09-25T10:00:00Z', by: 'auto-hunt', reason: 'earlier_threat', note: null, hunt_id: 'H-2', investigation_id: null },
      ],
    } as never);
    mount();
    const hold = await screen.findByTestId('lead-hold-reason');
    expect(hold.textContent).toBe(
      'The hunt did not close this lead. An earlier hunt found a threat. Decide on the lead.',
    );
    const row = screen.getByTestId('lead-decision');
    expect(row.textContent).toContain('Left open by soc-ai. An earlier hunt found a threat.');
  });

  // Prod lead 47 (2026-10-24): one investigation of a hunt finding ended in
  // error, and the lead waited with no reason on its page.
  it('states that a threat finding of the hunt has no verdict', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'hunting',
      hunt_id: 'H-3',
      hunt_status: 'complete',
      hunt_outcome_label: '2 confirmed · 1 needs more info · of 3 threat findings',
      hold_reason: 'no_verdict',
      hold_sentence: null,
      decisions: [
        { action: 'held', at: '2026-10-24T21:41:23Z', by: 'system:hunt', reason: 'no_verdict', note: null, hunt_id: 'H-3', investigation_id: null },
      ],
    } as never);
    mount();
    const hold = await screen.findByTestId('lead-hold-reason');
    expect(hold.textContent).toBe(
      'The hunt did not close this lead. A threat finding of the hunt has no verdict. Decide on the lead.',
    );
    const row = screen.getByTestId('lead-decision');
    expect(row.textContent).toContain(
      'Left open by soc-ai. A threat finding of the hunt has no verdict.',
    );
  });
});

// An evidence id was a dashed chip that did nothing, then a link into the
// investigations search, which answers a different question. The id is the
// proof the analytic matched the right thing, so it opens the document.
describe('LeadDetail evidence ids', () => {
  it('opens the document behind each id', async () => {
    mount();
    fireEvent.click(await screen.findByRole('button', { name: '7Kq2c1' }));
    // The read carries the time of the observation, so the grid searches a
    // window around it and not every shard (review 2026-12-12). This
    // observation has no document time, so the time of the row stands in.
    // The read also names the observation, and the server searches its whole
    // span (round 3 of the review).
    await waitFor(() =>
      expect(getEvent).toHaveBeenCalledWith('7Kq2c1', '2026-09-18T10:00:00Z', { observation: 1 }),
    );
    const dialog = await screen.findByRole('dialog');
    // The dialog opens before the read lands. Wait for the fields.
    expect(await within(dialog).findByText('winlog.event_id')).toBeTruthy();
  });

  it('says the grid holds no document with an id that aged out', async () => {
    vi.mocked(getEvent).mockRejectedValue(new ApiError('gone', 404, 'event_not_found'));
    mount();
    fireEvent.click(await screen.findByRole('button', { name: '7Kq2c1' }));
    await waitFor(() =>
      expect(
        screen.getByText('The grid holds no document with this id. The document may have aged out.'),
      ).toBeTruthy(),
    );
  });
});

// The status word on this page must be the word the strip filters on. A lead
// read "open" here, "Open" on the filter chip and "open" on the link beside
// it, and the same word carried a state and an instruction.
describe('LeadDetail lead taxonomy', () => {
  it('reads a status of open as New', async () => {
    mount();
    const chip = await screen.findByTestId('lead-status');
    expect(chip.textContent).toBe('New');
  });

  it('reads a lead under a hunt as In progress', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'hunting',
      hunt_id: 'H-LEAD-1',
      hunt_status: 'running',
    } as never);
    mount();
    const chip = await screen.findByTestId('lead-status');
    expect(chip.textContent).toBe('In progress');
  });

  it('reads a dismissed lead as Dismissed and names its reason', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'dismissed',
      dismissed_reason: 'expected_for_role',
      dismissed_by: 'alice',
      dismissed_at: '2026-09-18T12:00:00Z',
    } as never);
    mount();
    const chip = await screen.findByTestId('lead-status');
    expect(chip.textContent).toBe('Dismissed');
    // One word for one chip. The strip reads "reason: …" and the page read
    // "Closed: …", so one dismissal read two ways on two screens.
    // The receipt names the reason once. The meta line read "reason: ..."
    // beside it (round 3, H9).
    expect(screen.queryByTestId('lead-closed-reason')).toBeNull();
    expect(screen.getByTestId('lead-dismiss-receipt').textContent).toMatch(/dismissed lead \d+ at .+ UTC\. Reason: Expected for this role\./);
  });

  // One sentence for one button. The strip said "back in the queue" and the
  // page said "back in the new list", which is two names for one place.
  it('says the same thing on Reopen as the strip does', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'dismissed',
      dismissed_reason: 'expected_for_role',
    } as never);
    mount();
    expect(
      (await screen.findByRole('button', { name: 'Reopen the lead' })).getAttribute('title'),
    ).toBe(ACTION_REOPEN);
  });

  it('reads a promoted lead as Promoted', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'promoted',
      investigation_id: 'INV-1',
    } as never);
    mount();
    const chip = await screen.findByTestId('lead-status');
    expect(chip.textContent).toBe('Promoted');
    // NEGATIVE CONTROL of L-H2: an analyst closed this lead, so the receipt
    // names no close by soc-ai. Each closed lead has one aside recipe: the
    // label Decision and a receipt (review 2026-12-06, hunt-x3).
    const receipt = screen.getByTestId('lead-close-receipt');
    expect(receipt).toHaveTextContent(/^An analyst closed the lead with an investigation\. It waits on nothing\./);
    expect(receipt.textContent).not.toMatch(/soc-ai/);
    expect(screen.getByTestId('lead-next')).toHaveTextContent(/^Decision/);
    expect(screen.getByRole('button', { name: 'Reopen the lead' })).toBeTruthy();
    // No second Reopen beside the receipt.
    expect(screen.queryByRole('button', { name: 'Reopen' })).toBeNull();
  });
});


// A lead whose hunt had finished still read "Hunting" on its own page, and a
// closed lead still stated a live weight that moves and decides nothing.
describe('LeadDetail hunted leads', () => {
  const HUNTED = {
    ...LEAD,
    status: 'hunting',
    hunt_id: 'H-LEAD-1',
    hunt_status: 'complete',
    hunt_outcome_label: 'No threat observed',
  };

  it('reads a finished hunt as Hunted and carries the outcome in the pill', async () => {
    vi.mocked(getLead).mockResolvedValue(HUNTED as never);
    mount();
    const chip = await screen.findByTestId('lead-status');
    expect(chip.textContent).toBe('Hunted · No threat observed');
  });

  it('reads a running hunt as In progress', async () => {
    vi.mocked(getLead).mockResolvedValue({ ...HUNTED, hunt_status: 'running' } as never);
    mount();
    const chip = await screen.findByTestId('lead-status');
    expect(chip.textContent).toBe('In progress');
  });

  // A finished hunt is a lead waiting on an analyst. The three acts are read
  // the hunt, dismiss it, or hunt it again. The hunt investigated what it
  // found, so the lead offers no investigation of its own.
  it('offers the three acts on a hunted lead', async () => {
    vi.mocked(getLead).mockResolvedValue(HUNTED as never);
    vi.mocked(getHunts).mockResolvedValue([HUNT_ON_LEAD] as never);
    mount();
    const link = await screen.findByRole('link', { name: 'Read hunt' });
    expect(link.getAttribute('href')).toBe('/hunts/H-LEAD-1');
    expect(screen.queryByRole('button', { name: /Open an investigation|Promote/ })).toBeNull();
    expect(screen.getByRole('button', { name: 'Hunt again' })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }));
    // C9: no reason is chosen for the analyst.
    expect((screen.getByLabelText('Reason') as HTMLSelectElement).value).toBe('');
  });

  // A cancelled or interrupted hunt has stopped, and the server counts the
  // lead as waiting on the analyst. The page read "In progress" over it and
  // offered nothing but the hunt, so the lead could never be closed. Every
  // restart interrupts the running hunts, so this is the ordinary case.
  it.each(['cancelled', 'interrupted'])('reads a %s hunt as stopped and offers the acts', async (status) => {
    vi.mocked(getLead).mockResolvedValue({
      ...HUNTED,
      hunt_status: status,
      hunt_outcome_label: null,
    } as never);
    mount();
    const chip = await screen.findByTestId('lead-status');
    expect(chip.textContent).toBe('Hunt stopped');
    expect(chip).toHaveAttribute('data-lead-state', 'hunted');
    expect(screen.getByRole('button', { name: 'Dismiss' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Hunt again' })).toBeTruthy();
    expect(screen.queryByRole('link', { name: 'View hunt' })).toBeNull();
  });
});

// The page answered every failed read with "This lead does not exist". A grid
// outage on the first load read as a deleted record with no way to try again,
// and a failed re-read after Promote took a page that was on screen away.
describe('LeadDetail when the read fails', () => {
  it('keeps the error card and its Retry on a server failure', async () => {
    vi.mocked(getLead)
      .mockRejectedValueOnce(new ApiError('500 Internal Server Error', 500))
      .mockResolvedValue(LEAD as never);
    mount();
    const retry = await screen.findByRole('button', { name: /retry/i });
    expect(screen.getByText(/Could not load this lead/)).toBeTruthy();
    expect(screen.queryByText(/does not exist/)).toBeNull();
    expect(screen.queryByText(/No such lead/)).toBeNull();
    fireEvent.click(retry);
    await waitFor(() => expect(screen.getByText('10.1.2.3')).toBeTruthy());
    expect(vi.mocked(getLead).mock.calls.length).toBe(2);
  });

  it('explains a 404 and offers the list, with no Retry', async () => {
    vi.mocked(getLead).mockRejectedValue(new ApiError('Lead 12 not found', 404));
    mount();
    expect(await screen.findByText(/No such lead/)).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Back to leads' }).getAttribute('href')).toBe(
      '/hunts#leads',
    );
    expect(screen.queryByRole('button', { name: /retry/i })).toBeNull();
    expect(screen.queryByText(/does not exist/)).toBeNull();
  });

  it('treats a non-integer id in the address as not-found, without a read', async () => {
    // `Number('01BOGUS')` is NaN: the request went out as /leads/NaN, the
    // server answered 422, and the error card offered a Retry that could
    // never succeed. A wrong link is an answer, not a read to try again.
    mount('/leads/01BOGUSBOGUSBOGUSBOGUSBOGU');
    expect(await screen.findByText(/No such lead/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /retry/i })).toBeNull();
    expect(vi.mocked(getLead)).not.toHaveBeenCalled();
  });

  it('keeps the lead on screen when a re-read fails, and says the refresh failed', async () => {
    vi.mocked(getLead)
      .mockResolvedValueOnce({ ...LEAD, status: 'promoted', investigation_id: 'INV-1' } as never)
      .mockRejectedValueOnce(new ApiError('500 Internal Server Error', 500));
    mount();
    fireEvent.click(await screen.findByRole('button', { name: 'Reopen the lead' }));
    await waitFor(() => expect(vi.mocked(getLead).mock.calls.length).toBe(2));
    await waitFor(() => expect(screen.getByRole('status').textContent).toMatch(/Refresh failed/));
    expect(screen.getByText('10.1.2.3')).toBeTruthy();
    expect(screen.queryByText(/does not exist/)).toBeNull();
    expect(screen.queryByText(/No such lead/)).toBeNull();
  });
});

describe('LeadDetail weight', () => {
  it('states the weight at formation on a closed lead and never a live weight', async () => {
    vi.mocked(getLead).mockResolvedValue({
      ...LEAD,
      status: 'promoted',
      investigation_id: 'INV-1',
    } as never);
    mount();
    await openScoring();
    await waitFor(() => expect(screen.getByText(/at formation 1\.30/)).toBeTruthy());
    expect(screen.queryByText(/weight now/)).toBeNull();
  });

  // The sentence sits on the weight it describes, not on the whole line: the
  // line also holds the formation weight, which never moves.
  it('says on the meta strip how the live weight moves', async () => {
    mount();
    await openScoring();
    await screen.findByTestId('lead-meta');
    expect(screen.getByText(/weight now 1\.28/).getAttribute('title')).toBe(
      'An observation counts half as much after 48 hours. A sweep that sees it again adds weight.',
    );
  });
});

describe('LeadDetail wording', () => {
  it('says what a single-signal lead is and where the weight stops', async () => {
    vi.mocked(getLead).mockResolvedValue({ ...LEAD, single_signal: true } as never);
    mount();
    const chip = await screen.findByText('one signal, repeated');
    expect(chip.getAttribute('title')).toBe(CHIP_ONE_SIGNAL);
  });

  it('says on the shadow chip that no hunt starts from the lead', async () => {
    vi.mocked(getLead).mockResolvedValue({ ...LEAD, shadow: true } as never);
    mount();
    const chip = await screen.findByText('shadow');
    expect(chip.getAttribute('title')).toBe(
      'Recorded in shadow. No hunt starts from this lead by itself.',
    );
  });

  // The page and the Hunts strip read one sentence for one noun. An analyst
  // who lands here from a link never saw the strip's line.
  it('says what a lead is, under the title', async () => {
    mount();
    const line = await screen.findByTestId('define-lead');
    expect(line.textContent).toContain(DEFINE_LEAD);
  });
});

/** The page that a link opens: it states the path and the router state that
 *  the link carried (triage-x4). */
function BackProbe() {
  const location = useLocation();
  return <div data-testid="back-probe">{`${location.pathname}|${JSON.stringify(location.state ?? null)}`}</div>;
}

describe('the back link of the lead page (triage-x4)', () => {
  const mountWithList = () =>
    render(
      <MemoryRouter initialEntries={['/leads/12']}>
        <ShellProvider>
          <Routes>
            <Route path="/leads/:id" element={<LeadDetail />} />
            <Route path="/hunts" element={<BackProbe />} />
          </Routes>
        </ShellProvider>
      </MemoryRouter>,
    );

  it('carries the state of a Back, so the list opens at its place', async () => {
    mountWithList();
    fireEvent.click(await screen.findByTestId('lead-back'));
    expect(await screen.findByTestId('back-probe')).toHaveTextContent('/hunts|{"back":true}');
  });

  it('puts no Back state on a link that goes forward to the same list', async () => {
    // NEGATIVE CONTROL: the analytic link opens /hunts too, but it is no
    // way back, so the list opens at the top.
    mountWithList();
    await waitFor(() => expect(screen.getByText('identity-4662-dcsync-nonmachine')).toBeTruthy());
    fireEvent.click(screen.getByText('identity-4662-dcsync-nonmachine'));
    expect(await screen.findByTestId('back-probe')).toHaveTextContent('/hunts|null');
  });
});

// F11 (dogfood 2026-12-15): the record page under the chat did not read again
// after a press or an undo from a card. The lists listened to the event of a
// card, and the record pages did not, so the page showed the old state until a
// reload.
describe('LeadDetail and a chat card', () => {
  it('reads the lead again after a press of a card', async () => {
    mount();
    await waitFor(() => expect(screen.getByText('10.1.2.3')).toBeTruthy());
    const before = vi.mocked(getLead).mock.calls.length;
    act(() => emitChatActionDone());
    await waitFor(() => expect(vi.mocked(getLead).mock.calls.length).toBeGreaterThan(before));
  });
});
