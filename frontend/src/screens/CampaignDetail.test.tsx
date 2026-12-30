import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { CampaignDetail } from './CampaignDetail';
import { ShellProvider, useShell } from '../shell/ShellContext';
import type { NeedsYouItem } from '../lib/api';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getCampaign: vi.fn(),
    reopenCampaign: vi.fn(),
    closeCampaign: vi.fn(),
    getCampaignCloseScope: vi.fn(),
    getCampaignCaseScope: vi.fn(),
    openCampaignCase: vi.fn(),
    getNeedsYouItems: vi.fn(),
  };
});
import {
  ApiError,
  closeCampaign,
  emitNeedsYouChanged,
  getCampaign,
  getNeedsYouItems,
  getCampaignCaseScope,
  getCampaignCloseScope,
  openCampaignCase,
  reopenCampaign,
} from '../lib/api';
import { STAGE_COLOR } from '../lib/campaignViz';
import { emitChatActionDone } from '../lib/chatActions';
import {
  ACTOR,
  CAMPAIGN,
  CAMPAIGN_CASE,
  CAMPAIGN_CASE_READY,
  CAMPAIGN_CLOSED,
  CAMPAIGN_HUNTED,
  CAMPAIGN_WAITS,
  EVENTS,
  MEMBER,
  PAIR,
  TARGET,
  earlierCampaign,
  pair,
} from '../test/campaign';

function CrumbProbe() {
  const { crumbName } = useShell();
  return <div data-testid="crumb-name">{crumbName ? `${crumbName.key}|${crumbName.name}` : 'none'}</div>;
}

/** The address of the page with the fold "Activity and order of events"
 *  open: the facts and the order of events left the brief for that fold
 *  (walk 2026-12-06, objects-w4). */
const WITH_ACTIVITY = '/campaigns/7?open=activity';

function mount(at = '/campaigns/7') {
  return render(
    <MemoryRouter initialEntries={[at]}>
      <ShellProvider>
        <CrumbProbe />
        <Routes>
          <Route path="/campaigns/:id" element={<CampaignDetail />} />
        </Routes>
      </ShellProvider>
    </MemoryRouter>,
  );
}

/** The fold of a table, found by its button. */
function fold(title: string): HTMLElement {
  const button = screen.getByRole('button', { name: title });
  return button.closest('[data-open]') as HTMLElement;
}

/** Open a closed fold and give it back. */
function openFold(title: string): HTMLElement {
  fireEvent.click(screen.getByRole('button', { name: title, expanded: false }));
  return fold(title);
}

beforeEach(() => {
  vi.mocked(getCampaign).mockReset().mockResolvedValue(CAMPAIGN);
});

describe('CampaignDetail', () => {
  it('shows the header, the bottom line and the earlier campaign', async () => {
    mount();
    expect(await screen.findByRole('heading', { name: 'actor-a against web-1' })).toBeInTheDocument();
    expect(getCampaign).toHaveBeenCalledWith(7);
    const header = screen.getByTestId('campaign-header');
    expect(within(header).getByTestId('campaign-state')).toHaveTextContent('Open');
    const stage = within(header).getByTestId('campaign-stage');
    expect(stage).toHaveTextContent('Action on the target');
    // The dot of the chip wears the color of the stage on the graphics.
    expect(within(stage).getByTestId('campaign-stage-dot').style.background).toBe(STAGE_COLOR.action);
    // The facts of the activity are in a closed fold under the graphics
    // (walk 2026-12-06, objects-w4). The brief holds no period line.
    expect(within(header).queryByTestId('campaign-period')).toBeNull();
    expect(screen.getByTestId('fold-activity')).toHaveAttribute('data-open', 'false');
    const bottom = screen.getByTestId('campaign-bottom-line');
    expect(bottom).toHaveTextContent(CAMPAIGN.bottomLine);
    // The answer sentence of a brief is in the lead role (design system, 2026-12-05).
    expect(bottom.className).toContain('text-lead');
    expect(screen.getByTestId('campaign-earlier')).toHaveTextContent(
      'The same machines formed an earlier campaign: actor-a against web-1 in October.',
    );
    expect(within(screen.getByTestId('campaign-earlier')).getByRole('link')).toHaveAttribute('href', '/campaigns/3');
    // The top bar names the campaign by its number.
    // An effect sets the name after the campaign loads. Wait for it.
    await waitFor(() => expect(screen.getByTestId('crumb-name')).toHaveTextContent('7|Campaign 7'));
    // A fresh campaign states no notice, and a live one names no merge.
    expect(screen.queryByRole('status')).toBeNull();
    expect(screen.queryByTestId('campaign-merged')).toBeNull();
  });

  it('states the activity beside the decision chip of the header (CB1)', async () => {
    vi.mocked(getCampaign).mockResolvedValue({
      ...CAMPAIGN_CLOSED,
      status: 'open',
      lastActivity: '2026-10-28T22:44:56Z',
      endsAt: '2026-11-07T14:09:00Z',
    });
    mount(WITH_ACTIVITY);
    const header = await screen.findByTestId('campaign-header');
    expect(within(header).getByTestId('campaign-state')).toHaveTextContent('Closed');
    // The end is a labeled fact. The period and the line "Last event" state
    // the last activity, so the line names no "Quiet since" (round 3, O1).
    const activity = screen.getByTestId('fold-activity');
    expect(within(activity).getByTestId('campaign-activity')).toHaveTextContent('2026-11-07 14:09 UTC if no new event comes');
    expect(within(activity).getByTestId('campaign-activity').closest('div')).toHaveTextContent(/^Ends2026-11-07/);
    // The head of the closed fold states the end in one sentence, as the
    // Campaigns row does.
    expect(within(activity).getByTestId('fold-activity-detail')).toHaveTextContent(
      'Quiet since 2026-10-28 22:44 UTC. Ends after 2026-11-07 14:09 UTC with no new event.',
    );
  });

  it('states no activity line for a server that sends no end time', async () => {
    mount();
    await screen.findByTestId('campaign-header');
    expect(screen.queryByTestId('campaign-activity')).toBeNull();
  });

  it('states the facts of the grid in the activity fold, one labeled line each', async () => {
    mount(WITH_ACTIVITY);
    const facts = await screen.findByTestId('campaign-facts');
    // Round 3, O1: the facts were one dim paragraph of counts. Each fact is
    // now one line with a label, and its counts are data in mono.
    expect(within(facts).getAllByRole('term').map((t) => t.textContent)).toEqual([
      'State',
      'Period',
      'Last event',
      'Confirmed alerts',
      'Not confirmed',
      'Grid records',
    ]);
    expect(screen.getByTestId('campaign-fact-confirmed')).toHaveTextContent('47 alerts of 3 rules');
    expect(screen.getByTestId('campaign-fact-other')).toHaveTextContent('12 alerts of 2 other rules');
    expect(screen.getByTestId('campaign-fact-records')).toHaveTextContent('1,840 records between the machines');
    const count = within(screen.getByTestId('campaign-fact-confirmed')).getByText('47');
    expect(count.className).toContain('font-mono');
    expect(within(screen.getByTestId('campaign-fact-confirmed')).getByText(/alerts of/).className ?? '').not.toContain('font-mono');
    expect(
      screen.getByTestId('campaign-bottom-line').compareDocumentPosition(facts) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    // NEGATIVE CONTROL: each end of each pair is a party, so no line names a
    // machine outside the parties.
    expect(screen.queryByTestId('campaign-outside')).toBeNull();
  });

  it('states a machine outside the parties directly under the bottom line', async () => {
    const outsidePair = { ...EVENTS.pairs[0], target: 'ip:198.51.100.50' };
    vi.mocked(getCampaign).mockResolvedValue({ ...CAMPAIGN, events: { ...EVENTS, pairs: [outsidePair] } });
    mount(WITH_ACTIVITY);
    const outside = await screen.findByTestId('campaign-outside');
    expect(outside).toHaveTextContent('198.51.100.50 is not a party of this campaign.');
    // The note follows the bottom line at once, in the normal tone, and no
    // fact line repeats it.
    expect(screen.getByTestId('campaign-bottom-line').nextElementSibling).toBe(outside);
    expect(outside.className).toContain('text-text');
    expect(outside.className).not.toContain('text-dim');
    expect(screen.getByTestId('campaign-facts')).not.toHaveTextContent('not a party');
    // The counts of the facts cover the pairs whose two ends are parties.
    // The one pair goes outside, so no confirmed alert is between the
    // parties (walk 2026-12-06, objects-w3 and shell-w11).
    expect(screen.getByTestId('campaign-fact-confirmed')).toHaveTextContent('No confirmed alert between the parties');
    expect(screen.getByTestId('campaign-fact-records')).toHaveTextContent('0 records between the parties');
    expect(screen.getByTestId('campaign-facts')).not.toHaveTextContent('between the machines');
  });

  // Walk 3, objects-x6: "soc-ai has no proof of activity beyond the target." stood beside the
  // sentence that names a third machine, and the brief read as a
  // contradiction. The header drops that engine sentence when the note shows.
  it('drops "soc-ai has no proof of activity beyond the target." when a machine outside the parties shows', async () => {
    const outsidePair = { ...EVENTS.pairs[0], target: 'ip:198.51.100.50' };
    const bottomLine = 'actor-a sent exploit requests to web-1. soc-ai has no proof of activity beyond the target.';
    vi.mocked(getCampaign).mockResolvedValue({ ...CAMPAIGN, bottomLine, events: { ...EVENTS, pairs: [outsidePair] } });
    mount(WITH_ACTIVITY);
    await screen.findByTestId('campaign-outside');
    expect(screen.getByTestId('campaign-bottom-line').textContent).toBe('actor-a sent exploit requests to web-1.');
  });

  it('keeps "soc-ai has no proof of activity beyond the target." when no machine is outside the parties', async () => {
    // NEGATIVE CONTROL: with no outside note the engine sentence stays.
    const bottomLine = 'actor-a sent exploit requests to web-1. soc-ai has no proof of activity beyond the target.';
    vi.mocked(getCampaign).mockResolvedValue({ ...CAMPAIGN, bottomLine });
    mount(WITH_ACTIVITY);
    expect((await screen.findByTestId('campaign-bottom-line')).textContent).toBe(bottomLine);
    expect(screen.queryByTestId('campaign-outside')).toBeNull();
  });

  it('states the facts of the stored events when soc-ai could not read the grid', async () => {
    vi.mocked(getCampaign).mockResolvedValue({
      ...CAMPAIGN,
      events: { ...EVENTS, source: 'stored', alerts: 1, findings: 2, records: null },
    });
    mount(WITH_ACTIVITY);
    expect(await screen.findByTestId('campaign-fact-stored')).toHaveTextContent(
      'Alert events1 alert event that the investigations hold',
    );
    // The line counts no hunt finding: the fold Findings states its count
    // (review 2026-12-06, objects-6).
    expect(screen.getByTestId('campaign-facts')).not.toHaveTextContent('finding');
    // NEGATIVE CONTROL: the stored events state no grid record.
    expect(screen.getByTestId('campaign-facts')).not.toHaveTextContent('grid record');
  });

  it('states each authorization as a line of the header', async () => {
    mount();
    const header = await screen.findByTestId('campaign-header');
    const list = within(header).getByTestId('campaign-authorizations');
    const lines = within(list).getAllByRole('listitem');
    expect(lines).toHaveLength(2);
    expect(lines[0]).toHaveTextContent(
      // Four investigations: the fold "Investigations" leaves out the member whose verdict differs.
      'The authorization Red team test covers 3 of the 4 investigations. It expires 2026-11-20 09:00 UTC.',
    );
    expect(lines[1]).toHaveTextContent('The authorization Old test is revoked.');
    // Each line has its shield icon, and the lines follow the bottom line.
    for (const line of lines) expect(line.querySelector('svg')).not.toBeNull();
    expect(
      screen.getByTestId('campaign-bottom-line').compareDocumentPosition(list) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    // NEGATIVE CONTROL: no panel of its own holds the authorizations.
    expect(screen.queryByText('Authorized activity')).toBeNull();
  });

  it('shows the graphics first, then the seven folds in their order', async () => {
    mount();
    await screen.findByTestId('campaign-header');
    const parts = [
      screen.getByTestId('campaign-header'),
      // The picture follows the bottom line: the timeline at the full width,
      // the attack graph, then the stage ladder (design refresh 2026-11-22).
      screen.getByTestId('campaign-timeline'),
      screen.getByTestId('attack-graph'),
      screen.getByTestId('stage-ladder'),
      fold('Alerts'),
      fold('Machines'),
      fold('Findings'),
      fold('Related, not proven'),
      fold('Verdicts that differ'),
      fold('Detection record'),
      fold('Investigations'),
    ];
    for (let i = 1; i < parts.length; i++) {
      // Each part follows the one before it in the document.
      expect(parts[i - 1].compareDocumentPosition(parts[i]) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    }
    expect(screen.getByText('Attack graph')).toBeInTheDocument();
    expect(screen.getByText('Timeline')).toBeInTheDocument();
    expect(screen.getAllByTestId('graph-node')).toHaveLength(3);
    expect(screen.getAllByTestId('timeline-mark').length).toBeGreaterThan(0);
    // NEGATIVE CONTROL: the waves section is gone. The timeline states the times.
    expect(screen.queryByText('Waves')).toBeNull();
  });

  it('starts each fold closed, with its count, and opens it on a click', async () => {
    mount();
    await screen.findByTestId('campaign-header');
    const counts: [string, string, string | null][] = [
      // The fold of the alerts names its two counts in words (G5).
      ['Alerts', 'fold-alerts', null],
      ['Findings', 'fold-findings', '1'],
      ['Machines', 'fold-machines', '3'],
      // One investigation that needs more info, one session and one named host. The
      // false positive line adds nothing.
      ['Related, not proven', 'fold-related', '3'],
      ['Verdicts that differ', 'fold-differ', '1'],
      ['Detection record', 'fold-detection', null],
      ['Investigations', 'fold-investigations', '4'],
    ];
    for (const [title, testId, count] of counts) {
      const f = fold(title);
      expect(f).toHaveAttribute('data-testid', testId);
      expect(f).toHaveAttribute('data-open', 'false');
      const button = within(f).getByRole('button', { name: title, expanded: false });
      expect(button).toHaveAttribute('aria-expanded', 'false');
      if (count === null) expect(within(f).queryByTestId(`${testId}-count`)).toBeNull();
      else expect(within(f).getByTestId(`${testId}-count`)).toHaveTextContent(count);
    }
    // Five distinct rule names between actor-a and web-1: three confirmed, two other.
    expect(within(fold('Alerts')).getByTestId('fold-alerts-detail')).toHaveTextContent(
      '3 confirmed rules, 2 other rules',
    );
    // NEGATIVE CONTROL: a closed fold holds no table.
    expect(screen.queryByTestId('campaign-members')).toBeNull();
    expect(screen.queryByTestId('campaign-parties')).toBeNull();
    expect(screen.queryByTestId('campaign-alerts')).toBeNull();
    expect(screen.queryByTestId('campaign-findings')).toBeNull();

    const members = openFold('Investigations');
    expect(members).toHaveAttribute('data-open', 'true');
    expect(within(members).getByRole('button', { name: 'Investigations', expanded: true })).toHaveAttribute(
      'aria-expanded',
      'true',
    );
    expect(within(members).getByTestId('campaign-members')).toBeInTheDocument();
    // The fold draws no panel: the folds are sections of one panel with
    // dividers (review 2026-12-05, objects-8).
    expect(members.querySelectorAll('.rounded-panel')).toHaveLength(0);
    expect(screen.getByTestId('campaign-folds')).toContainElement(members);
    fireEvent.click(within(members).getByRole('button', { name: 'Investigations', expanded: true }));
    expect(screen.queryByTestId('campaign-members')).toBeNull();
  });

  // Walk 2026-12-06, objects-w4: the brief held the Activity list and the
  // order of events, and the graph started under the first screen.
  it('puts the activity and the order of events in a closed fold under the graphics', async () => {
    mount();
    const header = await screen.findByTestId('campaign-header');
    expect(within(header).queryByTestId('campaign-facts')).toBeNull();
    expect(within(header).queryByTestId('campaign-row-order')).toBeNull();
    const activity = fold('Activity and order of events');
    expect(activity).toHaveAttribute('data-testid', 'fold-activity');
    expect(activity).toHaveAttribute('data-open', 'false');
    // The tour step of the order of events follows the fold.
    expect(activity).toHaveAttribute('data-tour', 'campaign-order');
    // The timeline and the graph come first.
    for (const chart of [screen.getByTestId('campaign-timeline'), screen.getByTestId('attack-graph')]) {
      expect(chart.compareDocumentPosition(activity) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    }
    // NEGATIVE CONTROL: the closed fold holds no facts until a click.
    expect(screen.queryByTestId('campaign-facts')).toBeNull();
    openFold('Activity and order of events');
    expect(within(fold('Activity and order of events')).getByTestId('campaign-facts')).toBeInTheDocument();
    expect(within(fold('Activity and order of events')).getByTestId('campaign-row-order')).toBeInTheDocument();
  });

  // Review 2026-12-06, objects-r3: the defaults of the folds followed each
  // decision, so the Investigations fold closed under the analyst after a close.
  it('keeps the folds that the page opened at the mount after a decision', async () => {
    vi.mocked(getCampaign).mockResolvedValue(CAMPAIGN_WAITS);
    vi.mocked(getCampaignCloseScope).mockResolvedValue({ alerts: 0, rules: 0, capped: false });
    vi.mocked(closeCampaign).mockResolvedValue(CAMPAIGN_CLOSED);
    mount();
    await screen.findByTestId('campaign-header');
    expect(fold('Investigations')).toHaveAttribute('data-open', 'true');
    fireEvent.click(screen.getByRole('button', { name: 'Close with a reason' }));
    const dialog = screen.getByRole('dialog', { name: 'Close the campaign' });
    await waitFor(() => expect(within(dialog).getByRole('radio', { name: 'Test that is over' })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole('radio', { name: 'Test that is over' }));
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Close the campaign' })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close the campaign' }));
    await waitFor(() => expect(screen.getByTestId('campaign-decision')).toHaveAttribute('data-state', 'closed'));
    // The campaign holds a decision now, and the fold stays open.
    expect(fold('Investigations')).toHaveAttribute('data-open', 'true');
  });

  it('opens the Investigations fold of a decided campaign closed', async () => {
    // NEGATIVE CONTROL: the default at the mount still reads the decision.
    vi.mocked(getCampaign).mockResolvedValue(CAMPAIGN_CLOSED);
    mount();
    await screen.findByTestId('campaign-header');
    expect(fold('Investigations')).toHaveAttribute('data-open', 'false');
  });

  it('shows one alert row for each rule of each pair, the confirmed rules first, then by alerts', async () => {
    vi.mocked(getCampaign).mockResolvedValue({
      ...CAMPAIGN,
      events: {
        ...EVENTS,
        pairs: [
          PAIR,
          pair(TARGET.machineKey, 'net:192.0.2.30', {
            rules: [
              { name: 'ET POLICY SMB write', alerts: 2, firstAt: '2026-10-29T08:00:00Z', lastAt: '2026-10-29T08:05:00Z', verdict: 'needs_more_info' },
              { name: 'ET EXPLOIT PHP file upload', alerts: 1, firstAt: '2026-10-29T08:01:00Z', lastAt: '2026-10-29T08:01:00Z', verdict: 'true_positive' },
            ],
          }),
        ],
      },
    });
    mount();
    await screen.findByTestId('campaign-header');
    // Six distinct rule names: one rule is in both pairs.
    expect(within(fold('Alerts')).getByTestId('fold-alerts-detail')).toHaveTextContent(
      '3 confirmed rules, 3 other rules',
    );
    const table = within(openFold('Alerts')).getByTestId('campaign-alerts');
    const head = within(table).getAllByRole('columnheader').map((h) => h.textContent);
    expect(head).toEqual(['Rule', 'Alerts', 'From', 'To', 'First and last', 'Verdict']);
    const rows = within(table).getAllByTestId('alert-row');
    expect(rows.map((r) => [r.getAttribute('data-rule'), r.getAttribute('data-verdict')])).toEqual([
      ['ET EXPLOIT PHP file upload', 'true_positive'],
      ['ET SCAN Nmap', 'true_positive'],
      ['ET WEB PHP shell request', 'true_positive'],
      ['ET EXPLOIT PHP file upload', 'true_positive'],
      ['ET POLICY curl user agent', 'false_positive'],
      ['ET INFO HTTP request to a raw address', 'not_judged'],
      ['ET POLICY SMB write', 'needs_more_info'],
    ]);
    const first = rows[0];
    expect(first).toHaveTextContent('30');
    expect(within(first).getByRole('link', { name: 'actor-a' })).toHaveAttribute('href', '/hosts/agent%3Aactor-a');
    expect(within(first).getByRole('link', { name: 'web-1' })).toBeInTheDocument();
    expect(first).toHaveTextContent('2026-10-24 01:11 UTC');
    expect(first).toHaveTextContent('2026-10-24 01:19 UTC');
    // The verdict cell: the pill of the three verdicts, the dim words of a rule that no one judged.
    const verdict = (i: number) => within(rows[i]).getByTestId('alert-verdict');
    expect(verdict(0)).toHaveTextContent('True positive');
    expect(verdict(4)).toHaveTextContent('False positive');
    expect(verdict(6)).toHaveTextContent('Needs more info');
    expect(verdict(5)).toHaveTextContent('Not judged');
    expect(within(verdict(5)).getByText('Not judged').className).toContain('text-dim');
    // NEGATIVE CONTROL: a rule that no one judged wears no verdict pill.
    expect(verdict(5)).not.toHaveTextContent('True positive');
    // The machine beyond the first target has no party name, so its address reads.
    expect(within(rows[3]).getByRole('link', { name: '192.0.2.30' })).toBeInTheDocument();
  });

  it('shows the true positive findings with their hunt, impact and stage', async () => {
    mount();
    await screen.findByTestId('campaign-header');
    const table = within(openFold('Findings')).getByTestId('campaign-findings');
    const head = within(table).getAllByRole('columnheader').map((h) => h.textContent);
    expect(head).toEqual(['Time', 'Finding', 'Impact', 'Stage']);
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows.map((r) => r.getAttribute('data-testid'))).toEqual(['finding-run-shell']);
    const row = rows[0];
    expect(row).toHaveTextContent('2026-10-28 22:44:56 UTC');
    expect(within(row).getByRole('link', { name: 'Command execution through the web shell' })).toHaveAttribute(
      'href',
      '/investigation/run-shell',
    );
    expect(within(row).getByRole('link', { name: 'View hunt' })).toHaveAttribute('href', '/hunts/hunt-9');
    expect(within(row).getByTestId('impact-chip')).toHaveTextContent('Attack succeeded');
    expect(within(row).getByTestId('finding-stage')).toHaveTextContent('Action on the target');
    // NEGATIVE CONTROL: an alert investigation is no finding.
    expect(within(table).queryByTestId('finding-run-seed')).toBeNull();
  });

  it('renders no Alerts fold and no Findings fold with nothing to show', async () => {
    vi.mocked(getCampaign).mockResolvedValue({
      ...CAMPAIGN,
      members: CAMPAIGN.members.filter((m) => m.kind === 'alert'),
      events: { ...EVENTS, pairs: [pair(ACTOR.machineKey, TARGET.machineKey, { rules: [] })] },
    });
    mount();
    await screen.findByTestId('campaign-header');
    expect(screen.queryByTestId('fold-alerts')).toBeNull();
    expect(screen.queryByTestId('fold-findings')).toBeNull();
    expect(fold('Investigations')).toBeInTheDocument();
  });

  it('shows the machines, actors first, with coverage and the beyond mark', async () => {
    mount();
    await screen.findByTestId('campaign-header');
    const table = within(openFold('Machines')).getByTestId('campaign-parties');
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows[0]).toHaveAttribute('data-testid', `party-${ACTOR.machineKey}`);
    const actor = screen.getByTestId(`party-${ACTOR.machineKey}`);
    expect(within(actor).getByRole('link', { name: 'actor-a' })).toHaveAttribute('href', '/hosts/agent%3Aactor-a');
    expect(actor).toHaveTextContent('Actor');
    expect(actor).toHaveTextContent('192.0.2.11');
    expect(actor).toHaveTextContent('agent report');
    // The cell states the coverage in two words, with the sentence in the
    // hover. The table states the consequence of no agent once (objects-8).
    expect(within(actor).getByTestId('party-coverage')).toHaveTextContent('Agent');
    expect(within(actor).getByTestId('party-coverage')).toHaveAttribute('title', 'This machine has an agent.');
    const target = screen.getByTestId(`party-${TARGET.machineKey}`);
    expect(target).toHaveTextContent('network record');
    expect(within(target).getByTestId('party-coverage')).toHaveTextContent('No agent');
    expect(within(target).getByTestId('party-coverage')).toHaveAttribute(
      'title',
      'This machine has no agent. soc-ai cannot read processes or files on it.',
    );
    expect(screen.getAllByTestId('campaign-parties-no-agent')).toHaveLength(1);
    // NEGATIVE CONTROL: the first target carries no beyond mark.
    expect(within(target).queryByTestId('party-beyond')).toBeNull();
    const beyond = screen.getByTestId('party-net:192.0.2.30');
    expect(within(beyond).getByRole('link', { name: '192.0.2.30' })).toBeInTheDocument();
    expect(within(beyond).getByTestId('party-beyond')).toHaveTextContent('Beyond the first target');
    expect(beyond).toHaveTextContent('DHCP lease');
  });

  it('shows the investigations with their links, and leaves out the verdicts that differ', async () => {
    mount();
    await screen.findByTestId('campaign-header');
    const table = within(openFold('Investigations')).getByTestId('campaign-members');
    expect(within(table).getAllByRole('row')).toHaveLength(1 + 4);
    // NEGATIVE CONTROL: an investigation whose verdict differs is no row of this table.
    expect(within(table).queryByTestId('member-run-differs')).toBeNull();

    const seed = screen.getByTestId('member-run-seed');
    expect(seed).toHaveTextContent('2026-10-24 01:11:05 UTC');
    expect(seed).toHaveTextContent('Alert');
    expect(within(seed).getByRole('link', { name: 'ET EXPLOIT PHP file upload' })).toHaveAttribute(
      'href',
      '/investigation/run-seed',
    );
    expect(seed).toHaveTextContent('True positive');
    expect(within(seed).getByTestId('impact-chip')).toHaveTextContent('Attack attempted');
    expect(within(seed).getByTestId('member-stage')).toHaveTextContent('Attempt');
    expect(seed).toHaveTextContent('First confirmed attack');
    expect(within(seed).getByTestId('member-link-sentence')).toHaveTextContent(
      'This investigation is the first confirmed attack. It started the campaign.',
    );

    // A null impact and a null stage render nothing.
    const session = screen.getByTestId('member-run-session');
    expect(within(session).queryByTestId('impact-chip')).toBeNull();
    expect(within(session).getByTestId('member-stage').textContent).toBe('');
    expect(within(session).getByTestId('member-link-sentence')).toHaveTextContent(
      'This investigation shares a connection with the investigation "ET EXPLOIT PHP file upload".',
    );

    // A finding links to its investigation and to its hunt.
    const finding = screen.getByTestId('member-run-shell');
    expect(finding).toHaveTextContent('Finding');
    expect(within(finding).getByRole('link', { name: 'View hunt' })).toHaveAttribute('href', '/hunts/hunt-9');
    // NEGATIVE CONTROL: an alert investigation has no hunt link.
    expect(within(seed).queryByRole('link', { name: 'View hunt' })).toBeNull();

    // The actor sentence reads the machine name when the evidence names no machine.
    expect(within(screen.getByTestId('member-run-actor')).getByTestId('member-link-sentence')).toHaveTextContent(
      'The attacking machine actor-a is the source of this investigation and of the investigation "ET EXPLOIT PHP file upload".',
    );
  });

  it('filters the investigations by link', async () => {
    mount();
    await screen.findByTestId('campaign-header');
    const filter = within(openFold('Investigations')).getByTestId('members-filter');
    const buttons = within(filter).getAllByRole('button');
    expect(buttons.map((b) => b.textContent)).toEqual([
      'All 4',
      'First confirmed attack 1',
      'Same connection 1',
      'Same attacking machine 1',
      'Same records 1',
    ]);
    expect(within(filter).getByRole('button', { name: 'All 4' })).toHaveAttribute('aria-pressed', 'true');

    fireEvent.click(within(filter).getByRole('button', { name: 'Same connection 1' }));
    const table = screen.getByTestId('campaign-members');
    expect(within(table).getAllByRole('row')).toHaveLength(1 + 1);
    expect(within(table).getByTestId('member-run-session')).toBeInTheDocument();
    expect(within(filter).getByRole('button', { name: 'Same connection 1' })).toHaveAttribute('aria-pressed', 'true');

    fireEvent.click(within(filter).getByRole('button', { name: 'All 4' }));
    expect(within(table).getAllByRole('row')).toHaveLength(1 + 4);
  });

  it('opens the Investigations fold on a pick in the timeline, shows its investigations, and shows all again', async () => {
    const scroll = vi.fn();
    const proto = HTMLElement.prototype as { scrollIntoView?: (arg?: ScrollIntoViewOptions) => void };
    const before = proto.scrollIntoView;
    proto.scrollIntoView = scroll;
    try {
      mount();
      await screen.findByTestId('campaign-header');
      expect(fold('Investigations')).toHaveAttribute('data-open', 'false');
      // The first mark holds the three investigations of 2026-10-24 00:40 to 01:20.
      fireEvent.click(within(screen.getAllByTestId('timeline-mark')[0]).getByRole('button'));
      const members = fold('Investigations');
      expect(members).toHaveAttribute('data-open', 'true');
      // NEGATIVE CONTROL: a mark of the timeline does not open the Alerts fold.
      expect(fold('Alerts')).toHaveAttribute('data-open', 'false');
      expect(scroll).toHaveBeenCalledWith({ block: 'nearest', behavior: 'smooth' });
      expect(within(members).getByTestId('members-selection')).toHaveTextContent(
        'Showing 3 of 4 investigations: actor-a, 2026-10-24 00:40 to 01:20 UTC.',
      );
      const table = within(members).getByTestId('campaign-members');
      expect(within(table).getAllByRole('row').slice(1).map((r) => r.getAttribute('data-testid'))).toEqual([
        'member-run-seed',
        'member-run-session',
        'member-run-actor',
      ]);
      // NEGATIVE CONTROL: the finding of 2026-10-28 is out of the pick.
      expect(within(table).queryByTestId('member-run-shell')).toBeNull();
      // The link buttons count the investigations of the pick.
      const filter = within(members).getByTestId('members-filter');
      expect(within(filter).getAllByRole('button').map((b) => b.textContent)).toEqual([
        'All 3',
        'First confirmed attack 1',
        'Same connection 1',
        'Same attacking machine 1',
      ]);

      fireEvent.click(within(members).getByRole('button', { name: 'Show all investigations' }));
      expect(within(members).queryByTestId('members-selection')).toBeNull();
      expect(within(screen.getByTestId('campaign-members')).getAllByRole('row')).toHaveLength(1 + 4);
      // A cleared pick leaves the fold open.
      expect(fold('Investigations')).toHaveAttribute('data-open', 'true');
    } finally {
      proto.scrollIntoView = before;
    }
  });

  it('opens the Alerts fold on a machine picked on the attack graph, filters it, and scrolls to it', async () => {
    const scrolled: Element[] = [];
    const proto = HTMLElement.prototype as { scrollIntoView?: (arg?: ScrollIntoViewOptions) => void };
    const before = proto.scrollIntoView;
    proto.scrollIntoView = function (this: HTMLElement) {
      scrolled.push(this);
    };
    vi.mocked(getCampaign).mockResolvedValue({
      ...CAMPAIGN,
      events: {
        ...EVENTS,
        pairs: [
          PAIR,
          pair(TARGET.machineKey, 'net:192.0.2.30', {
            rules: [{ name: 'ET POLICY SMB write', alerts: 2, firstAt: '2026-10-29T08:00:00Z', lastAt: '2026-10-29T08:05:00Z', verdict: 'true_positive' }],
          }),
        ],
      },
    });
    try {
      mount();
      await screen.findByTestId('campaign-header');
      expect(fold('Alerts')).toHaveAttribute('data-open', 'false');
      fireEvent.click(screen.getByRole('button', { name: 'actor-a: show its alerts' }));
      const alerts = fold('Alerts');
      expect(alerts).toHaveAttribute('data-open', 'true');
      expect(scrolled).toEqual([alerts]);
      expect(within(alerts).getByTestId('alerts-selection')).toHaveTextContent('Showing 59 of 61 alerts: actor-a.');
      const rows = within(alerts).getAllByTestId('alert-row');
      expect(rows).toHaveLength(5);
      // NEGATIVE CONTROL: the rule between web-1 and 192.0.2.30 is out of the pick.
      expect(rows.map((r) => r.getAttribute('data-rule'))).not.toContain('ET POLICY SMB write');
      // NEGATIVE CONTROL: a machine pick does not open the Investigations fold.
      expect(fold('Investigations')).toHaveAttribute('data-open', 'false');
      fireEvent.click(within(alerts).getByRole('button', { name: 'Show all alerts' }));
      expect(within(alerts).queryByTestId('alerts-selection')).toBeNull();
      expect(within(alerts).getAllByTestId('alert-row')).toHaveLength(6);
      expect(fold('Alerts')).toHaveAttribute('data-open', 'true');
    } finally {
      proto.scrollIntoView = before;
    }
  });

  it('filters the Alerts fold to an arrow picked on the attack graph, and survives a runtime with no scroll', async () => {
    const proto = HTMLElement.prototype as { scrollIntoView?: unknown };
    const before = proto.scrollIntoView;
    proto.scrollIntoView = undefined;
    // A second investigation on another pair, so the pick of the arrow
    // removes a row. A pick that keeps each row selects nothing (walk 4,
    // objects-y5).
    vi.mocked(getCampaign).mockResolvedValue({
      ...CAMPAIGN,
      members: [...CAMPAIGN.members, { ...MEMBER, runId: 'run-other', sourceKey: TARGET.machineKey, targetKey: 'net:192.0.2.30' }],
    });
    try {
      mount();
      await screen.findByTestId('campaign-header');
      fireEvent.click(screen.getByRole('button', { name: 'actor-a to web-1: 47 alerts.' }));
      const alerts = fold('Alerts');
      expect(alerts).toHaveAttribute('data-open', 'true');
      expect(within(alerts).getByTestId('alerts-selection')).toHaveTextContent(
        'Showing 59 of 59 alerts: actor-a to web-1.',
      );
      // A second click on the arrow clears the pick. The fold stays open.
      fireEvent.click(screen.getByRole('button', { name: 'actor-a to web-1: 47 alerts.' }));
      expect(within(alerts).queryByTestId('alerts-selection')).toBeNull();
      expect(fold('Alerts')).toHaveAttribute('data-open', 'true');
    } finally {
      proto.scrollIntoView = before;
    }
  });

  it('opens the Investigations fold on a machine pick when the campaign has no Alerts fold', async () => {
    const earlier = earlierCampaign();
    vi.mocked(getCampaign).mockResolvedValue({
      ...earlier,
      members: [...earlier.members, { ...MEMBER, runId: 'run-other', sourceKey: ACTOR.machineKey, targetKey: 'net:192.0.2.30' }],
    });
    mount();
    await screen.findByTestId('campaign-header');
    expect(screen.queryByTestId('fold-alerts')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'web-1: show its alerts' }));
    const members = fold('Investigations');
    expect(members).toHaveAttribute('data-open', 'true');
    expect(within(members).getByTestId('members-selection')).toHaveTextContent(
      'Showing 4 of 5 investigations: web-1.',
    );
  });

  it('selects nothing and opens no fold on a machine pick that keeps each row', async () => {
    // Walk 4, objects-y5: the pick showed "4 of 4 investigations" and
    // scrolled the page. It removed nothing.
    vi.mocked(getCampaign).mockResolvedValue(earlierCampaign());
    mount();
    await screen.findByTestId('campaign-header');
    fireEvent.click(screen.getByRole('button', { name: 'web-1: show its alerts' }));
    expect(fold('Investigations')).toHaveAttribute('data-open', 'false');
    expect(screen.queryByTestId('members-selection')).toBeNull();
  });

  it('shows the related candidates', async () => {
    mount();
    await screen.findByTestId('campaign-header');
    const related = within(openFold('Related, not proven')).getByTestId('campaign-related');
    const nmi = screen.getByTestId('related-run-run-nmi');
    expect(nmi).toHaveTextContent('Needs more info');
    expect(within(nmi).getByRole('link', { name: 'ET POLICY SSH session' })).toHaveAttribute(
      'href',
      '/investigation/run-nmi',
    );
    expect(nmi).toHaveTextContent('192.0.2.10 to 192.0.2.20');
    // The time names what it is (M10): it is no event time.
    expect(nmi).toHaveTextContent(/Investigated 2026-\d\d-\d\d \d\d:\d\d/);
    const session = screen.getByTestId('related-session');
    expect(session).toHaveTextContent('actor-a to web-1 port 22: 14 events, 2026-10-23 03:10 to 03:40 UTC.');
    expect(within(session).getByRole('link', { name: 'web-1' })).toHaveAttribute('href', '/hosts/net%3A192.0.2.20');
    expect(screen.getByTestId('related-named')).toHaveTextContent(
      'cdn.example.test: named in 3 events of the campaign. No stored event shows a target in a connection to it.',
    );
    expect(related).toHaveTextContent(
      'soc-ai judged 41 alerts from a target as false positive. They are no part of the campaign.',
    );
    expect(screen.queryByTestId('related-empty')).toBeNull();
  });

  it('keeps the related fold for the false positive line alone, with no count', async () => {
    vi.mocked(getCampaign).mockResolvedValue({
      ...CAMPAIGN,
      related: { needsMoreInfo: [], sessions: [], named: [], falsePositiveFromTargets: 2 },
    });
    mount();
    await screen.findByTestId('campaign-header');
    // A count of 0 beside visible content would contradict it.
    expect(within(fold('Related, not proven')).queryByTestId('fold-related-count')).toBeNull();
    expect(openFold('Related, not proven')).toHaveTextContent(
      'soc-ai judged 2 alerts from a target as false positive. They are no part of the campaign.',
    );
  });

  it('shows the verdicts that differ with the sentence that the verdict stands', async () => {
    mount();
    await screen.findByTestId('campaign-header');
    openFold('Verdicts that differ');
    const row = screen.getByTestId('differs-run-differs');
    expect(row).toHaveTextContent('False positive');
    expect(within(row).getByRole('link', { name: 'ET POLICY curl user agent' })).toHaveAttribute(
      'href',
      '/investigation/run-differs',
    );
    expect(screen.getByTestId('differs-note')).toHaveTextContent(
      'This investigation is on a connection of the campaign. Its verdict stands.',
    );
  });

  it('says that an analyst included an investigation with another verdict', async () => {
    const differs = CAMPAIGN.members.find((m) => m.verdictDiffers)!;
    vi.mocked(getCampaign).mockResolvedValue({
      ...CAMPAIGN,
      members: CAMPAIGN.members.map((m) => (m === differs ? { ...m, included: true } : m)),
    });
    mount();
    await screen.findByTestId('campaign-header');
    openFold('Verdicts that differ');
    const row = screen.getByTestId(`differs-${differs.runId}`);
    expect(row).toHaveTextContent(
      'An analyst included this investigation. Its verdict stands.',
    );
    expect(screen.queryByTestId('differs-note')).toBeNull();
  });

  it('shows the detection record, lowest stage first', async () => {
    mount();
    await screen.findByTestId('campaign-header');
    const record = within(openFold('Detection record')).getByTestId('detection-record');
    const rows = within(record).getAllByRole('listitem');
    expect(rows.map((r) => r.getAttribute('data-testid'))).toEqual(['detection-attempt', 'detection-action']);
    expect(rows[0]).toHaveTextContent('Attempt');
    expect(rows[0]).toHaveTextContent('Alert saw it first. The verdict came 3m 19s after the event.');
    expect(rows[1]).toHaveTextContent('Action on the target');
    expect(rows[1]).toHaveTextContent('Scheduled hunt saw it first. The verdict came 2h 00m after the event.');
  });

  it('renders no fold whose list is empty', async () => {
    vi.mocked(getCampaign).mockResolvedValue({
      ...CAMPAIGN,
      earlierCampaign: null,
      stage: null,
      authorizations: [],
      members: CAMPAIGN.members.filter((m) => !m.verdictDiffers),
      related: { needsMoreInfo: [], sessions: [], named: [], falsePositiveFromTargets: 0 },
      detection: [],
    });
    mount();
    await screen.findByTestId('campaign-header');
    expect(screen.queryByTestId('campaign-authorizations')).toBeNull();
    expect(screen.queryByTestId('fold-related')).toBeNull();
    expect(screen.queryByTestId('fold-differ')).toBeNull();
    expect(screen.queryByTestId('fold-detection')).toBeNull();
    expect(screen.queryByTestId('campaign-earlier')).toBeNull();
    expect(within(screen.getByTestId('campaign-header')).queryByTestId('campaign-stage')).toBeNull();
    // NEGATIVE CONTROL: the graphics and the folds with rows stay.
    expect(screen.getByTestId('stage-ladder')).toBeInTheDocument();
    expect(screen.getByTestId('attack-graph')).toBeInTheDocument();
    expect(fold('Alerts')).toBeInTheDocument();
    expect(fold('Findings')).toBeInTheDocument();
    expect(fold('Investigations')).toBeInTheDocument();
    expect(fold('Machines')).toBeInTheDocument();
  });

  it('names the campaign that holds a merged campaign, with a link', async () => {
    vi.mocked(getCampaign).mockResolvedValue({
      ...CAMPAIGN,
      status: 'merged',
      mergedInto: 3,
      earlierCampaign: null,
      authorizations: [],
      ladder: [],
      parties: [],
      waves: [],
      members: [],
      related: { needsMoreInfo: [], sessions: [], named: [], falsePositiveFromTargets: 0 },
      detection: [],
      graph: { edges: [] },
    });
    mount();
    const merged = await screen.findByTestId('campaign-merged');
    expect(merged).toHaveTextContent('This campaign is part of campaign 3.');
    expect(within(merged).getByRole('link', { name: 'campaign 3' })).toHaveAttribute('href', '/campaigns/3');
    expect(screen.getByTestId('campaign-state')).toHaveTextContent('Merged');
    // A merged campaign has empty lists. The page shows no graphic and no fold.
    expect(screen.queryByTestId('stage-ladder')).toBeNull();
    expect(screen.queryByTestId('attack-graph')).toBeNull();
    expect(screen.queryByTestId('campaign-timeline')).toBeNull();
    expect(screen.queryByRole('button', { expanded: false })).toBeNull();
    expect(screen.getByTestId('campaign-folds')).toBeEmptyDOMElement();
  });

  it('draws the page from a server of the earlier release with no graph', async () => {
    const { graph: _graph, ...earlier } = CAMPAIGN;
    vi.mocked(getCampaign).mockResolvedValue(earlier as typeof CAMPAIGN);
    mount();
    await screen.findByTestId('campaign-header');
    // The graph draws the machines with no arrow. The timeline reads the events.
    expect(screen.getAllByTestId('graph-node')).toHaveLength(3);
    expect(screen.getAllByTestId('graph-link').every((l) => l.getAttribute('data-related') === 'true')).toBe(true);
    expect(screen.getAllByTestId('timeline-mark').length).toBeGreaterThan(0);
  });

  it('draws the page from a server of the earlier release with none of the event fields', async () => {
    vi.mocked(getCampaign).mockResolvedValue(earlierCampaign());
    mount();
    await screen.findByTestId('campaign-header');
    // The header states no count facts, and the timeline and the Alerts fold do not render.
    expect(screen.queryByTestId('campaign-fact-confirmed')).toBeNull();
    expect(screen.queryByTestId('campaign-fact-stored')).toBeNull();
    expect(screen.queryByTestId('campaign-timeline')).toBeNull();
    expect(screen.queryByTestId('fold-alerts')).toBeNull();
    // The arrow reads its finding. The ladder states no headline and no evidence.
    expect(screen.getAllByTestId('graph-link-label').map((l) => l.textContent)).toEqual(['1 finding']);
    expect(screen.queryAllByTestId('ladder-headline')).toHaveLength(0);
    expect(screen.queryAllByTestId('ladder-evidence')).toHaveLength(0);
    // NEGATIVE CONTROL: the parts that the earlier server feeds stay.
    expect(screen.getByTestId('stage-ladder')).toBeInTheDocument();
    expect(screen.getAllByTestId('graph-node')).toHaveLength(3);
    expect(fold('Findings')).toBeInTheDocument();
    expect(fold('Investigations')).toBeInTheDocument();
    expect(screen.queryByText(/Could not load/)).toBeNull();
  });

  it('puts the fold of the leads and the hunts after the findings, with its two counts', async () => {
    vi.mocked(getCampaign).mockResolvedValue(CAMPAIGN_HUNTED);
    mount();
    await screen.findByTestId('campaign-header');
    const f = fold('Leads and hunts');
    expect(f).toHaveAttribute('data-testid', 'fold-leads-hunts');
    expect(f).toHaveAttribute('data-open', 'false');
    expect(fold('Findings').compareDocumentPosition(f) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(f.compareDocumentPosition(fold('Related, not proven')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // Two leads of the campaign and three hunts. The related lead counts in its own fold.
    expect(within(f).getByTestId('fold-leads-hunts-detail')).toHaveTextContent('2 leads, 3 hunts');
    const body = openFold('Leads and hunts');
    // The chart of the hunts leads the fold. The two lists follow it.
    const chart = within(body).getByTestId('campaign-hunt-marks');
    expect(chart.compareDocumentPosition(within(body).getByTestId('campaign-leads')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(within(body).getAllByTestId('hunt-mark')).toHaveLength(3);
  });

  it('lists a related lead under "Related, not proven" with the link to the lead', async () => {
    vi.mocked(getCampaign).mockResolvedValue(CAMPAIGN_HUNTED);
    mount();
    await screen.findByTestId('campaign-header');
    // One investigation that needs more info, one session, one named host and one related lead.
    expect(within(fold('Related, not proven')).getByTestId('fold-related-count')).toHaveTextContent('4');
    const row = within(openFold('Related, not proven')).getByTestId('related-lead-14');
    expect(row).toHaveTextContent('Lead 14: web-1 talks to a rare external address');
    expect(row).toHaveTextContent('This lead keeps normal handling.');
    expect(within(row).getByRole('link', { name: 'Open the lead' })).toHaveAttribute('href', '/leads/14');
    // NEGATIVE CONTROL: a lead of the campaign is no related candidate.
    expect(screen.queryByTestId('related-lead-12')).toBeNull();
  });

  it('keeps the related fold for a related lead alone', async () => {
    vi.mocked(getCampaign).mockResolvedValue({
      ...CAMPAIGN_HUNTED,
      related: { needsMoreInfo: [], sessions: [], named: [], falsePositiveFromTargets: 0 },
      hunts: [],
      leads: CAMPAIGN_HUNTED.leads?.filter((l) => l.related),
    });
    mount();
    await screen.findByTestId('campaign-header');
    expect(within(fold('Related, not proven')).getByTestId('fold-related-count')).toHaveTextContent('1');
    // No lead of the campaign and no hunt: the fold of the leads and the hunts does not render.
    expect(screen.queryByTestId('fold-leads-hunts')).toBeNull();
    expect(screen.queryByTestId('related-empty')).toBeNull();
  });

  it('renders no fold of the leads and the hunts for a server that sends neither', async () => {
    mount();
    await screen.findByTestId('campaign-header');
    expect(screen.queryByTestId('fold-leads-hunts')).toBeNull();
    // NEGATIVE CONTROL: the other folds stay.
    expect(fold('Findings')).toBeInTheDocument();
  });

  it('says no "run" and no "member" anywhere on the page', async () => {
    vi.mocked(getCampaign).mockResolvedValue({ ...CAMPAIGN, leads: CAMPAIGN_HUNTED.leads, hunts: CAMPAIGN_HUNTED.hunts });
    mount();
    await screen.findByTestId('campaign-header');
    // Open every fold, and show the tooltip of an arrow, of a machine and of a mark.
    for (const button of screen.getAllByRole('button', { expanded: false })) fireEvent.click(button);
    const texts: string[] = [];
    const take = () => {
      texts.push(document.body.textContent ?? '');
      for (const el of document.body.querySelectorAll('[aria-label], [title]')) {
        texts.push(el.getAttribute('aria-label') ?? '', el.getAttribute('title') ?? '');
      }
    };
    take();
    const arrow = screen.getByRole('button', { name: 'actor-a to web-1: 47 alerts.' });
    fireEvent.focus(arrow);
    take();
    fireEvent.blur(arrow);
    fireEvent.focus(screen.getByRole('button', { name: 'web-1: show its alerts' }));
    take();
    for (const mark of screen.getAllByTestId('timeline-mark')) {
      fireEvent.focus(within(mark).getByRole('button'));
      take();
    }
    for (const mark of screen.getAllByTestId('hunt-mark')) {
      fireEvent.focus(within(mark).getByRole('button'));
      take();
    }
    const all = texts.join('\n');
    // The scan reads the page: it holds the folds and the tooltips.
    expect(all).toContain('soc-ai proved: Action on the target');
    expect(all).toContain('This investigation is the first confirmed attack. It started the campaign.');
    expect(all).toContain('Lead of this campaign');
    expect(all).toContain('2 findings, 1 threat finding');
    const banned = /\b(run|runs|member|members)\b/gi;
    expect(all.match(banned)).toBeNull();
    // NEGATIVE CONTROL: the pattern finds the old words, and it leaves a longer word alone.
    expect('4 runs. View proof run. Member runs.'.match(banned)).toEqual(['runs', 'run', 'Member', 'runs']);
    expect('Runbooks rerun membership'.match(banned)).toBeNull();
  });

  it('answers an unknown id as not found, with no Retry', async () => {
    vi.mocked(getCampaign).mockRejectedValue(new ApiError('campaign_not_found', 404, 'campaign_not_found'));
    mount('/campaigns/99');
    expect(await screen.findByText('No such campaign')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
    expect(screen.getByRole('link', { name: /Back to campaigns/ })).toHaveAttribute('href', '/campaigns');
  });

  it('answers a non-integer id as not found and sends no request', async () => {
    mount('/campaigns/01BOGUS');
    expect(await screen.findByText('No such campaign')).toBeInTheDocument();
    expect(getCampaign).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
  });

  // NEGATIVE CONTROL: an outage is no 404. It keeps the error card and its Retry.
  it('keeps the error card and its Retry for another failure', async () => {
    vi.mocked(getCampaign).mockRejectedValueOnce(new ApiError('boom', 500));
    mount();
    expect(await screen.findByText('Could not load this campaign')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByTestId('campaign-header')).toBeInTheDocument();
  });

  it('shows the stale notice over the sections when the rebuild failed', async () => {
    vi.mocked(getCampaign).mockResolvedValue({ ...CAMPAIGN, stale: true });
    mount();
    await screen.findByTestId('campaign-header');
    const notice = screen.getByRole('status');
    expect(notice).toHaveTextContent('This data is from');
    expect(notice).toHaveTextContent('soc-ai retries automatically.');
    expect(notice.compareDocumentPosition(screen.getByTestId('campaign-header')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  // C11 (usability study 2026-11-22): the header mixed the past decision and
  // the open question. The bar of a decision sits in "Decision in force". The
  // bar of a campaign with no decision sits in "Waits on the analyst".
  it('puts the decision bar in the row of its state and shows the answer of Open again', async () => {
    vi.mocked(getCampaign).mockResolvedValue(CAMPAIGN_CLOSED);
    vi.mocked(getCampaignCloseScope).mockResolvedValue({ alerts: 2, rules: 1, capped: false });
    vi.mocked(reopenCampaign).mockResolvedValue(CAMPAIGN_WAITS);
    mount();
    const bar = await screen.findByTestId('campaign-decision');
    expect(bar).toHaveAttribute('data-state', 'closed');
    const decisionRow = screen.getByTestId('campaign-row-decision');
    const waitsRow = screen.getByTestId('campaign-row-waits');
    expect(decisionRow).toHaveTextContent('Decision in force');
    expect(decisionRow.contains(bar)).toBe(true);
    // The chip is in the head in each state (decision D-13 of the dogfood of 1.6.2).
    expect(within(decisionRow).queryByTestId('campaign-state')).toBeNull();
    expect(screen.getByTestId('campaign-state')).toHaveTextContent('Closed');
    // The acknowledgement of the close failed for 2 alerts. The button of the
    // rest sits in the aside, and the aside does not say that nothing waits
    // (review R18). Needs you counts no closed campaign, so the aside reads
    // "Follow-up" with a secondary button and the rail is neutral (review
    // 2026-12-06, objects-r1).
    const rest = await within(waitsRow).findByTestId('campaign-acknowledge-rest');
    expect(rest).toHaveTextContent('Acknowledge the remaining alerts');
    expect(rest).toHaveAttribute('data-variant', 'secondary');
    // AcknowledgeRest reports its state to the header in an effect, and the
    // label of the aside follows that state. Wait for it on a loaded runner.
    await waitFor(() => expect(screen.getByTestId('campaign-row-waits')).toHaveTextContent('Follow-up'));
    expect(waitsRow).not.toHaveTextContent('Waits on the analyst');
    expect(waitsRow).toHaveAttribute('data-waits', 'false');
    expect(screen.getByTestId('campaign-header')).toHaveAttribute('data-tone', 'neutral');
    expect(within(decisionRow).queryByTestId('campaign-acknowledge-rest')).toBeNull();
    expect(within(waitsRow).queryByTestId('campaign-nothing-waits')).toBeNull();
    fireEvent.click(within(bar).getByRole('button', { name: 'Open again' }));
    fireEvent.click(within(screen.getByTestId('campaign-reopen-confirm')).getByRole('button', { name: 'Open again' }));
    expect((await screen.findByText(/^This campaign waits on your decision since/)).textContent).toBe(
      'This campaign waits on your decision since 2026-10-24 00:40 UTC.',
    );
    expect(screen.getByTestId('campaign-decision')).toHaveAttribute('data-state', 'waits');
    // The bar moved to the row of the wait, with the write buttons, and the
    // row of the decision says that none is in force.
    expect(screen.getByTestId('campaign-row-waits').contains(screen.getByTestId('campaign-decision'))).toBe(true);
    expect(within(screen.getByTestId('campaign-row-decision')).getByTestId('campaign-no-decision')).toHaveTextContent(
      'None. The campaign has no decision.',
    );
    expect(within(screen.getByTestId('campaign-row-decision')).queryByTestId('campaign-state')).toBeNull();
    expect(screen.queryByTestId('campaign-nothing-waits')).toBeNull();
  });

  // C4: one chip stated the decision, and no line said whether the activity
  // goes on. The row "Activity" states the status, the period and the age of
  // the last event for a campaign with a decision too.
  it('states the activity beside the decision of a closed campaign', async () => {
    vi.mocked(getCampaign).mockResolvedValue({ ...CAMPAIGN_CLOSED, endsAt: '2026-11-07T14:09:00Z' });
    mount(WITH_ACTIVITY);
    const row = await screen.findByTestId('campaign-row-activity');
    expect(row).toHaveTextContent('Activity');
    // The row "Ends" states that the activity period is open. The word
    // "Open" stood beside the decision "Closed" (decision D-12).
    expect(within(row).getByTestId('campaign-activity')).toHaveTextContent('2026-11-07 14:09 UTC if no new event comes');
    expect(within(row).queryByTestId('campaign-activity-state')).toBeNull();
    expect(within(row).getByTestId('campaign-period')).toHaveTextContent('2026-10-24 00:40 to 2026-10-28 22:44 UTC');
    expect(within(row).getByTestId('campaign-last-event')).toHaveTextContent(/^\d+ days ago$/);
    expect(within(row).getByTestId('campaign-last-event').closest('div')).toHaveTextContent(/^Last event\d+ days ago$/);
    expect(screen.getByTestId('campaign-state')).toHaveTextContent('Closed');
  });

  // C6: Access showed after Action on the target. The order line takes the
  // inferred time of a stage that a later stage holds, and each decision.
  it('states the order of events with the times, oldest first', async () => {
    vi.mocked(getCampaign).mockResolvedValue(CAMPAIGN_CLOSED);
    mount(WITH_ACTIVITY);
    const steps = within(await screen.findByTestId('campaign-order')).getAllByTestId('campaign-order-step');
    // The hover holds the time of each step. The step of the decision in
    // force shows no time on the line: the receipt states it (seams Y3).
    const times = steps.map((s) => Date.parse(`${s.getAttribute('title')!.match(/\d{4}-\d\d-\d\d \d\d:\d\d/)![0].replace(' ', 'T')}Z`));
    expect([...times].sort((a, b) => a - b)).toEqual(times);
    const types = steps.map((s) => s.getAttribute('data-type'));
    expect(types.filter((t) => t === 'stage').length).toBeGreaterThan(0);
    // The two closes and the reopen of the fixture follow the stages.
    expect(steps.filter((s) => s.getAttribute('data-type') === 'decision').map((s) => s.textContent!.replace(/\d{4}.*$/, '').trim())).toEqual([
      'Closed',
      'Opened again',
      'Closed',
    ]);
    expect(steps[steps.length - 1]).toHaveAttribute('aria-label', 'Closed at 2026-11-14 21:00 UTC.');
  });

  it('closes the campaign from the dialog and shows the closed bar', async () => {
    vi.mocked(getCampaign).mockResolvedValue(CAMPAIGN_WAITS);
    vi.mocked(getCampaignCloseScope).mockResolvedValue({ alerts: 1083, rules: 7, capped: false });
    vi.mocked(closeCampaign).mockResolvedValue(CAMPAIGN_CLOSED);
    mount();
    fireEvent.click(await screen.findByRole('button', { name: 'Close with a reason' }));
    const dialog = screen.getByRole('dialog', { name: 'Close the campaign' });
    await within(dialog).findByRole('checkbox');
    fireEvent.click(within(dialog).getByRole('radio', { name: 'Test that is over' }));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close the campaign' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(screen.getByTestId('campaign-decision')).toHaveAttribute('data-state', 'closed');
    expect(closeCampaign).toHaveBeenCalledWith(7, { reason: 'test_over', note: '', acknowledge: true });
  });

  // objects-x1: the campaign page had no way back, and after a decision it
  // offered no next item, while the page of an investigation did both.
  // shell-f2: the Campaigns list showed "Waits" and the campaign page only
  // the stage.
  it('wears the chip "Waits" beside the stage of a campaign that waits', async () => {
    vi.mocked(getCampaign).mockResolvedValue(CAMPAIGN_WAITS);
    mount();
    const header = await screen.findByTestId('campaign-header');
    const chips = within(header).getAllByTestId('campaign-state');
    expect(chips.map((c) => c.textContent)).toEqual(['Waits']);
    expect(chips[0]).toHaveAttribute('data-waits', 'true');
  });

  it('wears no "Waits" chip on a decided campaign', async () => {
    // NEGATIVE CONTROL: the decision chip shows once, in the head.
    vi.mocked(getCampaign).mockResolvedValue(CAMPAIGN_CLOSED);
    mount();
    const header = await screen.findByTestId('campaign-header');
    expect(within(header).getAllByTestId('campaign-state').map((c) => c.textContent)).toEqual(['Closed']);
  });

  it('leads back to the Campaigns list', async () => {
    mount();
    const back = await screen.findByTestId('campaign-back');
    expect(back).toHaveTextContent('Campaigns');
    expect(back).toHaveAttribute('href', '/campaigns');
  });

  it('offers the next item that waits after a close, and nothing before it', async () => {
    const waiting = (id: string, href: string, title: string) =>
      ({ type: href.startsWith('/campaigns/') ? 'campaign' : 'lead', id, title, detail: '', since: null, href }) as NeedsYouItem;
    vi.mocked(getNeedsYouItems).mockReset().mockResolvedValue({
      items: [waiting('7', '/campaigns/7', 'actor-a against web-1'), waiting('17', '/leads/17', 'Lead 17 on web-1')],
      total: 2,
    } as never);
    vi.mocked(getCampaign).mockResolvedValue(CAMPAIGN_WAITS);
    vi.mocked(getCampaignCloseScope).mockResolvedValue({ alerts: 1083, rules: 7, capped: false });
    vi.mocked(closeCampaign).mockImplementation(async () => {
      emitNeedsYouChanged();
      return CAMPAIGN_CLOSED;
    });
    mount();
    fireEvent.click(await screen.findByRole('button', { name: 'Close with a reason' }));
    // NEGATIVE CONTROL: no bar before the decision.
    expect(screen.queryByTestId('next-waits-bar')).toBeNull();
    // The campaign still waits in this read: the bar stays away.
    act(() => emitNeedsYouChanged());
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(1));
    expect(screen.queryByTestId('next-waits-bar')).toBeNull();
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [waiting('17', '/leads/17', 'Lead 17 on web-1')],
      total: 1,
    } as never);
    const dialog = screen.getByRole('dialog', { name: 'Close the campaign' });
    await within(dialog).findByRole('checkbox');
    fireEvent.click(within(dialog).getByRole('radio', { name: 'Test that is over' }));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close the campaign' }));
    expect(await screen.findByTestId('next-waits-title')).toHaveTextContent('Lead 17 on web-1');
    expect(within(screen.getByTestId('next-waits-bar')).getByRole('link', { name: 'Open' })).toHaveAttribute(
      'href',
      '/leads/17',
    );
  });

  it('opens one case from the dialog and shows the case bar', async () => {
    vi.mocked(getCampaign).mockResolvedValue(CAMPAIGN_CASE_READY);
    vi.mocked(getCampaignCaseScope).mockResolvedValue({
      title: 'soc-ai campaign: actor-a against web-1',
      alerts: 21,
      capped: false,
      skipped: { acknowledged: 3, escalated: 0, noAlert: 28 },
      existing: null,
    });
    vi.mocked(openCampaignCase).mockResolvedValue(CAMPAIGN_CASE);
    mount();
    fireEvent.click(await screen.findByRole('button', { name: 'Open one case' }));
    const dialog = screen.getByRole('dialog', { name: 'Open one case' });
    await within(dialog).findByTestId('case-alerts');
    fireEvent.click(within(within(dialog).getByTestId('case-actions')).getByRole('button', { name: 'Open one case' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(screen.getByTestId('campaign-decision')).toHaveAttribute('data-state', 'case');
    expect(openCampaignCase).toHaveBeenCalledWith(7, { note: '' });
  });

  it('lists the changes of the campaign in a fold, and has no fold with no changes', async () => {
    vi.mocked(getCampaign).mockResolvedValue(CAMPAIGN_CLOSED);
    const { unmount } = mount();
    await screen.findByTestId('campaign-header');
    expect(screen.getByTestId('fold-changes-count')).toHaveTextContent(String(CAMPAIGN_CLOSED.changes?.length));
    const changes = openFold('Changes');
    expect(within(changes).getAllByTestId('campaign-change')).toHaveLength(CAMPAIGN_CLOSED.changes?.length ?? 0);
    expect(screen.getAllByTestId('timeline-decision')).toHaveLength(3);
    unmount();
    vi.mocked(getCampaign).mockResolvedValue(CAMPAIGN);
    mount();
    await screen.findByTestId('campaign-header');
    expect(screen.queryByTestId('fold-changes')).toBeNull();
  });
});

// Review of the design refresh, X6. The read of an address kept the last
// campaign of the page on a failure, and while the read was on its way. After
// the link to the earlier campaign 3, the page showed campaign 7 under the
// address of campaign 3, with the decision of campaign 7. A 404 of campaign 3
// showed campaign 7. The page shows only the campaign of its address.
describe('CampaignDetail after a link to another campaign', () => {
  const heading = () => screen.queryByRole('heading', { name: 'actor-a against web-1' });
  const answer3 = (three: () => Promise<typeof CAMPAIGN>) =>
    vi.mocked(getCampaign).mockImplementation((id: number) => (id === 3 ? three() : Promise.resolve(CAMPAIGN)));
  const followEarlier = async () => {
    await screen.findByTestId('campaign-earlier');
    fireEvent.click(within(screen.getByTestId('campaign-earlier')).getByRole('link'));
  };
  const showsNothingOf7 = () => {
    expect(heading()).toBeNull();
    expect(screen.queryByTestId('campaign-header')).toBeNull();
    expect(screen.queryByText(/Refresh failed/)).toBeNull();
  };

  it('states that campaign 3 does not exist, and shows nothing of campaign 7', async () => {
    answer3(() => Promise.reject(new ApiError('campaign_not_found', 404, 'campaign_not_found')));
    mount();
    await followEarlier();
    expect(await screen.findByText('No such campaign')).toBeInTheDocument();
    expect(getCampaign).toHaveBeenLastCalledWith(3);
    showsNothingOf7();
  });

  it('states that the read of campaign 3 failed, with a Retry, and shows nothing of campaign 7', async () => {
    answer3(() => Promise.reject(new ApiError('boom', 500)));
    mount();
    await followEarlier();
    expect(await screen.findByText('Could not load this campaign')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
    showsNothingOf7();
  });

  it('shows the read of campaign 3 on its way, and nothing of campaign 7', async () => {
    answer3(() => new Promise(() => {}));
    mount();
    await followEarlier();
    expect(await screen.findByText('Reading the campaign')).toBeInTheDocument();
    showsNothingOf7();
  });

  it('NEGATIVE CONTROL: a failed read of campaign 7 keeps campaign 7 and states that the refresh failed', async () => {
    vi.mocked(getCampaign)
      .mockResolvedValueOnce({ ...CAMPAIGN, stale: true })
      .mockRejectedValue(new ApiError('boom', 500));
    mount();
    await screen.findByTestId('campaign-header');
    fireEvent.click(within(screen.getByRole('status')).getByRole('button'));
    expect(await screen.findByText(/Refresh failed/)).toBeInTheDocument();
    expect(heading()).toBeInTheDocument();
    expect(screen.queryByText('Could not load this campaign')).toBeNull();
  });
});

// C29 (usability study 2026-11-22): the campaign page had no tour.
describe('the campaign page tour', () => {
  it('finds every anchor it names', async () => {
    const { CAMPAIGN_TOUR } = await import('../tours/content');
    const { missingAnchors } = await import('../tours/testing');
    mount();
    await screen.findByTestId('campaign-timeline');
    expect(missingAnchors(CAMPAIGN_TOUR)).toEqual([]);
  });
});

/** The page that a link opens: it states the path and the router state that
 *  the link carried (triage-x4). */
function BackProbe() {
  const location = useLocation();
  return <div data-testid="back-probe">{`${location.pathname}|${JSON.stringify(location.state ?? null)}`}</div>;
}

describe('the back link of the campaign page (triage-x4)', () => {
  it('carries the state of a Back, so the list opens at its place', async () => {
    render(
      <MemoryRouter initialEntries={['/campaigns/7']}>
        <ShellProvider>
          <Routes>
            <Route path="/campaigns/:id" element={<CampaignDetail />} />
            <Route path="/campaigns" element={<BackProbe />} />
          </Routes>
        </ShellProvider>
      </MemoryRouter>,
    );
    fireEvent.click(await screen.findByTestId('campaign-back'));
    expect(await screen.findByTestId('back-probe')).toHaveTextContent('/campaigns|{"back":true}');
  });
});

// F11 (dogfood 2026-12-15): the record page under the chat did not read again
// after a press or an undo from a card. The lists listened to the event of a
// card, and the record pages did not, so the page showed the old state until a
// reload.
describe('CampaignDetail and a chat card', () => {
  it('reads the campaign again after a press of a card', async () => {
    // The event of a card tells Needs you too, and the next waits bar reads it.
    vi.mocked(getNeedsYouItems).mockReset().mockResolvedValue({ items: [], total: 0 } as never);
    mount();
    await screen.findByRole('heading', { name: 'actor-a against web-1' });
    const before = vi.mocked(getCampaign).mock.calls.length;
    act(() => emitChatActionDone());
    await waitFor(() => expect(vi.mocked(getCampaign).mock.calls.length).toBeGreaterThan(before));
  });
});
