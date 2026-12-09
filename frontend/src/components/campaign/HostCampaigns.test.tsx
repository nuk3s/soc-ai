import { render, screen, within } from '@testing-library/react';
import type { ReactElement } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { HostCampaignRole } from '../../lib/api';
import { utcWindow } from '../../lib/timeRange';
import { forbiddenWords } from '../../test/analystWords';
import { HOST_CAMPAIGNS, THREAT_CAMPAIGN } from '../../test/campaign';
import { HostCampaigns } from './HostCampaigns';

function mount(node: ReactElement) {
  return render(<MemoryRouter>{node}</MemoryRouter>);
}

describe('HostCampaigns', () => {
  it('shows one line for each campaign of the machine: the stage, the title, the role, the period and the alerts', () => {
    mount(<HostCampaigns campaigns={HOST_CAMPAIGNS} />);
    const strip = screen.getByTestId('host-campaigns');
    expect(within(strip).getByRole('heading', { name: 'Campaigns' })).toBeTruthy();
    const lines = within(strip).getAllByTestId('host-campaign');
    expect(lines).toHaveLength(2);
    const [first, second] = lines;
    expect(within(first).getByRole('img')).toHaveAccessibleName('Stage reached: Action on the target, 4 of 5');
    expect(within(first).getByRole('link', { name: 'actor-a against web-1' })).toHaveAttribute('href', '/campaigns/7');
    expect(within(first).getByTestId('campaign-state').textContent).toBe('Open');
    expect(within(first).getByTestId('host-campaign-role').textContent).toBe('Target');
    expect(within(first).getByTestId('host-campaign-period').textContent).toBe(
      utcWindow(HOST_CAMPAIGNS[0].firstEvent, HOST_CAMPAIGNS[0].lastEvent),
    );
    expect(within(first).getByTestId('host-campaign-alerts').textContent).toBe('47 alerts');
    // A campaign with no stored events states no alert count.
    expect(within(second).getByRole('img')).toHaveAccessibleName('No proven stage');
    expect(within(second).getByTestId('campaign-state').textContent).toBe('Ended');
    expect(within(second).getByTestId('host-campaign-role').textContent).toBe('Actor and target');
    expect(within(second).queryByTestId('host-campaign-alerts')).toBeNull();
    // The title wraps. It is never cut.
    expect(within(first).getByRole('link', { name: 'actor-a against web-1' }).className).toContain('break-words');
    expect(forbiddenWords(strip)).toEqual([]);
  });

  // Walk 3, objects-x4: the list row read "0 alerts" and this line read
  // "903 alerts" for one campaign. Both now state the one phrase.
  it('states the alerts between the parties as the list row does', () => {
    mount(<HostCampaigns campaigns={[{ ...HOST_CAMPAIGNS[0], alerts: 903, partyAlerts: 0 }]} />);
    expect(screen.getByTestId('host-campaign-alerts').textContent).toBe('903 alerts, all outside the parties');
  });

  it('names each role in words', () => {
    const roles: [HostCampaignRole, string][] = [
      ['actor', 'Actor'],
      ['target', 'Target'],
      ['both', 'Actor and target'],
    ];
    for (const [role, word] of roles) {
      const { unmount } = mount(<HostCampaigns campaigns={[{ ...HOST_CAMPAIGNS[0], role }]} />);
      expect(screen.getByTestId('host-campaign-role').textContent).toBe(word);
      unmount();
    }
  });

  it('adds the authorized investigations from the confirmed threats of the host', () => {
    mount(<HostCampaigns campaigns={HOST_CAMPAIGNS} threats={[THREAT_CAMPAIGN]} />);
    const [first, second] = screen.getAllByTestId('host-campaign');
    expect(within(first).getByTestId('host-campaign-authorized').textContent).toBe('4 authorized');
    // The campaign waits, and its investigations do not: the decision chip
    // states the state of the campaign, and no line counts investigations
    // that wait on a decision.
    expect(within(first).queryByTestId('host-campaign-waiting')).toBeNull();
    expect(first.textContent).not.toMatch(/on a decision/);
    // NEGATIVE CONTROL. A campaign with no threat answer states no count.
    expect(within(second).queryByTestId('host-campaign-authorized')).toBeNull();
  });

  it('states one state chip for each campaign: the decision in force, else the status', () => {
    mount(
      <HostCampaigns
        campaigns={[
          { ...HOST_CAMPAIGNS[0], decision: null, waitsSince: '2026-10-24T00:40:00Z', state: 'open' },
          { ...HOST_CAMPAIGNS[1], decision: 'closed', waitsSince: null, state: 'closed' },
        ]}
      />,
    );
    const [waits, closed] = screen.getAllByTestId('host-campaign');
    const chip = within(waits).getByTestId('campaign-state');
    // The block states the activity by its period, so a campaign that waits
    // reads "Waits" in the warning tone (review 2026-12-06, objects-r3).
    expect(chip.textContent).toBe('Waits');
    expect(chip).toHaveAttribute('data-tone', 'waits');
    expect(chip).toHaveAttribute('data-waits', 'true');
    expect(within(closed).getAllByTestId('campaign-state').map((c) => c.textContent)).toEqual(['Closed']);
    expect(within(closed).queryByText('Ended')).toBeNull();
  });

  // NEGATIVE CONTROL. A server that sends no decision gets the status with
  // no wait: the console never claims that a campaign waits.
  it('claims no wait for a server that sends no decision', () => {
    mount(<HostCampaigns campaigns={HOST_CAMPAIGNS} />);
    for (const chip of screen.getAllByTestId('campaign-state')) {
      expect(chip).toHaveAttribute('data-waits', 'false');
    }
  });

  // NEGATIVE CONTROL. A machine in no campaign, and a server of an earlier
  // release, show no strip.
  it('renders nothing with no campaign', () => {
    for (const campaigns of [[], undefined]) {
      const { container, unmount } = mount(<HostCampaigns campaigns={campaigns} />);
      expect(container).toBeEmptyDOMElement();
      unmount();
    }
  });
});

describe('the window of the campaigns block', () => {
  // WI6: the block states its fixed window. The walk of production
  // 2026-11-23 (P12) found "every active campaign" above a campaign marked
  // Closed. The server lists each campaign of the machine that is not
  // withdrawn or merged, with any decision (soc_ai/campaigns/service.py,
  // campaigns_of_machine). The window is the word "all time" beside the
  // title, with the rule in its hover: the sentence repeated the fixed-window
  // rule of the facts line of the header (review 2026-12-06, objects-r5).
  const RULE =
    'Every campaign of this host that is not withdrawn or merged. The 24h and 7d buttons do not change this list.';

  it('states its fixed window in visible text, with the rule in the hover', () => {
    mount(<HostCampaigns campaigns={HOST_CAMPAIGNS} />);
    const scope = screen.getByTestId('host-campaigns-window');
    expect(scope.textContent).toBe('All time');
    expect(scope).toHaveAttribute('title', RULE);
    expect(screen.queryByText(/^Fixed window:/)).toBeNull();
  });

  it('states a window that holds a closed campaign', () => {
    const closed = { ...HOST_CAMPAIGNS[1], id: 9, title: 'actor-c against web-1', state: 'closed' as const };
    mount(<HostCampaigns campaigns={[HOST_CAMPAIGNS[0], closed]} />);
    const [, row] = screen.getAllByTestId('host-campaign');
    expect(within(row).getByTestId('campaign-state').textContent).toBe('Closed');
    const note = screen.getByTestId('host-campaigns-window').getAttribute('title') ?? '';
    expect(note).toBe(RULE);
    // NEGATIVE CONTROL: no word of the note claims that each campaign is active.
    expect(note).not.toMatch(/\bactive\b/);
  });
});
