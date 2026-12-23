// The one state chip of a campaign (DC1, round "decide once"). The campaign
// header showed "Open" above "admin closed this campaign", and the list and
// the Confirmed threats row showed "Open" beside "Closed".
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { CAMPAIGN_CASE, CAMPAIGN_CASE_PENDING, LINK } from '../../test/campaign';
import { CampaignStateChip } from './shared';
import { withLocalTime } from '../../lib/timeRange';

describe('CampaignStateChip', () => {
  it('states the decision in force, and only that', () => {
    render(<CampaignStateChip campaign={{ ...LINK, decision: 'closed', state: 'closed' }} />);
    const chip = screen.getByTestId('campaign-state');
    expect(chip.textContent).toBe('Closed');
    expect(chip).toHaveAttribute('data-waits', 'false');
    expect(chip).toHaveAttribute('title', 'An analyst closed this campaign, and new activity opens it again.');
    expect(screen.queryByText('Open')).toBeNull();
  });

  it('does not state that new activity opens a closed campaign that ended', () => {
    // Production 2026-11-19: campaigns 1 and 3 are closed and ended. An ended
    // campaign reads no grid and takes no new investigation, and the hover
    // text stated "new activity opens it again".
    render(<CampaignStateChip campaign={{ ...LINK, status: 'ended', decision: 'closed', state: 'closed' }} />);
    const chip = screen.getByTestId('campaign-state');
    expect(chip.textContent).toBe('Closed');
    expect(chip).toHaveAttribute(
      'title',
      'An analyst closed this campaign, and it ended. This campaign has no investigation event and no alert of a confirmed rule in the last 207 hours. New activity starts a new campaign.',
    );
  });

  it('states Open in the warning tone while the campaign waits', () => {
    // NEGATIVE CONTROL: a campaign with no decision, or one that an analyst
    // opened again, states the activity status as work.
    render(<CampaignStateChip campaign={{ ...LINK, decision: null, state: 'open' }} />);
    const chip = screen.getByTestId('campaign-state');
    expect(chip.textContent).toBe('Open');
    expect(chip).toHaveAttribute('data-waits', 'true');
    expect(chip).toHaveAttribute('data-tone', 'waits');
    expect(chip.getAttribute('title')).toMatch(/waits on your decision\.$/);
    // The hover text states the end rule: a later alert of a confirmed rule is activity.
    expect(chip).toHaveAttribute(
      'title',
      'This campaign has an investigation event or an alert of a confirmed rule in the last 207 hours, and it waits on your decision.',
    );
  });

  it('states Ended for a campaign whose activity stopped', () => {
    render(<CampaignStateChip campaign={{ ...LINK, status: 'ended', decision: null, state: 'ended' }} />);
    const chip = screen.getByTestId('campaign-state');
    expect(chip.textContent).toBe('Ended');
    expect(chip).toHaveAttribute(
      'title',
      'This campaign has no investigation event and no alert of a confirmed rule in the last 207 hours, and it waits on your decision.',
    );
  });

  it('reads the decision when the server sends no state', () => {
    render(<CampaignStateChip campaign={{ ...LINK, status: 'ended', decision: 'authorized' }} />);
    const chip = screen.getByTestId('campaign-state');
    expect(chip.textContent).toBe('Authorized');
    expect(chip).toHaveAttribute('data-state', 'authorized');
  });

  it('states the expiry of an authorization in one sentence of the hover text', () => {
    render(
      <CampaignStateChip
        campaign={{
          ...LINK,
          decision: 'authorized',
          state: 'authorized',
          authorization: { expiresAt: '2026-11-01T09:00:00Z', state: 'expired' },
        }}
      />,
    );
    const chip = screen.getByTestId('campaign-state');
    expect(chip.textContent).toBe('Authorized');
    expect(chip).toHaveAttribute(
      'title',
      withLocalTime('The authorization of this campaign expired 2026-11-01 09:00 UTC. A later event keeps normal handling.'),
    );
  });

  it('states an investigation that waits in the hover text only when one is beyond the authorization', () => {
    const authorization = { expiresAt: '2026-11-01T09:00:00Z', state: 'expired' as const };
    const base = { ...LINK, decision: 'authorized' as const, state: 'authorized' as const, authorization };
    // The count of a list row, and the list of the campaign page.
    const { unmount } = render(<CampaignStateChip campaign={{ ...base, beyond: 2 }} />);
    expect(screen.getByTestId('campaign-state')).toHaveAttribute(
      'title',
      withLocalTime('The authorization of this campaign expired 2026-11-01 09:00 UTC. 2 investigations beyond it wait on you.'),
    );
    unmount();
    const one = render(<CampaignStateChip campaign={{ ...base, authorization: null, beyond: [{}] }} />);
    expect(screen.getByTestId('campaign-state')).toHaveAttribute(
      'title',
      'An authorization covers this campaign. 1 investigation beyond it waits on you.',
    );
    one.unmount();
    // NEGATIVE CONTROL: a count of 0, an empty list and no count claim no wait.
    for (const beyond of [0, [], undefined, null]) {
      const view = render(<CampaignStateChip campaign={{ ...base, authorization: null, beyond }} />);
      expect(screen.getByTestId('campaign-state')).toHaveAttribute('title', 'An authorization covers this campaign.');
      view.unmount();
    }
  });

  it('states the time of the case in the hover text', () => {
    render(<CampaignStateChip campaign={CAMPAIGN_CASE} />);
    const chip = screen.getByTestId('campaign-state');
    expect(chip.textContent).toBe('Case');
    expect(chip).toHaveAttribute('title', withLocalTime('A Security Onion case holds this campaign since 2026-11-15 09:00 UTC.'));
    // The chip never cuts its word.
    expect(chip.className).not.toMatch(/truncate|line-clamp|text-ellipsis/);
  });

  it('states a pending request for a case as a campaign that waits', () => {
    // NEGATIVE CONTROL: a request with no readable answer is no decision.
    render(<CampaignStateChip campaign={CAMPAIGN_CASE_PENDING} />);
    const chip = screen.getByTestId('campaign-state');
    expect(chip).toHaveAttribute('data-state', 'open');
    expect(chip).toHaveAttribute('data-waits', 'true');
  });

  it('claims no wait for a server that sends no decision', () => {
    render(<CampaignStateChip campaign={LINK} />);
    const chip = screen.getByTestId('campaign-state');
    expect(chip.textContent).toBe('Open');
    expect(chip).toHaveAttribute('data-waits', 'false');
  });

  it('states a merged campaign as merged, never as its old decision', () => {
    render(<CampaignStateChip campaign={{ ...LINK, status: 'merged', decision: 'closed', state: 'merged' }} />);
    expect(screen.getByTestId('campaign-state').textContent).toBe('Merged');
  });
});
