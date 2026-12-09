import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { forbiddenWords } from '../../test/analystWords';
import { LINK, LINK_DIFFERS } from '../../test/campaign';
import { InvestigationCampaignStrip } from './InvestigationCampaignStrip';

function mount(campaign: Parameters<typeof InvestigationCampaignStrip>[0]['campaign']) {
  return render(
    <MemoryRouter>
      <InvestigationCampaignStrip campaign={campaign} />
    </MemoryRouter>,
  );
}

describe('InvestigationCampaignStrip decisions', () => {
  it('states a closed campaign', () => {
    mount({ ...LINK, decision: 'closed', waitsSince: null });
    expect(screen.getByTestId('investigation-campaign-sentence')).toHaveTextContent(
      'Part of the campaign actor-a against web-1. An analyst closed the campaign.',
    );
    expect(screen.getByTestId('campaign-state')).toHaveTextContent('Closed');
    expect(forbiddenWords(screen.getByTestId('investigation-campaign'))).toEqual([]);
  });

  it('states a campaign that waits as work', () => {
    mount({ ...LINK, decision: null, waitsSince: '2026-10-24T00:40:00Z' });
    expect(screen.getByTestId('investigation-campaign-sentence')).toHaveTextContent(
      'Part of the campaign actor-a against web-1.',
    );
    expect(screen.getByTestId('investigation-campaign-sentence')).not.toHaveTextContent('closed');
    // The word of the alert row chip: "Waits" (review 2026-12-05, triage-f4).
    expect(screen.getByTestId('campaign-state')).toHaveTextContent('Waits');
    expect(screen.getByTestId('campaign-state')).toHaveAttribute('data-waits', 'true');
  });

  it('states an ended campaign that waits as "Waits", the word of the alert row', () => {
    mount({ ...LINK, status: 'ended', decision: null, waitsSince: '2026-10-24T00:40:00Z' });
    expect(screen.getByTestId('campaign-state')).toHaveTextContent('Waits');
    expect(screen.getByTestId('campaign-state')).not.toHaveTextContent('Ended');
  });

  it('NEGATIVE CONTROL: a campaign that does not wait reads its state in the neutral tone', () => {
    mount({ ...LINK, decision: 'closed', waitsSince: null });
    expect(screen.getByTestId('campaign-state')).toHaveAttribute('data-waits', 'false');
    expect(screen.getByTestId('campaign-state')).not.toHaveTextContent('Waits');
  });

  it('links the campaign with the arrow of a place in the console', () => {
    mount({ ...LINK, decision: null, waitsSince: '2026-10-24T00:40:00Z' });
    const link = screen.getByRole('link', { name: 'Open the campaign' });
    expect(link).toHaveAttribute('href', `/campaigns/${LINK.id}`);
    expect(link.querySelector('.lucide-arrow-up-right')).toBeNull();
    expect(link.querySelector('.lucide-arrow-right')).not.toBeNull();
  });

  it('states an investigation beyond the authorization with the reason, in the place of the state chip', () => {
    mount({
      ...LINK,
      decision: 'authorized',
      state: 'authorized',
      beyondAuthorization: true,
      beyondWhy: 'machine',
      beyondMachine: { place: 'report', found: 'mainsrv', key: 'agent:m9', name: 'mainsrv', address: '10.20.30.5', carriers: 1 },
    });
    const strip = screen.getByTestId('investigation-campaign');
    expect(strip).toHaveAttribute('data-beyond', 'true');
    expect(screen.getByTestId('investigation-campaign-beyond')).toHaveTextContent('Beyond the authorization');
    expect(screen.getByTestId('investigation-campaign-beyond').className).toContain('text-danger');
    // The strip does not state "Authorized" for this investigation.
    expect(screen.queryByTestId('campaign-state')).toBeNull();
    expect(strip).not.toHaveTextContent('Authorized');
    expect(screen.getByTestId('investigation-campaign-sentence')).toHaveTextContent(
      'Part of the campaign actor-a against web-1. The authorization of the campaign does not cover this investigation.',
    );
    expect(screen.getByTestId('investigation-campaign-beyond-why')).toHaveTextContent(
      'The report names mainsrv. mainsrv is 10.20.30.5. The authorization does not list this machine.',
    );
    expect(forbiddenWords(strip)).toEqual([]);
  });

  it('keeps the state chip of an authorized campaign for an investigation inside the authorization', () => {
    // NEGATIVE CONTROL: an inside investigation, an older server and a
    // reason with no flag each keep the chip "Authorized".
    for (const link of [
      { ...LINK, decision: 'authorized' as const, state: 'authorized' as const, beyondAuthorization: false },
      { ...LINK, decision: 'authorized' as const, state: 'authorized' as const },
      { ...LINK, decision: 'authorized' as const, state: 'authorized' as const, beyondWhy: 'machine' as const },
    ]) {
      const { unmount } = mount(link);
      expect(screen.getByTestId('campaign-state')).toHaveTextContent('Authorized');
      expect(screen.getByTestId('investigation-campaign')).toHaveAttribute('data-beyond', 'false');
      expect(screen.queryByTestId('investigation-campaign-beyond')).toBeNull();
      expect(screen.queryByTestId('investigation-campaign-beyond-why')).toBeNull();
      expect(screen.getByTestId('investigation-campaign-sentence')).not.toHaveTextContent('does not cover');
      unmount();
    }
  });

  it('keeps the sentence of a verdict that differs, and states no decision for an older server', () => {
    // NEGATIVE CONTROL. An absent field claims no decision.
    mount(LINK_DIFFERS);
    expect(screen.getByTestId('investigation-campaign-sentence')).toHaveTextContent(
      'Same session as the campaign actor-a against web-1. The verdict differs.',
    );
    expect(screen.getByTestId('campaign-state')).toHaveAttribute('data-waits', 'false');
  });
});
