// Dogfood 2, P-05 and E-17: "Campaign 1 Closed" wore the amber dot of Attempt
// and read as a campaign that waits.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { InvestigationCampaign } from '../../lib/api';
import { LINK } from '../../test/campaign';
import { CampaignChip } from './CampaignChip';

const mount = (over: Partial<InvestigationCampaign>) =>
  render(<MemoryRouter><CampaignChip campaign={{ ...LINK, stage: 'attempt', ...over }} /></MemoryRouter>);

describe('the stage dot of the campaign chip', () => {
  it.each(['closed', 'authorized', 'case'] as const)('is not on a campaign with the decision %s, and the hover keeps the stage', (decision) => {
    mount({ decision, state: decision });
    expect(screen.queryByTestId('campaign-chip-dot')).toBeNull();
    expect(screen.getByRole('link').title).toContain('Stage reached: Attempt');
  });

  it('is not on the chip of an investigation beyond the authorization: the campaign holds its decision', () => {
    mount({ decision: 'authorized', state: 'authorized', beyondAuthorization: true, beyondWaits: true });
    expect(screen.queryByTestId('campaign-chip-dot')).toBeNull();
  });

  it('NEGATIVE CONTROL: is on a campaign that waits, open or ended', () => {
    for (const state of ['open', 'ended'] as const) {
      const { unmount } = mount({ decision: null, status: state, state });
      expect(screen.getByTestId('campaign-chip-dot')).toBeInTheDocument();
      unmount();
    }
  });
});
