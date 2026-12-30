// The state of a lead on the campaign page (lane hunts-and-leads, review 1):
// the fold of the leads and the fold "Related, not proven" print one word.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { CampaignLead } from '../../lib/api';
import { LEAD_COVERED, LEAD_NOT_HUNTED } from '../../lib/campaignWords';
import { CAMPAIGN_HUNTED } from '../../test/campaign';
import { CampaignLeadsHunts } from './CampaignLeadsHunts';
import { CampaignRelated } from './CampaignRelated';

const lead = (over: Partial<CampaignLead>): CampaignLead => ({
  id: 14,
  title: 'Lead 14: web-1',
  state: 'open',
  hunted: false,
  related: true,
  ...over,
});

function text(over: Partial<CampaignLead>, related: boolean): string {
  const leads = [lead({ ...over, related })];
  const { unmount } = render(
    <MemoryRouter>
      {related ? (
        <CampaignRelated related={CAMPAIGN_HUNTED.related} leads={leads} />
      ) : (
        <CampaignLeadsHunts
          leads={leads}
          hunts={[]}
          changes={[]}
          firstEvent={CAMPAIGN_HUNTED.firstEvent}
          lastEvent={CAMPAIGN_HUNTED.lastEvent}
        />
      )}
    </MemoryRouter>,
  );
  const found = screen.getByTestId(related ? 'related-lead-14' : 'campaign-lead-14').textContent ?? '';
  unmount();
  return found;
}

describe('P-09: the state word of a lead on the campaign page', () => {
  it.each([
    [{ state: 'hunting', hunted: true }, 'Hunted'],
    [{ state: 'open', hunted: true }, 'Hunted'],
    [{ state: 'hunting', hunted: false }, 'Hunting'],
    [{ state: 'open', hunted: false }, 'New'],
    [{ state: 'dismissed', hunted: true }, 'Closed'],
  ])('%j reads %s in both folds', (over, word) => {
    expect(text(over, true)).toContain(`Lead 14: web-1${word}This lead`);
    expect(text(over, false)).toContain(`Lead 14: web-1${word}`);
  });

  it('states no missing hunt over a hunt in progress', () => {
    const words = text({ state: 'hunting', hunted: false }, false);
    expect(words).not.toContain(LEAD_NOT_HUNTED);
    expect(words).not.toContain(LEAD_COVERED);
    // NEGATIVE CONTROL: a lead with no hunt states it.
    expect(text({ state: 'open', hunted: false }, false)).toContain(LEAD_NOT_HUNTED);
  });
});
