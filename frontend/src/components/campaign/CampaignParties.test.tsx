// Walk 3, objects-x13: the Machines fold showed the same value in Name and
// in Addresses for each machine with no name. The column Addresses goes when
// it repeats the name in each row.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { CampaignParty } from '../../lib/api';
import { CAMPAIGN } from '../../test/campaign';
import { CampaignParties } from './CampaignParties';

const heads = () =>
  within(screen.getByTestId('campaign-parties'))
    .getAllByRole('columnheader')
    .map((h) => h.textContent);

const mount = (parties: CampaignParty[]) =>
  render(
    <MemoryRouter>
      <CampaignParties parties={parties} />
    </MemoryRouter>,
  );

describe('CampaignParties', () => {
  it('drops the Addresses column when it repeats the name in each row', () => {
    const unnamed = CAMPAIGN.parties.map((p) => ({ ...p, name: null, addresses: [p.addresses[0] ?? '192.0.2.9'] }));
    mount(unnamed);
    expect(heads()).not.toContain('Addresses');
  });

  it('keeps the Addresses column when a machine has a name', () => {
    // NEGATIVE CONTROL.
    mount(CAMPAIGN.parties);
    expect(heads()).toContain('Addresses');
  });
});
