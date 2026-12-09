// The investigations table of a campaign holds five columns. The impact and
// the stage sit in the verdict cell (review 2026-12-05, objects-8). IMPACT and
// STAGE were empty on six of seven rows, took the width of the link sentence,
// and the table ran past the panel at 1100 px.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { CAMPAIGN } from '../../test/campaign';
import { CampaignMembers } from './CampaignMembers';

const heads = () =>
  within(screen.getByTestId('campaign-members'))
    .getAllByRole('columnheader')
    .map((h) => h.textContent);

describe('CampaignMembers columns', () => {
  it('holds five columns, with the impact and the stage in the verdict cell', () => {
    const members = CAMPAIGN.members.map((m, i) =>
      i === 0 ? { ...m, verdictDiffers: false, impact: 'attempted' as const, stage: 'attempt' as const } : m,
    );
    render(
      <MemoryRouter>
        <CampaignMembers members={members} parties={CAMPAIGN.parties} embedded />
      </MemoryRouter>,
    );
    expect(heads()).toEqual(['Event time', 'Type', 'Investigation', 'Verdict', 'Link']);
    const row = screen.getByTestId(`member-${members[0].runId}`);
    const cells = within(row).getAllByRole('cell');
    // The fourth cell holds the verdict, the impact and the stage.
    expect(within(cells[3]).getByTestId('member-stage')).toHaveTextContent('Attempt');
    expect(within(cells[3]).getByTestId('impact-chip')).toBeInTheDocument();
  });
});
