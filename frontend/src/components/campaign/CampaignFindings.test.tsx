// Walk 3, objects-x13: the Findings fold showed the heads Impact and Stage
// over five empty cells. A column with no value in any row shows no head.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { MEMBERS } from '../../test/campaign';
import { CampaignFindings, findingRows } from './CampaignFindings';

const heads = () =>
  within(screen.getByTestId('campaign-findings'))
    .getAllByRole('columnheader')
    .map((h) => h.textContent);

describe('CampaignFindings', () => {
  it('hides the Impact and Stage columns when no finding holds a value', () => {
    const bare = findingRows(MEMBERS).map((m) => ({ ...m, impact: null, stage: null }));
    expect(bare.length).toBeGreaterThan(0);
    render(
      <MemoryRouter>
        <CampaignFindings members={bare} />
      </MemoryRouter>,
    );
    expect(heads()).toEqual(['Time', 'Finding']);
    expect(screen.queryByTestId('finding-stage')).toBeNull();
  });

  it('keeps the columns when a finding holds a value', () => {
    // NEGATIVE CONTROL.
    render(
      <MemoryRouter>
        <CampaignFindings members={MEMBERS} />
      </MemoryRouter>,
    );
    expect(heads()).toEqual(['Time', 'Finding', 'Impact', 'Stage']);
  });
});
