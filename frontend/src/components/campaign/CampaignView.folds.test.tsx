// The folds of the campaign page (review 2026-12-05, objects-5 and objects-8).
//
// The analyst opened the Investigations fold, opened an investigation and
// pressed Back: every fold came back closed. Seven folds of equal weight said
// nothing about where the open work is.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { FINDINGS_FOLD_DETAIL, FOLD_WAITS_DECISION } from '../../lib/campaignWords';
import { CAMPAIGN, CAMPAIGN_CLOSED, CAMPAIGN_WAITS } from '../../test/campaign';
import type { CampaignDetail } from '../../lib/api';
import { CampaignView, openFromSearch, openToSearch } from './CampaignView';

function Probe() {
  const { search } = useLocation();
  return <output data-testid="search">{search}</output>;
}

function mount(c: CampaignDetail, entry = '/campaigns/7') {
  return render(
    <MemoryRouter initialEntries={[entry]}>
      <Routes>
        <Route
          path="/campaigns/:id"
          element={
            <>
              <CampaignView campaign={c} />
              <Probe />
            </>
          }
        />
      </Routes>
    </MemoryRouter>,
  );
}

describe('the open folds in the address', () => {
  it('reads and writes the list of open folds', () => {
    expect(openFromSearch(null)).toBeNull();
    const open = openFromSearch('investigations,changes,nonsense');
    expect(open?.investigations).toBe(true);
    expect(open?.changes).toBe(true);
    expect(open?.beyond).toBe(false);
    expect(openToSearch(open!)).toBe('investigations,changes');
  });

  it('writes a toggle to the address and opens the folds the address names', () => {
    const first = mount(CAMPAIGN);
    fireEvent.click(screen.getByRole('button', { name: 'Expand Investigations' }));
    expect(screen.getByTestId('search')).toHaveTextContent('?open=beyond%2Cinvestigations');
    first.unmount();
    // A Back to the address gives the same folds.
    mount(CAMPAIGN, '/campaigns/7?open=beyond%2Cinvestigations');
    expect(screen.getByTestId('fold-investigations')).toHaveAttribute('data-open', 'true');
    expect(screen.getByTestId('campaign-members')).toBeInTheDocument();
    // NEGATIVE CONTROL: a fold the address does not name stays closed.
    expect(screen.getByTestId('fold-machines')).toHaveAttribute('data-open', 'false');
  });
});

describe('the folds as one panel', () => {
  it('draws every fold in one panel', () => {
    mount(CAMPAIGN);
    const panel = screen.getByTestId('campaign-folds');
    for (const id of ['fold-alerts', 'fold-machines', 'fold-investigations']) {
      expect(panel).toContainElement(screen.getByTestId(id));
    }
  });

  it('marks the investigations of a campaign that waits on a decision', () => {
    mount({ ...CAMPAIGN_WAITS });
    const f = screen.getByTestId('fold-investigations');
    expect(within(f).getByTestId('fold-investigations-waits')).toHaveTextContent(FOLD_WAITS_DECISION);
    // Walk 3, objects-x15: a state, not an order.
    expect(FOLD_WAITS_DECISION).toBe('Waits on your decision');
    expect(f).toHaveAttribute('data-waits', 'true');
  });

  it('marks nothing on a closed campaign', () => {
    // NEGATIVE CONTROL: a decided campaign holds no decision that waits.
    mount(CAMPAIGN_CLOSED);
    expect(screen.queryByTestId('fold-investigations-waits')).toBeNull();
  });

  it('opens the fold of a campaign that waits on a decision', () => {
    mount({ ...CAMPAIGN_WAITS });
    expect(screen.getByTestId('fold-investigations')).toHaveAttribute('data-open', 'true');
  });

  it('keeps the fold of a closed campaign closed', () => {
    // NEGATIVE CONTROL: no decision waits, so no fold opens by itself.
    mount(CAMPAIGN_CLOSED);
    expect(screen.getByTestId('fold-investigations')).toHaveAttribute('data-open', 'false');
  });

  it('names what the count of the findings counts', () => {
    mount(CAMPAIGN);
    const f = screen.getByTestId('fold-findings');
    expect(within(f).getByTestId('fold-findings-detail')).toHaveTextContent(FINDINGS_FOLD_DETAIL);
  });
});
