// The row Order of events shows on every campaign (browser walk of the merged
// console, 2026-11-23, O14). Campaign 2, merged into campaign 1, showed
// Activity, Decision in force and Waits on the analyst, and no row Order of
// events. The parts Activity and Order of events moved from the header to the
// fold "Activity and order of events" (walk 2026-12-06, objects-w4).
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../../lib/api')>('../../lib/api');
  return { ...actual, getCampaignCloseScope: vi.fn(), acknowledgeCampaign: vi.fn() };
});
import { getCampaignCloseScope, type CampaignDetail } from '../../lib/api';
import { DemoProvider } from '../../lib/demo';
import { HEADER_ROW, NO_ORDER } from '../../lib/campaignWords';
import { CAMPAIGN, CAMPAIGN_CLOSED } from '../../test/campaign';
import { CampaignActivity } from './CampaignActivity';
import { CampaignHeader } from './CampaignHeader';

/** Campaign 2 of the walk: merged into campaign 1, with no stage proven and
 *  no decision, no reopen and no hunt on record. */
const MERGED: CampaignDetail = {
  ...CAMPAIGN,
  id: 2,
  status: 'merged',
  mergedInto: 1,
  decision: null,
  stage: null,
  ladder: CAMPAIGN.ladder.map((s) => ({ ...s, reached: false, firstAt: null, heldBy: null })),
  changes: [],
  answers: [],
};

function mount(c: CampaignDetail) {
  return render(
    <DemoProvider demo={false}>
      <MemoryRouter>
        <CampaignHeader campaign={c} />
        <div data-testid="activity-fold-body">
          <CampaignActivity campaign={c} />
        </div>
      </MemoryRouter>
    </DemoProvider>,
  );
}

beforeEach(() => {
  vi.mocked(getCampaignCloseScope).mockReset().mockResolvedValue({ alerts: 0, rules: 0, capped: false });
});

describe('CampaignHeader: the row Order of events', () => {
  it('shows the row with None on a campaign with no step', () => {
    mount(MERGED);
    // The header is a Brief: each part has a caps label (design system,
    // 2026-12-05). The labels replace the terms of the old list.
    const rows = Array.from(screen.getByTestId('campaign-header').querySelectorAll('.label-caps')).map(
      (t) => t.textContent,
    );
    expect(rows).toEqual([HEADER_ROW.decision, HEADER_ROW.waits]);
    // The fold holds the two parts that left the header.
    const fold = screen.getByTestId('activity-fold-body');
    expect(Array.from(fold.querySelectorAll('.label-caps')).map((t) => t.textContent)).toEqual([
      HEADER_ROW.activity,
      HEADER_ROW.order,
    ]);
    expect(within(screen.getByTestId('campaign-header')).queryByTestId('campaign-row-order')).toBeNull();
    expect(within(screen.getByTestId('campaign-header')).queryByTestId('campaign-facts')).toBeNull();
    const order = screen.getByTestId('campaign-row-order');
    expect(within(order).getByTestId('campaign-order-none')).toHaveTextContent(NO_ORDER);
    expect(NO_ORDER).toBe('None.');
    expect(within(order).queryByTestId('campaign-order')).toBeNull();
  });

  it('lists the steps with no None on a campaign with steps', () => {
    // NEGATIVE CONTROL: the steps of a closed campaign stay, and None is absent.
    mount(CAMPAIGN_CLOSED);
    const order = screen.getByTestId('campaign-row-order');
    expect(within(order).getAllByTestId('campaign-order-step').length).toBeGreaterThan(0);
    expect(within(order).queryByTestId('campaign-order-none')).toBeNull();
  });

  // Seams Y3: the receipt of the brief states who, what and when. The order
  // line stated the time of the decision a second time, and the Changes fold
  // a third. A decision step now states its place in the order only.
  it('states the time of the decision once in the brief and the order line', () => {
    mount(CAMPAIGN_CLOSED);
    const stamp = '2026-11-14 21:00 UTC';
    expect(screen.getByTestId('campaign-decision-state')).toHaveTextContent(stamp);
    const steps = within(screen.getByTestId('campaign-row-order')).getAllByTestId('campaign-order-step');
    const decisions = steps.filter((s) => s.getAttribute('data-type') === 'decision');
    const decision = decisions[decisions.length - 1];
    expect(decision).toBeTruthy();
    expect(decision?.textContent).not.toContain('UTC');
    // The hover keeps the time for a reader of one step.
    expect(decision?.getAttribute('title')).toContain(stamp);
    // NEGATIVE CONTROL: an earlier decision and a stage step keep their time.
    expect(decisions[0].textContent).toMatch(/\d{4}-\d{2}-\d{2} \d{2}:\d{2}/);
    const stage = steps.find((s) => s.getAttribute('data-type') === 'stage');
    expect(stage?.textContent).toMatch(/\d{4}-\d{2}-\d{2} \d{2}:\d{2}/);
  });
});
