// The row "Waits on the analyst" of the campaign header states each write that
// waits on the campaign, from the facts of the campaign API, and never says
// that nothing waits while one waits (review of the design refresh, R18).
//
// (a) A closed campaign with alerts left to acknowledge showed the button
// "Acknowledge the remaining alerts" in the row "Decision in force", and the
// row "Waits on the analyst" read "Nothing of this campaign waits on you."
// An acknowledge changes no decision: it is a write that waits.
// (b) The banner of the investigations beyond the authorization counted each
// row of `beyond[]`, and stated "Its actions wait on you" for a row that the
// API marks `waits: false`.
import { render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../../lib/api')>('../../lib/api');
  return { ...actual, getCampaignCloseScope: vi.fn(), acknowledgeCampaign: vi.fn() };
});
import { getCampaignCloseScope, type CampaignChange, type CampaignDetail } from '../../lib/api';
import { DemoProvider } from '../../lib/demo';
import { BEYOND_RUN, CAMPAIGN_AUTHORIZED, CAMPAIGN_CLOSED, CLOSE_AT } from '../../test/campaign';
import { CampaignHeader } from './CampaignHeader';

const NOTHING = 'Nothing of this campaign waits on you.';

function mount(c: CampaignDetail) {
  return render(
    <DemoProvider demo={false}>
      <MemoryRouter>
        <CampaignHeader campaign={c} onShowBeyond={() => {}} />
      </MemoryRouter>
    </DemoProvider>,
  );
}

const waitsRow = () => screen.getByTestId('campaign-row-waits');
const decisionRow = () => screen.getByTestId('campaign-row-decision');

/** A campaign closed at CLOSE_AT. `asked`: the close asked for the
 *  acknowledgement. `ack`: the acknowledgement change after the close. */
function closedWith(asked: boolean, ack?: { alerts: number; failed: number }): CampaignDetail {
  const changes: CampaignChange[] = [
    { id: 8, type: 'decided', at: CLOSE_AT, detail: { decision: 'closed', reason: 'test_over', by: 'admin', acknowledge: asked } },
  ];
  if (ack) changes.unshift({ id: 9, type: 'acknowledged', at: '2026-11-14T21:01:30Z', detail: ack });
  return { ...CAMPAIGN_CLOSED, changes };
}

beforeEach(() => {
  vi.mocked(getCampaignCloseScope).mockReset().mockResolvedValue({ alerts: 0, rules: 0, capped: false });
});

describe('CampaignHeader: the remaining alerts of a close wait on the analyst', () => {
  it('puts the button in the row Waits on the analyst when the acknowledgement failed', async () => {
    vi.mocked(getCampaignCloseScope).mockResolvedValue({ alerts: 2, rules: 1, capped: false });
    mount(closedWith(true, { alerts: 1081, failed: 2 }));
    const button = await within(waitsRow()).findByTestId('campaign-acknowledge-rest');
    expect(button).toHaveTextContent('Acknowledge the remaining alerts');
    expect(within(decisionRow()).queryByTestId('campaign-acknowledge-rest')).toBeNull();
    await waitFor(() => expect(getCampaignCloseScope).toHaveBeenCalled());
    expect(waitsRow()).not.toHaveTextContent(NOTHING);
    // The rest of a close is a follow-up: Needs you counts no closed
    // campaign. The aside reads "Follow-up" with no amber, the button is
    // secondary, and the rail is neutral (review 2026-12-06, objects-r1).
    expect(waitsRow().firstElementChild).toHaveTextContent('Follow-up');
    expect(waitsRow()).toHaveAttribute('data-waits', 'false');
    expect(button).toHaveAttribute('data-variant', 'secondary');
    expect(screen.getByTestId('campaign-header')).toHaveAttribute('data-tone', 'neutral');
  });

  // NEGATIVE CONTROL: activity beyond an authorization still waits beside
  // the rest of a close. The aside then keeps the wait label and the button
  // is the primary.
  it('keeps the wait label when something else waits beside the rest', async () => {
    vi.mocked(getCampaignCloseScope).mockResolvedValue({ alerts: 5, rules: 1, capped: false });
    mount({ ...closedWith(false), status: 'open', beyond: [{ ...BEYOND_RUN, waits: true }] });
    const button = await within(waitsRow()).findByTestId('campaign-acknowledge-rest');
    expect(waitsRow().firstElementChild).toHaveTextContent('What waits on you');
    expect(waitsRow()).toHaveAttribute('data-waits', 'true');
    expect(button).toHaveAttribute('data-variant', 'primary');
  });

  it('puts the button with its count in the row when the close scope still counts alerts', async () => {
    vi.mocked(getCampaignCloseScope).mockResolvedValue({ alerts: 5, rules: 1, capped: false });
    mount(closedWith(false));
    const button = await within(waitsRow()).findByTestId('campaign-acknowledge-rest');
    expect(await within(button).findByTestId('campaign-acknowledge-count')).toHaveTextContent('5');
    expect(waitsRow()).not.toHaveTextContent(NOTHING);
  });

  it('claims nothing while the grid gives no count of the close scope', async () => {
    vi.mocked(getCampaignCloseScope).mockResolvedValue({ alerts: null, rules: null, capped: false });
    mount(closedWith(true, { alerts: 40, failed: 0 }));
    await waitFor(() =>
      expect(within(waitsRow()).getByTestId('campaign-acknowledge-unread')).toHaveTextContent(
        'soc-ai could not count the alerts that the close left to acknowledge.',
      ),
    );
    expect(waitsRow()).not.toHaveTextContent(NOTHING);
  });

  // NEGATIVE CONTROL: the acknowledgement followed the close with no failure,
  // and the scope counts no alert. Nothing waits, and the row says so.
  it('states that nothing waits when no alert remains', async () => {
    mount(closedWith(true, { alerts: 40, failed: 0 }));
    await waitFor(() => expect(within(waitsRow()).getByTestId('campaign-nothing-waits')).toHaveTextContent(NOTHING));
    expect(screen.queryByTestId('campaign-acknowledge-rest')).toBeNull();
  });
});

describe('CampaignHeader: the investigations beyond the authorization', () => {
  const second = { ...BEYOND_RUN, runId: 'run-beyond-2', label: 'ET SCAN on db-2' };

  it('shows no alarm for the rows that the API marks as no wait', async () => {
    mount({ ...CAMPAIGN_AUTHORIZED, beyond: [{ ...BEYOND_RUN, waits: false }, { ...second, waits: false }] });
    expect(screen.queryByTestId('campaign-beyond-banner')).toBeNull();
    expect(within(waitsRow()).getByTestId('campaign-nothing-waits')).toHaveTextContent(NOTHING);
  });

  it('counts only the rows that wait', async () => {
    mount({ ...CAMPAIGN_AUTHORIZED, beyond: [{ ...BEYOND_RUN, waits: true }, { ...second, waits: false }] });
    expect(within(waitsRow()).getByTestId('campaign-beyond-count')).toHaveTextContent(
      'Activity beyond the authorization: 1 investigation.',
    );
    expect(screen.queryByTestId('campaign-nothing-waits')).toBeNull();
  });

  // NEGATIVE CONTROL: an earlier server sends no `waits`. Each row then waits,
  // as before.
  it('counts each row of a server that sends no wait', async () => {
    mount({ ...CAMPAIGN_AUTHORIZED, beyond: [BEYOND_RUN, second] });
    expect(within(waitsRow()).getByTestId('campaign-beyond-count')).toHaveTextContent(
      'Activity beyond the authorization: 2 investigations.',
    );
    expect(screen.queryByTestId('campaign-nothing-waits')).toBeNull();
  });
});
