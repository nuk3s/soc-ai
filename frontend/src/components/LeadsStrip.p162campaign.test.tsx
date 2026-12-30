// The filled button of a hunted lead of a campaign (visual dogfood of 1.6.2, HHC-37).
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getLeads: vi.fn(),
  getLeadCounts: vi.fn(),
  getNeedsYou: vi.fn(),
}));

import { getLeadCounts, getLeads, getNeedsYou, type Lead } from '../lib/api';
import { HUNTED, WAITS } from '../test/leadRow';
import { onRow } from '../test/rowNames';
import { LeadQueueDecision, leadQueueFacts } from './queue/LeadQueueDecision';
import { LeadsStrip } from './LeadsStrip';

const mount = async (lead: Lead) => {
  vi.mocked(getLeads).mockResolvedValue([lead]);
  render(
    <MemoryRouter>
      <LeadsStrip status="all" />
    </MemoryRouter>,
  );
  return screen.findByTestId(`lead-${lead.id}`);
};

beforeEach(() => {
  vi.mocked(getLeads).mockReset();
  vi.mocked(getLeadCounts).mockReset().mockRejectedValue(new Error('not asked'));
  vi.mocked(getNeedsYou)
    .mockReset()
    .mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0, lead_auto_hunt: false });
});

describe('the filled button of a hunted lead of a campaign (HHC-37)', () => {
  it('opens the campaign that waits, and Read hunt is a link after the acts', async () => {
    const row = await mount({ ...HUNTED, campaign: WAITS });
    const open = within(row).getByRole('link', { name: 'Open campaign 3: lead 12' });
    expect(open).toHaveAttribute('href', '/campaigns/3');
    expect(open).toHaveAttribute('data-variant', 'primary');
    const read = within(row).getByRole('link', { name: onRow('Read hunt') });
    expect(read).not.toHaveAttribute('data-variant', 'primary');
    for (const act of ['Dismiss', 'Hunt again']) {
      expect(within(row).getByRole('button', { name: onRow(act) })).toHaveAttribute('data-variant', 'quiet');
    }
  });

  it('NEGATIVE CONTROL: stays Read hunt for a campaign with a decision', async () => {
    const row = await mount({ ...HUNTED, campaign: { ...WAITS, decision: 'case', state: 'case' } });
    expect(within(row).queryByRole('link', { name: /^Open campaign/ })).toBeNull();
    expect(within(row).getByRole('link', { name: onRow('Read hunt') })).toHaveAttribute('data-variant', 'primary');
  });

  it('opens the campaign from the row of Needs you too', () => {
    const show = (campaign: Lead['campaign']) =>
      render(
        <MemoryRouter>
          <LeadQueueDecision lead={{ ...HUNTED, campaign }} onDismissed={() => {}} onClosed={() => {}} />
        </MemoryRouter>,
      );
    const first = show(WAITS);
    expect(screen.getByRole('link', { name: 'Open campaign 3: lead 12' })).toHaveAttribute('data-variant', 'primary');
    // The row holds the button alone. The open row states the campaign (P-14).
    expect(first.container.textContent).toBe('Open campaign 3');
    expect(leadQueueFacts({ ...HUNTED, campaign: WAITS })[0]).toContain(WAITS!.title);
    first.unmount();
    // NEGATIVE CONTROL: a campaign with a decision asks for no act.
    show({ ...WAITS, decision: 'case', state: 'case' });
    expect(screen.queryByRole('link', { name: /^Open campaign/ })).toBeNull();
  });
});
