// A lead whose hunt stopped (visual dogfood of 1.6.2, HHC-18).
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
import { STOPPED } from '../test/leadRow';
import { LeadStatePill } from './LeadStatePill';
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

describe('a stopped hunt (HHC-18)', () => {
  it('reads "Hunt stopped" in the chip and the cause in the sentence', async () => {
    const row = await mount(STOPPED);
    expect(within(row).getByTestId('lead-status').textContent).toBe('Hunt stopped');
    expect(within(row).getByTestId('lead-hunt-result-12').textContent).toBe(
      'Stopped with an error after 5 steps. The hunt could not read the grid.',
    );
    expect(row.textContent).not.toMatch(/hunt failed/i);
  });

  it('wears the same words on the lead page', () => {
    render(<LeadStatePill lead={STOPPED} />);
    const pill = screen.getByTestId('lead-status');
    expect(pill.textContent).toBe('Hunt stopped');
    expect(pill).toHaveAttribute('data-label', 'Hunt stopped');
  });
});
