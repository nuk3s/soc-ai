// The lead row on a host page and on the Hunts page (dogfood 2026-10-06,
// hosts tier 3 and 4: "alert" twice on one lead card). The row states one
// sentence and no observation list, no source chip and no weight: the lead
// page holds them (review 2026-12-05, hunt-2 and hunt-8). These assertions
// moved here from components/HostClarity.test.tsx, a file of the host page,
// because the row is a component of the leads list (review 2026-12-06, N12).
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getLeads: vi.fn(),
  getNeedsYou: vi.fn(),
  getLeadCounts: vi.fn(),
}));

import { getLeadCounts, getLeads, getNeedsYou, type Lead } from '../lib/api';
import { leadCountsOf } from '../test/leadCounts';
import { LeadsStrip } from './LeadsStrip';
import { onRow } from '../test/rowNames';

const lead = (over: Partial<Lead>): Lead => ({
  id: 10,
  status: 'open',
  formed_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
  entities: [['host', '192.0.2.40']],
  kinds: ['alert'],
  weight_at_formation: 1.0,
  scope_count: 1,
  hunt_id: null,
  shadow: false,
  single_signal: false,
  observations: [
    {
      kind: 'alert',
      summary: 'Rule: true positive at 0.70',
      occurrences: 20,
      born_at: new Date().toISOString(),
      first_seen_at: null,
      source: 'alert',
      shadow: false,
    },
  ],
  ...over,
});

function mount() {
  render(
    <MemoryRouter>
      <LeadsStrip status="all" />
    </MemoryRouter>,
  );
}

describe('the lead row', () => {
  beforeEach(() => {
    vi.mocked(getNeedsYou).mockReset().mockRejectedValue(new Error('offline'));
  });

  it('says "alert" once, and states no weight', async () => {
    vi.mocked(getLeads).mockReset().mockResolvedValue([lead({})]);
    mount();
    const row = await screen.findByTestId('lead-10');
    expect(within(row).queryByTestId('lead-observation-source')).toBeNull();
    expect(row.textContent?.match(/\balert\b/g) ?? []).toHaveLength(1);
    expect(row.textContent).not.toMatch(/weight at formation|a lead forms at/);
  });

  // NEGATIVE CONTROL: the absent weight is not an empty row. The row names
  // the machine, and the words "Lead 10" are the link to the lead page.
  it('NEGATIVE CONTROL: names the machine and links the lead', async () => {
    vi.mocked(getLeads).mockReset().mockResolvedValue([lead({ kinds: ['novel_destination'] })]);
    mount();
    const row = await screen.findByTestId('lead-10');
    expect(row.textContent).toContain('192.0.2.40');
    expect(within(row).getByText('Lead 10').getAttribute('href')).toBe('/leads/10');
  });
});

// Review 2026-12-06. N9: the confirm of Hunt again set its primary at the
// right of the sentence and Cancel alone on the next line. hunt-7: the count
// of the active tab showed beside the heading that states it in words.
describe('the lead list after the review of 2026-12-06', () => {
  beforeEach(() => {
    vi.mocked(getNeedsYou).mockReset().mockRejectedValue(new Error('offline'));
  });

  it('puts the two controls of the Hunt again confirm together under a dim sentence', async () => {
    vi.mocked(getLeads)
      .mockReset()
      .mockResolvedValue([lead({ status: 'hunting', hunt_id: 'H-1', hunt_status: 'complete', hunt_outcome: 'clean' })]);
    mount();
    const row = await screen.findByTestId('lead-10');
    fireEvent.click(within(row).getByRole('button', { name: /^Hunt again: / }));
    const sentence = within(row).getByTestId('lead-hunt-again-confirm-10');
    expect(sentence.className).toContain('text-dim');
    const start = within(row).getByRole('button', { name: onRow('Start another hunt') });
    const cancel = within(row).getByRole('button', { name: onRow('Cancel') });
    expect(start.parentElement).toBe(cancel.parentElement);
    expect(sentence.contains(start)).toBe(false);
  });

  it('keeps the count of the active tab for a screen reader only', async () => {
    vi.mocked(getLeads).mockReset().mockResolvedValue([lead({})]);
    vi.mocked(getLeadCounts).mockReset().mockImplementation(async (q) => leadCountsOf(() => 1, q));
    mount();
    await screen.findByTestId('lead-10');
    await waitFor(() => expect(screen.getByTestId('leads-tab-count-all').className).toContain('sr-only'));
    // NEGATIVE CONTROL: another tab shows its count.
    expect(screen.getByTestId('leads-tab-count-closed').className).not.toContain('sr-only');
  });
});
