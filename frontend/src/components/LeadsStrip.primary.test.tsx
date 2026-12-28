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
import { LeadsStrip } from './LeadsStrip';

// ---------------------------------------------------------------------------
// Round 3, H5: the lead page and the hunt page of one lead offered different
// primaries. The Leads row, the lead page and the hunt page now call one
// function (lib/leadWords.ts leadPrimary). A lead whose newest hunt gave no
// answer asks for Hunt again first. Every address is a documentation address.
// ---------------------------------------------------------------------------

const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const hunted = (over: Partial<Lead>): Lead => ({
  id: 2,
  status: 'hunting',
  formed_at: iso(3_600_000),
  updated_at: iso(3_600_000),
  entities: [['host', '192.0.2.54']],
  kinds: ['off_hours'],
  weight_at_formation: 0.9,
  scope_count: 1,
  hunt_id: 'H2',
  hunt_status: 'complete',
  hunt_count: 1,
  hunt_outcome: 'no_answer',
  hunt_threat_count: 0,
  shadow: false,
  single_signal: false,
  observations: [],
  ...over,
});

const mount = (rows: Lead[]) => {
  vi.mocked(getLeads).mockResolvedValue(rows);
  return render(
    <MemoryRouter>
      <LeadsStrip status="all" />
    </MemoryRouter>,
  );
};

/** The names of the controls of a row, in their order. */
const controls = (row: HTMLElement) =>
  Array.from(row.querySelectorAll('a, button'))
    .map((el) => el.textContent?.trim())
    .filter((t): t is string => ['Hunt again', 'Dismiss', 'Read hunt'].includes(t ?? ''));

beforeEach(() => {
  vi.mocked(getLeads).mockReset();
  vi.mocked(getLeadCounts).mockReset().mockRejectedValue(new Error('not asked'));
  vi.mocked(getNeedsYou).mockReset().mockResolvedValue({
    unread_shadow_hits: 0,
    leads_needing_decision: 0,
    total: 0,
    lead_auto_hunt: false,
  });
});

describe('the primary of a lead row', () => {
  it('asks for Hunt again first when the newest hunt gave no answer', async () => {
    mount([hunted({})]);
    const row = await screen.findByTestId('lead-2');
    expect(controls(row)).toEqual(['Hunt again', 'Dismiss', 'Read hunt']);
    // Read hunt is a link with no button look.
    const read = within(row).getByRole('link', { name: /Read hunt/ });
    expect(read.className).not.toMatch(/bg-accent|border-strong/);
    expect(within(row).getByRole('button', { name: /^Hunt again: / }).className).toMatch(/bg-accent|border-strong/);
  });

  it('NEGATIVE CONTROL: a hunt that answered keeps Read hunt as the first act', async () => {
    mount([hunted({ id: 9, hunt_id: 'H9', hunt_outcome: 'threats', hunt_threat_count: 2 })]);
    const row = await screen.findByTestId('lead-9');
    expect(controls(row)).toEqual(['Read hunt', 'Dismiss', 'Hunt again']);
  });
});
