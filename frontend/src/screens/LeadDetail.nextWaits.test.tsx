// hunt-x1 (review 2026-12-05): after a decision on the lead page the page was
// a dead end. The investigation page and the rule page offer the next item
// that waits in Needs you. The lead page now offers it too, and only after a
// decision that took the lead out of Needs you.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getLead: vi.fn(),
    getNeedsYou: vi.fn(),
    getNeedsYouItems: vi.fn(),
    getHunt: vi.fn(),
    listMachines: vi.fn(),
    keepLeadOpen: vi.fn(),
    closeLeadAsPromoted: vi.fn(),
  };
});
import {
  closeLeadAsPromoted,
  emitNeedsYouChanged,
  getHunt,
  getLead,
  getNeedsYou,
  getNeedsYouItems,
  keepLeadOpen,
  listMachines,
  type NeedsYouItem,
} from '../lib/api';
import { ShellProvider } from '../shell/ShellContext';
import { flushEffects } from '../test/flushEffects';
import { LeadDetail } from './LeadDetail';

const ago = (days: number) => new Date(Date.now() - days * 86_400_000).toISOString();

const LEAD = {
  id: 16,
  status: 'hunting',
  formed_at: ago(60),
  updated_at: ago(13),
  entities: [['host', '192.0.2.30']],
  kinds: ['alert'],
  weight_at_formation: 0.93,
  weight_now: 0,
  scope_count: 1,
  hunt_id: 'H-16',
  hunt_status: 'complete',
  hunt_outcome: 'threats',
  hunt_outcome_label: 'Threat found',
  hunt_count: 1,
  hunt_threat_count: 4,
  shadow: false,
  single_signal: false,
  dismissed_reason: null,
  dismissed_note: null,
  dismissed_by: null,
  dismissed_at: null,
  investigation_id: null,
  dismiss_reasons: ['other'],
  decisions: [],
  observations: [],
  hunts: [],
  promoted_findings: [
    {
      investigation_id: 'inv-f2',
      hunt_id: 'H-16',
      finding_ordinal: 1,
      finding_title: 'HTTP service runs id as root',
      promoted_by: 'avery',
      promoted_at: ago(60),
      status: 'complete',
      verdict: 'true_positive',
      confidence: 0.75,
    },
  ],
};

const item = (type: string, id: string, title: string, href: string) =>
  ({ type, id, title, detail: '', since: null, href }) as NeedsYouItem;

function mount() {
  return render(
    <MemoryRouter initialEntries={['/leads/16']}>
      <ShellProvider>
        <Routes>
          <Route path="/leads/:id" element={<LeadDetail />} />
        </Routes>
      </ShellProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getLead).mockResolvedValue(LEAD as never);
  vi.mocked(getHunt).mockRejectedValue(new Error('not asked'));
  vi.mocked(listMachines).mockResolvedValue([] as never);
  vi.mocked(getNeedsYou).mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 1, total: 1 } as never);
});

describe('the next item after a decision on the lead page', () => {
  it('offers the next item of Needs you after Close the lead', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [item('campaign', '16', 'Campaign 16 waits', '/campaigns/16')],
      total: 1,
    } as never);
    vi.mocked(closeLeadAsPromoted).mockImplementation(async () => {
      emitNeedsYouChanged();
      return LEAD as never;
    });
    mount();
    expect(screen.queryByTestId('next-waits-bar')).toBeNull();
    // Text queries: a role query over the whole lead page is slow under load.
    const close = await screen.findByText('Close the lead');
    // The bar listens for a change of Needs you from an effect. On a loaded
    // runner that effect runs after the page shows, so run it before the press.
    flushEffects();
    fireEvent.click(close);
    // A campaign that shares the id of the lead is another item.
    await waitFor(() => expect(screen.getByTestId('next-waits-title').textContent).toBe('Campaign 16 waits'));
    expect(within(screen.getByTestId('next-waits-bar')).getByText('Open').closest('a')?.getAttribute('href')).toBe(
      '/campaigns/16',
    );
  }, 15_000);

  it('NEGATIVE CONTROL: shows nothing after Keep open, while the lead still waits', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [item('lead', '16', 'Lead 16 on 192.0.2.30', '/leads/16'), item('lead', '17', 'Lead 17', '/leads/17')],
      total: 2,
    } as never);
    vi.mocked(keepLeadOpen).mockImplementation(async () => {
      emitNeedsYouChanged();
      return LEAD as never;
    });
    mount();
    const keep = await screen.findByText('Keep open');
    flushEffects();
    fireEvent.click(keep);
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByTestId('next-waits-bar')).toBeNull();
  }, 15_000);
});
