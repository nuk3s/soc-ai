// soc-ai reads at most 500 true positives that wait. The server marks a count
// that this limit cut (total_floor, matching_floor and investigations_floor),
// and the console stated 500 as the whole number.
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYouBlock } from '../components/NeedsYouBlock';
import { ToastProvider } from '../lib/toast';
import { countLine, needsYouChipBothWords } from './Investigations';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn() };
});
import {
  getNeedsYouCount,
  getNeedsYouItems,
  type NeedsYouCount,
  type NeedsYouItem,
  type NeedsYouItems,
} from '../lib/api';

const item = (id: string, over: Partial<NeedsYouItem> = {}): NeedsYouItem => ({
  type: 'investigation',
  id,
  title: `ET SCAN Example ${id}`,
  detail: 'The item waits.',
  since: new Date().toISOString(),
  href: `/investigation/${id}`,
  part: 'threat',
  ageGroup: 'week',
  verdict: 'true_positive',
  severity: 'high',
  ...over,
});
const TP = item('tp');
const NMI = item('nmi', { verdict: 'needs_more_info', severity: 'low' });
const RULE = item('r', { type: 'rule', part: 'housekeeping', verdict: 'false_positive', count: 2 });
const counts = (over: Record<string, number> = {}) => ({ campaign: 0, investigation: 500, lead: 0, rule: 0, alert_group: 0, ...over });
const FLOORS = { total_floor: true, matching_floor: true };

const COUNT: NeedsYouCount = {
  leads_needing_decision: 0,
  unread_shadow_hits: 0,
  untriaged_groups: 0,
  needs_more_info: 0,
  pending_actions: 500,
  campaigns: 0,
  investigations_waiting: 500,
  rules_waiting: 0,
  decisions: 500,
  threat_decisions: 500,
  housekeeping_decisions: 0,
  review: 0,
  total: 500,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
};

async function show(read: Partial<NeedsYouItems>, path = '/needs-you') {
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP, NMI], total: 500, matching: 500, unknown: [], ...read } as NeedsYouItems);
  render(
    <MemoryRouter initialEntries={[path]}>
      <ToastProvider>
        <NeedsYou />
      </ToastProvider>
    </MemoryRouter>,
  );
  return (await screen.findByTestId('needs-you-total')).textContent;
}
const chip = (type: string) => screen.getByTestId(`needs-you-filter-${type}`).textContent;

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
});
afterEach(cleanup);

describe('Needs you: a count that the limit of the read cut', () => {
  it('states the total as a minimum in the header and in the chip', async () => {
    expect(await show({ ...FLOORS, counts_by_type: counts() })).toBe('At least 500 decisions wait on you.');
    expect(chip('investigation')).toBe('Investigations500+');
  });

  it('marks the threat decisions alone when housekeeping waits too', async () => {
    const read = { ...FLOORS, items: [TP, RULE], total: 502, counts_by_type: counts({ rule: 2 }) };
    expect(await show(read)).toBe('At least 500 threat decisions and 2 housekeeping decisions wait on you.');
    expect(chip('rule')).toBe('Rules2');
  });

  it('marks both numbers of the sentence under a filter', async () => {
    const read = { ...FLOORS, counts_by_type: counts({ lead: 3 }), total: 503 };
    expect(await show(read, '/needs-you?type=investigation')).toBe('At least 500 of at least 503 items, of the type investigation.');
    cleanup();
    expect(await show(read, '/needs-you?range=30d')).toBe('At least 503 items, in the last 30 days.');
    cleanup();
    // The leads are whole. The total holds the investigations.
    const lead = item('4', { type: 'lead', verdict: null, severity: null });
    expect(await show({ ...read, items: [lead] }, '/needs-you?type=lead')).toBe('3 of at least 503 items, of the type lead.');
  });

  it('marks the heading of a group of true positives', async () => {
    await show({ ...FLOORS, counts_by_type: counts() });
    const headings = screen.getAllByTestId('needs-you-group-heading').map((h) => h.textContent);
    expect(headings).toEqual(['High · 1+', 'Low · 1']);
  });

  it('states the minimum in the line of the older items', async () => {
    const older = { days: 30, until: new Date(Date.now() - 30 * 86_400_000).toISOString(), investigations: 21, false_positives: 7 };
    await show({ ...FLOORS, counts_by_type: counts(), older });
    expect(screen.getByTestId('needs-you-older')).toHaveTextContent(
      'At least 21 investigations and 7 open false positives are older than 30 days.',
    );
  });

  // The press reads the investigations with the limit of the list, so it takes
  // the number that the list states and no more.
  describe('the offer to select the whole list', () => {
    const press = async (read: Partial<NeedsYouItems>, path?: string) => {
      await show(read, path);
      fireEvent.click(screen.getAllByTestId('needs-you-select')[0]);
      const button = await screen.findByTestId('select-all-matching');
      const offer = button.textContent;
      fireEvent.click(button);
      return [offer, screen.getByTestId('list-toolbar-selection').textContent];
    };
    const WITH_RULES = { items: [TP, RULE], counts_by_type: counts({ rule: 2 }), total: 502, matching: 502 };

    it('states the exact number of the press, and that more can wait', async () => {
      const [offer, selected] = await press({ ...FLOORS, ...WITH_RULES });
      expect(offer).toBe('Select all 502: 500 threat decisions and 2 rules');
      expect(selected).toContain('All 502 are selected: 500 threat decisions and 2 rules. More investigations can wait.');
      cleanup();
      const [one, oneSelected] = await press({ ...FLOORS, counts_by_type: counts() });
      expect(one).toBe('Select all 500 threat decisions');
      expect(oneSelected).toContain('All 500 threat decisions are selected. More investigations can wait.');
    });

    it.each(['?type=investigation', '?range=30d'])('names the list under the filter %s', async (query) => {
      const [offer, selected] = await press({ ...FLOORS, counts_by_type: counts() }, `/needs-you${query}`);
      expect(offer).toBe('Select all 500 items of this list');
      expect(selected).toContain('All 500 items of this list are selected. More investigations can wait.');
    });

    it('states a minimum when the press takes a type that the list could not read', async () => {
      for (const floors of [FLOORS, {}]) {
        const [offer, selected] = await press({ ...floors, counts_by_type: counts(), unknown: ['rule'] });
        expect(offer).toBe('Select all that match the filter, at least 500');
        expect(selected).toContain('At least 500 items that match the filter are selected.');
        cleanup();
      }
    });

    it('NEGATIVE CONTROL: a whole list states no more items', async () => {
      const [offer, selected] = await press(WITH_RULES);
      expect(offer).toBe('Select all 502: 500 threat decisions and 2 rules');
      expect(selected).toContain('All 502 are selected: 500 threat decisions and 2 rules.');
      expect(selected).not.toContain('More investigations');
    });
  });

  it('marks the counts of the menu before the list lands', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...COUNT, investigations_floor: true });
    vi.mocked(getNeedsYouItems).mockReturnValue(new Promise(() => {}));
    render(
      <MemoryRouter>
        <NeedsYou />
      </MemoryRouter>,
    );
    await waitFor(() => expect(chip('investigation')).toBe('Investigations500+'));
  });

  it('NEGATIVE CONTROL: a whole count and an older server show no minimum', async () => {
    for (const floors of [{ total_floor: false, matching_floor: false }, {}]) {
      expect(await show({ ...floors, counts_by_type: counts() })).toBe('500 decisions wait on you.');
      expect(chip('investigation')).toBe('Investigations500');
      expect(screen.getAllByTestId('needs-you-group-heading')[0]).toHaveTextContent(/^High · 1$/);
      cleanup();
    }
  });
});

describe('the bell and the Investigations list', () => {
  const block = (data: NeedsYouCount) => {
    render(
      <MemoryRouter>
        <NeedsYouBlock state={{ data, failed: false } as never} />
      </MemoryRouter>,
    );
    return within(screen.getByTestId('needs-you-part-investigations_waiting')).getByRole('link').textContent;
  };

  it('states the minimum in the line of the bell and marks its heading', () => {
    expect(block({ ...COUNT, investigations_floor: true })).toBe('At least 500 investigations wait on your decision');
    expect(screen.getByTestId('needs-you-page-link').textContent).toBe('Needs you500+');
    cleanup();
    // NEGATIVE CONTROL: the whole count.
    expect(block(COUNT)).toBe('500 investigations wait on your decision');
    expect(screen.getByTestId('needs-you-page-link').textContent).toBe('Needs you500');
  });

  it('states the minimum in the count line and in the chip with two windows', () => {
    const line = { total: 500, running: 0, truePositives: 500, range: 'all', replays: 0, includesReplays: false, narrowed: true };
    expect(countLine({ ...line, floor: true })).toBe(
      'At least 500 investigations match · 0 in progress · at least 500 true positives',
    );
    expect(countLine(line)).toBe('500 investigations match · 0 in progress · 500 true positives');
    expect(needsYouChipBothWords(3, 500, '24h', 'all', true)).toBe('3 in 24 hours · at least 500 at any age');
  });
});
