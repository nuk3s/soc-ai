// The Analytics tab, second pass of the visual dogfood of 1.6.2: the word for
// what a sweep read, the text of an open decision form and the read button.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAnalytic: vi.fn(),
  getAnalyticHits: vi.fn(),
  getHuntCatalog: vi.fn(),
}));

import { getAnalytic, getAnalyticHits, getHuntCatalog, type AnalyticDetail, type AnalyticHit } from '../lib/api';
import { ShellProvider } from '../shell/ShellContext';
import { onRow } from '../test/rowNames';
import { AnalyticHits } from './AnalyticHits';

const iso = (hours: number) => new Date(Date.now() - hours * 3_600_000).toISOString();
const receipts = (ids: string[]) => ({
  matched_ids: ids,
  matched_fields: ['event.code'],
  dry_run: { window_days: 30, fires: 2, entities: ['192.0.2.1'] },
  overlap: [],
  baseline: null,
  complete: true,
  missing: [],
});
const hit = (id: number, over: Partial<AnalyticHit> = {}): AnalyticHit => ({
  id,
  analytic_id: 'prior-connection-rate',
  analytic_title: 'A machine opens more connections than before',
  analytic_status: 'shadow',
  recorded_in_shadow: true,
  tier: 'shipped',
  entity_kind: 'host',
  entity_key: `192.0.2.${id}`,
  summary: 'It opened 9 connections.',
  state: 'hit',
  born_at: iso(id),
  first_seen_at: iso(id),
  receipts: receipts(['d-1', 'd-2']),
  read: false,
  lead_id: null,
  lead_label: null,
  lead_status: null,
  document_count: 2,
  occurrences: 1,
  missing: [],
  ...over,
});

async function show(hits: AnalyticHit[]) {
  vi.mocked(getAnalyticHits).mockResolvedValue({
    hits,
    counts: { all: hits.length, unread: hits.length, live: 0, shadow: hits.length },
  });
  render(
    <MemoryRouter initialEntries={['/hunts?tab=analytics']}>
      <ShellProvider>
        <AnalyticHits />
      </ShellProvider>
    </MemoryRouter>,
  );
  return screen.findByTestId(`analytic-hit-${hits[0].id}`);
}

beforeEach(() => {
  vi.mocked(getAnalytic).mockResolvedValue({ daily_limit: null } as unknown as AnalyticDetail);
  vi.mocked(getHuntCatalog).mockResolvedValue({ specs: [] } as never);
});

describe('HHC2-20: a hit counts events', () => {
  it('names the event ids beside the button and in the evidence', async () => {
    const card = await show([hit(1)]);
    expect(within(card).getByText('2 event ids')).toBeInTheDocument();
    fireEvent.click(within(card).getByRole('button', { name: onRow('Show evidence') }));
    const evidence = within(card).getByTestId('analytic-hit-evidence');
    expect(within(evidence).getByText('Matched events')).toBeInTheDocument();
    expect(card.textContent).not.toMatch(/document/i);
  });

  it('says one event id in the singular, and that a hit has none', async () => {
    await show([
      hit(1, { receipts: receipts(['d-1']) }),
      hit(2, { receipts: receipts([]), document_ids: [], document_count: 0 }),
      hit(3, { receipts: null, document_ids: [], document_count: 0 }),
    ]);
    expect(within(screen.getByTestId('analytic-hit-1')).getByText('1 event id')).toBeInTheDocument();
    const empty = screen.getByTestId('analytic-hit-2');
    fireEvent.click(within(empty).getByRole('button', { name: onRow('Show evidence') }));
    expect(within(empty).getByText('No event id.')).toBeInTheDocument();
    expect(within(screen.getByTestId('analytic-hit-3')).getByTestId('analytic-hit-no-ids').textContent).toBe(
      'soc-ai stored no event id for this hit.',
    );
  });
});

describe('HHC-38: the text of an open decision form', () => {
  it.each(['Approve analytic', 'Reject analytic'])('hides the effects of the buttons while %s is open', async (press) => {
    await show([hit(1)]);
    const group = screen.getByTestId('analytic-group-prior-connection-rate');
    const effects = () => within(group).queryByTestId('analytic-group-effects');
    expect(effects()).not.toBeNull();
    const button = within(group).getByRole('button', { name: onRow(press) });
    fireEvent.click(button);
    expect(effects()).toBeNull();
    // The form states its own effect, and the hover of the button keeps it.
    expect(within(group).getByTestId('analytic-decision-note').textContent).toMatch(/^The analytic /);
    expect(button.getAttribute('title')).toBeTruthy();
    fireEvent.click(within(group).getByRole('button', { name: onRow('Cancel') }));
    expect(effects()).not.toBeNull();
  });

  it('draws Mark read as a button, like Mark benign', async () => {
    await show([hit(1), hit(2, { recorded_in_shadow: false, analytic_status: 'live' })]);
    const read = within(screen.getByTestId('analytic-hit-1')).getByRole('button', { name: onRow('Mark read') });
    const benign = within(screen.getByTestId('analytic-hit-2')).getByRole('button', { name: onRow('Mark benign') });
    const border = benign.className.split(' ').filter((c) => !c.startsWith('disabled:'));
    expect(border).toContain('border');
    expect(read.className.split(' ')).toEqual(expect.arrayContaining(border));
  });
});
