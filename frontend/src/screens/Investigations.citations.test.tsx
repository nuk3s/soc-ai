// Panel 1.6.2, M7: a row showed the confidence of a verdict and no word on the
// citations that are not in the evidence.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { InvestigationList, InvestigationRow } from '../lib/types';

const row = (over: Partial<InvestigationRow>): InvestigationRow => ({
  id: 'INV-1',
  name: 'ET POLICY Example Outbound Session',
  kind: 'suricata',
  subjectType: 'alert',
  verdict: 'true_positive',
  conf: 0.85,
  host: '10.20.30.5',
  dst: '10.40.50.7',
  status: 'complete',
  when: '2h ago',
  ts: new Date(Date.now() - 2 * 3_600_000).toISOString(),
  alertId: 'ev-1',
  isPrimary: true,
  fallback: false,
  ...over,
});

const list = (rows: InvestigationRow[]): InvestigationList => ({
  rows,
  total: rows.length,
  running: 0,
  truePositives: rows.length,
  totalAll: rows.length,
  active: false,
  limit: 50,
  offset: 0,
});

const listInvestigations = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  listInvestigations,
  listSavedViews: vi.fn().mockResolvedValue([]),
}));

import { Investigations } from './Investigations';

async function mount(over: Partial<InvestigationRow>) {
  listInvestigations.mockResolvedValue(list([row(over)]));
  render(
    <MemoryRouter initialEntries={['/investigations']}>
      <Investigations />
    </MemoryRouter>,
  );
  await screen.findByTestId('inv-name-INV-1');
}

beforeEach(() => listInvestigations.mockReset());

describe('the citations beside the confidence of a row', () => {
  it('states how many citations are not in the evidence, in the cell of the confidence', async () => {
    await mount({ citations: { resolved: 8, total: 13 } });
    const note = screen.getByTestId('inv-citations-INV-1');
    expect(note.textContent).toBe('5 of 13 citations are not in the evidence.');
    expect(note.querySelector('svg.text-warn')).not.toBeNull();
    expect(note.parentElement!.textContent).toMatch(/^0\.85/);
  });

  it('reads in the singular for one citation', async () => {
    await mount({ citations: { resolved: 3, total: 4 } });
    expect(screen.getByTestId('inv-citations-INV-1').textContent).toBe('1 of 4 citations is not in the evidence.');
  });

  it.each<[string, Partial<InvestigationRow>]>([
    ['each citation is in the evidence', { citations: { resolved: 4, total: 4 } }],
    ['the server sends no count', { citations: null }],
    ['the server is older', {}],
    ['the row has no confidence', { conf: null, citations: { resolved: 1, total: 4 } }],
  ])('NEGATIVE CONTROL: no note when %s', async (_why, over) => {
    await mount(over);
    expect(screen.queryByTestId('inv-citations-INV-1')).toBeNull();
  });
});
