// The campaign page links to the investigations that the campaign holds
// (CB5). The list reads `?campaign=`, asks the server for those runs, and
// shows the filter as a chip with the title of the campaign.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { InvestigationList, InvestigationRow } from '../lib/types';

const CAMPAIGN = {
  id: 2,
  title: 'opencode against 10.40.50.7',
  status: 'open' as const,
  stage: 'action' as const,
  differs: false,
};

const row = (over: Partial<InvestigationRow> = {}): InvestigationRow =>
  ({
    id: 'INV-1',
    name: 'ET EXPLOIT PHP shell request',
    kind: 'suricata',
    verdict: 'true_positive',
    conf: 0.85,
    host: '10.20.30.5',
    dst: '10.40.50.7',
    status: 'complete',
    when: '1h',
    ts: new Date().toISOString(),
    alertId: 'alert-1',
    isPrimary: true,
    campaign: CAMPAIGN,
    ...over,
  }) as InvestigationRow;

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
const listSavedViews = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  listInvestigations,
  listSavedViews,
}));

import { Investigations, campaignFromSearch } from './Investigations';

const mount = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Investigations />
    </MemoryRouter>,
  );

const lastQuery = () => listInvestigations.mock.calls[listInvestigations.mock.calls.length - 1][0];

beforeEach(() => {
  listInvestigations.mockReset().mockResolvedValue(list([row()]));
  listSavedViews.mockReset().mockResolvedValue([]);
});

describe('Investigations: the campaign filter', () => {
  it('asks the server for the investigations of one campaign and names it on the chip', async () => {
    mount('/investigations?campaign=2&range=all');
    await waitFor(() => expect(listInvestigations).toHaveBeenCalled());
    expect(lastQuery().campaign).toBe(2);
    // Every window: the campaign page counts every investigation of the campaign.
    expect(lastQuery().since).toBeUndefined();
    const chip = await screen.findByTestId('inv-campaign-filter');
    await waitFor(() => expect(chip.textContent).toContain('Campaign: opencode against 10.40.50.7'));
  });

  it('clears the filter from its chip', async () => {
    mount('/investigations?campaign=2&range=all');
    fireEvent.click(await screen.findByRole('button', { name: 'Clear the campaign filter' }));
    await waitFor(() => expect(lastQuery().campaign).toBeUndefined());
    expect(screen.queryByTestId('inv-campaign-filter')).toBeNull();
  });

  it('sends no campaign and shows no chip with no filter in the link', async () => {
    // NEGATIVE CONTROL.
    mount('/investigations?range=all');
    await waitFor(() => expect(listInvestigations).toHaveBeenCalled());
    expect(lastQuery().campaign).toBeUndefined();
    expect(screen.queryByTestId('inv-campaign-filter')).toBeNull();
  });

  it('reads only a whole positive number from the link', () => {
    expect(campaignFromSearch('?campaign=2')).toBe(2);
    expect(campaignFromSearch('?campaign=abc')).toBeNull();
    expect(campaignFromSearch('?campaign=0')).toBeNull();
    expect(campaignFromSearch('?campaign=1.5')).toBeNull();
    expect(campaignFromSearch('')).toBeNull();
  });
});
