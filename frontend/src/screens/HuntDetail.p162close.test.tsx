// The closing of the lanes hunts-api and entity-page (dogfood of 1.6.2).
// HHC-20: a Re-run of an investigation failed, and the page showed the
// outcome of the earlier verdict beside a finding with no verdict. The card
// states the verdict that stands, and that a newer investigation gave none.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AboutInfo, HuntDetailData, HuntFinding } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunt: vi.fn(),
  getHuntChat: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getAbout: vi.fn(),
  getHunts: vi.fn(),
  getLead: vi.fn(),
  getEvent: vi.fn(),
}));

import { getAbout, getHunt, getHunts } from '../lib/api';
import { HuntDetail } from './HuntDetail';

const LINE = 'A newer investigation ended with no verdict. The earlier verdict stands.';

function finding(over: Partial<HuntFinding> = {}): HuntFinding {
  return {
    title: 'Suspect activity',
    detail: '5 events.',
    severity: 'medium',
    category: 'threat',
    hosts: ['10.20.50.41'],
    citations: ['tel-doc-00000001'],
    investigationId: 'inv-old',
    investigation: { id: 'inv-old', status: 'complete', verdict: 'needs_more_info', conf: 0.4 },
    investigationStatus: 'complete',
    verdict: 'needs_more_info',
    confidence: 0.4,
    pendingActions: 0,
    ...over,
  };
}

async function card(over: Partial<HuntFinding>) {
  const data = {
    id: 'H-1',
    objective: 'Hunt the lead',
    title: 'Hunt the lead',
    kind: 'chat',
    status: 'complete',
    narrative: 'Suspect activity.',
    findings: [finding(over)],
    charts: [],
    affectedHosts: [],
    mitreTechniques: [],
    recommendedActions: [],
    confidence: 0.6,
    startedBy: 'analyst1',
    elapsedLabel: '9s',
    elapsedSec: 9,
    ts: '2026-12-20T10:00:00Z',
    timeline: [],
    outcome: 'not_confirmed',
    outcome_label: 'Did not confirm a threat',
  } as unknown as HuntDetailData;
  vi.mocked(getHunt).mockResolvedValue(data);
  render(
    <MemoryRouter initialEntries={['/hunts/H-1']}>
      <Routes>
        <Route path="/hunts/:id" element={<HuntDetail />} />
      </Routes>
    </MemoryRouter>,
  );
  return screen.findByTestId('finding-investigation');
}

describe('the finding card after a failed Re-run (HHC-20)', () => {
  beforeEach(() => {
    vi.mocked(getAbout).mockResolvedValue({ sigma_authoring_enabled: false } as AboutInfo);
    vi.mocked(getHunts).mockResolvedValue([]);
  });

  it('states the verdict that stands and links the newer investigation', async () => {
    const line = await card({ failedInvestigationId: 'inv-new' });
    expect(within(line).getByTestId('finding-verdict')).toHaveTextContent(/needs more info/i);
    expect(within(line).getByTestId('finding-newer-failed')).toHaveTextContent(LINE);
    const links = within(line).getAllByRole('link').map((a) => [a.textContent, a.getAttribute('href')]);
    expect(links).toEqual([
      ['Open the investigation', '/investigation/inv-old'],
      ['Open the newer investigation', '/investigation/inv-new'],
    ]);
  });

  it('states the verdict of an investigation that failed, and offers no draft that the server refuses', async () => {
    // The server sends the status complete for a failed investigation that
    // holds a verdict. The block keeps how the investigation ended.
    vi.mocked(getAbout).mockResolvedValue({ sigma_authoring_enabled: true } as AboutInfo);
    const line = await card({
      investigationId: 'inv-new',
      investigation: { id: 'inv-new', status: 'error', verdict: 'true_positive', conf: 1 },
      verdict: 'true_positive',
      confidence: 1,
      verdictBy: 'analyst1',
      failedInvestigationId: null,
    });
    expect(within(line).getByTestId('finding-verdict')).toHaveTextContent(/true positive/i);
    expect(line).not.toHaveTextContent('no verdict');
    expect(within(line).getByRole('link')).toHaveAttribute('href', '/investigation/inv-new');
    expect(screen.queryByRole('button', { name: 'Open an investigation' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Draft detection' })).toBeNull();
  });

  it.each([
    ['inv-new', 0],
    [null, 1],
  ])('offers the draft of a true positive with the failed investigation %s: %i', async (id, count) => {
    vi.mocked(getAbout).mockResolvedValue({ sigma_authoring_enabled: true } as AboutInfo);
    await card({
      investigation: { id: 'inv-old', status: 'complete', verdict: 'true_positive', conf: 0.9 },
      verdict: 'true_positive',
      failedInvestigationId: id,
    });
    await vi.waitFor(() => expect(getAbout).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.queryAllByRole('button', { name: 'Draft detection' })).toHaveLength(count);
  });

  it.each([[null], [undefined]])('NEGATIVE CONTROL: states nothing more for %s', async (id) => {
    const line = await card({ failedInvestigationId: id });
    expect(within(line).queryByTestId('finding-newer-failed')).toBeNull();
    expect(line).not.toHaveTextContent('newer investigation');
  });
});
