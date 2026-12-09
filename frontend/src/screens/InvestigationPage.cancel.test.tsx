// Skeptic round 4: the investigation page offered no Cancel for an
// investigation in progress or stuck. Only the Alerts drawer passed the
// cancel to the report. An analyst who opened /investigation/<id> from Needs
// you or a link had no way to stop a hung investigation there.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getInvestigation: vi.fn(),
  cancelHunt: vi.fn(),
}));

// A stand-in for the report: it renders the cancel when the page passes one,
// as the running card and the stuck card of the report do.
vi.mock('./Investigation', () => ({
  Investigation: ({ inv, onCancelRun, cancelling }: { inv: Inv; onCancelRun?: () => void; cancelling?: boolean }) => (
    <div data-testid="investigation-report">
      <span>{inv.status}</span>
      {onCancelRun && (
        <button type="button" onClick={onCancelRun} disabled={cancelling}>
          Cancel the investigation
        </button>
      )}
    </div>
  ),
}));

import { cancelHunt, getInvestigation } from '../lib/api';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';
import { InvestigationPage } from './InvestigationPage';

const RUNNING: Inv = {
  id: 'INV-9',
  groupId: 'ev-9',
  name: 'ET SCAN Example Sweep',
  kind: 'alert',
  host: '192.0.2.10',
  ip: '198.51.100.7',
  verdict: null,
  conf: 0,
  rationale: '',
  summary: [],
  status: 'investigating',
  elapsedLabel: '40m',
  actions: [],
  timeline: [],
  nodes: [],
  edges: [],
  seedChat: [],
} as unknown as Inv;

function mount() {
  return render(
    <MemoryRouter initialEntries={['/investigation/INV-9']}>
      <ShellProvider>
        <ToastProvider>
          <Routes>
            <Route path="/investigation/:id" element={<InvestigationPage />} />
          </Routes>
        </ToastProvider>
      </ShellProvider>
    </MemoryRouter>,
  );
}

afterEach(() => {
  vi.mocked(getInvestigation).mockReset();
  vi.mocked(cancelHunt).mockReset();
});

describe('the cancel on the investigation page', () => {
  it('offers the cancel for an investigation in progress, and reads the page again after it', async () => {
    vi.mocked(getInvestigation).mockResolvedValueOnce(RUNNING).mockResolvedValue({ ...RUNNING, status: 'cancelled' } as Inv);
    vi.mocked(cancelHunt).mockResolvedValue({ cancelled: true });
    mount();
    const cancel = await screen.findByRole('button', { name: 'Cancel the investigation' });
    await act(async () => void fireEvent.click(cancel));
    expect(cancelHunt).toHaveBeenCalledWith('INV-9');
    await waitFor(() => expect(screen.getByText('cancelled')).toBeInTheDocument());
  });

  it('NEGATIVE CONTROL: offers no cancel for a finished investigation', async () => {
    vi.mocked(getInvestigation).mockResolvedValue({ ...RUNNING, status: 'complete' } as Inv);
    mount();
    await screen.findByText('complete');
    expect(screen.queryByRole('button', { name: 'Cancel the investigation' })).toBeNull();
  });
});
