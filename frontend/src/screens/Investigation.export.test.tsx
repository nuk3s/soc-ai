// Panel of 1.6.2, L16: the page said nothing after "Export decision record",
// and a failed export was silent too.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getActionScope: vi.fn().mockResolvedValue(null),
  downloadInvestigationExport: vi.fn(),
}));

import { downloadInvestigationExport } from '../lib/api';
import { ToastProvider } from '../lib/toast';
import { Investigation } from './Investigation';

const INV = {
  id: 'INV-1',
  groupId: 'ev-1',
  name: 'ET EXPLOIT Example Upload Request',
  kind: 'suricata',
  host: '192.0.2.10',
  ip: '198.51.100.7',
  sev: 'high',
  verdict: 'true_positive',
  conf: 0.85,
  rationale: 'ws-1 uploaded a file.',
  summary: [],
  status: 'complete',
  elapsedLabel: '4m 5s',
  actions: [],
  openQuestions: [],
  timeline: [],
  nodes: [],
  edges: [],
  seedChat: [],
} as unknown as Inv;

const DONE = 'soc-ai gave the decision record to the browser. The file name is soc-ai-INV-1.json.';
const FAILED = 'soc-ai could not export the decision record. Try again.';

const pressExport = async () => {
  render(
    <MemoryRouter>
      <ToastProvider>
        <Investigation inv={INV} layout="page" />
      </ToastProvider>
    </MemoryRouter>,
  );
  fireEvent.click(screen.getByTestId('investigation-more'));
  fireEvent.click(screen.getByRole('menuitem', { name: 'Export decision record' }));
  await waitFor(() => expect(downloadInvestigationExport).toHaveBeenCalledWith('INV-1'));
};

afterEach(() => {
  cleanup();
  vi.mocked(downloadInvestigationExport).mockReset();
});

describe('Export decision record', () => {
  it('names the file after the download, and nothing before it', async () => {
    let done: () => void = () => {};
    vi.mocked(downloadInvestigationExport).mockReturnValue(new Promise((resolve) => (done = resolve)));
    await pressExport();
    expect(screen.queryByText(DONE)).toBeNull();
    done();
    expect(await screen.findByText(DONE)).toBeInTheDocument();
    expect(screen.queryByText(FAILED)).toBeNull();
  });

  it('says that a refused export failed, and shows no success', async () => {
    vi.mocked(downloadInvestigationExport).mockRejectedValue(new Error('Export failed: 503'));
    await pressExport();
    expect(await screen.findByText(FAILED)).toBeInTheDocument();
    expect(screen.queryByText(DONE)).toBeNull();
  });
});
