// The operator panels of Status in the read-only demo (design refresh review,
// R9). The panels came from the Dashboard, and the Dashboard tests of the demo
// went with that page.
//
// Run now on Verdict quality was a write with no demo guard: a press sent a
// POST /quality/eval/run in the public demo. The demo lock also answers 403 to
// the admin reads of Enrichment posture and Verdict quality. Both panels then
// state a neutral demo line. A prompt to sign in as an admin has no admin to
// follow it on a public demo.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { DemoProvider } from '../../lib/demo';

vi.mock('../../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../lib/api')>()),
  getDossierConflicts: vi.fn().mockResolvedValue({ pending: 0, rows: [] }),
  getQualityEvalStatus: vi.fn().mockResolvedValue({ running: false }),
  listInvestigations: vi.fn().mockResolvedValue({
    rows: [], total: 0, running: 0, truePositives: 0, totalAll: 0, active: false, limit: 100, offset: 0,
  }),
  getAutoTriageStatus: vi.fn().mockResolvedValue({ active: false, hunted: 0, total: 0 }),
  getDataSources: vi.fn(),
  getQualityTrend: vi.fn(),
  getDetectionTuningSummary: vi.fn().mockResolvedValue(null),
  startQualityEval: vi.fn(),
  // The trend is an admin read, which the console sends for an admin only.
  getMe: vi.fn().mockResolvedValue({ username: 'ana', role: 'admin', status: '' }),
  getPreflight: vi.fn().mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-11-22T00:00:00+00:00' }),
  getPreflightDetail: vi.fn().mockResolvedValue({ rows: [], checked_at: '2026-11-22T00:00:00+00:00' }),
}));

import { DEMO_ACTION_NOTE } from '../../lib/demo';
import { getDataSources, getQualityTrend, startQualityEval } from '../../lib/api';
import { OperatorPanels } from './OperatorPanels';

const FORBIDDEN = () => new Error('403 Forbidden');

function mount(demo: boolean) {
  return render(
    <MemoryRouter>
      <DemoProvider demo={demo}>
        <OperatorPanels />
      </DemoProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.mocked(getDataSources).mockReset().mockResolvedValue({ sources: [] } as never);
  vi.mocked(getQualityTrend).mockReset().mockResolvedValue({ points: [] } as never);
  vi.mocked(startQualityEval).mockReset();
});

describe('Run now on Verdict quality', () => {
  it('shows the demo note and sends no POST /quality/eval/run in the demo', async () => {
    mount(true);
    fireEvent.click(await screen.findByRole('button', { name: 'Run now' }));
    expect(await screen.findByText(DEMO_ACTION_NOTE)).toBeTruthy();
    expect(screen.getByText(/The read-only demo blocks this action/)).toBeTruthy();
    expect(startQualityEval).not.toHaveBeenCalled();
  });

  // NEGATIVE CONTROL. Outside the demo the press starts the eval, and the
  // panel states the answer of the server.
  it('starts the eval outside the demo', async () => {
    vi.mocked(startQualityEval).mockRejectedValue(new Error('The eval is off on this instance.'));
    mount(false);
    fireEvent.click(await screen.findByRole('button', { name: 'Run now' }));
    await waitFor(() => expect(startQualityEval).toHaveBeenCalledTimes(1));
    expect(await screen.findByText('The eval is off on this instance.')).toBeTruthy();
    expect(screen.queryByText(/The read-only demo blocks this action/)).toBeNull();
  });
});

describe('The admin panels under the demo read lock', () => {
  it('states a neutral demo line on Enrichment posture and Verdict quality, and no admin prompt', async () => {
    vi.mocked(getDataSources).mockRejectedValue(FORBIDDEN());
    vi.mocked(getQualityTrend).mockRejectedValue(FORBIDDEN());
    mount(true);
    expect(
      await screen.findByText('Enrichment posture is an admin-only view. The demo does not show it.'),
    ).toBeTruthy();
    expect(await screen.findByText('Quality history is an admin-only view. The demo does not show it.')).toBeTruthy();
    expect(screen.queryByText(/Sign in as an admin/)).toBeNull();
    // A failed trend read hides Run now.
    expect(screen.queryByRole('button', { name: 'Run now' })).toBeNull();
  });

  // NEGATIVE CONTROL. Outside the demo a 403 asks for an admin sign-in.
  it('asks for an admin sign-in outside the demo', async () => {
    vi.mocked(getDataSources).mockRejectedValue(FORBIDDEN());
    vi.mocked(getQualityTrend).mockRejectedValue(FORBIDDEN());
    mount(false);
    expect(await screen.findByText('Sign in as an admin to view enrichment posture.')).toBeTruthy();
    expect(await screen.findByText('Sign in as an admin to view quality history.')).toBeTruthy();
    expect(screen.queryByText(/admin-only view/)).toBeNull();
  });
});
