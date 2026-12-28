// Re-check on Status and the shared system state (design refresh review, R8).
//
// The Operator mark of the sidebar reads the shared summary of the setup
// checks, on a cadence of 5 minutes. Re-check refreshed only the read of the
// Setup health card. The card then read "All checks pass." while the mark kept
// "1 setup check warns." for up to 5 minutes. The probe below reads the shared
// state as the mark does.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { PreflightDetail, PreflightSummary } from '../../lib/types';

vi.mock('../../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../lib/api')>()),
  getAlerts: vi.fn().mockResolvedValue({ groups: [], truncated: false, other_docs: 0 }),
  getDossierConflicts: vi.fn().mockResolvedValue({ pending: 0, rows: [] }),
  getQualityEvalStatus: vi.fn().mockResolvedValue({ running: false }),
  listInvestigations: vi.fn().mockResolvedValue({
    rows: [], total: 0, running: 0, truePositives: 0, totalAll: 0, active: false, limit: 100, offset: 0,
  }),
  getAutoTriageStatus: vi.fn().mockResolvedValue({ active: false, hunted: 0, total: 0 }),
  getDataSources: vi.fn().mockResolvedValue({ sources: [] }),
  getQualityTrend: vi.fn().mockResolvedValue({ points: [] }),
  getHealth: vi.fn().mockResolvedValue({
    es: { ok: true, detail: 'ok' },
    llm: { ok: true, detail: 'ok' },
    so: { ok: true, detail: 'ok' },
    pcap: null,
  }),
  getDetectionTuningSummary: vi.fn().mockResolvedValue(null),
  getMe: vi.fn().mockResolvedValue({ username: 'root', role: 'admin', status: '' }),
  getPreflight: vi.fn(),
  getPreflightDetail: vi.fn(),
  refreshPreflight: vi.fn(),
}));

import { getPreflight, getPreflightDetail, refreshPreflight } from '../../lib/api';
import { SystemStateProvider, systemStateSentence, systemWarningCount, useSystemState } from '../../lib/systemState';
import { OperatorPanels } from './OperatorPanels';

const AT = '2026-11-22T10:00:00+00:00';
const WARNS: PreflightSummary = { status: 'green', failing: 0, warned: 1, checked_at: AT };
const CLEAN: PreflightSummary = { status: 'green', failing: 0, warned: 0, checked_at: AT };
const WARN_ROWS: PreflightDetail = {
  rows: [{ name: 'alerts feed filter', status: 'WARN', detail: 'the filter matched 2 of 34', hint: '' }],
  checked_at: AT,
};

/** The answer of the server cache. A re-check that fixes the check moves it. */
let cached: PreflightSummary = WARNS;

/** A second reader of the shared state, with the count and the words of the
 *  Operator mark. */
function Probe() {
  const system = useSystemState();
  return (
    <span data-testid="system-probe" data-count={systemWarningCount(system) ?? ''}>
      {systemStateSentence(system)}
    </span>
  );
}

function mount() {
  return render(
    <MemoryRouter>
      <SystemStateProvider enabled>
        <OperatorPanels />
        <Probe />
      </SystemStateProvider>
    </MemoryRouter>,
  );
}

const sentence = () => screen.getByTestId('system-probe');

beforeEach(() => {
  cached = WARNS;
  vi.mocked(getPreflight).mockReset().mockImplementation(async () => cached);
  vi.mocked(getPreflightDetail)
    .mockReset()
    .mockImplementation(async () => (cached.warned ? WARN_ROWS : { rows: [], checked_at: AT }));
  vi.mocked(refreshPreflight).mockReset();
});

describe('Re-check on Status', () => {
  it('moves the shared count with the card when the check is fixed', async () => {
    vi.mocked(refreshPreflight).mockImplementation(async () => {
      cached = CLEAN;
      return { rows: [], checked_at: AT };
    });
    mount();
    await waitFor(() => expect(sentence()).toHaveTextContent('1 setup check warns.'));
    const card = screen.getByTestId('status-setup-health');
    fireEvent.click(await within(card).findByRole('button', { name: /Re-check/ }));
    await within(card).findByText('All checks pass.');
    // The probe states the new summary beside the card. The poll of the
    // shared read is 5 minutes, and no timer moves in this test.
    await waitFor(() => expect(sentence()).toHaveTextContent('Each dependency answers. Each setup check passes.'));
    expect(sentence()).toHaveAttribute('data-count', '0');
  });

  // NEGATIVE CONTROL. A re-check that finds the check still warning keeps
  // the count of 1 on the card and in the shared state.
  it('keeps the warning when the re-check finds the check still warning', async () => {
    vi.mocked(refreshPreflight).mockResolvedValue(WARN_ROWS);
    mount();
    await waitFor(() => expect(sentence()).toHaveTextContent('1 setup check warns.'));
    const card = screen.getByTestId('status-setup-health');
    fireEvent.click(await within(card).findByRole('button', { name: /Re-check/ }));
    await waitFor(() => expect(refreshPreflight).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(within(card).getByRole('button', { name: 'Re-check' })).toBeEnabled());
    expect(within(card).getByText('1 check warning')).toBeTruthy();
    expect(sentence()).toHaveTextContent('1 setup check warns.');
    expect(sentence()).toHaveAttribute('data-count', '1');
  });
});
