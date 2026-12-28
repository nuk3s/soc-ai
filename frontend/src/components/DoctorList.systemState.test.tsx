// Re-check on Diagnostics and the shared system state (design review, V1).
//
// The Operator mark of the sidebar and the situation strip read one shared
// summary of the setup checks, on a cadence of 5 minutes. Re-check on Status
// told that read to read again. The button of the doctor list on Config did not:
// the rows passed, and the mark kept "1 setup check warns." for 5 minutes.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { PreflightDetail, PreflightSummary } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHealth: vi.fn().mockResolvedValue({
    es: { ok: true, detail: 'ok' },
    llm: { ok: true, detail: 'ok' },
    so: { ok: true, detail: 'ok' },
    pcap: null,
  }),
  getPreflight: vi.fn(),
  getPreflightDetail: vi.fn(),
  refreshPreflight: vi.fn(),
  getApiKeys: vi.fn().mockResolvedValue([]),
}));

import { getPreflight, getPreflightDetail, refreshPreflight } from '../lib/api';
import { SystemStateProvider, systemStateSentence, useSystemState } from '../lib/systemState';
import { DoctorList } from './DoctorList';

const AT = new Date().toISOString();
const WARNS: PreflightSummary = { status: 'green', failing: 0, warned: 1, checked_at: AT };
const CLEAN: PreflightSummary = { status: 'green', failing: 0, warned: 0, checked_at: AT };
const WARN_ROWS: PreflightDetail = {
  rows: [{ name: 'alerts feed filter', status: 'WARN', detail: 'the filter matched 2 of 34', hint: '' }],
  checked_at: AT,
};
const PASS_ROWS: PreflightDetail = {
  rows: [{ name: 'alerts feed filter', status: 'PASS', detail: 'the filter matched 34 of 34', hint: '' }],
  checked_at: AT,
};

/** The answer of the server cache. A refresh that fixes the check moves it. */
let cached: PreflightSummary = WARNS;

function SharedSentence() {
  return <p data-testid="shared-sentence">{systemStateSentence(useSystemState())}</p>;
}

function mount() {
  return render(
    <SystemStateProvider enabled>
      <DoctorList />
      <SharedSentence />
    </SystemStateProvider>,
  );
}

const sentence = () => screen.getByTestId('shared-sentence');

beforeEach(() => {
  cached = WARNS;
  vi.mocked(getPreflight).mockReset().mockImplementation(async () => cached);
  vi.mocked(getPreflightDetail).mockReset().mockResolvedValue(WARN_ROWS);
  vi.mocked(refreshPreflight).mockReset();
});

describe('Re-check of the doctor list', () => {
  it('moves the shared count when the refresh finds the check fixed', async () => {
    vi.mocked(refreshPreflight).mockImplementation(async () => {
      cached = CLEAN;
      return PASS_ROWS;
    });
    mount();
    await waitFor(() => expect(sentence()).toHaveTextContent('1 setup check warns.'));
    await screen.findByTestId('doctor-row-alerts feed filter');
    fireEvent.click(screen.getByRole('button', { name: 'Re-check' }));
    await waitFor(() =>
      expect(screen.getByTestId('doctor-row-alerts feed filter').textContent).toContain('34 of 34'),
    );
    // No timer moves in this test. The poll of the shared read is 5 minutes.
    await waitFor(() => expect(sentence()).toHaveTextContent('Each dependency answers. Each setup check passes.'));
  });

  // NEGATIVE CONTROL. Opening the list reads the stored rows and does not
  // read the summary again. A refresh that finds the check still warning
  // keeps the count of 1.
  it('keeps the warning when the refresh finds the check still warning', async () => {
    vi.mocked(refreshPreflight).mockResolvedValue(WARN_ROWS);
    mount();
    await waitFor(() => expect(sentence()).toHaveTextContent('1 setup check warns.'));
    await screen.findByTestId('doctor-row-alerts feed filter');
    expect(getPreflight).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: 'Re-check' }));
    await waitFor(() => expect(refreshPreflight).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(getPreflight).toHaveBeenCalledTimes(2));
    expect(sentence()).toHaveTextContent('1 setup check warns.');
  });
});
