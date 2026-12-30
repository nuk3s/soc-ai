// The skip reasons in the band of a sweep (second visual dogfood of 1.6.2,
// AL-11). The band said "2 skipped" and gave no reason for the 2.
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AutoTriageStatus } from '../lib/api';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getMe: vi.fn(),
  getAutoTriageStatus: vi.fn(),
  listSavedViews: vi.fn(),
}));

import { getAlerts, getAutoTriageStatus, getMe, listSavedViews } from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { ShellProvider } from '../shell/ShellContext';
import { Alerts } from './Alerts';

const LOW = {
  id: 'g1', name: 'ET INFO Test Session', kind: 'suricata', sev: 'low', count: 1, verdict: 'untriaged',
  conf: null, latest: '2m ago', inherited: false, events: [],
} as unknown as AlertGroup;

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlerts).mockResolvedValue(queueOf([LOW]));
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(listSavedViews).mockResolvedValue([]);
});

async function band(over: Partial<AutoTriageStatus>, wait: string): Promise<string> {
  vi.mocked(getAutoTriageStatus).mockResolvedValue({
    active: true, total: 25, hunted: 0, skipped: 2, failed: 0, current: 'ET DNS Query', severities: [], ...over,
  } as AutoTriageStatus);
  render(
    <MemoryRouter initialEntries={['/alerts']}>
      <ShellProvider>
        <Alerts />
      </ShellProvider>
    </MemoryRouter>,
  );
  await screen.findByText(LOW.name);
  const box = await screen.findByTestId('bulk-investigate-band');
  await waitFor(() => expect(box.textContent).toContain(wait));
  return box.textContent ?? '';
}

describe('the skip reasons in the band of a sweep (AL-11)', () => {
  it('states why soc-ai skipped the alerts, the largest count first', async () => {
    const text = await band({ skipped: 3, skipped_reasons: { running: 1, already_triaged: 2 } }, 'investigated');
    expect(text).toContain('3 skipped');
    expect(text).toContain('2 are already triaged. 1 is in progress.');
  });

  it('NEGATIVE CONTROL: states no reason when soc-ai skipped no alert', async () => {
    const text = await band({ skipped: 0, skipped_reasons: {} }, 'investigated');
    expect(text).not.toMatch(/skipped|already triaged/);
  });

  it('states no reason of the last sweep while the next one reads the alerts', async () => {
    const text = await band(
      { finished_at: '2026-12-25T10:00:00+00:00', skipped_reasons: { already_triaged: 2 } },
      'It reads the alerts.',
    );
    expect(text).not.toContain('already triaged');
  });
});
