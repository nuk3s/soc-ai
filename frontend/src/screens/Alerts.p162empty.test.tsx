// The empty sentence of each view (visual dogfood of 1.6.2, AL-14). The view
// Mine said "No detection is assigned to you in this window." while a hidden
// acknowledged group was still assigned to the analyst.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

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

const HIDDEN = 'The list hides acknowledged and escalated alert groups.';

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlerts).mockResolvedValue(queueOf([]));
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(getAutoTriageStatus).mockResolvedValue({ active: false, total: 0, hunted: 0, skipped: 0, failed: 0 } as never);
  vi.mocked(listSavedViews).mockResolvedValue([]);
});

const mount = (search: string) =>
  render(
    <MemoryRouter initialEntries={[`/alerts?range=30d&${search}`]}>
      <ShellProvider>
        <Alerts />
      </ShellProvider>
    </MemoryRouter>,
  );

const CASES = [
  ['view=mine', 'No open alert group is assigned to you in this window.', 'No alert group is assigned to you in this window.'],
  ['view=inreview', 'No open alert group is in review in this window.', 'No alert group is in review in this window.'],
  ['view=critical', 'No open critical alert group in this window.', 'No critical alert group fired in this window.'],
  ['view=decision', 'No open alert group needs a decision in this window.', 'No alert group needs a decision in this window.'],
  ['q=source.ip:192.0.2.10', 'No open alert group matches the query filter in this window.', 'No alert group matches the query filter in this window.'],
  ['verdict=true_positive', 'No open alert group matches the verdict filter in this window.', 'No alert group matches the verdict filter in this window.'],
  ['sev=high', 'No open alert group matches the severity filter in this window.', 'No alert group matches the severity filter in this window.'],
  ['view=all', 'No open alert group in this window.', 'No alert group fired in this window.'],
] as const;

describe('the empty sentence of Alerts (AL-14)', () => {
  it.each(CASES)('%s: claims only the open alert groups while the list hides the others', async (search, open) => {
    mount(search);
    expect(await screen.findByText(`${open} ${HIDDEN}`)).toBeTruthy();
  });

  it.each(CASES)('%s: NEGATIVE CONTROL, claims the whole window when the list hides nothing', async (search, _open, whole) => {
    mount(`${search}&hide_acked=false`);
    expect(await screen.findByText(whole)).toBeTruthy();
  });
});
