// The entity page under the time filter of the console (lane D2, review of
// lane H 2026-12-15). The counts read the page window, and the waiting count
// reads every age. Each fact names the window that it read.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getEntity: vi.fn(),
  resolveMachine: vi.fn(),
  getObservations: vi.fn(),
  getLeads: vi.fn(),
  getHostActivity: vi.fn(() => new Promise(() => {})),
}));

import { ApiError, getEntity, getLeads, getObservations, resolveMachine } from '../lib/api';
import { Entity } from './Entity';

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const USER = {
  value: 'svc_sql',
  kind: 'host' as const,
  type: 'user',
  timeline: [],
  first_seen: iso(HOUR),
  last_seen: iso(HOUR),
  summary: {
    investigationCount: 4,
    huntFindingCount: 0,
    latestVerdict: null as string | null,
    leadCount: 1,
    observationCount: 2,
    truePositiveCount: 0,
    openLeadCount: 0,
    waitingCount: 0,
  },
};

function mount(path = '/entity/svc_sql?type=user') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/entity/:value" element={<Entity />} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.mocked(getEntity).mockReset().mockResolvedValue(USER as never);
  vi.mocked(getObservations).mockReset().mockResolvedValue({ entity: 'svc_sql', days: 1, observations: [] } as never);
  vi.mocked(getLeads).mockReset().mockResolvedValue([]);
  vi.mocked(resolveMachine)
    .mockReset()
    .mockRejectedValue(new ApiError('No machine holds this value.', 404, 'no_host'));
});

describe('Entity: the wait of every age under an empty window', () => {
  // A true positive with an event 3 days old waits on the analyst. The page
  // opens on 24 hours, so the four counts of the window are 0. The server
  // counts the wait at every age (routes_entity._waiting, since=None).
  const emptyWindow = (waitingCount: number) => ({
    ...USER,
    first_seen: null,
    last_seen: null,
    summary: {
      investigationCount: 0,
      huntFindingCount: 0,
      latestVerdict: null,
      leadCount: 0,
      observationCount: 0,
      truePositiveCount: 0,
      openLeadCount: 0,
      waitingCount,
    },
  });

  it('states what waits on the analyst when the window holds no record', async () => {
    vi.mocked(getEntity).mockResolvedValue(emptyWindow(1) as never);
    mount();
    const line = await screen.findByTestId('entity-wait-line');
    expect(line).toHaveTextContent(
      '1 investigation that names this user waits on you. The count reads investigations at any age.',
    );
    // Dogfood 2026-12-25, HHC-45: an investigation that needs more info waits
    // too, and the filter of the true positives hid it from the list.
    expect(within(line).getByRole('link', { name: 'Open the investigation' }).getAttribute('href')).toBe(
      '/investigations?entity=svc_sql&range=all&view=needs_you',
    );
    expect(screen.getByTestId('entity-waits')).toHaveTextContent('What waits on you');
    expect(screen.getByTestId('entity-header').getAttribute('data-tone')).toBe('waits');
    // The line of the window stays: no record of the window names the value.
    expect(screen.getByTestId('entity-nothing-known').textContent).toContain('of the last 24 hours names svc_sql');
  });

  it('keeps the quiet page when nothing waits and the window holds no record', async () => {
    // NEGATIVE CONTROL: no record in the window and no wait. The page states
    // the empty window once and adds no line of the wait.
    vi.mocked(getEntity).mockResolvedValue(emptyWindow(0) as never);
    mount();
    await screen.findByTestId('entity-nothing-known');
    expect(screen.queryByTestId('entity-wait-line')).toBeNull();
    expect(screen.getByTestId('entity-header').getAttribute('data-tone')).toBe('neutral');
  });
});

describe('Entity: the latest verdict names the window', () => {
  it('states the window beside the latest verdict', async () => {
    // The server takes the latest verdict from the investigations of the
    // window. A newer verdict after the window can exist.
    vi.mocked(getEntity).mockResolvedValue({
      ...USER,
      summary: { ...USER.summary, latestVerdict: 'false_positive' },
    } as never);
    mount();
    const seen = await screen.findByTestId('entity-latest-verdict');
    expect(seen.textContent).toContain('latest verdict');
    // The window stands one time, at the start of the line (decision D-18).
    expect(screen.getByTestId('entity-seen').textContent).toMatch(/^In the last 24 hours:/);
  });
});

describe('Entity: the counts keep the window of their answer', () => {
  it('states the counts of the old window under the old words until the new read answers', async () => {
    // The read of 24 hours answers. The read of 30 days stays in work.
    vi.mocked(getEntity)
      .mockReset()
      .mockResolvedValueOnce(USER as never)
      .mockImplementation(() => new Promise(() => {}));
    mount();
    await screen.findByText('4 investigations');
    expect(screen.getByTestId('entity-seen').textContent).toMatch(/^In the last 24 hours:/);
    fireEvent.click(screen.getByRole('button', { name: '30d' }));
    await waitFor(() => expect(getEntity).toHaveBeenCalledTimes(2));
    const seen = screen.getByTestId('entity-seen').textContent ?? '';
    expect(seen).not.toContain('last 30 days');
    expect(seen).toMatch(/^In the last 24 hours:/);
    expect(seen).toContain('4 investigations');
    expect(seen).toContain('1 lead');
    expect(seen).toContain('2 observations');
  });
});
