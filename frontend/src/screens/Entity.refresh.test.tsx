// The entity page reads its answer again after a write (HHC2-03). The page
// has no timer, so the line of an investigation that waits stood until a
// reload after an archive in the chat.
import { act, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getEntity: vi.fn(),
  resolveMachine: vi.fn(),
  getObservations: vi.fn(),
  getLeads: vi.fn(),
  getHostActivity: vi.fn(() => new Promise(() => {})),
}));

import {
  ApiError,
  emitNeedsYouChanged,
  getEntity,
  getLeads,
  getObservations,
  resolveMachine,
} from '../lib/api';
import { emitChatActionDone } from '../lib/chatActions';
import { Entity } from './Entity';

const NOBODY = 'No investigation that names this user waits on you, at any age.';
const at = new Date(Date.now() - 3_600_000).toISOString();

const entity = (waitingCount: number) =>
  ({
    value: 'svc-replicator',
    kind: 'host',
    type: 'user',
    timeline: [],
    first_seen: at,
    last_seen: at,
    summary: {
      investigationCount: 1,
      huntFindingCount: 0,
      latestVerdict: 'true_positive',
      truePositiveCount: 1,
      leadCount: 0,
      openLeadCount: 0,
      observationCount: 0,
      newestObservation: null,
      newestLead: null,
      waitingCount,
    },
  }) as never;

const mount = () =>
  render(
    <MemoryRouter initialEntries={['/entity/svc-replicator?type=user']}>
      <Routes>
        <Route path="/entity/:value" element={<Entity />} />
      </Routes>
    </MemoryRouter>,
  );
const line = () => screen.getByTestId('entity-wait-line').textContent;

beforeEach(() => {
  vi.mocked(getEntity).mockReset().mockResolvedValue(entity(1));
  vi.mocked(getObservations).mockReset().mockResolvedValue({ entity: 'x', days: 1, observations: [] } as never);
  vi.mocked(getLeads).mockReset().mockResolvedValue([]);
  vi.mocked(resolveMachine)
    .mockReset()
    .mockRejectedValue(new ApiError('No machine holds this value.', 404, 'no_host'));
});

const ready = async () => {
  await screen.findByTestId('entity-wait-line');
  await waitFor(() => expect(getObservations).toHaveBeenCalledTimes(1));
  expect(line()).not.toBe(NOBODY);
};

it('states that nothing waits after an archive in the chat', async () => {
  mount();
  await ready();
  vi.mocked(getEntity).mockResolvedValue(entity(0));
  act(() => emitChatActionDone());
  await waitFor(() => expect(line()).toBe(NOBODY));
  expect(getEntity).toHaveBeenCalledTimes(2);
  // The panel of the observations sends its own read on this page.
  await waitFor(() => expect(getObservations).toHaveBeenCalledTimes(2));
});

it('reads the answer again after a decision on a lead of the page', async () => {
  mount();
  await ready();
  act(() => emitNeedsYouChanged());
  await waitFor(() => expect(getEntity).toHaveBeenCalledTimes(2));
});

it('keeps the page and says so when the read after a write fails', async () => {
  mount();
  await ready();
  const shown = line();
  vi.mocked(getEntity).mockRejectedValue(new ApiError('The server did not answer.', 503));
  act(() => emitChatActionDone());
  expect(await screen.findByText(/^Refresh failed\. This data is from/)).toBeTruthy();
  expect(line()).toBe(shown);
});

it('NEGATIVE CONTROL: another event of the window reads nothing', async () => {
  mount();
  await ready();
  await act(async () => {
    window.dispatchEvent(new CustomEvent('soc-ai:other'));
    await new Promise((r) => setTimeout(r, 50));
  });
  expect(getEntity).toHaveBeenCalledTimes(1);
  expect(getObservations).toHaveBeenCalledTimes(1);
});
