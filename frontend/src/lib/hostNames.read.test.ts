// The read of a list waits for the names of its rows, and not for longer than
// its limit (pipeline repair 2026-12-27).
import { afterEach, beforeEach, expect, it, vi } from 'vitest';

vi.mock('./api', () => ({ getHostNames: vi.fn() }));

import { getHostNames, type HostName } from './api';
import { hostNamesRead, hostOf, NAMES_WAIT_MS, resetHostNames } from './hostNames';

type Answer = { hosts: Record<string, HostName> };
const WS: HostName = { key: 'h1', name: 'ws-01', role: 'workstation', roleGuess: false };

beforeEach(() => {
  vi.useFakeTimers();
  resetHostNames();
  vi.mocked(getHostNames).mockReset();
});
afterEach(() => vi.useRealTimers());

/** Whether the promise resolved after the pending work of this turn. */
async function settled(read: Promise<void>): Promise<boolean> {
  let done = false;
  void read.then(() => {
    done = true;
  });
  await vi.advanceTimersByTimeAsync(0);
  return done;
}

it('resolves when the names land, and the names are in the cache then', async () => {
  let land: (a: Answer) => void = () => {};
  vi.mocked(getHostNames).mockReturnValue(new Promise((r) => (land = r)));
  const read = hostNamesRead(['10.20.30.5', '10.20.30.6', '—', null]);
  expect(await settled(read)).toBe(false);
  land({ hosts: { '10.20.30.5': WS } });
  expect(await settled(read)).toBe(true);
  expect(hostOf('10.20.30.5')).toEqual(WS);
});

it('waits for nothing when each address has an answer', async () => {
  vi.mocked(getHostNames).mockResolvedValue({ hosts: {} });
  await hostNamesRead(['10.20.30.5']);
  expect(await settled(hostNamesRead(['10.20.30.5']))).toBe(true);
  expect(getHostNames).toHaveBeenCalledTimes(1);
});

it('resolves when the read of the names fails', async () => {
  vi.mocked(getHostNames).mockRejectedValue(new Error('Network error.'));
  expect(await settled(hostNamesRead(['10.20.30.5']))).toBe(true);
});

it('ends the wait at its limit', async () => {
  vi.mocked(getHostNames).mockReturnValue(new Promise(() => {}));
  const read = hostNamesRead(['10.20.30.5']);
  await vi.advanceTimersByTimeAsync(NAMES_WAIT_MS - 1);
  expect(await settled(read)).toBe(false);
  await vi.advanceTimersByTimeAsync(1);
  expect(await settled(read)).toBe(true);
});
