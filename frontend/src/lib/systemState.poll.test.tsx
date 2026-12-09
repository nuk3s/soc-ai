// The shared read of GET /health and one failed read (design review, V2).
//
// The Operator mark of the sidebar and the situation strip state one count.
// One failed read of the shared poll set healthFailed at once: the mark went
// away and the strip read "The console could not read the system state." for
// up to 60 s. The top bar reads the same route, reads once more after
// HEALTH_RETRY_MS, and kept "connected" (dogfood 2026-11-17, AB4).
import { act, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('./api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./api')>()),
  getHealth: vi.fn(),
  getPreflight: vi.fn(),
}));

import { getHealth, getPreflight } from './api';
import {
  HEALTH_POLL_MS,
  HEALTH_RETRY_MS,
  SystemStateProvider,
  systemStateSentence,
  systemWarningCount,
  useSystemState,
} from './systemState';

const UP = { ok: true, detail: 'ok' };
const HEALTHY = { es: UP, llm: UP, so: UP, pcap: null };
const FAILS_ONE = { status: 'degraded' as const, failing: 1, warned: 0, checked_at: new Date().toISOString() };

function Probe() {
  const state = useSystemState();
  const count = systemWarningCount(state);
  return (
    <>
      <p data-testid="count">{count === null ? 'none' : String(count)}</p>
      <p data-testid="sentence">{systemStateSentence(state)}</p>
    </>
  );
}

const tick = (ms: number) =>
  act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
const count = () => screen.getByTestId('count').textContent;
const sentence = () => screen.getByTestId('sentence').textContent;

beforeEach(() => {
  vi.useFakeTimers();
  vi.mocked(getHealth).mockReset().mockResolvedValue(HEALTHY as never);
  vi.mocked(getPreflight).mockReset().mockResolvedValue(FAILS_ONE);
});

afterEach(() => {
  vi.useRealTimers();
});

async function mountWithOneFailingCheck() {
  render(
    <SystemStateProvider enabled>
      <Probe />
    </SystemStateProvider>,
  );
  await tick(0);
  expect(count()).toBe('1');
  expect(sentence()).toBe('1 setup check fails.');
}

describe('The shared read of GET /health', () => {
  it('keeps the last answer through one failed read and reads once more', async () => {
    await mountWithOneFailingCheck();
    vi.mocked(getHealth).mockRejectedValueOnce(new Error('Network error'));
    await tick(HEALTH_POLL_MS);
    expect(getHealth).toHaveBeenCalledTimes(2);
    // The mark keeps its count and the strip its sentence while the console
    // reads once more.
    expect(count()).toBe('1');
    expect(sentence()).toBe('1 setup check fails.');
    await tick(HEALTH_RETRY_MS);
    expect(getHealth).toHaveBeenCalledTimes(3);
    expect(count()).toBe('1');
    expect(sentence()).toBe('1 setup check fails.');
  });

  // NEGATIVE CONTROL. A failure that lasts still shows (R45). After the
  // second failed read, the mark goes away and the strip states the failure.
  it('states the failure after two failed reads in a row', async () => {
    await mountWithOneFailingCheck();
    vi.mocked(getHealth).mockRejectedValue(new Error('Network error'));
    await tick(HEALTH_POLL_MS);
    expect(count()).toBe('1');
    await tick(HEALTH_RETRY_MS);
    expect(getHealth).toHaveBeenCalledTimes(3);
    expect(count()).toBe('none');
    expect(sentence()).toBe('The console could not read the system state.');
    // A good answer on the next poll brings the count back.
    vi.mocked(getHealth).mockResolvedValue(HEALTHY as never);
    await tick(HEALTH_POLL_MS);
    expect(count()).toBe('1');
  });
});
