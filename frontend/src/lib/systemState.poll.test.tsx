// The shared read of GET /health and one failed read (design review, V2).
//
// The Operator mark of the sidebar and the situation strip state one count.
// One failed read of the shared poll set healthFailed at once: the mark went
// away and the strip read "The console could not read the system state." for
// up to 60 s. The top bar, then with a read of its own, read once more after
// HEALTH_RETRY_MS, and kept "connected" (dogfood 2026-11-17, AB4).
import { act, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('./api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./api')>()),
  getHealth: vi.fn(),
  getPreflight: vi.fn(),
}));

import { emitHealthChanged, emitHealthSuspect, getHealth, getPreflight } from './api';
import {
  HEALTH_POLL_MS,
  HEALTH_RETRY_MS,
  HEALTH_TROUBLE_POLL_MS,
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

async function mountPlain() {
  render(
    <SystemStateProvider enabled>
      <Probe />
    </SystemStateProvider>,
  );
  await tick(0);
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
    await tick(HEALTH_TROUBLE_POLL_MS);
    expect(count()).toBe('1');
  });

  // Panel of 1.6.2, M12: after an outage the pill and the strip kept the old
  // state for up to 60 s.
  it('reads each 15 s while the read fails, and each 10 s when healthy', async () => {
    await mountWithOneFailingCheck();
    vi.mocked(getHealth).mockRejectedValue(new Error('Network error'));
    await tick(HEALTH_POLL_MS + HEALTH_RETRY_MS);
    expect(getHealth).toHaveBeenCalledTimes(3);
    await tick(14_999);
    expect(getHealth).toHaveBeenCalledTimes(3);
    await tick(1);
    expect(getHealth).toHaveBeenCalledTimes(4);
    // One failure after another takes no short retry: the state is known.
    await tick(14_999);
    expect(getHealth).toHaveBeenCalledTimes(4);
    vi.mocked(getHealth).mockResolvedValue(HEALTHY as never);
    await tick(1);
    expect(getHealth).toHaveBeenCalledTimes(5);
    expect(count()).toBe('1');
    // Healthy again: the pace of a healthy system.
    await tick(HEALTH_POLL_MS - 1);
    expect(getHealth).toHaveBeenCalledTimes(5);
    await tick(1);
    expect(getHealth).toHaveBeenCalledTimes(6);
  });

  it('reads each 15 s while a dependency is down', async () => {
    vi.mocked(getHealth).mockResolvedValue({ ...HEALTHY, es: { ok: false, detail: 'down' } } as never);
    await mountPlain();
    expect(getHealth).toHaveBeenCalledTimes(1);
    await tick(15_000);
    expect(getHealth).toHaveBeenCalledTimes(2);
  });

  // The server keeps a probe for 15 s, so the read that a failed page read
  // starts can get the good probe from before the fault.
  it('reads once more after 15 s when a failed page read got a healthy answer', async () => {
    await mountPlain();
    act(() => emitHealthSuspect());
    await tick(0);
    expect(getHealth).toHaveBeenCalledTimes(2);
    // The poll reads at 10 s and gets the same good probe.
    await tick(14_999);
    expect(getHealth).toHaveBeenCalledTimes(3);
    vi.mocked(getHealth).mockResolvedValue({ ...HEALTHY, es: { ok: false, detail: 'down' } } as never);
    await tick(1);
    expect(getHealth).toHaveBeenCalledTimes(4);
    expect(sentence()).toContain('Elasticsearch is not reachable.');
  });

  it('reads no second time after a write, and after the one extra read', async () => {
    // NEGATIVE CONTROL: a write gets a new answer, and one extra read is all.
    await mountPlain();
    act(() => emitHealthChanged());
    await tick(HEALTH_POLL_MS - 1);
    expect(getHealth).toHaveBeenCalledTimes(2);
    act(() => emitHealthSuspect());
    await tick(15_000);
    // The read of the failed call, the poll at 10 s and the extra read at 15 s.
    expect(getHealth).toHaveBeenCalledTimes(5);
    await tick(HEALTH_POLL_MS - 1);
    expect(getHealth).toHaveBeenCalledTimes(5);
    await tick(1);
    expect(getHealth).toHaveBeenCalledTimes(6);
  });

  // Review of M12: a write or a return to the tab in the wait made a new plan
  // of 60 s from the same good probe of the server, and the read was lost.
  it.each([
    ['a write', () => emitHealthChanged()],
    ['a return to the tab', () => document.dispatchEvent(new Event('visibilitychange'))],
  ])('keeps the read after 15 s when %s reads health in the wait', async (_name, readNow) => {
    await mountPlain();
    act(() => emitHealthSuspect());
    await tick(5_000);
    act(() => void readNow());
    await tick(0);
    expect(getHealth).toHaveBeenCalledTimes(3);
    vi.mocked(getHealth).mockResolvedValue({ ...HEALTHY, es: { ok: false, detail: 'down' } } as never);
    await tick(9_999);
    expect(getHealth).toHaveBeenCalledTimes(3);
    await tick(1);
    expect(getHealth).toHaveBeenCalledTimes(4);
    expect(sentence()).toContain('Elasticsearch is not reachable.');
  });

  it('reads once more when the 15 s end during an open read', async () => {
    await mountPlain();
    act(() => emitHealthSuspect());
    await tick(9_000);
    let end: (h: never) => void = () => {};
    vi.mocked(getHealth).mockImplementationOnce(() => new Promise((r) => { end = r as never; }));
    act(() => emitHealthChanged());
    await tick(7_000);
    expect(getHealth).toHaveBeenCalledTimes(3);
    end(HEALTHY as never);
    await tick(0);
    expect(getHealth).toHaveBeenCalledTimes(4);
    await tick(HEALTH_POLL_MS - 1);
    expect(getHealth).toHaveBeenCalledTimes(4);
  });

  it('keeps the short wait when a page read fails between the two health reads', async () => {
    await mountPlain();
    vi.mocked(getHealth).mockRejectedValue(new Error('Network error'));
    act(() => emitHealthSuspect());
    await tick(1_000);
    act(() => emitHealthSuspect());
    await tick(HEALTH_RETRY_MS - 1_001);
    // One dropped connection fails many reads at once, and is no outage yet.
    expect(getHealth).toHaveBeenCalledTimes(2);
    expect(count()).toBe('1');
    await tick(1);
    expect(count()).toBe('none');
  });

  it('reads again after a write that answered during a read', async () => {
    await mountPlain();
    let end: (h: never) => void = () => {};
    vi.mocked(getHealth).mockImplementationOnce(() => new Promise((r) => { end = r as never; }));
    act(() => emitHealthChanged());
    act(() => emitHealthChanged());
    await tick(0);
    expect(getHealth).toHaveBeenCalledTimes(2);
    end(HEALTHY as never);
    await tick(0);
    expect(getHealth).toHaveBeenCalledTimes(3);
  });

  it('reads nothing in a hidden tab, and reads at once on the return', async () => {
    await mountPlain();
    let hidden = true;
    const spy = vi.spyOn(document, 'hidden', 'get').mockImplementation(() => hidden);
    try {
      await tick(HEALTH_POLL_MS * 3);
      expect(getHealth).toHaveBeenCalledTimes(1);
      hidden = false;
      document.dispatchEvent(new Event('visibilitychange'));
      await tick(0);
      expect(getHealth).toHaveBeenCalledTimes(2);
      await tick(HEALTH_POLL_MS);
      expect(getHealth).toHaveBeenCalledTimes(3);
    } finally {
      spy.mockRestore();
    }
  });
});
