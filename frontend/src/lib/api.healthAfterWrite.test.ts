// Walk 2026-12-13, state 4b: Security Onion refused a manual acknowledge, and
// the card said so in red. The header pill on the same page kept the green
// "connected" for up to 60 s, until its next poll or a navigation. Each answer
// of a write to Security Onion now tells the health readers to read again: a
// refused write opens the record of the server, and a landed write closes it.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ackEvents,
  ackGroup,
  escalateGroup,
  executeAction,
  getAlerts,
  getHealth,
  getPreflight,
  onHealthChanged,
  openCampaignCase,
} from './api';

let fetchMock: ReturnType<typeof vi.fn>;

const answer = (status: number, body: unknown) =>
  Promise.resolve({ ok: status < 400, status, json: () => Promise.resolve(body) } as Response);

beforeEach(() => {
  fetchMock = vi.fn(() => answer(200, { status: 'error', error: 'x', acked: 0, failed: 1, escalated: 0 }));
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const G = { name: 'ET SCAN Test', kind: 'suricata' as const };

// The time of the last request for health holds for the module, so each test
// starts after the wait of the test before it.
let clock = 1_900_000_000_000;
beforeEach(() => {
  clock += 3_600_000;
  vi.spyOn(Date, 'now').mockImplementation(() => clock);
});
afterEach(() => vi.restoreAllMocks());

/** The number of requests for health while `calls` runs. */
async function heardIn(calls: () => Promise<void>): Promise<number> {
  const heard = vi.fn();
  const stop = onHealthChanged(heard);
  try {
    await calls();
  } finally {
    stop();
  }
  return heard.mock.calls.length;
}

const refused = () => Promise.reject(new TypeError('Failed to fetch'));
const timedOut = () => Promise.reject(new DOMException('late', 'TimeoutError'));

// Panel of 1.6.2, M12: the pill read "connected" while each read of the page
// failed. The page knew of the outage, and the pill waited for its own timer.
describe('a failed read asks for a new read of health', () => {
  it.each([
    ['a refused connection', refused],
    ['a client timeout', timedOut],
    ['a 502', () => answer(502, {})],
    ['a 503', () => answer(503, {})],
    ['a 504', () => answer(504, {})],
  ])('asks once in 15 s after %s', async (_name, reply) => {
    fetchMock.mockImplementation(reply);
    const read = () => expect(getAlerts()).rejects.toThrow();
    expect(await heardIn(async () => { await read(); await read(); })).toBe(1);
    clock += 14_999;
    expect(await heardIn(read)).toBe(0);
    clock += 1;
    expect(await heardIn(read)).toBe(1);
  });

  it.each([404, 400, 409, 500])('asks for nothing after a %i', async (status) => {
    // NEGATIVE CONTROL: soc-ai answered, so the answer says nothing of an outage.
    fetchMock.mockImplementation(() => answer(status, {}));
    expect(await heardIn(() => expect(getAlerts()).rejects.toThrow())).toBe(0);
  });

  it.each([['/health', getHealth], ['/health/preflight', getPreflight]])('asks for nothing after a failed %s', async (_name, call) => {
    // NEGATIVE CONTROL: a health read that asks for a health read loops.
    fetchMock.mockImplementation(refused);
    expect(await heardIn(() => expect(call()).rejects.toThrow())).toBe(0);
  });
});

describe('a write to Security Onion asks for a new read of health', () => {
  it.each([
    ['execute', () => executeAction('INV-1', 0)],
    ['ack-group', () => ackGroup(G)],
    ['ack-events', () => ackEvents(['ev-1'])],
    ['escalate-group', () => escalateGroup(G)],
    ['campaign case', () => openCampaignCase(1, { note: '' })],
  ])('tells the readers after the answer of %s', async (_name, call) => {
    const heard = vi.fn();
    const stop = onHealthChanged(heard);
    try {
      await call();
      expect(heard).toHaveBeenCalledTimes(1);
    } finally {
      stop();
    }
  });

  it('tells the readers after a write that answered with an error status', async () => {
    fetchMock.mockImplementation(() => answer(502, { detail: { reason: 'security_onion_refused', hint: 'x' } }));
    const heard = vi.fn();
    const stop = onHealthChanged(heard);
    try {
      await expect(openCampaignCase(1, { note: '' })).rejects.toThrow();
      expect(heard).toHaveBeenCalledTimes(1);
    } finally {
      stop();
    }
  });

  // The server can answer the first read with a good probe from before the
  // fault. A suspect read asks once more after 15 s.
  it.each<[string, () => Promise<unknown>, boolean]>([
    ['a refused connection', refused, true],
    ['a client timeout', timedOut, true],
    ['a 502', () => answer(502, {}), true],
    ['a 503', () => answer(503, {}), true],
    ['a 504', () => answer(504, {}), true],
    // NEGATIVE CONTROLS: soc-ai answered.
    ['a 409', () => answer(409, {}), false],
    ['a 500', () => answer(500, {}), false],
    ['a landed write', () => answer(200, { acked: 1, failed: 0 }), false],
  ])('after %s, tells the readers once if the write is suspect', async (_name, reply, suspect) => {
    fetchMock.mockImplementation(reply);
    const heard = vi.fn();
    const stop = onHealthChanged(heard);
    try {
      await ackGroup(G).catch(() => {});
      expect(heard.mock.calls).toEqual([[suspect]]);
    } finally {
      stop();
    }
  });

  it('asks for no read after a read of health itself', async () => {
    // NEGATIVE CONTROL: a read is no write, and a read that asked for a read
    // would loop.
    fetchMock.mockImplementation(() => answer(200, { es: { ok: true }, llm: { ok: true } }));
    const heard = vi.fn();
    const stop = onHealthChanged(heard);
    try {
      await getHealth();
      expect(heard).not.toHaveBeenCalled();
    } finally {
      stop();
    }
  });
});
