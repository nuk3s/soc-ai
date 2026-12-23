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
  getHealth,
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
