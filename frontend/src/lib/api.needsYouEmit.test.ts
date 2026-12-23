// Review 2026-12-12, round 3, states C and G: after an acknowledge that
// failed, the investigation page showed the bar "Next that waits on you" with
// a primary "Open" button. The press changed nothing in Security Onion, and
// the bar told the analyst to move on. The client announced a change of Needs
// you on each answer of a write, failed or not.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ackGroup, escalateGroup, executeAction, onNeedsYouChanged } from './api';

let fetchMock: ReturnType<typeof vi.fn>;

const answer = (body: unknown) =>
  fetchMock.mockImplementationOnce(() =>
    Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(body) } as Response),
  );

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const GROUP = { name: 'ET SCAN Nmap', kind: 'suricata' } as const;
const ACK = { total: 5, capped: false, already_acked: 0, remaining: 0 };

describe('a write announces a change of Needs you only when it landed', () => {
  it('an action whose write failed announces nothing, and an executed one does', async () => {
    const heard = vi.fn();
    const stop = onNeedsYouChanged(heard);
    answer({ status: 'error', title: 'Acknowledge', detail: '', error: 'failed', count: 0, failed: 5 });
    await executeAction('INV-1', 0, 'group');
    expect(heard).not.toHaveBeenCalled();
    answer({ status: 'executed', title: 'Acknowledge', detail: 'done', error: null, count: 5 });
    await executeAction('INV-1', 0, 'group');
    expect(heard).toHaveBeenCalledTimes(1);
    stop();
  });

  it('a group acknowledge of the card that acknowledged no alert announces nothing', async () => {
    const heard = vi.fn();
    const stop = onNeedsYouChanged(heard);
    answer({ ...ACK, acked: 0, failed: 5, failed_cause: 'audit' });
    await ackGroup(GROUP, {}, 'INV-1');
    expect(heard).not.toHaveBeenCalled();
    answer({ ...ACK, acked: 2, failed: 3 });
    await ackGroup(GROUP, {}, 'INV-1');
    expect(heard).toHaveBeenCalledTimes(1);
    // NEGATIVE CONTROL: the server records the decision on alerts that
    // Security Onion already holds acknowledged, so the count moves.
    answer({ ...ACK, acked: 0, failed: 0, already_acked: 5 });
    await ackGroup(GROUP, {}, 'INV-1');
    expect(heard).toHaveBeenCalledTimes(2);
    stop();
  });

  it('a group escalate of the card that opened no case announces nothing', async () => {
    const heard = vi.fn();
    const stop = onNeedsYouChanged(heard);
    answer({ escalated: 0, failed: 3, total: 3, capped: false, failed_cause: 'audit' });
    await escalateGroup(GROUP, {}, 'INV-1');
    expect(heard).not.toHaveBeenCalled();
    answer({ escalated: 1, failed: 0, total: 1, capped: false });
    await escalateGroup(GROUP, {}, 'INV-1');
    expect(heard).toHaveBeenCalledTimes(1);
    stop();
  });
});
