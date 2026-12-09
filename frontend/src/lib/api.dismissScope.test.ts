// The read of the Dismiss scope (lab round 2026-11-22, EX3a). One request
// names each action of a press. The server decides on the actions of one
// investigation together, so a long selection never splits an investigation
// over two requests. The read writes nothing and announces no change.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DISMISS_SCOPE_MAX, getDismissScope, onNeedsYouChanged, type DismissTarget } from './api';

let fetchMock: ReturnType<typeof vi.fn>;

const ok = (body: unknown) =>
  Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(body) } as Response);

/** The `action` values of one request. */
const asked = (call: number): string[] =>
  new URL(String(fetchMock.mock.calls[call][0]), 'http://console.example.test').searchParams.getAll('action');

beforeEach(() => {
  fetchMock = vi.fn(() => ok({ leaves: [] }));
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('getDismissScope', () => {
  it('names each action of the press in one GET and announces no change', async () => {
    fetchMock.mockImplementation(() => ok({ leaves: ['INV-B'] }));
    const heard = vi.fn();
    const stop = onNeedsYouChanged(heard);
    const scope = await getDismissScope([
      { id: 'INV-A', index: 0 },
      { id: 'INV-B', index: 0 },
      { id: 'INV-B', index: 1 },
    ]);
    expect(scope.leaves).toEqual(['INV-B']);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0][0])).toBe(
      '/api/v1/needs-you/dismiss-scope?action=INV-A%3A0&action=INV-B%3A0&action=INV-B%3A1',
    );
    // A read: the request carries no method and no body.
    expect(fetchMock.mock.calls[0][1]?.method).toBeUndefined();
    expect(fetchMock.mock.calls[0][1]?.body).toBeUndefined();
    expect(heard).not.toHaveBeenCalled();
    stop();
  });

  it('keeps the actions of one investigation in one request of a long selection', async () => {
    // 60 investigations with two actions each: 120 actions, over the limit.
    const actions: DismissTarget[] = [];
    for (let n = 0; n < 60; n += 1) {
      actions.push({ id: `INV-${n}`, index: 0 });
    }
    // The second action of each investigation comes later in the selection.
    for (let n = 0; n < 60; n += 1) {
      actions.push({ id: `INV-${n}`, index: 1 });
    }
    fetchMock.mockImplementationOnce(() => ok({ leaves: ['INV-0'] })).mockImplementationOnce(() => ok({ leaves: ['INV-59'] }));
    const scope = await getDismissScope(actions);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const parts = [asked(0), asked(1)];
    for (const part of parts) expect(part.length).toBeLessThanOrEqual(DISMISS_SCOPE_MAX);
    expect(parts.flat().length).toBe(120);
    for (let n = 0; n < 60; n += 1) {
      const holders = parts.filter((part) => part.some((value) => value.startsWith(`INV-${n}:`)));
      expect(holders.length).toBe(1);
      expect(holders[0]).toContain(`INV-${n}:0`);
      expect(holders[0]).toContain(`INV-${n}:1`);
    }
    // The answer joins the parts.
    expect(scope.leaves).toEqual(['INV-0', 'INV-59']);
  });

  it('NEGATIVE CONTROL: no action asks nothing', async () => {
    expect(await getDismissScope([])).toEqual({ leaves: [] });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('fails when the server refuses, so the confirm can say so', async () => {
    fetchMock.mockImplementation(() =>
      Promise.resolve({
        ok: false,
        status: 422,
        json: () => Promise.resolve({ detail: { reason: 'bad_action', hint: 'Send each action.' } }),
        text: () => Promise.resolve(''),
      } as Response),
    );
    await expect(getDismissScope([{ id: 'INV-A', index: 0 }])).rejects.toBeTruthy();
  });
});
