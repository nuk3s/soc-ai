// The Dismiss of a failed investigation takes its row out of the bell, and
// the Undo puts the row back. The bell reads on a 15 s poll, so each press
// announces the change and the bell reads again at once.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { dismissInvestigationError, onNeedsYouChanged, undoInvestigationErrorDismissal } from './api';

let fetchMock: ReturnType<typeof vi.fn>;

const ok = (body: unknown = {}) =>
  Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(body) } as Response);

beforeEach(() => {
  fetchMock = vi.fn(() => ok({ ok: true }));
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('the Dismiss of a failed investigation moves the bell', () => {
  it('announces a Dismiss and an Undo', async () => {
    const heard = vi.fn();
    const stop = onNeedsYouChanged(heard);
    await dismissInvestigationError('INV-1');
    expect(String(fetchMock.mock.calls[0][0])).toBe('/api/v1/investigations/INV-1/dismiss-error');
    expect(heard).toHaveBeenCalledTimes(1);
    await undoInvestigationErrorDismissal('INV-1');
    expect(String(fetchMock.mock.calls[1][0])).toBe('/api/v1/investigations/INV-1/dismiss-error/undo');
    expect(fetchMock.mock.calls[1][1]?.method).toBe('POST');
    expect(heard).toHaveBeenCalledTimes(2);
    stop();
  });

  it('announces nothing when the server refuses the Undo or the Dismiss', async () => {
    fetchMock.mockImplementation(() =>
      Promise.resolve({
        ok: false,
        status: 409,
        json: () => Promise.resolve({ detail: { reason: 'not_pipeline_error' } }),
        text: () => Promise.resolve(''),
      } as Response),
    );
    const heard = vi.fn();
    const stop = onNeedsYouChanged(heard);
    await expect(undoInvestigationErrorDismissal('INV-1')).rejects.toBeTruthy();
    await expect(dismissInvestigationError('INV-1')).rejects.toBeTruthy();
    expect(heard).not.toHaveBeenCalled();
    stop();
  });
});
