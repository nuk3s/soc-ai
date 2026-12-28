// The press of a comment card sends the case that the card named, and the
// server refuses the press when its records give another case (range walk
// 2026-11-22, w2). The server compares only when the request holds `caseId`.
// One spread in executeAction puts the key on the wire, and no test read the
// request body: the suite passed with that spread removed (review
// 2026-11-22, C3). These tests call the real function and read the body.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { executeAction } from './api';

let fetchMock: ReturnType<typeof vi.fn>;

const ok = (body: unknown = {}) =>
  Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(body) } as Response);

/** The request of the one call: its address and its JSON body. */
const sent = (): { url: string; body: unknown } => {
  expect(fetchMock).toHaveBeenCalledTimes(1);
  const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
  return { url, body: init.body == null ? undefined : JSON.parse(String(init.body)) };
};

beforeEach(() => {
  fetchMock = vi.fn(() => ok({ status: 'executed', title: 'Add case comment', detail: '', error: null }));
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('the case of a comment on the wire', () => {
  it('posts the case that the card named as caseId', async () => {
    await executeAction('INV-1', 1, undefined, false, 'case-77');
    expect(sent()).toEqual({
      url: '/api/v1/investigations/INV-1/actions/1/execute',
      body: { caseId: 'case-77' },
    });
  });

  it('keeps the case beside a scope and a retry', async () => {
    await executeAction('INV-1', 1, 'group', true, 'case-77');
    expect(sent().body).toEqual({ scope: 'group', retry: true, caseId: 'case-77' });
  });

  it('posts the count of the other alerts that the confirm of an escalate stated', async () => {
    await executeAction('INV-1', 1, undefined, false, null, null, 3);
    expect(sent().body).toEqual({ pairAlerts: 3 });
  });

  it('NEGATIVE CONTROL: a press with no case sends no caseId', async () => {
    await executeAction('INV-1', 0, 'alert');
    expect(sent().body).toEqual({ scope: 'alert' });
  });

  it.each([undefined, null, ''])('NEGATIVE CONTROL: the case %o sends no body', async (none) => {
    await executeAction('INV-1', 1, undefined, false, none);
    expect(sent().body).toBeUndefined();
  });
});
