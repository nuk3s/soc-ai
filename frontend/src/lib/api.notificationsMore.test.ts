// Range 2026-12-21, R2C-01. GET /notifications states in the header
// `X-Notifications-More` that a cap of one source cut a row. The list then
// can hold fewer rows than the limit and still have more behind it.
import { afterEach, describe, expect, it, vi } from 'vitest';

import { getNotifications } from './api';

const answer = (more: string | null, faults: string | null = null) =>
  Promise.resolve({
    ok: true,
    status: 200,
    headers: new Headers({
      ...(more === null ? {} : { 'X-Notifications-More': more }),
      ...(faults === null ? {} : { 'X-Notifications-Faults': faults }),
    }),
    json: () => Promise.resolve([{ id: 'hunt-done:H1', tone: 'accent', title: 'Hunt finished', when: '1h' }]),
  } as Response);

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('getNotifications', () => {
  it('carries the cut flag of the server with the rows', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() => answer('1')),
    );
    const rows = await getNotifications({ limit: 12, eventsOnly: true });
    expect(rows).toHaveLength(1);
    expect(rows.more).toBe(true);
  });

  it('states no cut when the header is absent, the case of an older server', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() => answer(null)),
    );
    const rows = await getNotifications({ limit: 12, eventsOnly: true });
    expect(rows.more).toBe(false);
  });

  // SS-03 of the visual dogfood 2026-12-25: 200 threats hid a failed investigation.
  it.each([
    ['2', 2, false],
    ['50+', 50, true],
    ['0', 0, false],
    [null, undefined, undefined],
    ['many', undefined, undefined],
  ])('reads the count of the faults from the header %s', async (header, faults, floor) => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() => answer('1', header)),
    );
    const rows = await getNotifications({ limit: 12, eventsOnly: true });
    expect(rows.faults).toBe(faults);
    expect(rows.faultsFloor).toBe(floor);
  });
});
