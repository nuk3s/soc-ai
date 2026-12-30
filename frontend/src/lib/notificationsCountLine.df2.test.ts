// The count line of the Notifications page (dogfood 2026-12-27, SS-04 and
// SS2-03): one sentence, and its parts are the tabs of the page.
import { describe, expect, it } from 'vitest';
import {
  NOTIFICATION_KINDS,
  NO_NOTIFICATION_SENTENCE,
  describeFiltered,
  describeNotifications,
  notificationKind,
} from './notifications';

const many = (prefix: string, n: number) => Array.from({ length: n }, (_, i) => ({ id: `${prefix}:${i}` }));
const WINDOW = ' Finished investigations and hunts cover the last 24 hours.';

describe('the count line', () => {
  it('counts the parts as the tabs do, in the order of the tabs', () => {
    const rows = [
      ...many('hunt-done', 2),
      ...many('hunt-sweep', 1),
      ...many('inv-done', 6),
      ...many('inv-fp', 1),
      ...many('campaign', 2),
    ];
    const line = describeNotifications(rows, true, 'the last 24 hours', { n: 31, floor: false });
    expect(line).toBe(
      `The list shows 12 of 31 notifications: 2 about campaigns, 7 about investigations, and 3 about hunts. Select Show more to see the others.${WINDOW}`,
    );
    for (const { id } of NOTIFICATION_KINDS) {
      const tab = rows.filter((r) => notificationKind(r) === id).length;
      if (tab > 0) expect(line).toContain(` ${tab} about `);
    }
  });

  it('counts a row that the server files under the hunts there', () => {
    expect(describeNotifications([{ id: 'future:1', group: 'hunting' }], false)).toBe(
      'The list shows 1 notification: 1 about hunts.',
    );
  });

  it.each([
    [0, true, null, 'The list shows no notification. More notifications can exist. Select Show more to see them.'],
    [0, true, { n: 10, floor: false }, 'The list shows 0 of 10 notifications. Select Show more to see the others.'],
    [0, false, null, NO_NOTIFICATION_SENTENCE],
    [2, false, null, 'The list shows 2 notifications: 2 about campaigns.'],
    [2, true, null, 'The list shows 2 notifications: 2 about campaigns. More notifications exist. Select Show more to see them.'],
    [2, true, { n: 9, floor: true }, 'The list shows 2 of 9+ notifications: 2 about campaigns. Select Show more to see more.'],
  ] as const)('for %s rows, more %s, and the total %o', (n, more, total, line) => {
    expect(describeNotifications(many('campaign', n), more, 'the last 24 hours', total)).toBe(line);
    expect(line).not.toMatch(/load/);
  });

  it('does not say under a filter that the list shows each row', () => {
    expect(describeFiltered(3, 12, describeNotifications(many('campaign', 12), false))).toBe(
      'The filters show 3 of 12 notifications. Without the filters, the list shows 12 notifications: 12 about campaigns.',
    );
  });
});
