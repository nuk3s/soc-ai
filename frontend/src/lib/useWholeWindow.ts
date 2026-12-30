// The whole window of the notifications, for a list that holds a part of it.
//
// The bell loads 12 rows, and the server orders the threats and the decisions
// before the faults. So 12 threats hid a failed investigation, and the bell
// had no mark. This hook reads the window again with the largest limit of the
// server, only while the list is cut. It reads one time a minute and after a
// dismissal, because the list itself is read each 15 seconds. It also reads
// when the caller sees a change, such as a new count of the faults: the bell
// kept the mark of an ended fault for 60 seconds (dogfood 2026-12-27, WK2-02).

import { useEffect, useRef, useState } from 'react';

import { getNotifications, onNeedsYouChanged, type ListWindowOpts, type NotificationList } from './api';
import {
  NOTIFICATIONS_DISMISSED_EVENT,
  NOTIFICATIONS_MAX,
  getClearedAt,
  isNeedsYouRow,
  serverFaults,
  visibleNotifications,
  type WholeWindow,
} from './notifications';

export const WHOLE_WINDOW_POLL_MS = 60_000;

/**
 * The rows of the window, or null while the list is whole, before the first
 * read and after a failed first read.
 *
 * `cut` says that the list left rows out, `key` names the window, and
 * `bounds` gives its start and its end at each read. A change of `again`
 * starts a read, and the last good read stays until the answer.
 */
export function useWholeWindow(
  cut: boolean,
  key: string,
  bounds: () => ListWindowOpts,
  again?: string | number | null,
): WholeWindow | null {
  const [read, setRead] = useState<{ key: string; list: NotificationList } | null>(null);
  const boundsRef = useRef(bounds);
  useEffect(() => {
    boundsRef.current = bounds;
  });

  useEffect(() => {
    if (!cut) {
      setRead(null);
      return;
    }
    let alive = true;
    let asked = 0;
    const load = () => {
      const n = ++asked;
      getNotifications({ limit: NOTIFICATIONS_MAX, eventsOnly: true, after: getClearedAt() }, boundsRef.current())
        .then((list) => {
          // An answer that a later read overtook states an older window.
          if (alive && n === asked) setRead({ key, list });
        })
        .catch(() => {
          // The last good read stays. With none, the list states no total.
        });
    };
    load();
    const poll = () => {
      if (!document.hidden) load();
    };
    const timer = setInterval(poll, WHOLE_WINDOW_POLL_MS);
    document.addEventListener('visibilitychange', poll);
    window.addEventListener(NOTIFICATIONS_DISMISSED_EVENT, load);
    const stop = onNeedsYouChanged(load);
    return () => {
      alive = false;
      clearInterval(timer);
      document.removeEventListener('visibilitychange', poll);
      window.removeEventListener(NOTIFICATIONS_DISMISSED_EVENT, load);
      stop();
    };
  }, [cut, key, again]);

  if (!cut || !read || read.key !== key) return null;
  // The hidden rows leave at each render, as they leave the list.
  return {
    rows: visibleNotifications(read.list).filter((n) => !isNeedsYouRow(n)),
    more: read.list.more === true,
    faults: serverFaults(read.list),
  };
}
