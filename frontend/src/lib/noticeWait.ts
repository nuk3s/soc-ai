// The rows of a list wait for the notices above them (pipeline repair
// 2026-12-27, review 1).
//
// The fault line and the strip of the grid gaps have reads of their own. A
// notice that landed after the rows moved the rows or, with the scroll of
// components/LateNotice, each control above the notice. So the list shows its
// rows when the notices are known. The wait has a limit, because a slow read
// of a notice must not hide the list. LateNotice covers a later notice.
import { useEffect, useState } from 'react';

/** A list waits this long for the notices above it, from the start of their
 *  read. */
export const NOTICE_WAIT_MS = 1_500;

/** Resolves when the read ends, good or bad, and at the limit at the latest. */
export function noticeLanded(read: Promise<unknown>): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, NOTICE_WAIT_MS);
    const end = () => {
      clearTimeout(timer);
      resolve();
    };
    read.then(end, end);
  });
}

/** The same wait for a notice whose read another component owns. `known` is
 *  true from the first answer. */
export function useNoticeLanded(known: boolean): Promise<void> {
  const [gate] = useState(() => {
    let open = () => {};
    const landed = noticeLanded(new Promise<void>((resolve) => (open = resolve)));
    return { open, landed };
  });
  useEffect(() => {
    if (known) gate.open();
  }, [known, gate]);
  return gate.landed;
}
