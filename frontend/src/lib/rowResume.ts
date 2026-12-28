// The place of the row keys after the highlighted row left the list.
//
// An acknowledge takes the group out of the list. The highlight was then on
// no row, so "j" went to row 1 and the next "a" wrote a group that nobody
// chose (panel 1.6.2, F1). The screen keeps the order of the rows from the
// last render that held the highlighted row, and j and k go on from there.

/**
 * The index in `visible` that a move reaches from the row `key`, which is no
 * longer in `visible`. `order` holds the keys of the list while `key` was in
 * it. The move takes the nearest row of that order in its direction. At an
 * end of the list it takes the nearest row on the other side. -1 when no row
 * of the old order is left.
 */
export function resumeIndex(
  order: readonly string[],
  key: string,
  visible: readonly string[],
  delta: 1 | -1,
): number {
  const from = order.indexOf(key);
  if (from < 0) return -1;
  for (const step of [delta, -delta]) {
    for (let i = from + step; i >= 0 && i < order.length; i += step) {
      const at = visible.indexOf(order[i]);
      if (at >= 0) return at;
    }
  }
  return -1;
}
