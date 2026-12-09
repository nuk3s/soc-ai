// The three hit counts of an analytic, in the words of every surface.
//
// One analytic read "97 hits · 56 unread · 42 machines", "15 observations ·
// 3 leads", "15 shadow hits · 56 unread at any age" and "83 hits" on one day
// (study 2026-11-22, D4). The server now counts three numbers by one rule and
// sends the window and the unit with them (lab round 2026-11-22, WI2):
//
//   new             the hits first seen in the window
//   seen again      the hits first seen before the window and seen again in it
//   unread          the shadow hits that nobody read, at any age
//
// Each surface prints the window next to the numbers it counts in it.

import { plural } from './plural';

export interface WindowHitCounts {
  new: number;
  seen_again: number;
}

/** "2 new · 10 seen again". */
export function windowHitWords(c: WindowHitCounts): string {
  return `${c.new.toLocaleString()} new · ${c.seen_again.toLocaleString()} seen again`;
}

/** "last 7 days: 2 new · 10 seen again". */
export function windowedHitWords(label: string, c: WindowHitCounts): string {
  return `${label}: ${windowHitWords(c)}`;
}

/** "56 unread at any age". */
export function unreadAnyAgeWords(n: number): string {
  return `${n.toLocaleString()} unread at any age`;
}

/** "12 hits in the last 7 days: 2 new, 10 seen again". */
export function hitsInWindowWords(label: string, c: WindowHitCounts): string {
  return (
    `${plural(c.new + c.seen_again, 'hit')} in the ${label}: ` +
    `${c.new.toLocaleString()} new, ${c.seen_again.toLocaleString()} seen again`
  );
}

/** The hover of each line that prints the three numbers. */
export const HIT_COUNTS_TITLE =
  'New counts the hits first seen in the window. Seen again counts the hits first seen before ' +
  'the window and seen again in it. Unread counts the shadow hits that nobody read, at any age.';
