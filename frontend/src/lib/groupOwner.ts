// The owner mark of an alert group, when it is the mark of another person
// (P-09). One press released the mark of a colleague with no question, and the
// bulk press took each group of a colleague the same way.
//
// Each press names the owner that the page shows. The server changes nothing
// when another person owns the group now, and it names that person.
import type { AckAsk } from '../components/AckConfirm';
import { ApiError, assignAlert, type AssignResult } from './api';
import { plural } from './plural';
import { personWords } from './personWords';
import { utcStamp } from './timeRange';
import type { AlertGroup, TriageState } from './types';

export type OwnerPress = 'assign' | 'release';

export interface PresentOwner {
  /** Null when nobody owns the group now. */
  owner: string | null;
  ownedAt: string | null;
}

/** The present owner from the refusal of a take or a release, or null for each
 *  other error. The refused press changed nothing. */
export function ownerDiffers(err: unknown): PresentOwner | null {
  if (!(err instanceof ApiError) || err.reason !== 'owner_differs') return null;
  const { owner, ownedAt } = err.facts ?? {};
  return {
    owner: typeof owner === 'string' && owner ? owner : null,
    ownedAt: typeof ownedAt === 'string' ? ownedAt : null,
  };
}

/** Make the caller the owner. A group that lost its owner after the page read
 *  it is free, so the press goes on with no question. */
export function takeGroup(name: string, expected: string | null): Promise<AssignResult> {
  return assignAlert(name, false, undefined, expected).catch((err: unknown) => {
    const now = ownerDiffers(err);
    if (expected === null || !now || now.owner !== null) throw err;
    return assignAlert(name, false, undefined, null);
  });
}

/** "analyst2 owns it since 2026-12-05 14:02 UTC", with no time from an older
 *  server. */
export function ownsSince(who: string, what: string, at: string | null | undefined): string {
  return `${personWords(who)} owns ${what}${at ? ` since ${utcStamp(at)}` : ''}`;
}

/** The question before a press on the mark of another person. */
export function ownerAsk(kind: OwnerPress, group: string, owner: string, at: string | null | undefined): Omit<AckAsk, 'go'> {
  const who = personWords(owner);
  return kind === 'release'
    ? {
        title: `Release the alert group of ${who}`,
        text: `${ownsSince(owner, group, at)}. After the press, nobody owns the alert group.`,
        confirm: `Release from ${who}`,
      }
    : {
        title: `Take the alert group of ${who}`,
        text: `${ownsSince(owner, group, at)}. After the press, you own the alert group.`,
        confirm: 'Assign to me',
      };
}

/** The question of Review and Done after another person took the alert group. The
 *  press changes the state only, so the owner stays. */
export function stateAsk(state: TriageState, group: string, owner: string, at: string | null | undefined): Omit<AckAsk, 'go'> {
  const who = personWords(owner);
  const done = state === 'done';
  return {
    title: `Mark the alert group of ${who} as ${done ? 'done' : 'in review'}`,
    text: `${ownsSince(owner, group, at)}. After the press, the alert group is ${done ? 'done' : 'in review'}, and ${who} still owns it.`,
    confirm: done ? 'Mark as done' : 'Mark as in review',
  };
}

/** The question of a bulk take, or null when no selected group has another
 *  owner. It names each owner with the count of the groups. */
export function bulkOwnerAsk(targets: readonly AlertGroup[], me: string): Omit<AckAsk, 'go'> | null {
  const taken = targets.filter((g) => g.owner && g.owner !== me);
  if (!taken.length) return null;
  if (targets.length === 1) return ownerAsk('assign', taken[0].name, taken[0].owner!, taken[0].ownedAt);
  const counts = new Map<string, number>();
  for (const g of taken) counts.set(g.owner!, (counts.get(g.owner!) ?? 0) + 1);
  const owners = Array.from(counts, ([who, n]) => `${personWords(who)} owns ${n}`).join(', ');
  return {
    title: `Take ${plural(taken.length, 'alert group')} of ${counts.size === 1 ? 'a colleague' : 'colleagues'}`,
    text:
      `${taken.length} of the ${targets.length} selected alert groups ${taken.length === 1 ? 'belongs' : 'belong'} to ` +
      `${counts.size === 1 ? 'a colleague' : 'colleagues'}: ${owners}. After the press, you own all ${targets.length}.`,
    confirm: 'Assign to me',
  };
}
