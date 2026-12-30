import type { ReactNode } from 'react';
import { outcomeOf } from '../lib/alertFilters';
import { verdictLabel } from '../lib/labels';
import { personWords } from '../lib/personWords';
import { personOfInvestigation } from '../lib/verdictPerson';
import type { AlertGroup } from '../lib/types';
import { UtcTime } from './RelTime';

/** One act of a person on an alert group. */
export interface GroupAct {
  key: string;
  who: string;
  /** The words after the name. */
  did: string;
  /** The case that the words name. */
  link?: { text: string; url: string | null };
  /** "since" for a state that lasts, "at" for an act. */
  word: 'since' | 'at';
  /** The investigation whose verdict the person set. The report of that
   *  investigation states the same act. */
  invId?: string;
  /** The ISO time. An older server states none, and the line then has no time. */
  at: string | null;
}

/** The acts of persons on an alert group, with the names that the API gives
 *  (P-09): the owner mark, each verdict that a person set, the last
 *  acknowledge press, each case and the delete of an investigation. */
export function groupActs(g: AlertGroup): GroupAct[] {
  const acts: GroupAct[] = [];
  const add = (key: string, by: string, did: string, at?: string | null, more: Partial<GroupAct> = {}) =>
    acts.push({ key, who: personWords(by), did, word: 'at', at: at ?? null, ...more });

  if (g.owner) add('owner', g.owner, 'owns this alert group', g.ownedAt, { word: 'since' });

  // The verdict that the row counts under, then the verdict of a person that
  // a newer investigation of soc-ai hides.
  const { verdict, invId } = outcomeOf(g);
  const by = g.triaging || !verdict || verdict === 'untriaged' ? null : personOfInvestigation(g, invId);
  if (by && verdict) {
    const at =
      invId === g.windowInvId && g.windowBy
        ? g.windowSetAt
        : invId === g.invId && g.verdictBy
          ? g.verdictSetAt
          : g.analystSetAt;
    add('verdict', by, `set the verdict to ${verdictLabel(verdict).toLowerCase()}`, at, { invId: invId ?? undefined });
  }
  if (g.analystVerdict && g.analystBy && g.analystInvId && !(by && g.analystInvId === invId)) {
    add(
      'analyst',
      g.analystBy,
      `set the verdict of another investigation to ${verdictLabel(g.analystVerdict).toLowerCase()}`,
      g.analystSetAt,
      { invId: g.analystInvId },
    );
  }
  if (g.ackedBy) add('ack', g.ackedBy, 'made the last acknowledge press in soc-ai', g.ackedAt);
  for (const c of g.cases ?? []) {
    if (c.escalatedBy) add(`case-${c.id}`, c.escalatedBy, 'opened', c.escalatedAt, { link: { text: `case ${c.id}`, url: c.url } });
  }
  if (g.deletedBy) add('deleted', g.deletedBy, 'deleted an investigation of this alert group', g.deletedAt);
  return acts;
}

function CaseName({ link }: { link: NonNullable<GroupAct['link']> }) {
  if (!link.url) return <>{link.text}</>;
  return (
    <a href={link.url} target="_blank" rel="noopener noreferrer" className="text-accent hover:underline">
      {link.text}
    </a>
  );
}

/** Who did what on an alert group, and when: one line for each act. Null when
 *  no person did anything. */
export function GroupWho({ acts }: { acts: readonly GroupAct[] }): ReactNode {
  if (!acts.length) return null;
  return (
    <ul data-testid="group-acts" className="flex max-w-[80ch] flex-col gap-1 text-meta text-text-2">
      {acts.map((a) => (
        <li key={a.key} data-testid={`group-act-${a.key}`} className="min-w-0 [overflow-wrap:anywhere]">
          <span className="font-medium text-text">{a.who}</span> {a.did}
          {a.link && (
            <>
              {' '}
              <CaseName link={a.link} />
            </>
          )}
          {a.at && (
            <>
              {' '}
              {a.word} <UtcTime iso={a.at} />
            </>
          )}
          .
        </li>
      ))}
    </ul>
  );
}
