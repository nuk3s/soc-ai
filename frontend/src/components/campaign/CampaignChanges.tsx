import type { ReactNode } from 'react';
import type { CampaignChange, CampaignMemberAction } from '../../lib/api';
import {
  EXCLUSION_LIFTED,
  UNDONE_MARK,
  changeSentence,
  liftedExclusions,
  listedChanges,
  memberActionSentence,
} from '../../lib/campaignWords';
import { stageColor } from '../../lib/campaignViz';
import { UtcTime } from '../UtcTime';


/** The dot of a change: the stage color for a new stage, the warning tone
 *  for a reopen and a refused case, the danger tone for an investigation
 *  beyond the authorization, the accent for a new machine, an include and a
 *  case, and a neutral tone for the rest. A close reads calm. */
function dotColor(c: CampaignChange): string {
  // An undone pair reads calm: it changed nothing that the analyst decides on.
  if (c.undone === true) return 'rgb(var(--dim))';
  switch (c.type) {
    case 'stage':
      return stageColor(c.detail?.to ?? null);
    case 'reopened':
      return 'rgb(var(--warn))';
    case 'beyond':
      return 'rgb(var(--danger))';
    case 'party':
    case 'included':
    case 'case':
      return 'rgb(var(--accent))';
    case 'case_failed':
      return 'rgb(var(--warn))';
    default:
      return 'rgb(var(--dim))';
  }
}

/** One line of the fold: a change, or an act of a person. */
interface Line {
  key: string;
  type: string;
  at: string;
  dot: string;
  words: ReactNode;
}

/** Every change of the campaign in words, newest first: the time, a dot in
 *  the tone of the change and one sentence. The list sits in the Changes
 *  fold of the campaign page. The close of a bulk Dismiss and the reopen of
 *  its Undo stay in the list, each with the mark "Undone". The acts of people
 *  on the investigations of the campaign stand between the changes, in the
 *  order of the times: an override left no line here (panel, F6). One press
 *  of "Open one case" is one line (`listedChanges`). */
export function CampaignChanges({
  changes,
  actions = [],
  labels = {},
  members,
  excluded,
}: {
  changes: readonly CampaignChange[];
  /** What people did on the investigations of the campaign. */
  actions?: readonly CampaignMemberAction[];
  /** The label of each investigation, by its id, for the changes that name one. */
  labels?: Readonly<Record<string, string>>;
  /** The investigations that the campaign holds now. With `excluded`, an
   *  exclusion that no longer holds states it (objects-4). */
  members?: ReadonlySet<string>;
  /** The investigations that are excluded now. */
  excluded?: ReadonlySet<string>;
}) {
  const lifted = members && excluded ? liftedExclusions(changes, members, excluded) : new Set<number>();
  const lines: Line[] = [
    ...listedChanges(changes).map((c) => ({
      key: `change-${c.id}`,
      type: c.type,
      at: c.at,
      dot: dotColor(c),
      words: (
        <>
          {changeSentence(c, labels)}
          {lifted.has(c.id) && (
            <span data-testid="campaign-change-lifted" className="text-dim">
              {' '}
              {EXCLUSION_LIFTED}
            </span>
          )}
          {c.undone === true && (
            <span data-testid="campaign-change-undone" className="text-meta text-dim">
              {' '}
              {UNDONE_MARK}
            </span>
          )}
        </>
      ),
    })),
    ...actions.map((a, i) => ({
      key: `action-${i}`,
      type: `member-${a.action}`,
      at: a.at,
      dot: 'rgb(var(--dim))',
      words: memberActionSentence(a),
    })),
  ];
  // The sort is stable. With no act the changes keep the order of the server.
  if (actions.length > 0) lines.sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
  return (
    <ol data-testid="campaign-changes" className="flex flex-col px-4 py-2">
      {lines.map((l) => (
        <li
          key={l.key}
          data-testid="campaign-change"
          data-type={l.type}
          className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 border-b border-border-2 py-1.5 last:border-b-0"
        >
          <span
            data-testid="campaign-change-at"
            className="w-[150px] flex-none whitespace-nowrap font-mono text-meta text-faint"
          >
            <UtcTime iso={l.at} seconds={false} />
          </span>
          <span className="flex min-w-0 flex-[1_1_18rem] items-baseline gap-2">
            <span
              aria-hidden
              data-testid="campaign-change-dot"
              className="h-[7px] w-[7px] flex-none translate-y-[-1px] rounded-full"
              style={{ background: l.dot }}
            />
            <span data-testid="campaign-change-words" className="min-w-0 break-words text-body text-text-2">
              {l.words}
            </span>
          </span>
        </li>
      ))}
    </ol>
  );
}
