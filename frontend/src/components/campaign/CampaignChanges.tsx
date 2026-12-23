import type { CampaignChange } from '../../lib/api';
import { EXCLUSION_LIFTED, UNDONE_MARK, changeSentence, liftedExclusions } from '../../lib/campaignWords';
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

/** Every change of the campaign in words, newest first: the time, a dot in
 *  the tone of the change and one sentence. The list sits in the Changes
 *  fold of the campaign page. The close of a bulk Dismiss and the reopen of
 *  its Undo stay in the list, each with the mark "Undone". */
export function CampaignChanges({
  changes,
  labels = {},
  members,
  excluded,
}: {
  changes: readonly CampaignChange[];
  /** The label of each investigation, by its id, for the changes that name one. */
  labels?: Readonly<Record<string, string>>;
  /** The investigations that the campaign holds now. With `excluded`, an
   *  exclusion that no longer holds states it (objects-4). */
  members?: ReadonlySet<string>;
  /** The investigations that are excluded now. */
  excluded?: ReadonlySet<string>;
}) {
  const lifted = members && excluded ? liftedExclusions(changes, members, excluded) : new Set<number>();
  return (
    <ol data-testid="campaign-changes" className="flex flex-col px-4 py-2">
      {changes.map((c) => (
        <li
          key={c.id}
          data-testid="campaign-change"
          data-type={c.type}
          className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 border-b border-border-2 py-1.5 last:border-b-0"
        >
          <span
            data-testid="campaign-change-at"
            className="w-[150px] flex-none whitespace-nowrap font-mono text-meta text-faint"
          >
            <UtcTime iso={c.at} seconds={false} />
          </span>
          <span className="flex min-w-0 flex-[1_1_18rem] items-baseline gap-2">
            <span
              aria-hidden
              data-testid="campaign-change-dot"
              className="h-[7px] w-[7px] flex-none translate-y-[-1px] rounded-full"
              style={{ background: dotColor(c) }}
            />
            <span data-testid="campaign-change-words" className="min-w-0 break-words text-body text-text-2">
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
            </span>
          </span>
        </li>
      ))}
    </ol>
  );
}
