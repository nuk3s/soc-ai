import { Link } from 'react-router-dom';

import {
  NEEDS_YOU_PAGE,
  REVIEW_APART,
  type NeedsYouState,
  alertCountLow,
  needsYouLines,
  needsYouReviewLine,
  threatDecisionCount,
  threatDecisionFloor,
} from '../lib/needsYou';
import { LoadingInline } from './States';

/**
 * The Needs-you block of the bell panel. The Notifications page had it too, and
 * no line of it obeyed the time filter of that page (decision D-31).
 *
 * One line per decision part of the needs-you count that is not zero: the
 * count, a plain noun and the scope of the count in words, with a link to the
 * list that holds the part. A number of 309 stood over a panel of 12 shadow
 * hits, and nothing on the panel said what the other 297 were (production
 * 2026-10-14).
 *
 * The unread shadow hits are review work. They have their own line under the
 * decisions, in a neutral color, with their own link. They are not in the
 * number (production review 2026-11-12, ui-core 4).
 *
 * A part the server could not read keeps its line and says so, as the "+" of
 * the number does. `onFollow` runs when a link is followed, so the bell can close.
 *
 * The heading links to the Needs you page, the one list of every decision,
 * and states the number of the Needs you entry of the menu: the threat
 * decisions (campaigns, investigations and leads, bulk plan decision 41). The lines under it name
 * each threat part. The rules and the alert groups stand under the heading
 * "Housekeeping" with their own count.
 */

/** The parts of the housekeeping decisions: the rules and the alert groups. */
const HOUSEKEEPING_KEYS: ReadonlyArray<string> = ['rules_waiting', 'untriaged_groups'];

/** The lines of one part of the decisions, each with its link and scope. */
function PartLines({
  lines,
  onFollow,
  testId,
}: {
  lines: ReturnType<typeof needsYouLines>;
  onFollow?: () => void;
  testId?: string;
}) {
  return (
    <ul data-testid={testId} className="flex flex-col gap-0.5">
      {lines.map((line) => (
        <li key={line.key} data-testid={`needs-you-part-${line.key}`}>
          {line.count === null ? (
            <span className="text-faint">{line.unknown}</span>
          ) : (
            <>
              <Link to={line.to} onClick={onFollow} className="text-accent hover:underline">
                {line.text}
              </Link>
              <span className="text-faint">
                ,{' '}
                <span data-testid="scope-of-part" className="whitespace-nowrap">
                  {line.scope}
                </span>
              </span>
            </>
          )}
        </li>
      ))}
    </ul>
  );
}

/** The hover of the heading: what its number counts. */
export const NEEDS_YOU_HEADING_TITLE =
  'Open the Needs you page. The number counts the threat decisions: campaigns, investigations and leads.';
export function NeedsYouBlock({
  state,
  onFollow,
  className = '',
}: {
  state: NeedsYouState;
  onFollow?: () => void;
  className?: string;
}) {
  const { data, failed } = state;
  const lines = needsYouLines(data);
  // The rules and the alert groups are housekeeping. Under "Needs you 10"
  // the five lines added up to 19 (final review F13). They stand under their
  // own heading, as the Needs you page states the two parts.
  const threatLines = lines.filter((line) => !HOUSEKEEPING_KEYS.includes(line.key));
  const houseLines = lines.filter((line) => HOUSEKEEPING_KEYS.includes(line.key));
  // The number holds the alert groups, so it is a minimum when their count is
  // one, and when a part of it is unknown. "Housekeeping 23" stood over "12+
  // alert groups" (dogfood 2026-12-25, AL-34).
  const houseLow = alertCountLow(data) || houseLines.some((line) => line.count === null);
  const review = needsYouReviewLine(data);
  return (
    <div data-testid="needs-you-block" className={className}>
      <Link
        to={NEEDS_YOU_PAGE}
        onClick={onFollow}
        data-testid="needs-you-page-link"
        title={NEEDS_YOU_HEADING_TITLE}
        className="inline-flex items-baseline gap-1.5 text-meta text-dim hover:text-accent"
      >
        Needs you
        {data && (
          <span className="font-mono normal-case tracking-normal text-text-2">
            {`${threatDecisionCount(data).toLocaleString()}${threatDecisionFloor(data) ? '+' : ''}`}
          </span>
        )}
      </Link>
      {/* While the count loads, the block holds the height of the three
          lines that it shows after the read: it grew 38 px when the count
          landed (walk 3 2026-12-06, decide-x8). */}
      <div
        data-testid="needs-you-block-body"
        className={`mt-1 text-meta leading-[1.5] text-dim ${!data && !failed ? 'min-h-[58px]' : ''}`}
      >
        {!data ? (
          failed ? (
            'Could not read what needs you.'
          ) : (
            <LoadingInline>Reading what needs you</LoadingInline>
          )
        ) : lines.length === 0 ? (
          'Nothing needs you.'
        ) : (
          <>
            {threatLines.length > 0 && (
              <PartLines testId="needs-you-threat-lines" lines={threatLines} onFollow={onFollow} />
            )}
            {houseLines.length > 0 && (
              <div data-testid="needs-you-housekeeping" className={threatLines.length > 0 ? 'mt-1.5' : undefined}>
                <div data-testid="needs-you-housekeeping-heading" className="inline-flex items-baseline gap-1.5">
                  Housekeeping
                  {data && (
                    <span className="font-mono text-text-2">
                      {`${(data.housekeeping_decisions ?? houseLines.reduce((n, line) => n + (line.count ?? 0), 0)).toLocaleString()}${houseLow ? '+' : ''}`}
                    </span>
                  )}
                </div>
                <PartLines lines={houseLines} onFollow={onFollow} />
              </div>
            )}
          </>
        )}
        {/* The review line, set apart under its caption: it is not in the
            number of the heading (SH2). */}
        {review && (
          <div data-testid="needs-you-review-part" className="mt-1.5 border-t border-border-faint pt-1.5">
            <div data-testid="needs-you-review-apart" className="text-micro leading-[1.4] text-faint">
              {REVIEW_APART}
            </div>
            <div data-testid="needs-you-review">
              {review.count === null ? (
                <span className="text-faint">{review.unknown}</span>
              ) : (
                <>
                  <Link to={review.to} onClick={onFollow} className="text-text-2 hover:underline">
                    {review.text}
                  </Link>
                  <span className="text-faint">, {review.scope}</span>
                </>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
