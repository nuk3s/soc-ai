import type { ReactNode } from 'react';
import { MessageSquare } from 'lucide-react';
import { Link } from 'react-router-dom';

import { AUTHORIZED_MARK, markHolds } from '../lib/authorizedActivity';
import { errorDismissedTitle } from '../lib/errorDismissal';
import { CHIP_AUTHORIZED_ACTIVITY, CHIP_SUBJECT_HUNT } from '../lib/tooltips';
import type { InvestigationCampaign } from '../lib/api';
import type { AuthorizationRef, DetectionKind, HuntKind, RowLead } from '../lib/types';
import { HuntKindBadge, KindBadge, RunClassChip, SyntheticEvalBadge } from './Badges';
import { BacktestReplayChip } from './BacktestReplayChip';
import { CampaignChip } from './campaign/CampaignChip';
import { DataToken } from './ui/Chip';
import { withLocalTime } from '../lib/timeRange';
import { useConsoleTimeZone } from '../lib/clock';

// ---------------------------------------------------------------------------
// The tags column.
//
// The chips of a row sat inline with its title: the type, the depth, the
// synthetic mark, the replay mark. Each row carried a different set, so each
// title started at a different x and the list read jagged (owner, 2026-10-07).
// The chips now sit in one fixed-width column at the end of the row, in one
// order, on every list: Investigations, Alerts, Hunts and the Dashboard. The
// title cell holds the title and nothing else, so every title starts at the
// same x and wraps in its own cell.
// ---------------------------------------------------------------------------

/** The width of the tags column. The widest chip, "Synthetic evaluation
 *  data", is about 179px on one line, so its label wraps onto a second line
 *  in the cell. More chips wrap onto the next line in the cell. The
 *  Investigations list and the Alerts list fit a 1280px window with this
 *  width. */
export const TAGS_COLUMN = '160px';

/** The tooltip on the column header. */
export const TAGS_HEADER_TITLE =
  'The tags of the row. A tag states the type, the campaign, the lead, the depth of the investigation or a mark on the row. ' +
  'The order is the same on every list.';

/** The header of the tags column. */
export function TagsHeader({ className = '' }: { className?: string }) {
  return (
    <div data-testid="tags-header" title={TAGS_HEADER_TITLE} className={className}>
      Tags
    </div>
  );
}

// A tag is a fact, not a state: plain text with no box (design system,
// 2026-12-05, finding system-3). The words are no data, so they are sans.
const CHIP = 'flex-none text-meta';

export interface RowTagsProps {
  /** The test id of the cell. */
  testId?: string;
  /** The detection type. */
  kind?: DetectionKind;
  /** The campaign of the investigation of the row. The chip links to it. */
  campaign?: InvestigationCampaign | null;
  campaignTestId?: string;
  /** The open lead that holds the alert of the row. The chip links to it. */
  lead?: RowLead | null;
  leadTestId?: string;
  /** The run read a hunt. */
  subjectHunt?: boolean;
  subjectTestId?: string;
  /** How the hunt came to exist. */
  huntKind?: HuntKind;
  /** The depth of the run. Leave it out on a list that shows no depth. */
  depth?: { runClass?: string | null; placeholder?: boolean; running?: boolean; testId?: string };
  /** The run used planted synthetic scenarios. */
  synthetic?: boolean;
  /** The run is a backtest replay. */
  replay?: boolean;
  replayTestId?: string;
  /** The authorized activity the run matched. A revoked one shows no chip. */
  authorized?: AuthorizationRef | null;
  /** The handled counts of an alert group. */
  counts?: ReactNode;
  /** An operator dismissed the failure. */
  dismissed?: boolean;
  /** The time (ISO, UTC) and the actor of the Dismiss. The title of the chip
   *  states both, as the line of the investigation page does. */
  dismissedAt?: string | null;
  dismissedBy?: string | null;
  /** A newer run replaced this run. The value is the tooltip. */
  superseded?: string | null;
  /** The controls that open a related run. */
  links?: ReactNode;
  /** The count of chat messages. */
  chatCount?: number | null;
}

/** The link from a row to the open lead that holds its alert (panel 1.6.2,
 *  M7). The row opens on a press, so the chip keeps the press to itself, as
 *  the campaign chip does. The words wrap in a narrow column: "Lead 14 and 2
 *  more" is wider than the tags of Alerts. */
function LeadChip({ lead, testId }: { lead: RowLead; testId?: string }) {
  const more = lead.more > 0 ? ` and ${lead.more} more` : '';
  const hold = `Lead ${lead.id} holds an observation of the alert behind this verdict.`;
  const others =
    lead.more === 0 ? '' : lead.more === 1 ? ' 1 more open lead holds one.' : ` ${lead.more} more open leads hold one.`;
  return (
    <Link
      to={`/leads/${lead.id}`}
      title={hold + others}
      data-testid={testId}
      onClick={(e) => e.stopPropagation()}
      onKeyDown={(e) => e.stopPropagation()}
      // A finger needs 28 px, so the chip is taller on a phone (WK-35).
      className="min-w-0 rounded-chip bg-surface-3 px-1.5 text-meta text-text-2 max-sm:inline-flex max-sm:min-h-7 max-sm:items-center transition-colors duration-120 ease-out hover:text-accent"
    >
      {`Lead ${lead.id}${more}`}
    </Link>
  );
}

/**
 * The tags of one row, in the one order: type, campaign, lead, hunt subject, hunt
 * kind, depth, synthetic mark, replay mark, authorized activity, handled counts,
 * dismissed, superseded, related runs, chat count. The cell renders on a row with no tag too, so
 * the column holds its width on every row.
 */
export function RowTags({
  testId = 'row-tags',
  kind,
  campaign,
  campaignTestId,
  lead,
  leadTestId,
  subjectHunt,
  subjectTestId,
  huntKind,
  depth,
  synthetic,
  replay,
  replayTestId,
  authorized,
  counts,
  dismissed,
  dismissedAt,
  dismissedBy,
  superseded,
  links,
  chatCount,
}: RowTagsProps) {
  const timeZone = useConsoleTimeZone();
  return (
    <div data-testid={testId} className="flex min-w-0 flex-wrap items-center gap-1 max-sm:gap-2">
      {kind && <KindBadge kind={kind} />}
      <CampaignChip campaign={campaign} testId={campaignTestId} fit />
      {lead && <LeadChip lead={lead} testId={leadTestId} />}
      {/* The subject chip has the form of the type chip beside it. The row
          read the chip "lead" beside the plain word "hunt" (review
          2026-12-06, triage-w12). */}
      {subjectHunt && (
        <DataToken testId={subjectTestId} title={CHIP_SUBJECT_HUNT} className="flex-none">
          hunt
        </DataToken>
      )}
      {huntKind && <HuntKindBadge kind={huntKind} />}
      {depth && (
        <RunClassChip
          runClass={depth.runClass}
          testId={depth.testId}
          placeholder={depth.placeholder}
          running={depth.running}
        />
      )}
      {synthetic && <SyntheticEvalBadge />}
      {replay && <BacktestReplayChip testId={replayTestId} />}
      {markHolds(authorized) && (
        <span
          data-testid="authorized-chip"
          title={`${CHIP_AUTHORIZED_ACTIVITY} The label is "${authorized.label}".`}
          className={`${CHIP} text-text-2`}
        >
          {AUTHORIZED_MARK}
        </span>
      )}
      {counts}
      {dismissed && (
        <span
          title={withLocalTime(errorDismissedTitle(dismissedAt, dismissedBy), { timeZone })}
          className={`${CHIP} text-faint`}
        >
          Dismissed
        </span>
      )}
      {superseded && (
        <span title={superseded} className={`${CHIP} text-faint`}>
          Superseded
        </span>
      )}
      {links}
      {(chatCount ?? 0) > 0 && (
        <span
          className={`${CHIP} flex items-center gap-1 font-mono tabular-nums text-dim`}
          title={`${chatCount} chat message${chatCount === 1 ? '' : 's'}`}
        >
          <MessageSquare size={10} />
          {chatCount}
        </span>
      )}
    </div>
  );
}
