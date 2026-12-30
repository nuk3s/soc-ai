import { Network } from 'lucide-react';
import { Link } from 'react-router-dom';
import type { InvestigationCampaign } from '../../lib/api';
import { campaignState } from '../../lib/campaignDecision';
import { campaignChipLabel, campaignChipWords } from '../../lib/campaignWords';
import { stageColor } from '../../lib/campaignViz';

/** The link from a row to the campaign of its investigation: the network
 *  icon, "Campaign 2", and the one state of the campaign: "· Closed" (round "decide
 *  once", DC4). A row of a decided campaign so states the decision, and no
 *  mark of the row says that it waits. A campaign that waits on a decision
 *  reads "· Waits" in the warning tone, and every other state reads in the
 *  neutral tone: amber marks a wait only, the rule of the Campaigns list
 *  (CampaignStateChip). The chip has no border: the token look of the
 *  campaign link on a Hosts row, on surface-3. The accessible name and the hover text state the same
 *  words, the title and the stage, and the differs sentence when the verdict
 *  of the row differs. A dashed underline marks a verdict that differs. The
 *  chip never breaks inside: in a cell narrower than the chip, the cell
 *  wraps the chip as a whole, so no word is cut (seam X4). With `fit`, the
 *  chip breaks at one place only, between the name and the dot. The dot and
 *  the state go to a second line together, so the chip stays in a narrow
 *  cell and does not reach under the row actions (review 2026-12-06,
 *  hunt-x7, hunt-x14). On a phone the chip is 28 px high, for a finger
 *  (WK-35).
 *
 *  A campaign that waits has a dot in the color of the stage that it reached.
 *  A decided campaign has none: the orange dot of Attempt before "Closed" read
 *  as a wait (E-17). The hover states the stage in each state.
 *
 *  The rows that hold the chip open on a click and on Enter, so the chip keeps
 *  both events to itself. No campaign renders nothing. */
export function CampaignChip({
  campaign,
  testId = 'campaign-chip',
  fit = false,
}: {
  campaign: InvestigationCampaign | null | undefined;
  testId?: string;
  /** The chip may shrink to its name in a narrow cell, and the state then
   *  goes to a second line. The tags column sets it. */
  fit?: boolean;
}) {
  if (!campaign) return null;
  const words = campaignChipWords(campaign);
  const label = campaignChipLabel(campaign);
  const state = campaignState(campaign);
  const undecided = state === 'open' || state === 'ended';
  return (
    <Link
      to={`/campaigns/${campaign.id}`}
      aria-label={words}
      title={words}
      data-testid={testId}
      data-differs={campaign.differs}
      onClick={(e) => e.stopPropagation()}
      onKeyDown={(e) => e.stopPropagation()}
      className={`inline-flex ${fit ? 'flex-wrap' : 'flex-none whitespace-nowrap'} items-center gap-x-1 rounded-chip bg-surface-3 px-1.5 max-sm:min-h-7 text-meta text-text-2 transition-colors duration-120 ease-out hover:text-accent`}
    >
      <span data-testid={`${testId}-name`} className="inline-flex items-center gap-x-1 whitespace-nowrap">
        <Network size={11} aria-hidden className="flex-none text-faint" />
        <span className={campaign.differs ? 'underline decoration-ghost decoration-dashed underline-offset-2' : undefined}>
          {label.head}
        </span>
      </span>
      {/* The dot and the state stay together on one line, so a wrapped
          chip never starts a line with the dot or ends one with it. */}
      <span className="inline-flex items-center gap-x-1 whitespace-nowrap">
        {undecided && (
          <span
            aria-hidden
            data-testid={`${testId}-dot`}
            className="h-[6px] w-[6px] flex-none rounded-full"
            style={{ background: stageColor(campaign.stage) }}
          />
        )}{' '}
        <span
          data-testid={`${testId}-state`}
          data-state={state}
          className={label.waits ? 'text-warn' : undefined}
        >
          {/* The stage dot separates the name and the state on the screen.
              The middle dot stays for the text of the chip only: the chip
              read "• · Waits" (round 3, H8). */}
          <span className="sr-only">{'· '}</span>
          {label.state.replace(/^·\s*/, '')}
        </span>
      </span>
    </Link>
  );
}
