import { Network } from 'lucide-react';
import type { CampaignStage } from '../../lib/api';
import { stageLabel } from '../../lib/campaignStage';
import { stageColor } from '../../lib/campaignViz';

// The bell draws this mark, so it is in the entry chunk. It is apart from
// ./shared, which reads all the words of a campaign (lib/entryBudget.ts).

/** The mark of a notification about a campaign: the network icon and the
 *  word "Campaign". The row title is the link, so the mark is no link.
 *
 *  `stage` is the stage the server sends on the row. The border and the icon
 *  wear the color of the stage on the graphics of the campaign page, so the
 *  bell states how far the campaign went. A null stage wears the color of no
 *  stage. An older server sends no stage, and the mark stays neutral. */
export function CampaignNoticeMark({ stage }: { stage?: CampaignStage | null } = {}) {
  const known = stage !== undefined;
  const color = known ? stageColor(stage) : undefined;
  return (
    <span
      data-testid="notification-campaign"
      data-stage={known ? (stage ?? 'none') : undefined}
      title={known ? (stage ? `Stage reached: ${stageLabel(stage)}` : 'No proven stage') : undefined}
      className="inline-flex flex-none items-center gap-1 whitespace-nowrap rounded-chip border border-border-strong bg-surface-2 px-1.5 py-px align-[1px] text-micro font-semibold text-text-2"
      style={color ? { borderColor: color } : undefined}
    >
      <Network size={10} aria-hidden className="flex-none" style={color ? { color } : undefined} />
      Campaign
      {/* The stage in words. Two neighbour stages differ by 1.4 to 1 on the
          orange ramp, so the colour of the border alone did not tell them
          apart (review 2, G4). */}
      {stage && (
        <span data-testid="notification-campaign-stage" className="font-medium text-dim">
          {' '}· {stageLabel(stage)}
        </span>
      )}
    </span>
  );
}
