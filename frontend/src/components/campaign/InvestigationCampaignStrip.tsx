import type { InvestigationCampaign } from '../../lib/api';
import { campaignState } from '../../lib/campaignDecision';
import {
  OPEN_CAMPAIGN,
  OUTSIDE_MARK,
  STRIP_BEYOND,
  STRIP_BEYOND_TITLE,
  STRIP_CLOSED,
  STRIP_LEFT,
  STRIP_LEFT_VERDICT,
  beyondReasonWords,
  campaignStripWords,
  stageReachedWords,
} from '../../lib/campaignWords';
import { stageColor } from '../../lib/campaignViz';
import { NavArrow } from '../ui/NavArrow';
import { CHIP, CampaignStateChip } from './shared';
import { StageMeter } from './StageMeter';

/** The strip under the header of an investigation page that is part of a
 *  campaign. The campaign is the unit of work of the analyst, and the page of
 *  one investigation is support for it, so the strip leads the page: the
 *  stage meter, the sentence with the title, the stage in words and the link
 *  to the campaign. The left edge wears the color of the stage. The chip
 *  states the one state of the campaign, and the sentence states a closed
 *  campaign. An investigation that the authorization of the campaign does
 *  not cover wears the chip "Beyond the authorization" in the place of the
 *  state chip, with the reason, so the strip and the campaign page agree.
 *  No campaign renders nothing. */
export function InvestigationCampaignStrip({
  campaign,
  className = '',
}: {
  campaign: InvestigationCampaign | null | undefined;
  className?: string;
}) {
  if (!campaign) return null;
  const words = campaignStripWords(campaign.differs);
  // The server sets the field only for a true positive that the campaign
  // page lists as beyond the authorization.
  const beyond = campaign.beyondAuthorization === true;
  return (
    <section
      data-testid="investigation-campaign"
      data-differs={campaign.differs}
      data-beyond={beyond}
      aria-label="Campaign"
      className={`flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-panel border border-l-[3px] border-border bg-surface-1 px-3.5 py-2.5 ${className}`}
      style={{ borderLeftColor: stageColor(campaign.stage) }}
    >
      <StageMeter stage={campaign.stage} size="md" />
      <span
        data-testid="investigation-campaign-sentence"
        className="min-w-0 flex-[1_1_20rem] break-words text-body text-text"
      >
        {words.before}
        <span className="font-semibold">{campaign.title.trim()}</span>
        {words.after}
        {campaignState(campaign) === 'closed' && STRIP_CLOSED}
        {beyond && STRIP_BEYOND}
        {beyond && campaign.beyondWhy && (
          <span data-testid="investigation-campaign-beyond-why" className="mt-0.5 block font-semibold text-danger">
            {beyondReasonWords(campaign.beyondWhy, campaign.beyondMachine)}
          </span>
        )}
      </span>
      {beyond ? (
        <span
          data-testid="investigation-campaign-beyond"
          title={STRIP_BEYOND_TITLE}
          className={`${CHIP} border-danger/55 bg-danger/[.12] font-semibold text-danger`}
        >
          {OUTSIDE_MARK}
        </span>
      ) : (
        // The word of the chip of the alert row: "Waits" in amber while the
        // campaign waits, else its state in the neutral tone. The strip read
        // "Ended" in amber beside the row chip "Waits" (review 2026-12-05,
        // triage-f4).
        <CampaignStateChip campaign={campaign} waitWord />
      )}
      <span data-testid="investigation-campaign-stage" className="flex-none text-meta text-dim">
        {stageReachedWords(campaign.stage)}
      </span>
      {/* A place in the console: the arrow of NavArrow. The external-link
          icon is for another host only (review 2026-12-05, triage-f13). */}
      <NavArrow to={`/campaigns/${campaign.id}`} className="flex-none">
        {OPEN_CAMPAIGN}
      </NavArrow>
    </section>
  );
}

/** The slot of the strip after a write took the investigation out of its
 *  campaign. The strip goes away with its stage, and one sentence keeps
 *  the place, so the brief does not move under the pointer (CI-09). */
export function InvestigationCampaignLeft({
  campaign,
  verdictChanged,
  className = '',
}: {
  campaign: Pick<InvestigationCampaign, 'id' | 'title'>;
  verdictChanged: boolean;
  className?: string;
}) {
  return (
    <section
      data-testid="investigation-campaign-left"
      aria-label="Campaign"
      className={`flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-panel border border-border bg-surface-1 px-3.5 py-2.5 ${className}`}
    >
      <span role="status" className="min-w-0 flex-[1_1_20rem] break-words text-body text-text">
        {STRIP_LEFT.before}
        <span className="font-semibold">{campaign.title.trim()}</span>
        {STRIP_LEFT.after}
        {verdictChanged && STRIP_LEFT_VERDICT}
      </span>
      <NavArrow to={`/campaigns/${campaign.id}`} className="flex-none">
        {OPEN_CAMPAIGN}
      </NavArrow>
    </section>
  );
}
