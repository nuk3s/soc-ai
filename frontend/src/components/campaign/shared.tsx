import { Fragment } from 'react';
import { AlertTriangle, Network } from 'lucide-react';
import { Link, useLocation } from 'react-router-dom';
import type {
  CampaignAuthorizationRecord,
  CampaignCase,
  CampaignDecision,
  CampaignDecisionType,
  CampaignPartyBrief,
  CampaignStage,
  CampaignState,
  CampaignStatus,
} from '../../lib/api';
import { campaignState, stateWaits } from '../../lib/campaignDecision';
import {
  CHIP_WAITS,
  beyondCountTitle,
  beyondCountWords,
  partyName,
  stageLabel,
  stateChipTitle,
  stateLabel,
} from '../../lib/campaignWords';
import { stageColor } from '../../lib/campaignViz';
import { fromCampaignState, machineHref } from '../../lib/hostsList';
import { StateChip } from '../ui/Chip';
import { withLocalTime } from '../../lib/timeRange';
import { useConsoleTimeZone } from '../../lib/clock';

// The small parts the list page and the campaign page share: the state chip,
// the stage chip and the name of a machine as a link to its host page.

export const CHIP =
  'inline-flex flex-none items-center whitespace-nowrap rounded-chip border px-1.5 py-px text-micro';

/** The one state of a campaign (DC1, round "decide once"): Open, Ended,
 *  Closed, Authorized, Case, Merged or Withdrawn, with a one-sentence hover
 *  text. The state is the decision in force, else the activity status, so
 *  no page shows "Open" beside "Closed". A campaign that waits on a decision
 *  wears the warning tone, because it is work. A decision and a campaign
 *  that is not active read neutral. */
/** The word of the state chip of a campaign that waits on a decision, on a
 *  row that states the activity in words. The campaign chip of a row uses
 *  the same word (lib/campaignWords.ts). */
export { CHIP_WAITS };

export function CampaignStateChip({
  campaign,
  waitWord = false,
}: {
  campaign: {
    status: CampaignStatus;
    state?: CampaignState | '' | null;
    decision?: CampaignDecision | CampaignDecisionType | null;
    /** The authorization of the campaign: the hover text states its expiry. */
    authorization?: Pick<CampaignAuthorizationRecord, 'expiresAt' | 'state'> | null;
    /** The case of the campaign: the hover text states its time. */
    case?: Pick<CampaignCase, 'openedAt'> | null;
    /** The investigations beyond the authorization: the count of a list row
     *  or the list of the campaign page. The hover text states them. */
    beyond?: number | readonly unknown[] | null;
  };
  /** True on a row that states the activity in words beside the chip: the
   *  Campaigns list and the Campaigns block of a host. A campaign that waits
   *  then reads "Waits" in the warning tone, and a campaign that does not
   *  wait reads its state in the neutral tone. The amber chip read "Ended"
   *  beside the sentence "Ended ... after 9 days", so amber marked a state
   *  and the word showed twice (review 2026-12-06, objects-r3). */
  waitWord?: boolean;
}) {
  const timeZone = useConsoleTimeZone();
  const state = campaignState(campaign);
  const waits = stateWaits(campaign);
  const beyond = Array.isArray(campaign.beyond) ? campaign.beyond.length : (campaign.beyond as number | null | undefined);
  const title = stateChipTitle({
    state,
    waits,
    authorization: campaign.authorization,
    caseOpenedAt: campaign.case?.openedAt,
    ended: campaign.status === 'ended',
    beyond,
  });
  // A StateChip: amber while the campaign waits on a decision, neutral for a
  // decision and for a campaign that is not active (design system,
  // 2026-12-05, finding system-3).
  return (
    <StateChip
      tone={waits ? 'waits' : 'neutral'}
      testId="campaign-state"
      data-state={state}
      data-waits={waits}
      title={title ? withLocalTime(title, { timeZone }) : undefined}
      className="whitespace-nowrap"
    >
      {waitWord && waits ? CHIP_WAITS : stateLabel(state)}
    </StateChip>
  );
}

/** The alarm of a list row: the investigations beyond the authorization, in
 *  the danger tone. A count of 0, or a server that sends none, renders nothing. */
export function CampaignBeyondChip({ beyond }: { beyond?: number | null }) {
  if (!beyond || beyond <= 0) return null;
  return (
    <span
      data-testid="campaign-beyond-chip"
      title={beyondCountTitle(beyond)}
      // The words are 165 px wide and the state column of the Campaigns list
      // is 128 px, so the chip takes two lines there. It ran under the stage
      // bar (final review R42). The chip leaves out `CHIP`, which holds one line.
      className="inline-flex max-w-full items-start gap-1 rounded-chip border border-danger/50 bg-danger/10 px-1.5 py-px text-micro font-semibold text-danger"
    >
      <AlertTriangle size={11} aria-hidden className="mt-0.5 flex-none" />
      <span className="min-w-0">{beyondCountWords(beyond)}</span>
    </span>
  );
}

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

/** The stage a campaign or a member reached. No stage renders nothing. The
 *  dot wears the color of the stage on the graphics of the campaign page. */
export function CampaignStageChip({ stage }: { stage: CampaignStage | null }) {
  if (!stage) return null;
  return (
    <span
      data-testid="campaign-stage"
      data-stage={stage}
      className="inline-flex min-h-5 flex-none items-center gap-1.5 whitespace-nowrap rounded-chip bg-dim/[0.12] px-1.5 text-meta font-medium text-text-2"
    >
      <span
        aria-hidden
        data-testid="campaign-stage-dot"
        className="h-1.5 w-1.5 flex-none rounded-full"
        style={{ background: stageColor(stage) }}
      />
      {stageLabel(stage)}
    </span>
  );
}

/** The name of a machine, linked to its host page. On a campaign page the
 *  link hands the host page the way back, so its crumb names the campaign.
 *  Only the attack graph did, and the Machines fold and the Alerts table
 *  led to "Hosts" (review 2026-12-06, objects-f3). */
export function PartyLink({
  party,
  className = '',
}: {
  party: Pick<CampaignPartyBrief, 'machineKey' | 'name'> & {
    address?: string | null;
    addresses?: string[];
  };
  className?: string;
}) {
  const location = useLocation();
  return (
    <Link
      to={machineHref(party.machineKey)}
      state={fromCampaignState(location.pathname, location.search)}
      className={`break-words text-accent hover:underline ${className}`}
      title={party.address ?? party.addresses?.[0] ?? party.machineKey}
    >
      {partyName(party)}
    </Link>
  );
}

/** Machine names as links, one comma between two. */
export function PartyLinks({ parties }: { parties: CampaignPartyBrief[] }) {
  return (
    <>
      {parties.map((p, i) => (
        <Fragment key={p.machineKey}>
          {i > 0 && ', '}
          <PartyLink party={p} />
        </Fragment>
      ))}
    </>
  );
}

/** The address of the page of an investigation. */
export function runHref(runId: string): string {
  return `/investigation/${encodeURIComponent(runId)}`;
}
