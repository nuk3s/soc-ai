import { Network } from 'lucide-react';
import type { InvestigationCampaign } from '../lib/api';
import { campaignHolds } from '../lib/campaignDecision';
import { ACTION_CAMPAIGN_NOTE, OPEN_CAMPAIGN, campaignDecidedNoWait } from '../lib/campaignWords';
import type { CaseLink } from '../lib/types';
import { CaseId, CasesLine } from './ActionCard';
import { NavArrow } from './ui/NavArrow';

/** The reason of the server for the escalate of an investigation that a
 *  campaign holds (CAMPAIGN_CASE in soc_ai/api/webui/action_rules.py). */
const CAMPAIGN_CASE = 'Open the case on the campaign.';

/** The line that takes the place of "Escalate to case" on the card "No
 *  automatic action" (panel 1.6.2, M8): the case of the alert, and the
 *  campaign that opens the one case or that has a decision. `pressed` is the
 *  cases that an escalate of the card named, after its message is gone. A case
 *  of the list can be older than the press, so the line does not say who opened
 *  it. The escalate covers the rule, so the line states no case of this alert. */
export function SettledCase({
  cases,
  complete,
  pressed,
  campaign,
}: {
  cases: readonly CaseLink[];
  complete: boolean;
  pressed: readonly CaseLink[];
  campaign: InvestigationCampaign | null | undefined;
}) {
  const held = campaign && campaignHolds(campaign) ? campaign : null;
  return (
    <>
      {cases.length > 0 && (
        <CasesLine cases={cases} complete={complete} className="mb-2.5 max-w-[80ch] text-body text-text-2" />
      )}
      {pressed.length > 0 && (
        <div data-testid="settled-pressed-cases" className="mb-2.5 max-w-[80ch] text-body text-text-2">
          {pressed.length === 1
            ? 'Alerts of this rule are on case '
            : 'Alerts of this rule are on cases '}
          {pressed.map((c, i) => (
            <span key={c.id}>
              {i > 0 && ', '}
              <CaseId c={c} />
            </span>
          ))}
          .
        </div>
      )}
      {held && (
        <div
          data-testid="settled-campaign"
          className="mb-2.5 flex max-w-[80ch] flex-wrap items-baseline gap-x-2 gap-y-0.5 text-body text-text-2"
        >
          <span className="min-w-0 break-words">
            <Network size={11} aria-hidden className="mr-1 inline-block align-[-1px] text-dim" />
            {ACTION_CAMPAIGN_NOTE.before}
            <span className="font-semibold">{held.title.trim()}</span>
            {'. '}
            {campaignDecidedNoWait(held) ?? CAMPAIGN_CASE}
          </span>
          <NavArrow to={`/campaigns/${held.id}`} className="flex-none">
            {OPEN_CAMPAIGN}
          </NavArrow>
        </div>
      )}
    </>
  );
}
