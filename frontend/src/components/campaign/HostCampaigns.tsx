import { Link } from 'react-router-dom';
import type { HostCampaign, ThreatCampaign } from '../../lib/api';
import { campaignAlertsWords, hostRoleLabel, lastActivityOf, rowAlertsTitle } from '../../lib/campaignWords';

import { THREAT_CAMPAIGN_AUTHORIZED } from '../../lib/tooltips';
import { CampaignStateChip } from './shared';
import { StageMeter } from './StageMeter';
import { UtcTime } from '../UtcTime';
import { SectionHead } from '../ui/SectionHead';
import { withLocalTime } from '../../lib/timeRange';
import { useConsoleTimeZone } from '../../lib/clock';

/** The hover of the scope word of the block. */
export const HOST_CAMPAIGNS_SCOPE_TITLE =
  'Every campaign of this host that is not withdrawn or merged. The time filter does not change this list.';

/** The campaigns of a machine on its host page, newest last event first. One
 *  line for each: the stage meter, the title as the link, the one state
 *  chip, the role of the machine in words, the period and the alerts.
 *
 *  The campaign waits on a decision, and its investigations do not: the
 *  state chip states the decision or the state in the neutral tone, or
 *  "Waits" in the warning tone while the campaign waits. A count of the
 *  investigations that wait can no longer show, because the server counts
 *  none for an investigation that a campaign holds.
 *
 *  `threats` holds the campaigns of the confirmed threats of the host. A
 *  campaign there adds the investigations that an authorization holds, so
 *  the host page names each campaign once. No campaign renders nothing. */
export function HostCampaigns({
  campaigns,
  threats = [],
  className = 'mb-3',
}: {
  campaigns: HostCampaign[] | undefined;
  threats?: ThreatCampaign[];
  className?: string;
}) {
  const timeZone = useConsoleTimeZone();
  if (!campaigns?.length) return null;
  const counts = new Map(threats.map((t) => [t.id, t]));
  return (
    <section
      data-testid="host-campaigns"
      aria-labelledby="host-campaigns-title"
      className={`rounded-panel border border-border bg-surface-1 px-3.5 py-2.5 ${className}`}
    >
      {/* One section recipe on the host page (review 2026-12-06, round 4,
          fC). The block lists each campaign of the machine that is not
            withdrawn or merged, with any decision (campaigns_of_machine).
            The page filter does not change the list. The scope is one word
            beside the title, with the rule in its hover: the sentence of a
            fixed window stood under the title, and the facts line of the
            header states the same rule (review 2026-12-06, objects-r5). */}
      <SectionHead
        flush
        className="mb-1.5"
        title="Campaigns"
        titleId="host-campaigns-title"
        note={
          <span data-testid="host-campaigns-window" title={HOST_CAMPAIGNS_SCOPE_TITLE}>
            At any age
          </span>
        }
      />
      <ul className="flex flex-col gap-1.5">
        {campaigns.map((c) => {
          const threat = counts.get(c.id);
          return (
            <li
              key={c.id}
              data-testid="host-campaign"
              className="flex flex-wrap items-center gap-x-3 gap-y-1 text-meta"
            >
              <StageMeter stage={c.stage} />
              <Link
                to={`/campaigns/${c.id}`}
                className="min-w-0 break-words text-body font-semibold text-text hover:text-accent hover:underline"
              >
                {c.title}
              </Link>
              <CampaignStateChip campaign={c} waitWord />
              <span data-testid="host-campaign-role" className="text-text-2">
                {hostRoleLabel(c.role)}
              </span>
              <span data-testid="host-campaign-period" className="font-mono text-meta text-dim">
                <UtcTime iso={c.firstEvent} to={lastActivityOf(c)} seconds={false} />
              </span>
              {typeof c.alerts === 'number' && (
                // The phrase of the list row: the alerts between the
                // parties and the rest apart. The time of a read that can
                // be behind is in the hover, as on the list (objects-x4).
                <span
                  data-testid="host-campaign-alerts"
                  className="text-dim"
                  title={withLocalTime(rowAlertsTitle(c.alertsBehind ? c.alertsReadAt : null), { timeZone })}
                >
                  {campaignAlertsWords(c.alerts, c.partyAlerts)}
                </span>
              )}
              {threat && threat.authorized > 0 && (
                <span data-testid="host-campaign-authorized" title={THREAT_CAMPAIGN_AUTHORIZED} className="text-faint">
                  {threat.authorized.toLocaleString()} authorized
                </span>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
