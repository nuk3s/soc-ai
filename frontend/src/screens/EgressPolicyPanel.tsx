import { Radio, ShieldCheck } from 'lucide-react';
import { getEgressPolicy } from '../lib/api';
import type { EgressDestination } from '../lib/api';
import { HelpText } from '../components/HelpText';
import { CollapseChevron, SectionTitle } from '../components/Panel';
import { ErrorState, LoadingState } from '../components/States';
import { useAsync } from '../lib/useAsync';

// One page listing EVERY possible egress destination, its enable state, its
// redaction posture, and a best-effort 7-day audit count, so an operator can
// inspect each path. Read-only over settings + the audit index. A banner states
// the posture. It never says "zero egress", because soc-ai cannot see where the
// gateway sends the data. The investigation model and the runbook models use
// one gateway, so both rows give one answer for it: "in use" on this network,
// "leaves this network" outside it (panel of 1.6.2, F11).
const TONE = {
  danger: { background: 'rgb(var(--danger) / 0.1)', color: 'rgb(var(--danger))' },
  neutral: { background: 'rgb(var(--dim) / 0.12)', color: 'rgb(var(--dim))' },
};

function stateOf(d: EgressDestination, gatewayLocal: boolean): { label: string; style: typeof TONE.danger } {
  if (d.via_gateway && (d.enabled || d.always_on)) {
    return gatewayLocal
      ? { label: 'in use', style: TONE.neutral }
      : { label: 'leaves this network', style: TONE.danger };
  }
  return d.enabled ? { label: 'egress on', style: TONE.danger } : { label: 'off', style: TONE.neutral };
}

export function EgressPolicyPanel({
  collapsed = false,
  onToggleCollapse,
}: {
  collapsed?: boolean;
  onToggleCollapse?: () => void;
} = {}) {
  const { data, loading, error } = useAsync(getEgressPolicy, []);
  const gatewayLocal = data?.gateway_local !== false;
  // The investigation model has no switch, so "N of 8" counts the other rows.
  const optional = (data?.destinations ?? []).filter((d) => !d.always_on);
  const on = optional.filter((d) => d.enabled);
  const past = optional.some((d) => !d.enabled && (d.count_7d ?? 0) > 0);
  // The server gives a reason for a failed count only. A row with no count and
  // no reason is a path that soc-ai does not count (SS2-10).
  const noCount = (data?.destinations ?? []).filter((d) => d.count_7d == null);
  const uncounted = noCount.some((d) => !d.count_reason);
  const failed = noCount.some((d) => d.count_reason);
  // Each destination that is on uses the internal gateway of the model.
  const gatewayOnly = gatewayLocal && on.length > 0 && on.every((d) => d.via_gateway);
  const gateway = <span className="font-mono">{data?.gateway_host ?? 'unset'}</span>;

  return (
    <div id="egress-policy" className="mb-6 scroll-mt-6">
      <SectionTitle
        right={
          <span className="flex items-center text-faint">
            <Radio size={14} aria-hidden />
          </span>
        }
      >
        <span className="inline-flex items-center gap-2">
          {onToggleCollapse && (
            <CollapseChevron collapsed={collapsed} onToggle={onToggleCollapse} section="Egress policy" />
          )}
          Egress policy
        </span>
      </SectionTitle>
      {!collapsed && (
        <div className="overflow-hidden rounded-panel border border-border bg-surface-1 p-4">
          {loading && <LoadingState label="Loading egress policy" />}
          {error && <ErrorState error={error} />}
          {data && (
            <>
              {data.zero_egress ? (
                <div
                  data-testid="egress-banner"
                  className="mb-3 rounded-control border border-border px-3 py-2.5 text-body leading-[1.5] text-text-2"
                >
                  <strong>Each optional destination is off.</strong> soc-ai sends each investigation
                  to the gateway {gateway} on this network. soc-ai cannot see whether that gateway
                  sends it to a cloud provider.
                </div>
              ) : (
                <div
                  data-testid="egress-banner"
                  className={`mb-3 flex items-start gap-2 rounded-control border px-3 py-2.5 text-body leading-[1.5] ${
                    gatewayOnly ? 'border-border text-text-2' : 'border-warn/[0.3] bg-warn/[0.06] text-warn'
                  }`}
                >
                  {!gatewayOnly && <span className="mt-0.5 flex-none">⚠</span>}
                  <span>
                    <strong>
                      {on.length} of {optional.length}
                    </strong>{' '}
                    optional destinations {on.length === 1 ? 'is' : 'are'} on.{' '}
                    {gatewayOnly ? (
                      <>
                        The runbook models and the investigation model use the gateway {gateway}, a
                        host on this network. Data leaves the network only if that gateway routes a
                        model to a cloud provider.
                      </>
                    ) : (
                      on.length > 0 && 'Data can leave this network. Review each destination that is on. '
                    )}
                    {!gatewayLocal && (
                      <>
                        The gateway {gateway} is outside this network, so each investigation leaves
                        the network.
                      </>
                    )}
                  </span>
                </div>
              )}

              <div className="overflow-hidden rounded-panel border border-border bg-bg">
                {data.destinations.map((d) => (
                  <div
                    key={d.id}
                    data-testid={`egress-row-${d.id}`}
                    className="flex items-start gap-3 border-b border-border-faint px-4 py-3 last:border-0"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-body font-semibold text-text">{d.label}</span>
                        <span className="font-mono text-micro text-faint">{d.id}</span>
                        <span
                          className="rounded-chip px-1.5 py-0.5 text-micro font-semibold"
                          style={stateOf(d, gatewayLocal).style}
                          data-testid={`egress-state-${d.id}`}
                        >
                          {stateOf(d, gatewayLocal).label}
                        </span>
                      </div>
                      <div className="mt-1 text-meta text-dim">
                        <HelpText text={d.detail} />
                      </div>
                      <div className="mt-1 flex items-center gap-1.5 text-meta text-faint">
                        <ShieldCheck size={12} className="flex-none" />
                        <span>
                          redaction: <HelpText className="text-text-2" text={d.redaction} />
                        </span>
                      </div>
                      {d.count_7d == null && d.count_reason && (
                        <div
                          data-testid={`egress-count-reason-${d.id}`}
                          className="mt-1 text-meta text-faint"
                        >
                          {d.count_reason}
                        </div>
                      )}
                    </div>
                    <div className="flex-none text-right">
                      {d.count_7d == null ? (
                        <div className="text-body text-dim">no count</div>
                      ) : (
                        <>
                          <div className="font-mono text-lead font-semibold text-text">{d.count_7d}</div>
                          <div className="text-meta text-faint">last 7 days</div>
                        </>
                      )}
                    </div>
                  </div>
                ))}
              </div>

              {/* The limits of the table come after the table. The banner is
                  the bottom line, so it is first (SS-07 of the 1.6.2 dogfood). */}
              <div data-testid="egress-intro" className="mt-3 text-body leading-[1.55] text-dim">
                The table lists {data.destinations.length} paths that can send data out of this
                network. A row shows the calls of the last 7 days when the audit trail records that
                path.
                {uncounted &&
                  ` soc-ai does not count the calls of a row that says "no count"${failed ? ' and gives no reason' : ''}.`}
                {past && ' A count can include calls from before a destination went off.'} The
                table has no row for the quality eval, the eval commands, the MCP client, the public
                certificate order and the feed refresh. The safety model in the docs lists each path.
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}
