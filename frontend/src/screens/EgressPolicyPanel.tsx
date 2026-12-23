import { Radio, ShieldCheck } from 'lucide-react';
import { getEgressPolicy } from '../lib/api';
import { HelpText } from '../components/HelpText';
import { CollapseChevron, SectionTitle } from '../components/Panel';
import { ErrorState, LoadingState } from '../components/States';
import { useAsync } from '../lib/useAsync';

// One page listing EVERY possible egress destination, its enable state, its
// redaction posture, and a best-effort 7-day audit count — so "zero egress" is
// inspectable, not asserted. Read-only over settings + the audit index. A
// prominent banner confirms zero egress when nothing can leave the network.
export function EgressPolicyPanel({
  collapsed = false,
  onToggleCollapse,
}: {
  collapsed?: boolean;
  onToggleCollapse?: () => void;
} = {}) {
  const { data, loading, error } = useAsync(getEgressPolicy, []);

  return (
    <div id="egress-policy" className="mb-6 scroll-mt-6">
      <SectionTitle
        right={
          <span className="flex items-center gap-2 text-faint">
            <Radio size={14} />
            {onToggleCollapse && (
              <CollapseChevron collapsed={collapsed} onToggle={onToggleCollapse} label="Toggle Egress policy" />
            )}
          </span>
        }
      >
        Egress policy
      </SectionTitle>
      {!collapsed && (
        <div className="overflow-hidden rounded-panel border border-border bg-surface-1 p-4">
          {loading && <LoadingState label="Loading egress policy" />}
          {error && <ErrorState error={error} />}
          {data && (
            <>
              <div data-testid="egress-intro" className="mb-3 text-body leading-[1.55] text-dim">
                The table lists {data.destinations.length} paths that can send data out of this
                network. Each row gives the enable state and the redaction. Each row counts the
                calls of the last 7 days from the audit trail. A count with no number has one
                of two causes. The destination has no audit type of its own, or the audit index did
                not answer. The table has no row for the quality eval and the feed refresh of the
                blocklists. The safety model in the docs lists each path.
              </div>

              {data.zero_egress ? (
                <div className="mb-3 flex items-start gap-2 rounded-control border border-success/[0.3] bg-success/[0.06] px-3 py-2.5 text-body leading-[1.5] text-success">
                  <span className="mt-0.5 flex-none">
                    <ShieldCheck size={15} />
                  </span>
                  <span>
                    <strong>Zero egress.</strong> Each optional destination below is off. The
                    investigation model gets each investigation at the gateway{' '}
                    <span className="font-mono">{data.gateway_host ?? 'unset'}</span>, a host on
                    this network. Data leaves the network only if that gateway routes the model to
                    a cloud provider.
                  </span>
                </div>
              ) : (
                <div className="mb-3 flex items-start gap-2 rounded-control border border-warn/[0.3] bg-warn/[0.06] px-3 py-2.5 text-body leading-[1.5] text-warn">
                  <span className="mt-0.5 flex-none">⚠</span>
                  <span>
                    <strong>
                      {data.destinations.filter((d) => d.enabled).length} of {data.destinations.length}
                    </strong>{' '}
                    egress destinations are on. Data can leave this network. Review each
                    destination that is on.
                    {data.gateway_local === false && (
                      <>
                        {' '}
                        The gateway{' '}
                        <span className="font-mono">{data.gateway_host ?? 'unset'}</span> is
                        outside this network, so each investigation leaves the network.
                      </>
                    )}
                  </span>
                </div>
              )}

              <div className="overflow-hidden rounded-panel border border-border bg-bg">
                {data.destinations.map((d) => (
                  <div
                    key={d.id}
                    className="flex items-start gap-3 border-b border-border-faint px-4 py-3 last:border-0"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-body font-semibold text-text">{d.label}</span>
                        <span className="font-mono text-micro text-faint">{d.id}</span>
                        <span
                          className="rounded-chip px-1.5 py-0.5 text-micro font-semibold"
                          style={
                            d.enabled
                              ? { background: 'rgb(var(--danger) / 0.1)', color: 'rgb(var(--danger))' }
                              : { background: 'rgb(var(--success) / 0.1)', color: 'rgb(var(--success))' }
                          }
                        >
                          {d.enabled ? 'egress on' : 'off'}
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
                    </div>
                    <div className="flex-none text-right">
                      <div className="font-mono text-lead font-semibold text-text">
                        {d.count_7d == null ? '—' : d.count_7d}
                      </div>
                      <div className="text-meta text-faint">last 7 days</div>
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}
