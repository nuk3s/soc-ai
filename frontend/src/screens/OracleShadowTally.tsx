import { getOracleShadowTally, type OracleShadowReason } from '../lib/api';
import { ORACLE_REASON, ORACLE_SHADOW_CAPTION } from '../lib/tooltips';
import { useAsync } from '../lib/useAsync';

// The third head reads Investigations, 14 caps at 11 px: 70 px cut it
// into the head beside it. Under 640 px of panel the fixed columns leave the
// longest reason no room. A row then stacks: the reason on line 1, the other facts with
// their labels under it, and no header.
const COLS = '[@container_(min-width:640px)]:grid [@container_(min-width:640px)]:grid-cols-[110px_minmax(0,1fr)_110px_120px]';
const STACKED_LABEL = 'font-sans text-faint [@container_(min-width:640px)]:hidden';

function ruleLabel(rule: string): string {
  return rule === 'uncertainty' ? 'Uncertainty' : rule === 'classic' ? 'Classic' : rule;
}

/**
 * The Oracle rule shadow tally: what the uncertainty rule would send beside
 * what the classic rule sent, from the `oracle_shadow` events of the last week.
 * One small table. A failed load says so; it never reads as "the rules agree".
 */
export function OracleShadowTally() {
  const { data, loading, error } = useAsync(() => getOracleShadowTally(7), []);
  const rows: OracleShadowReason[] = data?.by_reason ?? [];

  return (
    <div data-testid="oracle-shadow-tally" className="mt-4">
      <div className="mb-1.5 text-body font-semibold text-text-2">
        Oracle rule shadow, last 7 days
      </div>
      {data && data.mode === 'shadow' && (
        <div className="mb-2 text-meta leading-[1.5] text-dim">{ORACLE_SHADOW_CAPTION}</div>
      )}
      {data && (
        <div data-testid="oracle-shadow-summary" className="mb-2 text-meta text-dim">
          The uncertainty rule would send {data.would_escalate}. The classic rule sent{' '}
          {data.classic}. Both rules send {data.both}.
        </div>
      )}
      <div className="overflow-hidden rounded-panel border border-border bg-surface-1 [container-type:inline-size]">
        <div
          className={`hidden ${COLS} gap-2 border-b border-border bg-surface-2 px-3.5 py-2 label-caps`}
        >
          <div>Rule</div>
          <div>Reason</div>
          <div>Investigations</div>
          <div>Other rule too</div>
        </div>
        {loading && !data && (
          <div className="px-3.5 py-3 text-body text-faint">Loading the shadow tally.</div>
        )}
        {error && !data && (
          <div className="px-3.5 py-3 text-body text-faint">
            soc-ai could not load the shadow tally. This is not a claim that the rules agree.
          </div>
        )}
        {data && rows.length === 0 && (
          <div className="px-3.5 py-3 text-body text-faint">
            {data.mode === 'shadow'
              ? `No investigation in the last ${data.days} days reached either Oracle rule.`
              : `The Oracle rule mode is ${data.mode}. No shadow row is recorded in this mode.`}
          </div>
        )}
        {rows.map((r) => (
          <div
            key={`${r.rule}:${r.reason}`}
            className={`flex flex-wrap ${COLS} items-center gap-x-4 gap-y-1 border-b border-border-faint px-3.5 py-2 last:border-b-0 [@container_(min-width:640px)]:gap-2`}
          >
            <div className="text-meta text-dim">
              <span className={STACKED_LABEL}>Rule: </span>
              {ruleLabel(r.rule)}
            </div>
            <div className="order-first basis-full break-all font-mono text-meta [@container_(min-width:640px)]:order-none" title={ORACLE_REASON[r.reason] ?? r.reason}>
              {r.reason}
            </div>
            <div className="font-mono text-meta text-dim">
              <span className={STACKED_LABEL}>Investigations: </span>
              {r.count}
            </div>
            <div className="font-mono text-meta text-dim">
              <span className={STACKED_LABEL}>Other rule too: </span>
              {r.overlap}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
