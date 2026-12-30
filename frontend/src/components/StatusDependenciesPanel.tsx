import { NavArrow } from './ui/NavArrow';
import { StateChip as UiStateChip } from './ui/Chip';

import { seesAdminControls } from '../lib/adminRead';
import { type Health } from '../lib/api';
import { DEP_TONE, depRows, healthPanelRows, type DepState, type HealthRead } from '../lib/depRows';
import { agoWords, timeTitle } from '../lib/timeRange';
import { useSystemState } from '../lib/systemState';
import { useSession } from '../shell/Session';
import { Panel, PanelHeader } from './Panel';
import { Freshness, LoadingState } from './States';
import { TimeText } from './TimeText';

// ---------------------------------------------------------------------------
// Dependencies on the Status page: Security Onion, Elasticsearch, the model
// gateway and the audit trail (H1-D14, R5-I4).
//
// Status showed no dependency state at all. On a fresh install with all three
// dead it rendered green analytics rows and nothing about the grid, and the
// header pill's popover was the only place that said so.
//
// Shows the shared read of GET /health, the read of the header pill
// (lib/systemState). After a failed read and its retry every row turns
// "unknown". An "up" row that stands over a read that failed is the false
// all-clear this panel exists to end.
//
// The audit trail row reads the server's own record of its audit writes. On
// production the grid refused every audit write for five days, and this panel
// showed three rows up (2026-12-12).
// ---------------------------------------------------------------------------

export const SETTINGS_HREF = '/config#danger-zone';
// The audit row links Settings, Diagnostics: the doctor checks the audit
// writes and names the cause and the fix. The group "Audit trail" holds the
// settings of the chain check, and none of them acts on a failing write
// (range walk 2026-12-12).
export const AUDIT_HREF = '/config#diagnostics';

function StateChip({ state }: { state: DepState }) {
  return (
    // The wire word stays the text. The chip shows it in sentence case.
    <UiStateChip tone={DEP_TONE[state]} className="w-fit">
      <span className="inline-block first-letter:uppercase">{state}</span>
    </UiStateChip>
  );
}

function checkedLine(health: Health): string | null {
  const at = (health as Health & { checked_at?: unknown }).checked_at;
  if (typeof at !== 'string' || !at) return null;
  const words = agoWords(at);
  return words === 'now'
    ? 'The last health check ran less than a minute ago.'
    : `The last health check ran ${words}.`;
}

export function StatusDependenciesPanel() {
  // The one health read of the shell, so this panel and the pill agree, and a
  // recovery shows in 15 s. The panel had a read of its own each 5 minutes, and
  // it counted a failed read as an update (panel of 1.6.2, M12).
  const system = useSystemState();
  // Only an admin can open Settings, so the links of an analyst led to a
  // refusal (dogfood 2026-12-25, SS-01). An unknown role keeps them.
  const { me } = useSession();
  const settingsLinks = me === null || seesAdminControls(me.role);
  const data: HealthRead | null = system.healthFailed
    ? { ok: false }
    : system.health && { ok: true, health: system.health };
  // A read that waits too long ends the claim "up", as it ends "connected" on
  // the pill. A fault that soc-ai named before stays, as it does on the pill.
  const late =
    system.healthLate === true &&
    system.health !== null &&
    healthPanelRows(system.health).every((r) => r.state === 'up');
  const rows = data && !late ? depRows(data) : null;
  const checked = data && data.ok ? checkedLine(data.health) : null;
  const checkedAt = data && data.ok ? (data.health as Health & { checked_at?: string }).checked_at : null;
  return (
    <Panel className="md:col-span-2">
      <PanelHeader
        title="Dependencies"
        right={<Freshness at={system.healthFailed ? null : (system.healthAt ?? null)} />}
      />
      {!rows ? (
        <LoadingState label="Reading the health check" />
      ) : (
        <>
          <ul className="divide-y divide-border">
            {rows.map((r) => (
              <li
                key={r.key}
                data-testid="status-dependency"
                className="flex flex-col gap-1.5 px-4 py-2.5 text-body md:grid md:grid-cols-[160px_88px_1fr_auto] md:items-baseline md:gap-3"
              >
                <span data-part="name" className="font-semibold text-text-2">
                  {r.name}
                </span>
                <StateChip state={r.state} />
                <div className="min-w-0">
                  {r.effect && <div className="text-text-2">{r.effect}</div>}
                  <div className="text-text-2"><TimeText text={r.reason} /></div>
                  {r.detail && (
                    <div className="mt-0.5 break-words text-meta text-faint">
                      <TimeText text={r.detail} />
                    </div>
                  )}
                </div>
                {!settingsLinks ? null : r.key === 'audit' ? (
                  <NavArrow
                    to={AUDIT_HREF}
                    aria-label="Open Diagnostics in Settings. It checks the audit writes."
                    className="w-fit"
                  >
                    Open Diagnostics
                  </NavArrow>
                ) : (
                  <NavArrow
                    to={SETTINGS_HREF}
                    aria-label={`Open the ${r.name} connection settings`}
                    className="w-fit"
                  >
                    Connection settings
                  </NavArrow>
                )}
              </li>
            ))}
          </ul>
          <div className="border-t border-border px-4 py-2.5 text-meta leading-[1.55] text-faint">
            soc-ai reads the grid, writes the audit trail to the grid and calls the model gateway.
            A row that is not up names the reason. {checked && <span title={timeTitle(checkedAt ?? null)}>{checked}</span>}
          </div>
        </>
      )}
    </Panel>
  );
}
