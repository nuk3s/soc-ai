import { EscalationLedgerPanel } from '../components/EscalationLedgerPanel';
import { HuntCatalogPanel } from '../components/HuntCatalogPanel';
import { Panel, PanelHeader } from '../components/Panel';
import { OperatorPanels } from '../components/status/OperatorPanels';
import { StatusDependenciesPanel } from '../components/StatusDependenciesPanel';
import { StatusJobsPanel } from '../components/StatusJobsPanel';
import { NavArrow } from '../components/ui/NavArrow';
import { PageHeader } from '../components/ui/PageHeader';
import { pageFrame } from '../components/ui/PageFrame';
import { seesAdminControls } from '../lib/adminRead';
import { usePageScroll } from '../lib/pageScroll';
import { STATUS_DEFAULT_WINDOW, statusWindowOf } from '../lib/statusWindow';
import { usePageWindow } from '../lib/usePageWindow';
import { TimeRangeFilter } from '../components/TimeRangeFilter';
import { useSession } from '../shell/Session';
import { useMemo } from 'react';

// ---------------------------------------------------------------------------
// Operate — the hub for the operator's loop, as opposed to the analyst's
// (Sidebar.tsx's own framing for the nav group this screen anchors): prove
// the model is fit, prove the verdicts held up, prove the audit chain is
// intact, replay history, read the doctor's view, and reach the runbooks
// that ground every verdict. Six links and their one-line purpose, nothing
// else.
//
// The six link cards fetch nothing and poll nothing (YAGNI, per the Wave-2
// plan): the Dashboard's persistent setup-health card (preflight endpoints)
// already owns "is anything wrong right now", and these cards only orient to
// WHERE each proof lives. Operate.test.tsx's poller guard pins that for every
// api fn one of them could be tempted to reach for.
//
// The exceptions are the live panels above them, and they are here for the
// same reason: each answers a question about unattended machinery that has no
// other owner in the app.
//
// The dependency block and the job list come first (H1-D14, R5-I4). The page
// showed no dependency state and listed one unattended loop of six, so an
// operator who opened it during an outage read green analytics rows and no
// word about the grid. The dependency block shows the shared health read of the
// shell, the same read as the header pill (lib/systemState.tsx). The job list
// reads the existing status route of each job, plus GET /audit/verify-schedule,
// on a 5-minute cadence.
//
// The hunt catalog runs unattended — a scheduler sweep with no model call and,
// when nothing fires, no visible trace anywhere else — so this is the one page
// that has to say whether it is actually running, whether any spec has gone
// blind, and whether the loop is even switched on. Reads GET /hunt-catalog on
// a 5-minute cadence.
//
// The escalation ledger is the same shape of silence one layer down. An
// escalate claims its alert before opening the case, and a claim that never
// gets an answer stays open forever, refusing every future escalate of that
// alert. Reconciliation only happens on a later group press covering the same
// alert, so a claim whose alert has left the queue is permanent — and until
// that panel, invisible outside the database. Reads GET /escalations/stranded
// on the same cadence. The guard in Operate.test.tsx admits the panels' reads
// by name, once each per 5-minute tick, and nothing else.
// ---------------------------------------------------------------------------

interface CardDef {
  title: string;
  purpose: string;
  to: string;
}

/**
 * Card targets — each VERIFIED against the running Config/App code rather
 * than assumed (2026-08-19, branch head fe12fb6):
 *
 * - Model fitness → `/config#agent`. `analyst_model` is `section="Agent"`
 *   (soc_ai/store/config_overrides.py); its inline fitness chip + battery
 *   panel (ModelFitnessChip / ModelBatteryPanel, Config.tsx ~1155-1250)
 *   render as part of that group's row. `idFor('Agent')` in configLayout.ts
 *   slugs to `agent` with no RESERVED_IDS collision, so `/config#agent`
 *   opens exactly the section hosting the battery.
 * - Verdict quality → `/config#quality`. SECTION_ORDER/SECTION_PARENTS group
 *   `"Quality"` under Models & Reasoning specifically because the nightly
 *   micro-eval measures what Agent/Oracle configure; `idFor('Quality')` →
 *   `quality`, uncontested.
 * - Audit chain → `/config#diagnostics`. `diagnostics` now hosts the "Verify
 *   audit chain" control (Config.tsx's diagnosticsSection, calling
 *   `GET /config/audit/verify-chain`) alongside Test ES/Test LLM — this was
 *   originally a documented nearest-neighbor fallback (no dedicated control
 *   existed yet); superseded once the control landed there directly, so
 *   it's now the exact anchor.
 * - Diagnostics → `/config#diagnostics`. `diagnostics` is a standalone
 *   PANELS entry in configLayout.ts (RESERVED_IDS) — a stable anchor.
 * - Backtest / Runbooks → `/backtest` / `/runbooks`, existing top-level
 *   routes (App.tsx).
 */
// Three cards. The cards "Verdict quality", "Backtest" and "Runbooks" are
// gone (design refresh 2026-11-22): the Verdict quality panel is on this page
// now, and Backtest and Runbooks are pages of the Operator entry of the
// sidebar. The cards repeated the sidebar (usability study 2026-11-22, E18).
const CARD_DEFS: CardDef[] = [
  {
    title: 'Model fitness',
    purpose: 'Measure if the model is fit for triage.',
    to: '/config#agent',
  },
  {
    title: 'Audit chain',
    purpose: 'Verify that the tamper-evident record is intact.',
    to: '/config#diagnostics',
  },
  {
    title: 'Diagnostics',
    purpose: 'Run the setup checks and read the results.',
    to: '/config#diagnostics',
  },
];

/** Exported for the table-driven test. A panel head carries no icon (review
 *  2026-12-06, round 4, fC), so a card is its title, purpose and target. */
export const CARDS: { title: string; purpose: string; to: string }[] = CARD_DEFS;

export function Operate() {
  // The place of the page on Back (seams Y6). The panels read their own
  // data, and the hook tries again while the page grows.
  const pageScrollRef = usePageScroll(true);
  // A known role that cannot open Settings gets no link to it and no panel that
  // only an admin can read (dogfood of 1.6.2, SS-01). An unknown role keeps the
  // whole page: the server refuses what it must.
  const { me } = useSession();
  const adminView = me == null || seesAdminControls(me.role);
  // The time filter of the escalations that wait on an answer: 30 days by
  // default. It stands in the head of that panel, the one panel that it
  // changes (decision D-34 of the dogfood of 1.6.2). The other panels state a
  // state of now, or the window of their own read. The range stays in the
  // address, so an old link works.
  const page = usePageWindow(STATUS_DEFAULT_WINDOW, { allTime: true });
  const customKey = page.custom ? `${page.custom.from}|${page.custom.to}` : '';
  const win = useMemo(
    () => statusWindowOf(page.range, page.custom ?? null),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [page.range, customKey],
  );
  return (
    // The frame of every list page (PageFrame): the h1 stands at the y of
    // the other list pages and of the skeleton of the page (review
    // 2026-12-06, shell-w2). It stood 4 px lower.
    <div ref={pageScrollRef} className={pageFrame('list')}>
      {/* One sentence under the title. The explainer of what to check on
          this page moved into the page tour, because no paragraph comes
          before the first panel (review 2026-12-05, system design rule 3). */}
      <PageHeader
        title="Status"
        tour="status-header"
        testId="status-header"
        sentence="The state of the grid, the model gateway and the automatic work."
      />

      <div className="grid gap-6 md:grid-cols-2">
        {/* First, because every job below needs them: is the grid up, and
            does the model gateway answer? Then the jobs themselves. */}
        {/* Each wrapper is the full-width grid item and holds the anchor of
            the page tour. A Panel takes no attribute. The panel inside keeps
            its own md:col-span-2, which does nothing outside a grid. */}
        <div data-tour="status-dependencies" className="md:col-span-2">
          <StatusDependenciesPanel />
        </div>
        {/* The operator panels of the former Dashboard: Setup health first,
            then Auto-Investigate, Verdict quality and Enrichment posture
            (design refresh 2026-11-22). Status is the one source of system
            state. */}
        <OperatorPanels adminPanels={adminView} />
        <div data-tour="status-jobs" className="md:col-span-2">
          <StatusJobsPanel settingsLinks={adminView} />
        </div>
        {/* Full-width, in the same grid as the link cards rather than a
            block of its own: the reason an operator comes here ("is it
            running?") is answered before the orientation links, while the
            page keeps one gutter rhythm instead of two stacked containers. */}
        <HuntCatalogPanel />
        {/* Second, and full-width for the same reason: a stranded claim is an
            alert that cannot be escalated, which is a live operational fact
            and not an orientation link. */}
        <div data-tour="status-escalations" className="md:col-span-2">
          <EscalationLedgerPanel window={win} filter={<TimeRangeFilter {...page.filterProps} />} />
        </div>
        {/* The three links to Settings stand in one panel, one row each.
            Three panels of one sentence and one link each read as stubs
            (walk 3, 2026-12-06, shell-x6). */}
        {adminView ? (
          <Panel className="md:col-span-2">
            <PanelHeader title="Checks in Settings" />
            <div data-testid="status-settings-checks">
              {CARD_DEFS.map(({ title, purpose, to }) => (
                <div
                  key={title}
                  className="flex flex-wrap items-baseline gap-x-4 gap-y-1 border-t border-border-2 px-4 py-3 first:border-t-0"
                >
                  <span className="w-[140px] flex-none text-body font-medium text-text">{title}</span>
                  <span className="min-w-0 flex-1 text-body text-dim">{purpose}</span>
                  <NavArrow size="body" to={to} aria-label={`Open ${title}`}>
                    Open
                  </NavArrow>
                </div>
              ))}
            </div>
          </Panel>
        ) : (
          <p data-testid="status-admin-line" className="text-meta text-faint md:col-span-2">
            An admin changes these values in Settings.
          </p>
        )}
      </div>
    </div>
  );
}
