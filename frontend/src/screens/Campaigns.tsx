import { usePageScroll } from '../lib/pageScroll';
import { useSearchParams } from 'react-router-dom';
import {
  CampaignBeyondChip,
  CampaignStageChip,
  CampaignStateChip,
  PartyLinks,
} from '../components/campaign/shared';
import { StageMeter } from '../components/campaign/StageMeter';
import { UNKNOWN, UNKNOWN_TONE } from '../components/Kpi';
import { Panel } from '../components/Panel';
import { PageHeader } from '../components/ui/PageHeader';
import { Row } from '../components/ui/Row';
import { ButtonLink } from '../components/ui/Button';
import { UtcTime } from '../components/UtcTime';
import { EmptyState, ErrorState, ListSkeleton, StaleNotice } from '../components/States';
import { getCampaigns, type CampaignList, type CampaignRow } from '../lib/api';
import { type DecisionState, decisionState, rowWaits } from '../lib/campaignDecision';
import {
  activityWords,
  lastActivityOf,
  CAMPAIGNS_EMPTY,
  CAMPAIGNS_DECIDED_ALL,
  CAMPAIGNS_NONE_DECIDED,
  CAMPAIGNS_NONE_WAIT,
  FILTER_ALL,
  FILTER_DECIDED,
  FILTER_DECIDED_TITLE,
  FILTER_WAITS,
  FILTER_WAITS_TITLE,
  DECIDE_CAMPAIGN,
  DECIDE_CAMPAIGN_WRITES,
  campaignsSentence,
  moreWords,
  campaignAlertsWords,
  decisionSentence,
  rowAlertsTitle,
} from '../lib/campaignWords';
import { waitAge } from '../lib/needsYouItems';
import { useAsync } from '../lib/useAsync';
import { useTabTitle } from '../lib/useTabTitle';
import { filterChipClass } from '../components/ListToolbar';
import { pageFrame } from '../components/ui/PageFrame';

// ---------------------------------------------------------------------------
// Campaigns: one row for each active campaign, newest last event first. The
// last column counts the alert events of the campaign. A campaign with no
// stored events, or a server of an earlier release, shows the unknown mark there.
//
// The page is read-only. The engine builds the campaigns from the stored runs
// when the route is read, so the list polls once a minute and a rebuild that
// failed reads as a stale notice over the rows of the last build.
//
// Each row states one state: the decision in force, else Open or Ended in
// the warning tone. The filter "Waits on you" (`?decision=waits`) holds the
// campaigns with no decision, the ones the Campaigns badge counts, and the
// campaigns with an investigation beyond the authorization. The filter
// "Decided" (`?decision=decided`) holds the campaigns with a decision in
// force; the Confirmed threats panel links to it. A server with no decision
// field shows no filter.
// ---------------------------------------------------------------------------

const REFETCH_MS = 60_000;

/** True for a decision in force: closed, authorized or case. */
const isDecision = (s: DecisionState) => s === 'closed' || s === 'authorized' || s === 'case';

// The filter chips are the filter chips of ListToolbar: 28 px, quiet when
// not selected, surface-3 with the control border when selected. Accent is
// for the focus ring only (seams 2026-12-06, S6).

export function Campaigns() {
  useTabTitle('Campaigns');
  const list = useAsync<CampaignList>(() => getCampaigns(), [], { refetchInterval: REFETCH_MS });
  const [params, setParams] = useSearchParams();
  const wanted = params.get('decision');
  const filter: 'waits' | 'decided' | null = wanted === 'waits' || wanted === 'decided' ? wanted : null;
  const setFilter = (next: 'waits' | 'decided' | null) =>
    setParams(
      (p) => {
        const out = new URLSearchParams(p);
        if (next) out.set('decision', next);
        else out.delete('decision');
        return out;
      },
      { replace: true },
    );
  // The place of the page on Back (lib/pageScroll.ts).
  const pageScrollRef = usePageScroll(!!list.data);

  // The skeleton of the page holds the header at its place while the first
  // read runs (review 2026-12-06, shell-w2). The error card keeps the page
  // gutter: it ran edge to edge.
  if (list.loading && !list.data) return <ListSkeleton title="Campaigns" label="Reading the campaigns" />;
  if (list.error && !list.data) {
    return (
      <div className={pageFrame('list')}>
        <ErrorState error={list.error} onRetry={list.refetch} label="the campaigns" />
      </div>
    );
  }
  if (!list.data) return null;
  const { rows: all, stale } = list.data;
  // An older server sends no decision on any row: no filter then.
  const decided = all.some((r) => r.decision !== undefined);
  // A campaign waits with no decision, and with an investigation beyond its
  // authorization: the chip of the row and this count then agree.
  const waiting = all.filter(rowWaits);
  // The decided campaigns: a decision in force. The Confirmed threats panel
  // links here with `?decision=decided`.
  const decidedRows = all.filter((r) => isDecision(decisionState(r)));
  const filtered = decided && filter !== null;
  const rows = !filtered ? all : filter === 'waits' ? waiting : decidedRows;

  return (
    <div ref={pageScrollRef} className={pageFrame('list')}>
      {list.error ? (
        <StaleNotice
          since={list.lastUpdated}
          reason="refresh-failed"
          retrying
          onRefresh={list.refetch}
          className="mb-3"
        />
      ) : (
        // The rebuild failed and the rows are the rows of the last build.
        // The list carries no build time, so the notice states none.
        stale && <StaleNotice since={null} onRefresh={list.refetch} className="mb-3" />
      )}
      <PageHeader
        title="Campaigns"
        testId="campaigns-header"
        sentence={campaignsSentence(all.length, waiting.length)}
      >
        {decided && (
          <div data-testid="campaigns-filter" role="group" aria-label="Filter" className="flex flex-wrap gap-1.5">
            <button
              type="button"
              aria-pressed={!filtered}
              onClick={() => setFilter(null)}
              className={filterChipClass(!filtered)}
            >
              {FILTER_ALL}
              <span className="font-mono tabular-nums">{all.length.toLocaleString()}</span>
            </button>
            <button
              type="button"
              aria-pressed={filter === 'waits'}
              onClick={() => setFilter('waits')}
              title={FILTER_WAITS_TITLE}
              className={filterChipClass(filter === 'waits')}
            >
              {FILTER_WAITS}
              <span className="font-mono tabular-nums">{waiting.length.toLocaleString()}</span>
            </button>
            <button
              type="button"
              aria-pressed={filter === 'decided'}
              onClick={() => setFilter('decided')}
              title={FILTER_DECIDED_TITLE}
              className={filterChipClass(filter === 'decided')}
            >
              {FILTER_DECIDED}
              <span className="font-mono tabular-nums">{decidedRows.length.toLocaleString()}</span>
            </button>
          </div>
        )}
      </PageHeader>
      {/* The window of the decided list. An empty list states it in its own
          sentence, so the line above the panel shows with rows only (review
          2026-12-05, shell-f11). */}
      {filtered && filter === 'decided' && rows.length > 0 && (
        <p data-testid="campaigns-decided-all" className="-mt-3 mb-3 text-meta text-dim">
          {CAMPAIGNS_DECIDED_ALL}
        </p>
      )}
      <Panel>
        {rows.length === 0 ? (
          <div data-testid="campaigns-empty">
            <EmptyState>
              {filtered && all.length > 0
                ? filter === 'decided'
                  ? `${CAMPAIGNS_NONE_DECIDED} ${CAMPAIGNS_DECIDED_ALL}`
                  : CAMPAIGNS_NONE_WAIT
                : CAMPAIGNS_EMPTY}
            </EmptyState>
          </div>
        ) : (
          <ul data-testid="campaigns-table" aria-label="Campaigns">
            {rows.map((row) => (
              <CampaignListRow key={row.id} row={row} />
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}

/** One campaign as the one row of a list (design system, 2026-12-05): the
 *  state chip, the title as the link, the stage and the machines as data,
 *  the activity in one dim sentence, and at the right the wait age and the
 *  count of alert events. A campaign that waits on a decision has line 3:
 *  the link to the campaign page with the words of Needs you (walk
 *  2026-12-06, objects-w15). The decisions stay on the campaign page, where
 *  their dialogs are. */
function CampaignListRow({ row }: { row: CampaignRow }) {
  const more = moreWords(row.targetsMore);
  const activity = activityWords(row);
  const waits = rowWaits(row);
  const age = waits && row.waitsSince ? waitAge(row.waitsSince) : null;
  // The count of the parties. A grid read of an earlier set of parties can
  // put alerts on a machine that is no party, and the row said "903 alerts"
  // for alerts that went to such a machine (walk 2026-12-06, objects-w3). An
  // earlier server sends no party count, and the row keeps the whole count.
  const alerts = typeof row.alerts === 'number' ? row.alerts : null;
  // The time of a read that can be behind goes into the hover (SD5). The
  // count is one phrase on line 2, so the right column holds the wait age
  // only: the count wrapped on four lines in 140 px (walk 3, objects-x4).
  const readAt = row.alertsBehind ? row.alertsReadAt : null;
  return (
    <Row
      data-testid={`campaign-row-${row.id}`}
      state={
        <>
          <CampaignStateChip campaign={row} waitWord />
          <CampaignBeyondChip beyond={row.beyond} />
        </>
      }
      headline={row.title}
      to={`/campaigns/${row.id}`}
      data={
        <>
          <span data-testid="campaign-row-stage" className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
            <StageMeter stage={row.stage} />
            <CampaignStageChip stage={row.stage} />
          </span>
          <span className="font-mono text-meta text-dim">
            <UtcTime testId="campaign-row-range" iso={row.firstEvent} to={lastActivityOf(row)} seconds={false} />
          </span>
          <span className="text-meta text-dim">
            Actors{' '}
            <span data-testid="campaign-actors" className="break-words">
              <PartyLinks parties={row.actors} />
            </span>
          </span>
          <span className="text-meta text-dim">
            Targets{' '}
            <span data-testid="campaign-targets" className="break-words">
              <PartyLinks parties={row.targets} />
              {more && <span className="text-dim">{` ${more}`}</span>}
            </span>
          </span>
        </>
      }
      sentence={
        <>
          {/* The receipt of the decision in force: who, when and the
              reason of a close. The closed row showed the chip "Closed"
              and no more (walk 3, objects-x8). The undo stays on the
              campaign page, where "Open again" states what it writes. */}
          {row.decided && (
            <span data-testid="campaign-row-receipt" className="text-text-2">
              {`${decisionSentence(row.decided)} `}
            </span>
          )}
          {activity && <span data-testid="campaign-row-activity">{activity} </span>}
          <span
            data-testid="campaign-row-alerts"
            title={alerts !== null ? rowAlertsTitle(readAt) : undefined}
            data-read-at={readAt ?? undefined}
          >
            {alerts !== null ? (
              `${campaignAlertsWords(alerts, row.partyAlerts)}.`
            ) : (
              <span className={UNKNOWN_TONE}>{UNKNOWN}</span>
            )}
          </span>
        </>
      }
      decision={
        waits ? (
          <ButtonLink to={`/campaigns/${row.id}`} variant="primary" data-testid="campaign-row-decide">
            {DECIDE_CAMPAIGN}
          </ButtonLink>
        ) : undefined
      }
      decisionLabel={waits ? `Actions for ${row.title}` : undefined}
      consequence={waits ? DECIDE_CAMPAIGN_WRITES : undefined}
      waitAge={age?.text}
    />
  );
}
