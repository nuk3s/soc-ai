import { usePageScroll } from '../lib/pageScroll';
import { useSearchParams } from 'react-router-dom';
import {
  CampaignBeyondChip,
  CampaignStageChip,
  CampaignStateChip,
  PartyLinks,
} from '../components/campaign/shared';
import { StageMeter } from '../components/campaign/StageMeter';
import { UNKNOWN_TONE } from '../components/Kpi';
import { Panel } from '../components/Panel';
import { PageHeader } from '../components/ui/PageHeader';
import { GlossaryButton, Term } from '../components/Term';
import { Row } from '../components/ui/Row';
import { Button, ButtonLink } from '../components/ui/Button';
import { UtcTime } from '../components/UtcTime';
import { EmptyState, ErrorState, ListSkeleton, StaleNotice } from '../components/States';
import { getCampaigns, type CampaignList, type CampaignRow } from '../lib/api';
import { BulkBar, pressClearsSelection } from '../components/BulkBar';
import { Checkbox } from '../components/Controls';
import { TimeRangeFilter } from '../components/TimeRangeFilter';
import { ARCHIVED_CHIP, archiveStateOf, archivedSentence } from '../lib/archiveViews';
import type { BulkFilter, BulkPress } from '../lib/bulkApi';
import { useListSelection } from '../lib/useListSelection';
import { usePageWindow } from '../lib/usePageWindow';
import { type DecisionState, campaignState, decisionState, rowWaits } from '../lib/campaignDecision';
import { StateChip } from '../components/ui/Chip';
import {
  activityWords,
  lastActivityOf,
  CAMPAIGNS_EMPTY,
  CAMPAIGNS_ARCHIVED_CHIP_TITLE,
  CAMPAIGNS_ARCHIVED_EMPTY,
  CAMPAIGNS_ARCHIVED_LINE,
  CAMPAIGNS_DECIDED_ALL,
  CAMPAIGNS_DECIDED_WINDOW,
  CAMPAIGNS_NONE_IN_WINDOW,
  SELECT_ALL_CAMPAIGNS,
  SELECT_ALL_CAMPAIGNS_TITLE,
  SELECT_CAMPAIGN_TITLE,
  campaignsArchivedSentence,
  campaignsWindowSentence,
  selectCampaignLabel,
  CAMPAIGNS_NONE_BEYOND,
  CAMPAIGNS_NONE_DECIDED,
  CAMPAIGNS_NONE_WAIT,
  FILTER_ALL,
  FILTER_BEYOND,
  FILTER_BEYOND_TITLE,
  FILTER_DECIDED,
  FILTER_DECIDED_TITLE,
  FILTER_WAITS,
  FILTER_WAITS_TITLE,
  DECIDE_CAMPAIGN,
  DECIDE_CAMPAIGN_WRITES,
  moreWords,
  campaignAlertsWords,
  decisionSentence,
  rowAlertsTitle,
  stateLabel,
} from '../lib/campaignWords';
import { waitAge } from '../lib/needsYouItems';
import { useAsync } from '../lib/useAsync';
import { useTabTitle } from '../lib/useTabTitle';
import { filterChipClass } from '../components/ListToolbar';
import { pageFrame } from '../components/ui/PageFrame';
import { useChatActionRefresh } from '../lib/chatActions';
import { TimeText } from '../components/TimeText';
import { withLocalTime } from '../lib/timeRange';
import { useConsoleTimeZone } from '../lib/clock';

// ---------------------------------------------------------------------------
// Campaigns: one row for each active campaign, newest last event first. The
// last column counts the alert events of the campaign. A campaign with no
// stored events, or a server of an earlier release, shows the unknown mark there.
//
// The engine builds the campaigns from the stored runs when the route is
// read, so the list polls once a minute and a rebuild that failed reads as a
// stale notice over the rows of the last build.
//
// The window of the page bounds the last event of each campaign (bulk plan,
// decision 45). The default is all time, and the header and the counts of
// the filter obey the window. The rows take a selection, and the bulk bar
// states the counts of the server: Acknowledge for a closed campaign with
// open alerts, Dismiss to close with a reason and no acknowledge, Archive.
// The chip "Archived" shows the archived campaigns, with Restore.
//
// Each row states one state: the decision in force, else Open or Ended in
// the warning tone. The filter "Waits on you" (`?decision=waits`) holds the
// campaigns with no decision, the ones the Campaigns badge counts. The filter
// "Beyond the authorization" (`?decision=beyond`) holds the campaigns with an
// investigation beyond the authorization, and shows only when there is one.
// The filter "Decided" (`?decision=decided`) holds the campaigns with a decision in
// force; the Confirmed threats panel links to it. A server with no decision
// field shows no filter.
// ---------------------------------------------------------------------------

const REFETCH_MS = 60_000;
/** The alert cell of a row whose alert count is not known. */
const ALERTS_UNKNOWN = 'The alert count is not known.';

/** The filters of the list by decision, as the address writes them. */
type DecisionFilter = 'waits' | 'beyond' | 'decided';

/** True for a decision in force: closed, authorized or case. */
const isDecision = (s: DecisionState) => s === 'closed' || s === 'authorized' || s === 'case';

/** True when a row waits on the analyst. An archived campaign waits on no
 *  one: the server counts no archived campaign in Needs you, and the
 *  Archived view stated "1 waits on you" with a Decide button (review of
 *  lane C, 2026-12-15). */
const waitsHere = (row: CampaignRow) => !archiveStateOf(row) && rowWaits(row);

// The filter chips are the filter chips of ListToolbar: 28 px, quiet when
// not selected, surface-3 with the control border when selected. Accent is
// for the focus ring only (seams 2026-12-06, S6).

export function Campaigns() {
  useTabTitle('Campaigns');
  const page = usePageWindow('all', { allTime: true });
  const [params, setParams] = useSearchParams();
  const archivedOnly = params.get('archived') === 'only';
  const list = useAsync<CampaignList>(
    () => getCampaigns({ ...page.query(), ...(archivedOnly ? { archived: 'only' as const } : {}) }),
    [page.window.key, archivedOnly],
    { refetchInterval: REFETCH_MS },
  );
  // A chat card changed records: read the list again (lib/chatActions.ts).
  useChatActionRefresh(list.refetch);
  const wanted = params.get('decision');
  const filter: DecisionFilter | null =
    wanted === 'waits' || wanted === 'beyond' || wanted === 'decided' ? wanted : null;
  const setParam = (key: string, value: string | null) =>
    setParams(
      (p) => {
        const out = new URLSearchParams(p);
        if (value) out.set(key, value);
        else out.delete(key);
        return out;
      },
      { replace: true },
    );
  const setFilter = (next: DecisionFilter | null) => setParam('decision', next);
  // The place of the page on Back (lib/pageScroll.ts).
  const pageScrollRef = usePageScroll(!!list.data);
  const all = list.data?.rows ?? [];
  // An older server sends no decision on any row: no filter then.
  const decided = all.some((r) => r.decision !== undefined);
  // The campaigns that wait on a decision, as Needs you, the sidebar and the
  // bell count them, and apart from them the campaigns with an investigation
  // beyond the authorization. The header and the filters read the same two
  // lists. An archived campaign is in neither.
  const waitsOrBeyond = all.filter(waitsHere);
  const waiting = waitsOrBeyond.filter((r) => decisionState(r) === 'waits');
  const beyond = waitsOrBeyond.filter((r) => decisionState(r) !== 'waits');
  // The decided campaigns: a decision in force. The Confirmed threats panel
  // links here with `?decision=decided`.
  const decidedRows = all.filter((r) => isDecision(decisionState(r)));
  const filtered = decided && filter !== null;
  const rows = !filtered ? all : filter === 'waits' ? waiting : filter === 'beyond' ? beyond : decidedRows;
  // The filters of the bar. "Beyond the authorization" shows only when it
  // holds a campaign or is on.
  const chips: { next: DecisionFilter | null; label: string; title?: string; count: number; on: boolean }[] = [
    { next: null, label: FILTER_ALL, count: all.length, on: !filtered },
    { next: 'waits', label: FILTER_WAITS, title: FILTER_WAITS_TITLE, count: waiting.length, on: filter === 'waits' },
    ...(beyond.length > 0 || filter === 'beyond'
      ? [{ next: 'beyond' as const, label: FILTER_BEYOND, title: FILTER_BEYOND_TITLE, count: beyond.length, on: filter === 'beyond' }]
      : []),
    { next: 'decided', label: FILTER_DECIDED, title: FILTER_DECIDED_TITLE, count: decidedRows.length, on: filter === 'decided' },
  ];
  // "Select all that match the filter" sends the window and the Archived
  // view. The filters by decision read the rows in the console, and
  // the server cannot state them, so the offer stays off under them.
  const matchFilter: BulkFilter | null = filtered
    ? null
    : { types: ['campaign'], ...page.bulkWindow, archived: archivedOnly };
  const sel = useListSelection(
    rows.map((r) => String(r.id)),
    JSON.stringify([matchFilter, filter, archivedOnly]),
  );
  const unbounded = page.range === 'all';
  // The list has no pages, so the control of the head selects every row.
  // With a filter that the server can state, it selects all that match the
  // filter: the press then freezes the window and the Archived view on the
  // server. "Select all N that match" of the strip never showed, because the
  // count of the rows equals the total (review of lane C, 2026-12-15).
  const allSelected = rows.length > 0 && (sel.matching || sel.allVisibleSelected);
  const toggleAllRows = () => {
    if (allSelected) sel.clear();
    else if (matchFilter) sel.selectMatching();
    else sel.toggleAll();
  };
  // A press changes what waits in Needs you. The bulk bar announces it, so
  // the badge and the other pages read it again now.
  const afterPress = (press: BulkPress) => {
    if (pressClearsSelection(press)) sel.clear();
    list.refetch();
  };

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
  const { stale } = list.data;
  const emptyText = archivedOnly
    ? CAMPAIGNS_ARCHIVED_EMPTY
    : filtered && all.length > 0
      ? filter === 'decided'
        ? `${CAMPAIGNS_NONE_DECIDED} ${unbounded ? CAMPAIGNS_DECIDED_ALL : CAMPAIGNS_DECIDED_WINDOW}`
        : filter === 'beyond'
          ? CAMPAIGNS_NONE_BEYOND
          : CAMPAIGNS_NONE_WAIT
      : unbounded
        ? CAMPAIGNS_EMPTY
        : CAMPAIGNS_NONE_IN_WINDOW;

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
        title={<Term term="Campaign">Campaigns</Term>}
        note={<GlossaryButton />}
        testId="campaigns-header"
        sentence={
          archivedOnly
            ? campaignsArchivedSentence(all.length, unbounded ? null : page.window.label)
            : campaignsWindowSentence(all.length, waiting.length, unbounded ? null : page.window.label, beyond.length)
        }
      >
        <div className="flex flex-wrap items-center gap-1.5">
          {decided && (
            <div data-testid="campaigns-filter" role="group" aria-label="Filter" className="flex flex-wrap gap-1.5">
              {chips.map((c) => (
                <button
                  key={c.label}
                  type="button"
                  aria-pressed={c.on}
                  onClick={() => setFilter(c.next)}
                  title={c.title}
                  className={filterChipClass(c.on)}
                >
                  {c.label}
                  <span className="font-mono tabular-nums">{c.count.toLocaleString()}</span>
                </button>
              ))}
            </div>
          )}
          <Button
            size="sm"
            variant={archivedOnly ? 'secondary' : 'quiet'}
            data-testid="campaigns-archived-chip"
            aria-pressed={archivedOnly}
            title={CAMPAIGNS_ARCHIVED_CHIP_TITLE}
            onClick={() => {
              sel.clear();
              setParam('archived', archivedOnly ? null : 'only');
            }}
          >
            {ARCHIVED_CHIP}
          </Button>
          <TimeRangeFilter {...page.filterProps} />
        </div>
      </PageHeader>
      {/* The window of the decided list. An empty list states it in its own
          sentence, so the line above the panel shows with rows only (review
          2026-12-05, shell-f11). */}
      {filtered && filter === 'decided' && rows.length > 0 && (
        <p data-testid="campaigns-decided-all" className="-mt-3 mb-3 text-meta text-dim">
          {unbounded ? CAMPAIGNS_DECIDED_ALL : CAMPAIGNS_DECIDED_WINDOW}
        </p>
      )}
      {archivedOnly && rows.length > 0 && (
        <p data-testid="campaigns-archived-line" className="-mt-3 mb-3 text-meta text-dim">
          {CAMPAIGNS_ARCHIVED_LINE}
        </p>
      )}
      {/* The one bar at the bottom of the window: the count, the verbs and
          Clear. It stays mounted with an empty selection: a press in the
          background shows its progress and Stop there. The tick moves no
          row (bulk-chat round 2). */}
      <BulkBar
        testId="campaigns-bulk"
        scope="campaigns"
        targets={sel.matching ? [] : sel.ids.map((id) => ({ type: 'campaign' as const, id }))}
        allMatching={sel.matching ? matchFilter : null}
        matchingTotal={rows.length}
        verbs={archivedOnly ? ['restore'] : ['acknowledge', 'dismiss', 'archive']}
        onDone={afterPress}
        selection={{
          count: sel.count,
          onClear: sel.clear,
          offPageCount: sel.offPageCount,
          onClearOffPage: sel.clearOffPage,
          matching: matchFilter
            ? {
                total: rows.length,
                active: sel.matching,
                allVisibleSelected: sel.allVisibleSelected,
                onSelectAll: sel.selectMatching,
                noun: 'campaigns',
              }
            : undefined,
        }}
      />
      <Panel>
        {rows.length === 0 ? (
          <div data-testid="campaigns-empty">
            <EmptyState>{emptyText}</EmptyState>
          </div>
        ) : (
          <>
            <div
              data-testid="campaigns-select-all"
              className="flex items-center gap-2 border-b border-border px-4 py-2 text-meta text-dim"
            >
              <Checkbox
                checked={allSelected}
                indeterminate={!allSelected && sel.someVisibleSelected}
                onChange={toggleAllRows}
                aria-label={SELECT_ALL_CAMPAIGNS}
                title={SELECT_ALL_CAMPAIGNS_TITLE}
              />
              <span>{SELECT_ALL_CAMPAIGNS}</span>
            </div>
            <ul data-testid="campaigns-table" aria-label="Campaigns">
              {rows.map((row) => (
                <CampaignListRow
                  key={row.id}
                  row={row}
                  selected={sel.isSelected(String(row.id))}
                  onToggle={() => sel.toggle(String(row.id))}
                />
              ))}
            </ul>
          </>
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
function CampaignListRow({
  row,
  selected,
  onToggle,
}: {
  row: CampaignRow;
  selected: boolean;
  onToggle: () => void;
}) {
  const archived = archiveStateOf(row);
  const more = moreWords(row.targetsMore);
  const timeZone = useConsoleTimeZone();
  const activity = activityWords(row);
  const waits = waitsHere(row);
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
      // The longest word of the beyond chip does not fit in 96 px.
      stateWidth="wide"
      selected={selected}
      select={
        <Checkbox
          checked={selected}
          onChange={onToggle}
          aria-label={selectCampaignLabel(row.title)}
          title={SELECT_CAMPAIGN_TITLE}
        />
      }
      state={
        <>
          {archived ? (
            // An archived campaign waits on no one: its state in the
            // neutral tone, and no "Waits".
            <StateChip tone="neutral" testId="campaign-state" className="whitespace-nowrap">
              {stateLabel(campaignState(row))}
            </StateChip>
          ) : (
            <CampaignStateChip campaign={row} waitWord />
          )}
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
          {archived && (
            <span data-testid="campaign-row-archived" className="text-text-2">
              {`${archivedSentence(archived, 'campaign')} `}
            </span>
          )}
          {row.decided && (
            <span data-testid="campaign-row-receipt" className="text-text-2">
              <TimeText text={`${decisionSentence(row.decided)} `} />
            </span>
          )}
          {activity && <span data-testid="campaign-row-activity"><TimeText text={activity} /> </span>}
          <span
            data-testid="campaign-row-alerts"
            title={alerts !== null ? withLocalTime(rowAlertsTitle(readAt), { timeZone }) : undefined}
            data-read-at={readAt ?? undefined}
          >
            {alerts !== null ? (
              `${campaignAlertsWords(alerts, row.partyAlerts)}.`
            ) : (
              // A sentence: a lone dash had no words and no title, and the
              // console writes no em dash (dogfood 2026-12-15).
              <span className={UNKNOWN_TONE}>{ALERTS_UNKNOWN}</span>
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
      waitOld={age?.old}
    />
  );
}
