import { usePageScroll } from '../lib/pageScroll';
import { Bell, X } from 'lucide-react';
import { CampaignNoticeMark } from '../components/campaign/CampaignNoticeMark';
import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { SyntheticEvalBadge } from '../components/Badges';
import { BulkBar, pressClearsSelection } from '../components/BulkBar';
import { Checkbox } from '../components/Controls';
import { NotificationDismissControls } from '../components/NotificationDismissControls';
import { TimeRangeFilter } from '../components/TimeRangeFilter';
import { HuntOutcomeChip } from '../components/HuntOutcomeChip';
import { ListToolbar } from '../components/ListToolbar';
import { MultiSelect } from '../components/MultiSelect';
import { PageHeader } from '../components/ui/PageHeader';
import { Button } from '../components/ui/Button';
import { ErrorState, Freshness, LoadingState, PendingCount, SkeletonRows, StaleNotice } from '../components/States';
import { getNotifications } from '../lib/api';
import { rowName } from '../lib/rowName';
import { utcStamp } from '../lib/timeRange';
import { useMediaQuery } from '../lib/useMediaQuery';
import { useListSelection } from '../lib/useListSelection';
import { usePageWindow } from '../lib/usePageWindow';
import { useWholeWindow } from '../lib/useWholeWindow';
import {
  NOTIFICATIONS_CAP,
  NOTIFICATIONS_DISMISSED_EVENT,
  NOTIFICATION_KINDS,
  NO_NOTIFICATIONS,
  canLoadMore,
  describeFiltered,
  describeNotifications,
  dismissNotification,
  notificationTitleWords,
  formatNotificationWhen,
  getClearedAt,
  hasMoreNotifications,
  isCampaignRow,
  isNeedsYouRow,
  migrateLocalDismissals,
  nextNotificationLimit,
  notificationKind,
  visibleNotifications,
  windowCut,
  windowTotal,
  windowTotalText,
  type NotificationKind,
} from '../lib/notifications';
import {
  GROUP_HUNTING,
  TONE_ATTENTION,
  TONE_INFORMATIONAL,
  TONE_URGENT,
} from '../lib/tooltips';
import { actionsClosed, useDemo } from '../lib/demo';
import { useToast } from '../lib/toast';
import type { Notification } from '../lib/types';
import { useAsync } from '../lib/useAsync';
import { needsAdmin, useSettingsLinks } from '../shell/settingsLinks';
import { useChatActionRefresh } from '../lib/chatActions';
import { TimeText } from '../components/TimeText';
import { UtcTime } from '../components/UtcTime';

/** From this width the actions of the header stand beside the title. */
const DESK_QUERY = '(min-width: 640px)';

/** The dot of each tone. Red is a threat and amber a wait. An informational
 *  row is neutral: the accent is for a thing to press (design system,
 *  2026-12-05). */
const TONE: Record<Notification['tone'], string> = {
  danger: 'bg-danger',
  warn: 'bg-warn',
  accent: 'bg-dim',
};

/**
 * The row dot's colour, named.
 *
 * `tone` is the one axis that cuts ACROSS kinds — a finished investigation is
 * red, amber or blue depending on its verdict, a finished hunt amber or blue
 * depending on whether it found anything — so it is the honest second facet.
 * These labels are what the dot has always meant; putting them in a filter is
 * also the first time the screen says it out loud.
 */
const URGENCY: ReadonlyArray<{ value: Notification['tone']; label: string }> = [
  { value: 'danger', label: 'Urgent' },
  { value: 'warn', label: 'Attention' },
  { value: 'accent', label: 'Informational' },
];

/** What the dot says, in one sentence. The colour was the only statement. */
const TONE_TITLE: Record<Notification['tone'], string> = {
  danger: TONE_URGENT,
  warn: TONE_ATTENTION,
  accent: TONE_INFORMATIONAL,
};

/** What a group holds, in one sentence. */
const GROUP_TITLE: Partial<Record<NotificationKind, string>> = {
  hunting: GROUP_HUNTING,
  campaign: 'Each change of a campaign: it formed, reached a new stage, gained a machine or opened again.',
};

/**
 * Notifications: the events under the same list toolbar its neighbours wear.
 *
 * The events are the rows the API returns with `events_only`. The leads and
 * the shadow hits are counts of Needs you: the menu, the bell panel and the
 * Needs you page state them. The page had the block of the bell panel too, and
 * no line of it obeyed the time filter of the page (dogfood 2026-12-25, SS-05,
 * decision D-31). "Show more" loads 20 more rows, and "Dismiss
 * all" is the bell's own (lib/notifications.ts::dismissAll).
 *
 * The list round gave Alerts, Investigations, Hunts and Hosts one shared
 * toolbar and skipped this screen, which sits in the same nav group and is just
 * as list-shaped; the result read as forgotten rather than deliberately left
 * alone (dogfood B2). It adopts ListToolbar here, with two facets that each
 * filter real rows:
 *
 *   • KIND, as preset chips — what raised the item, off the id prefix the API
 *     mints. This is the "status vs investigation" split an earlier dogfood
 *     asked for, and the chip counts double as the summary a flat list lacked.
 *   • URGENCY, as the facet row's multi-select — the row dot's own axis.
 *
 * No search box: a notification title is a sentence this app generated from a
 * rule name or an objective, over a list the API cuts at 12 rows until "Show
 * more" asks for more, so a third control would filter nothing the two chips
 * cannot already reach.
 *
 * No saved views either, and that is a judgement rather than an omission. A
 * saved view is a durable name for a query worth re-running; this list is
 * derived fresh from live state on every poll and holds a rolling 24 hours of
 * runs. There is no query here to be worth naming. One chip and one
 * multi-select IS the whole filter state, and it resets every shift. The
 * preset chips give the chip row its content, so the screen still opens with the
 * two-row toolbar its siblings do.
 */
export function Notifications() {
  const settingsLinks = useSettingsLinks();
  // The rows the screen asks for. "Show more" adds 20, up to the API maximum.
  const [limit, setLimit] = useState(NOTIFICATIONS_CAP);
  // The time filter of the page: 24 hours by default, then 7 days, 30 days
  // and a custom window. The window lives in the address (decision 45).
  const page = usePageWindow('24h');
  // The dismissals of the local storage of this browser move to the server
  // once (lib/notifications.ts).
  useEffect(() => {
    void migrateLocalDismissals();
  }, []);
  // `after` is read at each call, so the poll sends the moment of the last
  // Dismiss all, and hidden rows take no place in the limit.
  const { data, loading, error, lastUpdated, failCount, refetch } = useAsync(
    () =>
      getNotifications({ limit, eventsOnly: true, after: getClearedAt() }, page.query()).then((list) =>
        Object.assign(list, { limit }),
      ),
    [limit, page.window.key],
    { refetchInterval: 15000 },
  );
  // A chat card changed records: read the list again (lib/chatActions.ts).
  useChatActionRefresh(refetch);
  // Bump to re-read localStorage after a dismissal. The hidden rows are read
  // again on every render (not snapshotted at mount) so this screen and the
  // Topbar bell, which reads the same store, can never disagree about what is
  // hidden (the badge/panel mismatch from dogfood 2026-07-15).
  const [dismissTick, setDismissTick] = useState(0);
  void dismissTick;
  // A dismiss from another view (the Topbar bell) also fires this event; re-read
  // so the pane never diverges from the bell between refetches. A press
  // on a cut window hides no row itself, so the list is read again.
  useEffect(() => {
    const bump = (e: Event) => {
      setDismissTick((t) => t + 1);
      if ((e as CustomEvent<{ reread?: boolean } | null>).detail?.reread) refetch();
    };
    window.addEventListener(NOTIFICATIONS_DISMISSED_EVENT, bump);
    return () => window.removeEventListener(NOTIFICATIONS_DISMISSED_EVENT, bump);
  }, [refetch]);
  // The type and the urgency filters live in the address, so a reload and
  // Back keep them (walk 3 2026-12-06, decide-x12). A change replaces the
  // history entry: a filter is no new page.
  const [params, setParams] = useSearchParams();
  const kindParam = params.get('type');
  const kind: NotificationKind | 'all' = NOTIFICATION_KINDS.some((k) => k.id === kindParam)
    ? (kindParam as NotificationKind)
    : 'all';
  const urgency = (params.get('urgency') ?? '').split(',').filter((u) => URGENCY.some((o) => o.value === u));
  const setFilterParam = (key: 'type' | 'urgency', value: string | null) =>
    setParams(
      (cur) => {
        const next = new URLSearchParams(cur);
        if (value) next.set(key, value);
        else next.delete(key);
        return next;
      },
      { replace: true },
    );
  const setKind = (k: NotificationKind | 'all') => setFilterParam('type', k === 'all' ? null : k);
  const setUrgency = (u: string[]) => setFilterParam('urgency', u.length > 0 ? u.join(',') : null);

  // Every event the analyst has not hidden. The header count and "Dismiss all"
  // read THIS: a filter narrows what is shown, never what is active. The leads
  // and the shadow hits are counts of Needs you, so an older server that sends
  // them anyway puts none of them in the list.
  // The server reads the window of the page (GET /notifications?since&until).
  const items = visibleNotifications(data ?? []).filter((n) => !isNeedsYouRow(n));
  // A full answer can have more rows behind it, and so can an answer that a
  // cap of one source cut (R2C-01). The limit is the one of the answer: with
  // the limit of an open read, the page said that it cannot load more.
  const behind = hasMoreNotifications(data?.length ?? 0, data?.limit ?? limit, data?.more === true);

  // The total of the window. The tab "All" and the header state it beside the
  // loaded rows. The button of Dismiss all states the rows that it takes.
  const [windowCount, setWindowCount] = useState<number | null>(null);
  const whole = useWholeWindow(behind, page.window.key, page.query);
  const total = windowTotal(items, { more: behind, cut: data?.more === true }, whole, windowCount);
  const more = canLoadMore(items, behind, whole, total);

  const matchesUrgency = (n: Notification) => urgency.length === 0 || urgency.includes(n.tone);

  const visible = items.filter(
    (n) => (kind === 'all' || notificationKind(n) === kind) && matchesUrgency(n),
  );
  const filtered = visible.length !== items.length;
  const countLine = describeNotifications(items, more, `the ${page.window.label}`, total);

  // Two counts per kind, and they answer different questions. `underUrgency` is
  // what a chip promises — press it and you get exactly that many rows — so it
  // has to respect the facet beside it. `ever` decides whether the chip is worth
  // rendering AT ALL: a deployment with the host dossier switched off would
  // otherwise carry a permanent "Hosts 0" that filters nothing. Splitting them
  // keeps the chip row stable while a facet moves (the kind is still there, its
  // count just went to zero — which is itself the answer) and still drops a kind
  // this install never produces.
  //
  // No memo on any of this, deliberately: the list holds at most 200 rows, and
  // every input here is an array rebuilt on each render, so a useMemo would
  // recompute anyway while implying it does not.
  const byKind = new Map<NotificationKind, { ever: number; underUrgency: number }>();
  for (const n of items) {
    const k = notificationKind(n);
    const c = byKind.get(k) ?? { ever: 0, underUrgency: 0 };
    c.ever += 1;
    if (matchesUrgency(n)) c.underUrgency += 1;
    byKind.set(k, c);
  }

  // Group headers earn their place only while the rows actually span groups:
  // under a kind chip they would just repeat the chip that is already pressed.
  // Headings and chips read the one notificationKind, so a row sits under the
  // heading its chip names. A lead sat under HUNTING and counted on "System"
  // when the two read different fields (D7, RD7).
  //
  // The server orders the rows by urgency, so a group comes in the place of
  // its most urgent row. A true positive put its group first, and a fixed
  // group order put it under the system notices (production review
  // 2026-11-12, ui-core 5).
  const firstAt = (id: NotificationKind) => {
    const at = visible.findIndex((n) => notificationKind(n) === id);
    return at === -1 ? Number.MAX_SAFE_INTEGER : at;
  };
  const groups = NOTIFICATION_KINDS.map((k) => ({
    ...k,
    rows: visible.filter((n) => notificationKind(n) === k.id),
  }))
    .filter((g) => g.rows.length > 0)
    .sort((a, b) => firstAt(a.id) - firstAt(b.id));
  const grouped = groups.length > 1;

  const demo = useDemo();
  const { toast } = useToast();
  const dismiss = (id: string) => {
    // The demo records no dismissal, so the row stays and no request goes.
    const blocked = actionsClosed(demo);
    if (blocked) {
      toast({ message: blocked, tone: 'info' });
      return;
    }
    dismissNotification(id);
    setDismissTick((t) => t + 1);
  };

  // The selection of the bulk bar: the dismissible rows on screen.
  const sel = useListSelection(visible.filter((n) => n.dismissible !== false).map((n) => n.id));
  const selTargets = sel.ids.map((id) => ({ type: 'notification' as const, id }));

  // Whether the dismiss controls show a button. The page tour points at them
  // only then, so the step never lights an empty box.
  const canDismissAll = lastUpdated !== null && items.some((n) => n.dismissible !== false);

  const resetFilters = () =>
    setParams(
      (cur) => {
        const next = new URLSearchParams(cur);
        next.delete('type');
        next.delete('urgency');
        return next;
      },
      { replace: true },
    );

  // "All", then every kind this install actually produces — plus whichever kind
  // is pressed, so the last row of a kind draining away cannot strand the
  // operator inside a chip that has vanished from under them.
  const presets = [
    {
      id: 'all',
      label: 'All',
      // Under an Urgency filter the tab promises the loaded rows that match.
      count:
        total !== null && urgency.length === 0
          ? `${items.length} of ${windowTotalText(total)}`
          : items.filter(matchesUrgency).length,
      active: kind === 'all',
    },
    ...NOTIFICATION_KINDS.filter((k) => (byKind.get(k.id)?.ever ?? 0) > 0 || kind === k.id).map(
      (k) => ({
        id: k.id,
        label: k.label,
        count: byKind.get(k.id)?.underUrgency ?? 0,
        active: kind === k.id,
      }),
    ),
  ];

  // No row is clickable as a whole. The title is the link when the row has a
  // destination, so the address can be read, copied and opened in a tab. The
  // row itself is a row.
  const row = (nt: Notification) => {
    // Two notices can have one title, so the time stands in the name.
    const name = rowName(notificationTitleWords(nt.title, nt.outcome), nt.at ? utcStamp(nt.at, { seconds: true }) : nt.when);
    return (
    <div
      key={nt.id}
      data-testid="notification-row"
      className="flex items-center gap-3 border-b border-border-faint px-4 py-3 hover:bg-surface-hover"
    >
      {nt.dismissible !== false ? (
        <Checkbox
          checked={sel.isSelected(nt.id)}
          aria-label={`Select ${name}`}
          onChange={() => sel.toggle(nt.id)}
        />
      ) : (
        <span className="w-4 flex-none" />
      )}
      <span
        data-testid="notification-tone"
        title={TONE_TITLE[nt.tone]}
        data-tone={nt.tone}
        className={`h-2 w-2 flex-none rounded-full ${TONE[nt.tone]}`}
      />
      <div className="min-w-0 flex-1">
        <div data-testid="notification-title" className="flex max-w-[80ch] flex-wrap items-center gap-1.5 text-body">
          {isCampaignRow(nt) && <CampaignNoticeMark stage={nt.stage} />}
          {nt.href && (settingsLinks || !needsAdmin(nt.href)) ? (
            // The title is neutral, and the accent shows on hover. A list of
            // titles all in accent read as noise (review 2026-12-05, B6).
            <Link to={nt.href} className="text-text hover:text-accent hover:underline">
              {notificationTitleWords(nt.title, nt.outcome)}
            </Link>
          ) : (
            notificationTitleWords(nt.title, nt.outcome)
          )}
          {/* How a hunt ended, from its outcome field. */}
          <HuntOutcomeChip outcome={nt.outcome} />
          {/* A run against planted synthetic scenarios must never read as a
              real one — badge it wherever the row appears. */}
          {nt.isSynthEval && <SyntheticEvalBadge />}
        </div>
        {nt.at ? (
          // Every time of the console is in UTC (owner decision). The row
          // read only "5h ago". The age stays in the hover text.
          <UtcTime
            testId="notification-at"
            iso={nt.at}
            seconds={false}
            age
            className="mt-0.5 block w-fit font-mono text-meta tabular-nums text-faint"
          />
        ) : (
          formatNotificationWhen(nt.when) && (
            // A relative age such as "2h ago" reads as words, so it is sans.
            // In mono the space before "ago" was a wide gap (review
            // 2026-12-05, B4).
            <div className="mt-0.5 text-meta tabular-nums text-faint">{formatNotificationWhen(nt.when)}</div>
          )
        )}
      </div>
      {nt.dismissible !== false && (
        // A dismiss of a notice is no threat and no failed write: a quiet
        // button with no red (design system, 2026-12-05).
        <Button
          variant="quiet"
          onClick={() => dismiss(nt.id)}
          aria-label={`Dismiss: ${name}`}
          title="Take this notification off the list. It does not change the work it names."
          icon={<X size={15} />}
          className="flex-none"
        />
      )}
    </div>
    );
  };

  // On a phone the press stood before the sentence that says what the page
  // holds, and it takes rows that the list does not show (dogfood 2026-12-27,
  // SS2-05). There it stands under the sentence. One place at a time holds the
  // control, because each one reads its own preview.
  const desk = useMediaQuery(DESK_QUERY);
  // Dismiss all covers every event, whatever the filter shows. It steps over a
  // row the server marks undismissible: one click that sweeps away a tamper
  // finding is not a tamper alarm.
  const dismissControls = (
    <NotificationDismissControls
      rows={items}
      window={page.window}
      onDone={refetch}
      onCount={setWindowCount}
      cut={windowCut(behind, whole, total, windowCount)}
    />
  );

  // The place of the page on Back (lib/pageScroll.ts).
  const pageScrollRef = usePageScroll(!!data);
  return (
    <div ref={pageScrollRef} className="px-6 pb-12 pt-5">
      {/* The header of a list page: the title, the one sentence of the count
          and its scope, the freshness at the right, and Dismiss all (design
          system, 2026-12-05). */}
      <PageHeader
        title="Notifications"
        tour="notifications-header"
        className="mb-4"
        note={<Freshness at={lastUpdated} />}
        sentence={
          <>
            {/* The count stays UNFILTERED, like the sibling screens' header
                counts, and the bell panel states the same count. When a
                filter is on, say how much of it is on screen. */}
            {/* No count while the first read is in flight: a dim bar of
                fixed width holds its place (review 2026-12-06, triage-w5). */}
            {loading && !data ? (
              <PendingCount />
            ) : error && !data ? (
              // A failed read has no count. "0 notifications." stood over
              // "Could not load notifications" (walk 3 2026-12-06,
              // decide-x9). The error below states the failure.
              null
            ) : (
              // Names only the types on the list, their counts, and whether
              // more exist (D3).
              filtered ? describeFiltered(visible.length, items.length, countLine) : countLine
            )}
          </>
        }
        actions={
          <div
            data-tour={desk && canDismissAll ? 'notifications-dismiss-all' : undefined}
            className="flex min-w-0 max-w-[460px] flex-col items-end gap-1 max-sm:items-start"
          >
            <TimeRangeFilter {...page.filterProps} />
            {desk && dismissControls}
          </div>
        }
      >
        {desk ? null : (
          <div data-tour={canDismissAll ? 'notifications-dismiss-all' : undefined}>{dismissControls}</div>
        )}
      </PageHeader>
      {failCount >= 2 && <StaleNotice since={lastUpdated} onRefresh={refetch} className="mb-3" />}

      {/* The shared list toolbar, in its sibling placement: directly above the
          list, chip row over facet row, so the four screens in this nav group
          line up on the same left edge and the same top edge. */}
      {/* No filter over a list with nothing to filter: the toolbar shows when
          the read holds a row or a filter is set. During the first read and
          after a failed read the chip said "All 0" (walk 4 2026-12-07,
          decide-y7, decide-y8). */}
      {data && (items.length > 0 || kind !== 'all' || urgency.length > 0) && (
      <div data-tour="notifications-filters">
        <ListToolbar
          presets={presets}
          presetsLabel="Types"
          onPreset={(id) => setKind(id as NotificationKind | 'all')}
        >
          <MultiSelect
            label="Urgency"
            options={URGENCY.map((u) => ({ value: u.value, label: u.label }))}
            value={urgency}
            onChange={setUrgency}
          />
        </ListToolbar>
      </div>
      )}

      {/* A failed first read shows the error in place of the list panel:
          the error box stood in a bordered panel, a box in a box (walk 3
          2026-12-06, decide-x9). */}
      {/* The one bar at the bottom of the window: the count, "Dismiss 12
          notifications" and Clear. The press opens no dialog, and its toast
          holds Undo. The tick moves no row (bulk-chat round 2). */}
      <BulkBar
        testId="notifications-bulk"
        scope="notifications"
        targets={selTargets}
        allMatching={null}
        matchingTotal={sel.count}
        verbs={['dismiss']}
        onDone={(press) => {
          if (pressClearsSelection(press)) sel.clear();
          refetch();
        }}
        selection={{
          count: sel.count,
          onClear: sel.clear,
          offPageCount: sel.offPageCount,
          onClearOffPage: sel.clearOffPage,
        }}
      />
      {error && !data ? (
        <ErrorState error={error} onRetry={refetch} label="notifications" />
      ) : (
      <div data-tour="notifications-list" className="overflow-hidden rounded-panel border border-border bg-surface-1">
        {loading && !data ? <SkeletonRows label="Loading notifications" /> : loading && <LoadingState />}
        {error && (
          <div className="p-3">
            <ErrorState error={error} onRetry={refetch} label="notifications" />
          </div>
        )}
        {!loading && !error && items.length === 0 && (
          <div className="px-4 py-12 text-center text-body text-faint">
            <Bell size={20} className="mx-auto mb-2 opacity-40" />
            {/* The header states the empty list. The panel states the time of
                the read, as the empty Needs you list does (decide-y8). */}
            <span data-testid="notifications-empty-read">
              <TimeText
                text={lastUpdated ? `Checked at ${utcStamp(new Date(lastUpdated).toISOString())}.` : NO_NOTIFICATIONS}
              />
            </span>
          </div>
        )}
        {/* Filtered-to-nothing is a different fact from having nothing, and it
            has a different way out. Saying "No active notifications." over a
            live queue would be a lie the operator can act on. */}
        {!loading && !error && items.length > 0 && visible.length === 0 && (
          <div className="px-4 py-12 text-center text-body text-faint">
            <Bell size={20} className="mx-auto mb-2 opacity-40" />
            No notifications match these filters.
            <div className="mt-2.5">
              <Button onClick={resetFilters}>Show all notifications ({items.length})</Button>
            </div>
          </div>
        )}
        {grouped
          ? groups.map((g) => (
              <div key={g.id}>
                <div
                  data-testid="notification-group"
                  title={GROUP_TITLE[g.id]}
                  className="border-b border-border-faint bg-surface-2 px-4 py-1.5 text-meta font-medium text-dim"
                >
                  {g.label}
                </div>
                {g.rows.map(row)}
              </div>
            ))
          : visible.map(row)}
      </div>
      )}
      {/* The API cut the list at the limit. A full answer can have more
          behind it, so the control loads 20 more rows. */}
      {more && !error && (
        <Button onClick={() => setLimit((l) => nextNotificationLimit(l, items, whole))} className="mt-3">
          Show more
        </Button>
      )}
    </div>
  );
}
