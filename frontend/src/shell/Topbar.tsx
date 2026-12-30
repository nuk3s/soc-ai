import { Bell, Check, ChevronDown, Menu, Network, Search, Settings, X } from 'lucide-react';
import { CampaignNoticeMark } from '../components/campaign/CampaignNoticeMark';
import { type RefObject, useEffect, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { AskSocAiButton } from '../components/AskSocAiButton';
import { Button } from '../components/ui/Button';
import { DevBadge, SyntheticEvalBadge } from '../components/PlainBadges';
import { NotificationDismissControls } from '../components/NotificationDismissControls';
import { HuntOutcomeChip } from '../components/HuntOutcomeChip';
import { NeedsYouBlock } from '../components/NeedsYouBlock';
import { LoadingInline, SkeletonBar } from '../components/States';
import {
  ApiError,
  RequestTimeoutError,
  getNotifications,
  getWorkspaces,
  onNeedsYouChanged,
} from '../lib/api';
import {
  NOTIFICATIONS_CAP,
  NOTIFICATIONS_MAX,
  NOTIFICATIONS_DISMISSED_EVENT,
  NO_NOTIFICATIONS,
  dismissNotification,
  notificationTitleWords,
  formatNotificationWhen,
  getClearedAt,
  canLoadMore,
  hasMoreNotifications,
  isCampaignRow,
  isFaultRow,
  isNeedsYouRow,
  migrateLocalDismissals,
  nextNotificationLimit,
  serverFaults,
  visibleNotifications,
  windowCut,
  windowTotal,
  windowTotalText,
  type WindowTotal,
} from '../lib/notifications';
import { pageWindow } from '../lib/timeRange';
import { useWholeWindow } from '../lib/useWholeWindow';
import { actionsClosed, useDemo } from '../lib/demo';
import { useToast } from '../lib/toast';
import type { Notification, Workspace } from '../lib/types';
import {
  needsYouLines,
  needsYouReviewLine,
  reviewCount,
  reviewText,
  threatDecisionCount,
  threatDecisionFloor,
  useNeedsYouCount,
} from '../lib/needsYou';
import { type Crumb, crumbFor, crumbNameFromPage } from './pages';
import { PALETTE_TRIGGER_ATTR, paletteKeyLabel } from './platform';
import { UPSTREAM_COLOR, type UpstreamState, upstreamState } from './upstream';
import { useSession } from './Session';
import { needsAdmin, useSettingsLinks } from './settingsLinks';
import { SIDEBAR_ID, useShell } from './ShellContext';
import { TopbarClock } from './TopbarClock';
import { useCrumbFits, useCrumbNameFits } from './crumbFit';
import { isMachineKey } from '../lib/machineKey';
import { DEP_COLOR, healthPanelRows } from '../lib/depRows';
import { useChat } from '../lib/chatScope';
import { HEALTH_RETRY_MS, useSystemState } from '../lib/systemState';
import { useSecondClock } from '../lib/clock';
import { HelpMenu } from '../tours/HelpMenu';
import { UtcTime } from '../components/UtcTime';
import { TimeText } from '../components/TimeText';

const TONE: Record<Notification['tone'], string> = {
  danger: 'rgb(var(--danger))',
  warn: 'rgb(var(--warn))',
  accent: 'rgb(var(--accent))',
};

// An IPv4 or IPv6 literal. A workspace named for its grid address used to show
// the first digit as its avatar ("1"), which reads as a count (RD15).
const IP_NAME = /^(\d{1,3}(\.\d{1,3}){3}(:\d+)?|\[?[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}\]?(:\d+)?)$/i;

/** The avatar glyph for a workspace: its first letter, or a network glyph when
 *  the name is an address. */
export function WorkspaceGlyph({ name, size = 11 }: { name: string; size?: number }) {
  if (!name) return <>?</>;
  if (IP_NAME.test(name.trim())) {
    return (
      <span aria-hidden="true" data-testid="ws-glyph-ip" className="flex">
        <Network size={size} />
      </span>
    );
  }
  return <>{name[0].toUpperCase()}</>;
}

/** The panel header line for the bell: "11 need you · 8 notifications".
 *
 *  The first number is the needs-you count, the one the Dashboard tile and the
 *  sidebar badges state. The bell counted its own rows and said "None need
 *  attention" while 10 leads waited. `need` is null when the count could not
 *  be read, and `floor` marks a count that misses a part the server could not
 *  read. `undefined` is a count still being read. The second number counts
 *  the other rows on the list. One row has one name: a notification. The
 *  bell said "events", the screen said "items" (dogfood 2026-10-19, V1-S7). */
export function notificationSummary(
  need: number | null | undefined,
  events: number,
  floor = false,
  /** The block of the needs-you parts shows the count under the header.
   *  The header then states the other rows only: the panel stated "12 need
   *  you" and "Needs you 12" one line apart (walk 2 2026-12-06, shell-w7). */
  countShown = false,
  /** The total of the window, when the list holds a part of it. The header
   *  said "12 notifications" beside "Dismiss all 33 in this window" (final
   *  review F13). */
  total: WindowTotal | null = null,
  /** True when the list was cut and more notifications exist. */
  more = false,
): string {
  const rest =
    total !== null && (total.floor || total.n > events)
      ? `${events} of ${windowTotalText(total)} notifications`
      : more
        ? `${events} or more notifications`
        : `${events} notification${events === 1 ? '' : 's'}`;
  // "Could not count what needs you" stays: the block reads "0+" (H1-D10).
  if (countShown && typeof need === 'number' && !(need === 0 && floor)) return events > 0 ? rest : '';
  const head =
    need === undefined
      ? 'Reading what needs you'
      : need === null
        ? 'Could not read what needs you'
        : need === 0
          ? // A zero over a part the server could not read is no answer. The
            // header said "Nothing needs you" beside a Dashboard tile reading
            // "0+" (dogfood 2026-10-19, H1-D10).
            floor
            ? 'Could not count what needs you'
            : 'Nothing needs you'
          : `${need}${floor ? '+' : ''} need${need === 1 && !floor ? 's' : ''} you`;
  return events > 0 ? `${head} · ${rest}` : head;
}

/** "1 fault", "2 faults", or "50 or more faults" for a minimum. */
function faultWords(n: number, floor: boolean): string {
  return `${n} ${floor ? 'or more faults' : n === 1 ? 'fault' : 'faults'}`;
}

function isInside(target: EventTarget | null, refs: RefObject<HTMLElement | null>[]): boolean {
  if (!(target instanceof Node)) return false;
  return refs.some((r) => r.current?.contains(target));
}

function useBreadcrumb(): Crumb {
  const { pathname, search } = useLocation();
  return crumbFor(pathname, search);
}

/** The wait before the second health read, after a failed first one. The
 *  shared read of the system state waits the same time. */
export { HEALTH_RETRY_MS };

/** The longest hunt name that the top bar shows. A longer name is a title
 *  sentence, and the bar shows "Hunt". */
export const HUNT_CRUMB_CHARS = 40;

/** The pill after two failed health reads. It names what did not answer:
 *  soc-ai. The dependencies have their own rows. */
export const HEALTH_FAILED_LABEL = 'soc-ai does not answer';
/** The pill when something answered the two reads with an error. It claims no
 *  outage of soc-ai. */
export const HEALTH_CHECK_FAILED_LABEL = 'health check failed';
/** The bell panel after a failed read of the events (decide-x9). */
export const BELL_READ_FAILED = 'soc-ai could not read the notifications.';

/** The window of the bell: the last 24 hours, the default of the Notifications page. */
const BELL_WINDOW = pageWindow('24h', null);

/** How many faults the bell panel shows above its list. */
const BELL_FAULTS = 3;

/** The height of the health panel and the bell panel. It leaves the demo
 *  banner and the bar, and the content scrolls inside it. The bell panel was
 *  839 px high in a window of 800 px, so "View all notifications" was below
 *  the window. */
const PANEL_HEIGHT = 'flex max-h-[calc(100dvh-124px)] flex-col overflow-y-auto';

/** The two panels on a phone: 8 px from each side of the bar, which is as wide
 *  as the window there. At 390 px the health panel spanned x -120 to 240
 *  (final review R53). */
const PHONE_PANEL = 'max-sm:left-2 max-sm:right-2 max-sm:w-auto';

/** True when a failed health read is an answer and no outage. A proxy answers
 *  502, 503 or 504 for a soc-ai that is stopped, so these three are an outage. A
 *  SyntaxError is a page of a proxy in place of the JSON answer. */
function healthAnswered(e: unknown): boolean {
  if (e instanceof ApiError) return e.status < 502 || e.status > 504;
  return e instanceof SyntaxError;
}

/** Why the health read failed, for the panel. The first sentence states the
 *  same as the pill: the panel said "soc-ai answered two reads with HTTP 502."
 *  under "soc-ai does not answer". */
export function healthFailure(e: unknown): string {
  if (e instanceof RequestTimeoutError) {
    return `soc-ai does not answer. Two reads got no answer in ${Math.round(e.timeoutMs / 1000)} s.`;
  }
  if (e instanceof ApiError) {
    return `${healthAnswered(e) ? 'The health check failed.' : 'soc-ai does not answer.'} Two reads got HTTP ${e.status}.`;
  }
  if (healthAnswered(e)) return 'The health check failed. The console could not read the answers to two reads.';
  return 'soc-ai does not answer. The browser could not reach it on two reads.';
}

export function Topbar() {
  const { openPalette, ws, setWs, crumbName, crumbHeld, drawer, drawerOpen, openDrawer } = useShell();
  // Every read below is a protected endpoint. Hold them until /me answers, so
  // a signed-out visit does not fire a burst of 401s before the redirect (D14).
  const ready = useSession().status === 'ready';
  const settingsLinks = useSettingsLinks();
  const { crumb, crumb2: routeCrumb2 } = useBreadcrumb();
  const { pathname } = useLocation();
  // The breadcrumb of an object page states the list and the short name of
  // the object: "Lead 8", "Campaign 1", the host name, "Hunt". The h1 states
  // the title, so the bar never repeats a title sentence. An investigation
  // states the list alone: its short name is a ULID (walk 4, 2026-12-07,
  // shell-y3).
  const [, routeFirst] = pathname.split('/');
  const isInvestigation = routeFirst === 'investigation';
  const crumb2 = isInvestigation ? undefined : routeCrumb2;
  // A machine page names its machine. The raw key "agent:<uuid>" rides in the
  // tooltip only.
  const named = crumb2 && crumbName?.key === crumb2 ? crumbName : null;
  // A hunt and a lead have a short name of words. They read in the sans
  // face of the bar, and the hover text of a hunt holds its name. A hunt
  // with a short name ("Lead 16 hunt: 10.99.0.30") shows it. A longer name
  // is a title sentence, and the bar shows "Hunt" (walk 5, 2026-12-06,
  // hunt-objects-z1: every hunt read "Hunts / Hunt").
  // The short name of a hunt keeps one line. The bar measures it, and a name
  // that overflows the bar gives "Hunt" (final review F5, below).
  const huntName =
    crumb2 && routeFirst === 'hunts' && named && named.name.length <= HUNT_CRUMB_CHARS ? named.name : null;
  const crumb2Word = !crumb2
    ? null
    : routeFirst === 'hunts'
      ? (huntName ?? 'Hunt')
      : routeFirst === 'leads' || routeFirst === 'needs-you'
        ? crumb2
        : null;
  const crumb2Name = named && named.name !== crumb2 && !crumb2Word ? named.name : null;
  // The entity page names its page by the type of the value: "External
  // address". The route alone does not tell the type.
  const crumbPage = named?.page ?? crumb;
  const crumb2Key = !!crumb2 && crumb.startsWith('Hosts') && isMachineKey(crumb2);
  // While the page shows its skeleton and has not reported a name, the
  // record is a dim bar of fixed width, and the hover text holds the id. The
  // bar read the raw id and then the name a moment later (review
  // 2026-12-06, shell-w2). A page that reports no name keeps the id.
  const crumb2Waits = !!crumb2 && !crumb2Word && crumbHeld && !named && crumbNameFromPage(pathname);
  const navigate = useNavigate();
  const [wsOpen, setWsOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [healthOpen, setHealthOpen] = useState(false);
  const [workspaces, setWorkspaces] = useState<Workspace[]>([]);
  const [notifs, setNotifs] = useState<Notification[]>([]);
  // The rows the panel asks for. "Show more" adds 20. The poll keeps the
  // limit while the panel is open, and a closed panel goes back to 12.
  // `limit` is the limit of the last answer: with the limit of an open read,
  // the mark of a fault went off until the answer came.
  const [limit, setLimit] = useState(NOTIFICATIONS_CAP);
  const limitRef = useRef(NOTIFICATIONS_CAP);
  // How many rows the last answer held, before the hidden ones left. A full
  // answer can have more behind it.
  const [received, setReceived] = useState(0);
  // The server states that a cap of one source cut a row, so a short answer
  // can have more behind it too (range 2026-12-21, R2C-01).
  const [cut, setCut] = useState(false);
  // The faults of the whole window, as the server counts them before its limit.
  // Null from an older server.
  const [counted, setCounted] = useState<WindowTotal | null>(null);
  // The last read of the events failed. The panel said "No other
  // notifications." for an unknown list (walk 3 2026-12-06, decide-x9). The
  // next good read clears the flag.
  const [notifsFailed, setNotifsFailed] = useState(false);
  const loadRef = useRef<() => void>(() => {});
  // The one health read of the shell (lib/systemState).
  const system = useSystemState();
  const { health } = system;
  // Why the health read failed, as one sentence, after a retry. Null while
  // the reads answer.
  const healthFailed = system.healthFailed ? healthFailure(system.healthError) : null;

  useEffect(() => {
    if (!ready) return;
    let alive = true;
    getWorkspaces()
      .then((list) => {
        if (!alive) return;
        setWorkspaces(list);
        if (list.length > 0) setWs(list[0].name);
      })
      .catch(() => {});
    // The events only: the Needs-you block states the leads and the shadow
    // hits as counts. With 300 unread hits the first 12 rows were all hits,
    // and every event behind them was off the panel (production 2026-10-14).
    // `after` is the last Dismiss all, so hidden rows take no place in the
    // limit.
    // The bell reads the window of the Notifications page by default: the
    // last 24 hours. The dismissals of the local storage of this browser
    // move to the server once (lib/notifications.ts).
    void migrateLocalDismissals();
    // The start order of the reads. A change of the health and the poll can
    // read at once, and an older answer that lands late states an older list.
    let started = 0;
    let landed = 0;
    const load = () => {
      const n = ++started;
      const asked = limitRef.current;
      return getNotifications(
        { limit: asked, eventsOnly: true, after: getClearedAt() },
        BELL_WINDOW.bounds(),
      )
        .then((list) => {
          if (!alive || n < landed) return;
          landed = n;
          setReceived(list.length);
          setLimit(asked);
          setCut(list.more === true);
          setNotifsFailed(false);
          setCounted(serverFaults(list));
          setNotifs(visibleNotifications(list));
        })
        .catch(() => {
          if (alive && n > landed) setNotifsFailed(true);
        });
    };
    loadRef.current = load;
    load();
    // Topbar mounts on every in-shell route, so this poll runs for the whole
    // session. Skip a backgrounded tab (the house guard, lib/useAsync.ts:118) —
    // /notifications is the app's hottest endpoint and nobody is watching the
    // bell in a parked tab — and re-read once on return to visible so the list
    // is current the moment the analyst looks again.
    const t = setInterval(() => {
      if (document.hidden) return;
      load();
    }, 15000); // keep the bell live without a reload
    const onVisible = () => {
      if (!document.hidden) load();
    };
    document.addEventListener('visibilitychange', onVisible);
    // A dismiss from anywhere (this bell, the Notifications pane, "Clear all")
    // re-reads immediately so the list can't lag its 15s poll.
    window.addEventListener(NOTIFICATIONS_DISMISSED_EVENT, load);
    // The bell holds a notice per unread shadow hit. An analyst who reads a hit
    // on the Hunts page watched the strip and the sidebar move while the bell
    // stood still for up to 15 s, so one number read two ways on one screen.
    const stopNeedsYou = onNeedsYouChanged(load);
    return () => {
      alive = false;
      clearInterval(t);
      document.removeEventListener('visibilitychange', onVisible);
      window.removeEventListener(NOTIFICATIONS_DISMISSED_EVENT, load);
      stopNeedsYou();
    };
  }, [ready]);

  // The state of each dependency in one text. A dependency that goes down or
  // answers again starts a read of the bell: the header said "connected", and
  // the bell held the fault for up to 60 seconds (dogfood 2026-12-27, WK2-02).
  // The first answer starts no read, because the bell reads at the start.
  const depStates = health
    ? [system.healthFailed, ...[health.es, health.llm, health.so, health.pcap, health.audit].map((c) => c && upstreamState(c))].join()
    : null;
  const seenStates = useRef<string | null>(null);
  const [healthTurn, setHealthTurn] = useState(0);
  useEffect(() => {
    const before = seenStates.current;
    seenStates.current = depStates;
    if (before === null || before === depStates) return;
    setHealthTurn((t) => t + 1);
    loadRef.current();
  }, [depStates]);

  const demo = useDemo();
  const { toast } = useToast();
  const handleDismiss = (id: string) => {
    // The demo records no dismissal, so the row stays and no request goes.
    const blocked = actionsClosed(demo);
    if (blocked) {
      toast({ message: blocked, tone: 'info' });
      return;
    }
    dismissNotification(id);
    setNotifs((ns) => ns.filter((n) => n.id !== id));
  };
  const showMore = () => {
    const next = nextNotificationLimit(limitRef.current, events, whole);
    limitRef.current = next;
    loadRef.current();
  };
  // A closed panel polls the default list again. The longer list is for the
  // analyst who asked for it, while the panel is open.
  useEffect(() => {
    if (notifOpen || limitRef.current === NOTIFICATIONS_CAP) return;
    limitRef.current = NOTIFICATIONS_CAP;
  }, [notifOpen]);
  const openNotif = (n: Notification) => {
    if (n.href) {
      navigate(n.href);
      setNotifOpen(false);
    }
  };

  // Every component the pill's one word speaks for. `so` covers the Security
  // Onion web API, the path every acknowledge, escalate and case write takes.
  // Leaving it out is what let the pill read "connected" beside a setup-health
  // card reporting a Security Onion timeout (dogfood 2026-09-07, D1). It is
  // read defensively so a page served by an older build shows "connected" for
  // what it CAN see rather than crashing on an absent field. `audit` is the
  // audit writes: on production the grid refused every audit write for five
  // days, and the pill read "connected" while each acknowledge stopped
  // (2026-12-12).
  const healthList = health
    ? [
        health.es,
        health.llm,
        ...(health.so ? [health.so] : []),
        ...(health.pcap ? [health.pcap] : []),
        ...(health.audit ? [health.audit] : []),
      ]
    : [];
  const healthDown = healthList.filter((c) => upstreamState(c) === 'down').length;
  const healthDegraded = healthList.filter((c) => upstreamState(c) === 'degraded').length;
  // A leg that soc-ai does not know yet is no fault, and no reason for a
  // green "connected" either (review 2026-12-12, round 3, state F).
  const healthUnknown = healthList.filter((c) => upstreamState(c) === 'unknown').length;
  const healthGood =
    health !== null && !healthFailed && healthDown === 0 && healthDegraded === 0 && healthUnknown === 0;
  // A good answer is no state of now while the next read gets no answer: the
  // pill said "connected" for up to 105 s (panel of 1.6.2, M12).
  const healthLate = healthGood && system.healthLate === true;
  const healthOk = healthGood && !healthLate;
  const healthState: UpstreamState | null = healthOk
    ? 'ok'
    : health === null || healthFailed || healthLate
      ? null
      : healthDown > 0
        ? 'down'
        : healthDegraded > 0
          ? 'degraded'
          : 'unknown';
  const healthLabel = healthFailed
    ? healthAnswered(system.healthError)
      ? HEALTH_CHECK_FAILED_LABEL
      : HEALTH_FAILED_LABEL
    : health === null || healthLate
      ? 'checking'
      : healthOk
        ? 'connected'
        : [
            healthDown > 0 ? `${healthDown} down` : '',
            healthDegraded > 0 ? `${healthDegraded} degraded` : '',
            healthUnknown > 0 ? `${healthUnknown} unknown` : '',
          ]
            .filter(Boolean)
            .join(', ');
  // grey = initial load, a read with no answer yet or a leg that soc-ai does not know yet; amber = a
  // dependency degraded; red = a dependency down, or a failed health read
  // (amber until SS-18 of the dogfood of 2026-12-25); green = all ok
  const healthColor = healthFailed
    ? UPSTREAM_COLOR.down
    : healthState === null
      ? 'rgb(var(--faint))'
      : UPSTREAM_COLOR[healthState];

  const menusOpen = wsOpen || notifOpen || healthOpen;

  const wsBtnRef = useRef<HTMLButtonElement>(null);
  const wsPanelRef = useRef<HTMLDivElement>(null);
  const notifBtnRef = useRef<HTMLButtonElement>(null);
  const notifPanelRef = useRef<HTMLDivElement>(null);
  const healthBtnRef = useRef<HTMLButtonElement>(null);
  const healthPanelRef = useRef<HTMLDivElement>(null);

  // Outside click and Escape close the open dropdown. This used to be a
  // `fixed inset-0` click-catcher inside this bar, and the bar's backdrop blur
  // makes it the containing block for fixed children, so the catcher covered
  // the 52 px strip only. A click on the page did nothing, and the open panel
  // sat over "Clear all" and "Test LLM" (D5, RC9, RD6). A document listener
  // has no layer to clip and covers nothing.
  useEffect(() => {
    if (!menusOpen) return;
    const keep = [wsBtnRef, wsPanelRef, notifBtnRef, notifPanelRef, healthBtnRef, healthPanelRef];
    const close = () => {
      setWsOpen(false);
      setNotifOpen(false);
      setHealthOpen(false);
    };
    const onDown = (e: MouseEvent) => {
      if (!isInside(e.target, keep)) close();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      const opener = notifOpen ? notifBtnRef : healthOpen ? healthBtnRef : wsBtnRef;
      close();
      opener.current?.focus();
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [menusOpen, notifOpen, healthOpen]);

  // The bell shows no number. A red "!" marks a fault on the list, such as a
  // dependency that is down, also while decisions wait (decision D-30 of the
  // dogfood of 2026-12-25, which reverses decision 41 of the bulk plan). The
  // mark was the count of the threat decisions: the page under it said "No
  // notification." and the bell said 18 (SS-03). The Needs you entry of the
  // menu states that number. The name of the bell and the block in its panel
  // state what waits, and the shadow hits apart.
  const needsYou = useNeedsYouCount();
  const events = notifs.filter((n) => !isNeedsYouRow(n));
  const behind = hasMoreNotifications(received, limit, cut);
  // The threats and the decisions come before the faults, so the 12 rows of
  // the bell can hold no fault of a window that has one. The whole window
  // states the faults of a cut list. It is read again when the count of the
  // faults or the health changes, so its rows are no older than the list.
  const whole = useWholeWindow(
    ready && behind,
    BELL_WINDOW.key,
    () => BELL_WINDOW.bounds(),
    `${counted?.n}:${healthTurn}`,
  );
  const loadedFaults = events.filter(isFaultRow);
  const loadedIds = new Set(events.map((n) => n.id));
  const faultsBelow = (whole?.rows ?? []).filter((n) => isFaultRow(n) && !loadedIds.has(n.id));
  // The panel shows the first faults above the list. The rest stay one line.
  const faultsUnshown = faultsBelow.length - Math.min(faultsBelow.length, BELL_FAULTS);
  const listed = loadedFaults.length + faultsBelow.length;
  // The whole window holds 200 rows at most, so 200 threats can hide a fault
  // from it too. The count of the server holds each fault (SS-03).
  const faults = Math.max(listed, counted?.n ?? 0, whole?.faults?.n ?? 0);
  // The faults that no press of Show more loads.
  const faultsBeyond = whole?.more ? faults - listed : 0;
  // A minimum: the server reads a limited number of failed investigations. The
  // limit is lower for 12 rows than for the whole window, so the whole window
  // decides when it is read. With nothing left out of it, the number is exact.
  const byServer = whole ? whole.faults : counted;
  const faultFloor =
    whole && !whole.more ? false : byServer ? byServer.floor : behind || cut;
  // soc-ai does not answer: an old mark and an old count are no state of now.
  // The badges of the menu have the same rule (dogfood 2026-12-27, SS-18). A
  // read that fails alone keeps the last answer.
  const marked = faults > 0 && !(system.healthFailed && notifsFailed);
  const countUnread = needsYou.failed && (system.healthFailed || !needsYou.data);
  const count = countUnread ? null : needsYou.data;
  const need = count ? threatDecisionCount(count) : null;
  const floor = count ? threatDecisionFloor(count) : false;
  const review = count ? reviewCount(count) : null;
  // The name states a floor in words: it read "34 need you" for a count that
  // missed a part (dogfood 2026-10-19, R1-D18). While the count loads, the
  // name states no count.
  const waits =
    need === null
      ? needsYou.failed
        ? 'could not read what needs you'
        : null
      : need > 0
        ? `${need}${floor ? ' or more need' : need === 1 ? ' needs' : ' need'} you`
        : floor
          ? 'could not count what needs you'
          : null;
  const bellHead = ['Notifications', waits, marked ? faultWords(faults, faultFloor) : null]
    .filter(Boolean)
    .join(', ');
  const bellName = review !== null && review > 0 ? `${bellHead}. ${reviewText(review)}` : bellHead;
  const showSummary = notifs.length > 0 || (need ?? 0) > 0 || (review ?? 0) > 0 || needsYou.failed;
  // The decision parts, shown above the events. The review line follows them.
  const needsYouParts = needsYouLines(count);
  const showNeedsYouBlock = needsYouParts.length > 0 || needsYouReviewLine(count) !== null;
  const [windowCount, setWindowCount] = useState<number | null>(null);
  const total = windowTotal(events, { more: behind, cut }, whole, windowCount);
  const more = canLoadMore(events, behind, whole, total);
  const summary = notificationSummary(
    count ? need : needsYou.failed ? null : undefined,
    events.length,
    floor,
    needsYouParts.length > 0,
    total,
    more,
  );
  const secondClockOn = useSecondClock().mode !== 'off';
  const healthLong = healthLabel.length > 'connected'.length;
  // The name of the page uses two lines at most. A longer name falls back to
  // the short form of the page, the id or the number, and the hover text
  // holds the name (review 2026-12-06, shell S1). The health label takes room
  // from the name, so a change of its words measures the name again. A flag for a long label did not change from "1 degraded"
  // to "2 down, 1 degraded" (review 2026-12-06, shell-r3).
  const barRef = useRef<HTMLDivElement>(null);
  const [crumb2Ref, nameFits] = useCrumbNameFits(barRef, crumb2Name ?? huntName, [
    secondClockOn,
    healthLabel,
    crumbPage,
  ]);
  // A short hunt name that does not fit gives the word of the page. The hover
  // text keeps the name.
  const crumb2WordShown = huntName !== null && !nameFits ? 'Hunt' : crumb2Word;
  // With Ask soc-ai open the bar shows the short form. The panel names the
  // object in its scope line, and the h1 names it on the page, so the name
  // stood three times in one screen (walk 3, 2026-12-06, shell-x2). The
  // hover text keeps the name.
  const askOpen = useChat()?.open ?? false;
  const shownName = nameFits && !askOpen ? crumb2Name : null;
  const crumb2Title =
    shownName || !crumb2Name
      ? (named?.title ?? (crumb2Name || crumb2Key ? crumb2 : undefined))
      : named?.title && named.title !== crumb2
        ? named.title
        : crumb2Name;
  // The second part as the bar shows it. A part that does not fit is left
  // out, also a raw address: it has no short form. A machine whose name does
  // not fit has none either: "Hosts / machine" stood in the place of a name
  // that the page title states (dogfood 2026-12-25, WK-25). The word stands
  // for the raw key only while the page has not given the name.
  const crumb2Short = crumb2Key ? (crumb2Name ? null : 'machine') : (crumb2 ?? null);
  const crumb2Shown = crumb2 ? (crumb2WordShown ?? shownName ?? crumb2Short) : null;
  const crumb2Fits =
    useCrumbFits(barRef, crumb2Shown, [secondClockOn, healthLabel, crumbPage, crumb2Waits]) && crumb2Shown !== null;

  // One notification of the panel, in the list and in the box of the faults.
  const bellRow = (nt: Notification) => {
    const opens = !!nt.href && (settingsLinks || !needsAdmin(nt.href));
    const body = (
      <>
        <div className="text-body leading-[1.45]">
          {/* The notice names a hunt by its whole head line. The
              dropdown is narrow, so the browser clamps the title to
              three lines and the hover holds the whole text. The
              server cut the objective at 80 characters, mid-word. */}
          {/* A change of a campaign wears the campaign mark. */}
          {isCampaignRow(nt) && (
            <>
              <CampaignNoticeMark stage={nt.stage} />{' '}
            </>
          )}
          <span
            data-testid="bell-title"
            className="break-words"
            title={notificationTitleWords(nt.title, nt.outcome)}
          >
            {notificationTitleWords(nt.title, nt.outcome)}
          </span>
          {/* How a hunt ended, from its outcome field. */}
          {nt.outcome && (
            <>
              {' '}
              <HuntOutcomeChip outcome={nt.outcome} />
            </>
          )}
          {/* A run against planted synthetic scenarios must never read
              as a real one — badge it wherever the row appears. */}
          {nt.isSynthEval && (
            <>
              {' '}
              <SyntheticEvalBadge />
            </>
          )}
        </div>
        {nt.at ? (
          // Every time of the console is in UTC (owner decision),
          // as on the Notifications page. The bell read only "9h
          // ago" (review 2026-12-06, decide-f6). The age stays in
          // the hover text.
          <UtcTime
    testId="notification-at"
              iso={nt.at}
              seconds={false}
              age
              className="mt-1 block w-fit font-mono text-meta tabular-nums text-faint"
            />
        ) : (
          formatNotificationWhen(nt.when) && (
            <div className="mt-1 text-meta text-faint">{formatNotificationWhen(nt.when)}</div>
          )
        )}
      </>
    );
    return (
      <div
        key={nt.id}
        className={`flex gap-2.5 border-b border-border-faint px-3.5 py-3 hover:bg-surface-3${opens ? ' cursor-pointer' : ''}`}
        /* A click anywhere on the row opens it, the way the old block
           did; the body button below carries the keyboard path and
           its click bubbles here. Dismiss stops the bubble. */
        onClick={opens ? () => openNotif(nt) : undefined}
      >
        <span
          className="mt-1 h-[7px] w-[7px] flex-none rounded-full"
          style={{ background: TONE[nt.tone], boxShadow: `0 0 7px ${TONE[nt.tone]}` }}
        />
        {/* The body is a real button when the row leads somewhere, so it
            sits in the Tab order beside Dismiss. As a div with an
            onClick, Tab skipped it, and the only thing the keyboard
            could do to a notification was make it disappear. */}
        {opens ? (
          <button type="button" className="min-w-0 flex-1 text-left">
            {body}
          </button>
        ) : (
          <div className="min-w-0 flex-1">{body}</div>
        )}
        {/* No dismiss control on a finding the server says must not be
            silenceable from local storage: an audit record whose content no
            longer matches its own hash. */}
        {nt.dismissible !== false && (
          <button
            onClick={(e) => {
              e.stopPropagation();
              handleDismiss(nt.id);
            }}
            aria-label="Dismiss"
            className="flex flex-none self-start p-0.5 text-faint hover:text-text"
          >
            <X size={13} />
          </button>
        )}
      </div>
    );
  };

  return (
    // `topbar` makes the bar a container: its parts give way by the room of
    // the bar (index.css, round 4, C5). `data-second-clock` tells the rules
    // that the second clock takes room. `data-health-long` tells them that
    // the health label is longer than "connected": it takes that room.
    <div
      data-testid="topbar"
      data-second-clock={secondClockOn ? 'on' : undefined}
      ref={barRef}
      data-health-long={healthLong ? 'on' : undefined}
      className="topbar relative z-30 flex h-[52px] flex-none items-center gap-2.5 max-[399px]:gap-1.5 border-b border-border bg-surface-1/70 py-0 pl-4 pr-3.5 backdrop-blur-[8px]"
    >
      {/* The menu button. Below 640 px the sidebar is a drawer, and this
          button opens it (review M1). */}
      {drawer && (
        <Button
          variant="quiet"
          size="md"
          data-testid="topbar-menu"
          aria-label="Open the menu"
          aria-haspopup="dialog"
          aria-expanded={drawerOpen}
          aria-controls={SIDEBAR_ID}
          onClick={openDrawer}
          icon={<Menu size={18} />}
          className="-ml-1.5 px-1.5"
        />
      )}
      {/* Workspace switcher, only when more than one workspace exists. One
          workspace has nothing to switch to, and the chip showed a bare grid
          address that read as a page name (dogfood 2026-10-06). */}
      {workspaces.length > 1 && (
        <button
          ref={wsBtnRef}
          aria-haspopup="dialog"
          aria-expanded={wsOpen}
          onClick={() => {
            setWsOpen((o) => !o);
            setNotifOpen(false);
            setHealthOpen(false);
          }}
          title="Switch workspace"
          className="flex flex-none items-center gap-2 rounded-control border border-border-2 bg-surface-1 px-2 py-1 hover:border-border-strong"
        >
          <div
            className="flex h-5 w-5 items-center justify-center rounded-chip text-micro font-semibold text-white"
            style={{ background: 'linear-gradient(135deg,rgb(var(--accent)),rgb(var(--accent-deep)))' }}
          >
            <WorkspaceGlyph name={ws} />
          </div>
          <span className="whitespace-nowrap text-body font-semibold">{ws || 'Workspace'}</span>
          <span className="flex text-faint">
            <ChevronDown size={12} />
          </span>
        </button>
      )}

      {/* workspace dropdown — only shown when multiple workspaces exist */}
      {wsOpen && workspaces.length > 1 && (
        <div ref={wsPanelRef} role="dialog" aria-label="Workspaces" className="absolute left-3.5 top-12 z-[33] w-64 animate-fadeUp rounded-panel border border-border-input bg-surface-card p-1.5 shadow-dropdown">
          <div className="px-2 pb-1.5 pt-2 text-meta text-dim">
            Workspaces
          </div>
          {workspaces.map((w) => (
            <button
              key={w.name}
              onClick={() => {
                setWs(w.name);
                setWsOpen(false);
              }}
              className="flex w-full items-center gap-2 rounded-control px-2 py-2 hover:bg-surface-3"
            >
              <div
                className="flex h-[23px] w-[23px] items-center justify-center rounded-chip border border-border-strong bg-surface-3 text-micro font-semibold text-text-2"
              >
                <WorkspaceGlyph name={w.name} size={12} />
              </div>
              <div className="min-w-0 flex-1 break-words text-left text-body font-semibold">{w.name}</div>
              <span
                className="h-[7px] w-[7px] rounded-full"
                title={w.env}
                style={{ background: w.env === 'prod' ? 'rgb(var(--success))' : 'rgb(var(--warn))' }}
              />
              {w.name === ws && (
                <span className="flex text-accent">
                  <Check size={14} />
                </span>
              )}
            </button>
          ))}
          <div className="mt-1 border-t border-border-2 pt-1">
            <div className="flex w-full cursor-default items-center gap-2 rounded-control px-2 py-2 text-body text-faint">
              <span className="flex w-[23px] justify-center">
                <Settings size={14} />
              </span>
              <span className="flex-1 text-left">Manage workspaces</span>
              <DevBadge />
            </div>
          </div>
        </div>
      )}

      {workspaces.length > 1 && <div className="h-[18px] w-px flex-none bg-border-2" />}

      {/* breadcrumb */}
      {/* The breadcrumb never shrinks under an id: at 1100 px the box gave
          way and the id ran under the search field (round 3, T1). Only a
          name may wrap, so only a name lets the box shrink. A name is the
          longest breadcrumb: a rule name of 87 characters used four lines
          at 1100 px with the second clock and left the bar of 52 px. The
          name uses two lines at most. A longer name falls back to the id,
          and the hover text holds the name (shell/crumbFit.ts, review
          2026-12-06, shell S1). A shrink of 1
          took a part of a pixel from the box beside a search field that
          still had room, and "Campaign 1" wrapped at 1100 px with both
          clocks (round 4, C5). The search field has a shrink of one million
          and a name has a shrink of 1, so the search field gives all its
          room first: the share of the name is under 1/64 px, and the
          browser rounds it to 0. Then the name wraps in its own column. A
          shrink of 0.001 failed there: when the factors of the items that
          can still shrink sum under 1, the browser takes only that part of
          the overflow. A two-line hunt name kept its width, and the bar
          pushed Ask soc-ai past the right edge at 1100 px (seams
          2026-12-06, S5). */}
      <div
        data-testid="topbar-breadcrumb"
        className={`flex items-center gap-2 text-body text-dim ${shownName ? 'min-w-0 shrink' : 'flex-none'}`}
      >
        <span
          data-testid="topbar-crumb"
          title={crumb2 && !crumb2Fits ? (crumb2Title ?? crumb2) : undefined}
          className="whitespace-nowrap font-semibold text-text"
        >
          {crumbPage}
        </span>
        {crumb2 && crumb2Fits && (
          <>
            <span className="text-ghost">/</span>
            {/* A name wraps and stays whole. An id stays on one line: at
                1100 px the id of an investigation wrapped onto five lines
                (dogfood 2026-11-17, N10). The search field gives way. */}
            {crumb2WordShown ? (
              <span
                data-testid="topbar-crumb2"
                className="flex-none whitespace-nowrap text-body text-dim"
                title={named ? (named.title ?? named.name) : undefined}
              >
                <TimeText text={crumb2WordShown} />
              </span>
            ) : crumb2Waits ? (
              <span
                data-testid="topbar-crumb2"
                data-state="waits"
                className="flex flex-none items-center"
                title={crumb2}
              >
                <span className="sr-only">Reading the name</span>
                <SkeletonBar width={120} height={10} />
              </span>
            ) : (
              <span
                ref={crumb2Ref}
                data-testid="topbar-crumb2"
                className={`text-dim ${shownName ? 'min-w-0 break-words text-body' : 'flex-none whitespace-nowrap font-mono text-meta'}`}
                title={crumb2Title}
              >
                <TimeText text={crumb2Shown ?? ''} />
              </span>
            )}
          </>
        )}
      </div>

      {/* command palette trigger. `ml-auto` pushes it right. A spacer box
          cost one more gap of the bar at 1100 px.
          The field has two forms: the whole field with its words and its
          shortcut, or the icon alone. The border is on the inner box, and the
          rule of index.css sets that box to the icon width where the words
          hide. A box of 204 px held the icon and the key cap alone, and read
          as a broken field (walk 3, 2026-12-06, shell-x8). Each control of
          the bar is 32 px tall. */}
      <button
        onClick={openPalette}
        data-tour="search"
        {...{ [PALETTE_TRIGGER_ATTR]: '' }}
        title={`Search or jump to. The shortcut is ${paletteKeyLabel()}.`}
        data-testid="topbar-search"
        className="topbar-search group pointer-events-none ml-auto flex h-8 min-w-[36px] shrink-[1000000] cursor-text justify-end"
        style={{ width: 'clamp(170px,22vw,300px)' }}
      >
        <span
          data-testid="topbar-search-box"
          className="topbar-search-box pointer-events-auto flex h-8 w-full items-center gap-2 overflow-hidden rounded-control border border-border-2 bg-surface-1 px-2.5 text-faint transition-colors duration-120 ease-out group-hover:border-border-strong"
        >
          <span className="flex flex-none">
            <Search size={14} />
          </span>
          {/* The parts hide whole as the field narrows (index.css). The title
              of the button states both. A viewport breakpoint did not see the
              sidebar or the label of the Ask button (round 3, T1). */}
          <span
            data-testid="topbar-search-words"
            className="topbar-search-words flex-1 whitespace-nowrap text-left text-body"
          >
            Search or jump to
          </span>
          <kbd
            data-testid="topbar-search-key"
            className="topbar-search-key flex-none rounded-chip border border-border-input px-1 py-px font-mono text-micro text-dim"
          >
            {paletteKeyLabel()}
          </kbd>
        </span>
      </button>

      {/* The time now in UTC, the clock of every absolute time on the page.
          It never shrinks: the search field gives way first. */}
      <TopbarClock />

      {/* The dependencies: the pill and its panel. */}
      <button
        ref={healthBtnRef}
        aria-haspopup="dialog"
        aria-expanded={healthOpen}
        onClick={() => {
          setHealthOpen((o) => !o);
          setWsOpen(false);
          setNotifOpen(false);
        }}
        title={healthFailed ? `Dependencies. ${healthFailed}` : 'Dependencies'}
        data-state={healthState ?? undefined}
        className="flex h-8 flex-none items-center gap-1.5 rounded-control border border-border-2 px-2 text-meta text-dim hover:border-border-strong hover:text-text"
      >
        {/* The label is words, so it is sans. Mono in the bar is for the
            clock and the key cap only (review 2026-12-05, B4). */}
        <span
          className="h-1.5 w-1.5 rounded-full"
          style={{ background: healthColor, boxShadow: `0 0 8px ${healthColor}` }}
        />
        {/* The label hides from view on a narrow bar, and the dot stays
            (index.css). The label stays the name of the button. */}
        <span className="topbar-health-label">{healthLabel}</span>
      </button>
      {healthOpen && (
        <div
          ref={healthPanelRef}
          role="dialog"
          aria-label="Dependencies"
          className={`absolute right-[150px] top-12 z-[33] w-[360px] animate-fadeUp overflow-x-hidden rounded-panel border border-border-input bg-surface-card shadow-dropdown ${PANEL_HEIGHT} ${PHONE_PANEL}`}>
          <div className="border-b border-border-2 px-3.5 py-3 text-body font-semibold">
            Dependencies
          </div>
          {healthFailed && (
            <div data-testid="health-failed" className="px-3.5 py-6 text-center text-meta text-danger">
              {healthFailed} The console reads it again in 15 seconds.
            </div>
          )}
          {!healthFailed && (health === null || healthLate) && (
            <div className="px-3.5 py-6 text-center text-meta text-faint"><LoadingInline>Checking</LoadingInline></div>
          )}
          {/* The rows of Status. After a failed read an older "up" is no state
              of now. */}
          {health !== null &&
            !healthFailed &&
            !healthLate &&
            healthPanelRows(health).map((r) => {
              const color = DEP_COLOR[r.state];
              return (
                <div
                  key={r.key}
                  data-testid="health-row"
                  className="flex gap-2.5 border-b border-border-faint px-3.5 py-3 last:border-0"
                >
                  <span
                    className="mt-1 h-[7px] w-[7px] flex-none rounded-full"
                    style={{ background: color, boxShadow: `0 0 7px ${color}` }}
                  />
                  <div className="min-w-0 flex-1">
                    <div className="text-body font-semibold">
                      <span data-part="name">{r.name}</span>{' '}
                      <span data-part="state" className="inline-block first-letter:uppercase" style={{ color }}>
                        {r.state}
                      </span>
                    </div>
                    {r.effect && <div className="mt-0.5 text-body text-text-2">{r.effect}</div>}
                    <div data-part="reason" className="mt-0.5 break-words text-body text-text-2">
                      <TimeText text={r.reason} />
                    </div>
                    {r.detail && (
                      <div data-part="detail" className="mt-0.5 break-words text-meta text-faint">
                        <TimeText text={r.detail} />
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
        </div>
      )}

      {/* notifications */}
      <button
        ref={notifBtnRef}
        aria-haspopup="dialog"
        aria-expanded={notifOpen}
        onClick={() => {
          setNotifOpen((o) => !o);
          setWsOpen(false);
          setHealthOpen(false);
        }}
        title={bellName}
        aria-label={bellName}
        data-tour="bell"
        className="relative flex h-8 w-8 flex-none items-center justify-center rounded-control border border-border-2 text-dim hover:border-border-strong hover:text-text"
      >
        <Bell size={16} />
        {marked && (
          <span
            data-testid="notif-badge"
            // A pill on the corner, clear of the glyph: at 11 px a square
            // badge of 26 by 16 px at the old anchor covered the top of the
            // bell (review 2026-12-05, R2).
            className="absolute -right-2 -top-2 flex h-4 min-w-4 items-center justify-center rounded-full border-2 border-surface-1 bg-danger px-1 font-mono text-micro font-semibold leading-none text-bg"
          >
            !
          </span>
        )}
      </button>

      {/* The panel follows the bell in the DOM so Tab reaches its rows before
          the Help button (D6, RD8). It is absolute, so the order does not move
          it on screen. */}
      {/* notifications dropdown */}
      {notifOpen && (
        <div
          ref={notifPanelRef}
          role="dialog"
          aria-label="Notifications"
          // The focus stays in the panel after a press that removes its button.
          tabIndex={-1}
          className={`absolute right-[46px] top-12 z-[33] w-[332px] animate-fadeUp focus:outline-none overflow-x-hidden rounded-panel border border-border-input bg-surface-card shadow-dropdown ${PANEL_HEIGHT} ${PHONE_PANEL}`}>
          <div className="flex flex-wrap items-baseline gap-2 border-b border-border-2 px-3.5 py-3">
            <span className="text-body font-semibold">Notifications</span>
            {/* The summary has a line of its own under the title: beside the
                title it pushed Dismiss all to a second line (walk 3
                2026-12-06, decide-x9). */}
            {showSummary && summary && (
              <span data-testid="notif-summary" className="order-last basis-full text-meta text-faint">
                {summary}
              </span>
            )}
            <span className="ml-auto">
              <NotificationDismissControls
                compact
                rows={events}
                window={BELL_WINDOW}
                needsYou={needsYou}
                onCount={setWindowCount}
                cut={windowCut(behind, whole, total, windowCount)}
              />
            </span>
          </div>
          {/* What waits on the analyst, part by part, with its scope. */}
          {showNeedsYouBlock && (
            <NeedsYouBlock
              state={needsYou}
              onFollow={() => setNotifOpen(false)}
              className="border-b border-border-2 px-3.5 py-2.5"
            />
          )}
          {faultsBeyond > 0 && (
            <div data-testid="bell-faults-beyond" className="border-b border-border-2 px-3.5 py-2 text-meta text-text-2">
              {`${faultWords(faultsBeyond, faultFloor)} ${faultsBeyond === 1 && !faultFloor ? 'is' : 'are'} after the ${NOTIFICATIONS_MAX} notifications that this list can load. Dismiss notifications to load ${faultsBeyond === 1 && !faultFloor ? 'it' : 'them'}.`}
            </div>
          )}
          {/* The events scroll inside the panel, so "Show more" cannot push the
              panel past the bottom of the window. Three rows or more give up
              height down to 160 px. A shorter list keeps its own height, so
              it leaves no empty area. */}
          <div
            data-testid="bell-list"
            className={`max-h-[min(60vh,560px)] overflow-y-auto ${events.length + faultsBelow.length > 2 ? 'min-h-[160px]' : 'flex-none'}`}
          >
          {/* The mark of the bell stands for a fault that the list does not
              hold yet, so the panel shows the fault itself. It had a sentence
              only, and the analyst had to load the rows to find the fault
              (dogfood 2026-12-27, SS2-01). The faults scroll with the list, so
              Show more and the link under the list stay in view. */}
          {faultsBelow.length > 0 && (
            <div data-testid="bell-faults" className="border-b border-border-2 bg-surface-2">
              <h2 className="px-3.5 pt-2.5 text-meta font-normal text-dim">Faults</h2>
              {faultsBelow.slice(0, BELL_FAULTS).map(bellRow)}
              {faultsUnshown > 0 && (
                <div data-testid="bell-faults-below" className="px-3.5 py-2 text-meta text-text-2">
                  {`${faultsUnshown} more ${faultsUnshown === 1 ? 'fault is' : 'faults are'} lower in the list. Select Show more to see ${faultsUnshown === 1 ? 'it' : 'them'}.`}
                </div>
              )}
            </div>
          )}
          {events.length === 0 && (
            <div className="px-3.5 py-6 text-center text-meta text-faint">
              {notifsFailed
                ? BELL_READ_FAILED
                : more
                  ? 'The list shows no notification. Select Show more to see more.'
                  : total?.floor
                    ? 'The list shows no notification. More notifications can exist, but this list cannot show them.'
                    : showNeedsYouBlock ? 'No other notifications.' : NO_NOTIFICATIONS}
            </div>
          )}
          {events.map(bellRow)}
          {/* The API cut the list at the limit. A full answer can have more
              behind it, so the control loads 20 more rows. */}
          {more && (
            <button
              onClick={showMore}
              className="w-full px-3.5 py-2 text-left text-meta font-semibold text-dim hover:bg-surface-3 hover:text-text"
            >
              Show more
            </button>
          )}
          </div>
          <button
            onClick={() => {
              navigate('/notifications');
              setNotifOpen(false);
            }}
            className="w-full border-t border-border-2 px-3.5 py-2.5 text-left text-meta font-semibold text-accent hover:bg-surface-3"
          >
            View all notifications
          </button>
        </div>
      )}

      {/* Help: the tours, the keyboard shortcuts and the guide. The button
          was a plain link to the guide (dogfood 2026-10-06). The tours need a
          way to start on demand, so it is a menu now. */}
      <HelpMenu />

      {/* The one chat, at the right end on every page. The label names the
          object the page shows. */}
      <AskSocAiButton />
    </div>
  );
}
