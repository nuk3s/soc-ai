import {
  AlertTriangle,
  Bell,
  BookOpen,
  ChevronDown,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
  Crosshair,
  History,
  Inbox,
  Info,
  Network,
  Search,
  Server,
  Settings,
  Triangle,
  Wrench,
} from 'lucide-react';
import { NavLink, useLocation } from 'react-router-dom';
import { type ReactNode, useEffect, useMemo, useRef, useState } from 'react';
import { getAbout, getMe } from '../lib/api';
import {
  NEEDS_YOU_PAGE,
  alertCountLow,
  campaignsWaiting,
  investigationsFloor,
  investigationsWaiting,
  needsYouPart,
  reviewCount,
  rulesWaiting,
  threatDecisionCount,
  threatDecisionFloor,
  scopeOfWindow,
  ANY_AGE,
  useNeedsYouCount,
} from '../lib/needsYou';
import { seesAdminControls } from '../lib/adminRead';
import { downDeps, systemStateSentence, systemWarningCount, useSystemState } from '../lib/systemState';
import type { AboutInfo, Me } from '../lib/types';
import { ScopeMark, Wordmark } from '../components/Logo';
import { SkeletonBar } from '../components/States';
import { AccountMenu, AccountPending } from './AccountMenu';
import { entityNavSection } from './pages';
import { useSession } from './Session';
import { SIDEBAR_ID, useShell } from './ShellContext';
import { useModalSurface } from '../lib/useModalSurface';

interface NavItem {
  to: string;
  label: string;
  icon: ReactNode;
  /** mark a not-yet-shipped surface so it reads as in-development */
  dev?: boolean;
  /** also active for these path prefixes */
  match?: string[];
}

interface NavGroup {
  label: string;
  /** Collapsible groups persist their open/closed state under localStorage
   * (see OPERATE_NAV_KEY). Investigate omits this — the analyst loop is
   * always fully shown. */
  collapsible?: boolean;
  items: NavItem[];
}

/** The name of the group of Status and its pages, for each role. It was
 *  "Operator", the name of a role, and an analyst sees the group too (dogfood
 *  2026-12-27, SS-38, decision E-21). Each label of the group reads this name. */
const OPERATIONS_GROUP = 'Operations';

/** The page that the Operations entry opens. */
const STATUS_PAGE = '/operate';
/** The page that only an admin can read. */
const SETTINGS_PAGE = '/config';

const NAV_GROUPS: NavGroup[] = [
  {
    // The analyst's loop. Always open.
    label: 'Analyst',
    items: [
      // The home page: the one list of every decision that waits, with the
      // count of the top bar. The console opened on a Dashboard that said no
      // threat waited while 18 true positives waited in this list (usability
      // study 2026-11-22, A1 and A8). The Dashboard entry is gone. The rule
      // decision pages are part of the queue.
      { to: NEEDS_YOU_PAGE, label: 'Needs you', icon: <Inbox size={16} />, match: [NEEDS_YOU_PAGE] },
      // The campaign is the unit of work of the analyst (owner, 2026-11-14),
      // so Campaigns sits directly after the queue. Its item lights on the
      // list and on each campaign page.
      { to: '/campaigns', label: 'Campaigns', icon: <Network size={16} />, match: ['/campaigns'] },
      { to: '/alerts', label: 'Alerts', icon: <Triangle size={16} /> },
      { to: '/investigations', label: 'Investigations', icon: <Search size={16} />, match: ['/investigations', '/investigation'] },
      // Sits beside Investigations rather than under Config: the dossier is a
      // network view an analyst pivots INTO from an alert, not a settings panel.
      { to: '/hosts', label: 'Hosts', icon: <Server size={16} />, match: ['/hosts'] },
      // A lead lives on the Hunts page, so a lead page keeps Hunts lit. The
      // campaign pages light their own item above.
      { to: '/hunts', label: 'Hunts', icon: <Crosshair size={16} />, match: ['/hunts', '/leads'] },
    ],
  },
  {
    // The seventh entry. The work of the operator: the system state, the
    // record of notifications, the runbooks, the replay of history and the
    // settings. The entry opens Status and shows the count of system
    // warnings, so a folded group hides no failure (usability study
    // 2026-11-22, E8). Its pages stay folded (see OPERATE_NAV_KEY) until the
    // operator opens the entry or a page of the group.
    label: OPERATIONS_GROUP,
    collapsible: true,
    items: [
      { to: STATUS_PAGE, label: 'Status', icon: <Wrench size={16} /> },
      // The bell opens the newest rows. This entry opens the whole record.
      { to: '/notifications', label: 'Notifications', icon: <Bell size={16} /> },
      { to: '/runbooks', label: 'Runbooks', icon: <BookOpen size={16} /> },
      { to: '/backtest', label: 'Backtest', icon: <History size={16} /> },
      { to: SETTINGS_PAGE, label: 'Settings', icon: <Settings size={16} /> },
    ],
  },
];

/** Per-item active check, shared by row styling and the group-level
 * force-expand test below (same rule: exact path or a `match` prefix). */
function isItemActive(item: NavItem, pathname: string, search = ''): boolean {
  // An entity page lights Hosts for an address or a host name, and no entry
  // for a user or a domain (dogfood 2026-10-19, R4-D23).
  const entity = entityNavSection(pathname, search);
  if (entity !== undefined) return entity === item.to;
  return pathname === item.to || (item.match ?? []).some((m) => pathname.startsWith(m));
}

const OPERATE_NAV_KEY = 'soc-ai:navOperateCollapsed';

function readStoredOperateCollapsed(): boolean {
  try {
    // DEFAULT COLLAPSED — the inverse default of whole-sidebar `navCollapsed`
    // (which defaults to expanded). Only an explicit prior expand (stored
    // '0') opts back in; absent/garbage both read as collapsed.
    return localStorage.getItem(OPERATE_NAV_KEY) !== '0';
  } catch {
    return true;
  }
}

/** One badge on a nav entry: a part of the needs-you count. */
interface NavBadge {
  testId: string;
  /** The count, or null when the server could not read it. */
  value: number | null;
  /** What the count of a decision covers, for the hover text of the entry. */
  scope?: string;
  /** A decision shows as an amber badge. A review count shows no badge:
   *  the unread shadow hits and the rules with open false positives are
   *  review work, and their words go in the hover text and in the name of
   *  the link (review N2). */
  tone: 'decision' | 'review';
  /** The words after the count in the accessible name: "need you". */
  noun: (n: number) => string;
  /** True when a part of the count could not be read, or when the grid
   *  stopped at its group limit: the count is a floor and shows "+", as the
   *  bell badge does. */
  floor?: boolean;
}

const needYou = (n: number) => `need${n === 1 ? 's' : ''} you`;

/** The scope of a badge tooltip in words: "in the last 7 days", or "at any
 *  age" for the window "all". The Investigations badge read "in the last
 *  all" (round 3 part 2, P3). */
function scopeWords(range: string): string {
  return range === 'all' ? ANY_AGE : `in the ${scopeOfWindow(range)}`;
}

/** What a badge shows: null for nothing, "?" for an unknown part, else the
 *  count. Unknown reads as "?", grey. Zero reads as nothing, because a
 *  standing "0" teaches the eye to skip the badge. Nothing shows before the
 *  first read. */
function badgeState(badge: NavBadge, failed: boolean, loaded: boolean): 'none' | 'unknown' | 'count' {
  if (!loaded && !failed) return 'none';
  if (failed || badge.value === null) return 'unknown';
  return badge.value ? 'count' : 'none';
}

/** One badge in words: "2 need you", "9 or more need you" for a badge that
 *  prints a "+", "236 shadow hits to review". */
function badgeWords(badge: NavBadge, failed: boolean, loaded: boolean): string | null {
  const st = badgeState(badge, failed, loaded);
  if (st === 'unknown') return badge.tone === 'review' ? null : 'could not count what needs you';
  if (st === 'count') {
    const n = badge.value ?? 0;
    return badge.floor ? `${n} or more ${badge.noun(2)}` : `${n} ${badge.noun(n)}`;
  }
  return null;
}

/** The name of a nav link on the collapsed rail, where the label is not on
 *  screen. It carries the badges in words. */
function railLinkName(
  label: string,
  badges: NavBadge[] | undefined,
  failed: boolean,
  loaded: boolean,
  extra: string | null = null,
): string {
  const words = (badges ?? []).map((b) => badgeWords(b, failed, loaded)).filter((w): w is string => !!w);
  return [label, ...words, ...(extra ? [extra] : [])].join(', ');
}

/** The hover text of a nav entry in the wide sidebar: the label, what the
 *  amber count covers, then each review count in words, "Hunts. Leads that
 *  wait on a decision. 236 shadow hits to review." The scope was the title of
 *  the count when the count was a link of its own. The sidebar
 *  shows one amber badge for each entry, the decisions. A grey badge beside
 *  it read as a second decision count: Hunts showed "2 5" with no words
 *  (review N2). The review count lives in this text, in the name of the
 *  link and on its page. */
function entryHover(label: string, badges: NavBadge[] | undefined, failed: boolean, loaded: boolean): string {
  const words = (badges ?? [])
    .map((b) => {
      if (b.tone === 'review') return badgeWords(b, failed, loaded);
      const st = badgeState(b, failed, loaded);
      if (st === 'unknown') return 'Could not read what needs you. Open the page to try again';
      return st === 'count' ? b.scope : null;
    })
    .filter((w): w is string => !!w);
  return words.length ? `${label}. ${words.join('. ')}.` : label;
}

/** The system warnings in words, for the name of the link to Status. */
function warningWords(count: number | null): string | null {
  if (!count) return null;
  return `${count} system ${count === 1 ? 'warning' : 'warnings'}`;
}

// The look of a soft CountBadge (components/ui/Chip): a wash with no border.
// Amber for a count that waits on the analyst, neutral for the rest. Whole
// literal strings, because Tailwind reads this file to build its CSS.
const BADGE_TONE = {
  waits: 'bg-warn/[0.12] text-warn',
  neutral: 'bg-surface-3 text-dim',
  // A fault: a dependency that is down (walk 2026-12-12).
  fault: 'bg-danger/[0.08] text-danger',
};

function NeedsYouBadge({
  badge,
  failed,
  loaded,
  compact = false,
}: {
  badge: NavBadge;
  failed: boolean;
  loaded: boolean;
  /** The collapsed rail: a small count on the corner of the icon. The rail
   *  hid every badge (dogfood 2026-10-19, R1-D17). */
  compact?: boolean;
}) {
  const st = badgeState(badge, failed, loaded);
  if (st === 'none') return null;
  const unknown = st === 'unknown';
  const value = badge.value ?? 0;
  const tone = unknown || badge.tone === 'review' ? 'neutral' : 'waits';
  // The count is text of its entry, and a press opens the page of the entry.
  // It was a second link, to the Needs you page with a type filter, so one
  // entry had two targets (panel 1.6.2, O13). The list of the page can hold
  // more rows than the count. The lines of the bell open the filtered list.
  return (
    <span
      data-testid={badge.testId}
      data-tone={tone}
      className={`${
        compact
          ? 'rounded-chip px-0.5 font-mono text-micro font-semibold leading-[14px] tabular-nums'
          : 'min-w-4 rounded-chip px-1 text-center font-mono text-micro font-semibold tabular-nums'
      } ${BADGE_TONE[tone]}`}
    >
      {unknown ? '?' : compact && value > 99 ? '99+' : `${value}${badge.floor ? '+' : ''}`}
    </span>
  );
}

/** The badges of one nav entry, inside its link. The name of the link says
 *  the counts in words, so the badges are hidden from a screen reader. The
 *  rail shows the first badge that has something to say. */
function NavBadges({
  badges,
  failed,
  loaded,
  compact,
}: {
  badges: NavBadge[];
  failed: boolean;
  loaded: boolean;
  compact: boolean;
}) {
  // One unknown mark for each item. A failed read made every badge of the
  // item unknown, and Hunts read "? ?" (walk 3, 2026-12-06, shell-x4). The
  // counts that soc-ai did read stay beside the one mark.
  // Only a decision shows as a badge (review N2). A review count is in the
  // hover text and in the name of the link (entryHover, railLinkName).
  let unknownShown = false;
  const shown = badges.filter((b) => b.tone === 'decision').filter((b) => {
    const st = badgeState(b, failed, loaded);
    if (st === 'none') return false;
    if (st !== 'unknown') return true;
    if (unknownShown) return false;
    unknownShown = true;
    return true;
  });
  if (shown.length === 0) return null;
  const list = compact ? shown.slice(0, 1) : shown;
  return (
    <span
      aria-hidden
      className={
        // On the rail the count starts 3 px right of the centre of the
        // icon, so it holds the corner of the icon and not its glyph. At
        // 11 px a count of two digits is 19 px wide and "99+" is 26 px: both
        // end inside the rail of 64 px.
        compact
          ? 'absolute left-[calc(50%+3px)] top-0 flex'
          : 'absolute right-[9px] top-1/2 flex -translate-y-1/2 items-center gap-1'
      }
    >
      {list.map((b) => (
        <NeedsYouBadge key={b.testId} badge={b} failed={failed} loaded={loaded} compact={compact} />
      ))}
    </span>
  );
}

/** The count of system warnings: a triangle and a number, or "!" on the rail. A dependency that
 *  is down is a fault, so the mark is red, as the health pill is. Each other
 *  warning is amber (walk 2026-12-12). The mark is text of the link to Status
 *  (panel 1.6.2, O13). The name and the title of that link say it in words.
 *  Nothing shows at zero and before the first read. */
function SystemWarningMark({
  count,
  down = false,
  compact = false,
}: {
  count: number | null;
  /** True when a dependency is down. */
  down?: boolean;
  compact?: boolean;
}) {
  if (!count) return null;
  return (
    <span
      aria-hidden
      data-testid="sidebar-system-warnings"
      className={
        // On the rail the mark has the chip and the place of the count badges,
        // because a triangle and a count overlapped the wrench there (review
        // 2026-12-05, shell-f15). It prints "!" and no number: an amber "3"
        // read as 3 items that wait (dogfood 2026-12-25, SS-37). The name of
        // the link holds the number.
        compact
          ? `rounded-chip px-0.5 font-mono text-micro font-semibold leading-[14px] tabular-nums ${down ? BADGE_TONE.fault : BADGE_TONE.waits}`
          : `inline-flex items-center gap-1 font-mono text-micro font-semibold tabular-nums ${down ? 'text-danger' : 'text-warn'}`
      }
    >
      {!compact && <AlertTriangle size={11} aria-hidden />}
      {compact ? '!' : count}
    </span>
  );
}

/** The account of a failed /me read: the placeholder the block showed
 *  before the read. */
const ME_PLACEHOLDER: Me = { username: 'analyst', role: 'analyst', status: '' };

export function Sidebar() {
  const { collapsed, toggleNav, drawer, drawerOpen, closeDrawer } = useShell();
  const location = useLocation();
  // Below 640 px the sidebar is a drawer over the page (review M1). The
  // drawer counts in the modal stack of the shell, so the page keys do not
  // act under it, and it keeps the focus inside, closes on Escape and gives
  // the focus back to the menu button.
  const panelRef = useRef<HTMLDivElement>(null);
  // The focus goes back to the menu button, also where a press gave the
  // button no focus, as in Safari.
  const menuButton = useMemo(
    () => ({
      get current() {
        return document.querySelector<HTMLElement>(`[aria-controls="${SIDEBAR_ID}"]`);
      },
    }),
    [],
  );
  useModalSurface({ open: drawerOpen, onClose: closeDrawer, containerRef: panelRef, returnFocusRef: menuButton });
  // A route change closes the drawer. The key changes on a press of the
  // link of the page that shows, too.
  useEffect(() => {
    closeDrawer();
  }, [location.key, closeDrawer]);
  // The label of the rail entry under the pointer or the focus, and the
  // middle of the entry on the screen.
  const [railTip, setRailTip] = useState<{ label: string; y: number } | null>(null);
  const showRailTip = (label: string, el: HTMLElement) => {
    const r = el.getBoundingClientRect();
    setRailTip({ label, y: r.top + r.height / 2 });
  };
  const hideRailTip = () => setRailTip(null);
  // A new route or the wide sidebar closes the tip.
  useEffect(() => setRailTip(null), [location.pathname, collapsed]);
  // Hold every read until /me answers (see Session.tsx, D14).
  const session = useSession();
  const ready = session.status === 'ready';
  // A known role that cannot open Settings: an analyst or a token. The role
  // comes from the session. The local `me` below falls back to a placeholder
  // analyst after a failed read, and an admin would then lose Settings.
  const noAdmin = session.me != null && !seesAdminControls(session.me.role);

  // Null until /me answers: the account block shows dim bars and no name.
  // It read "analyst / analyst" and then "anonymous / Anonymous session"
  // when the read landed (review 2026-12-06, decide-w13). A failed read
  // keeps the old placeholder, so the menu and Sign out stay reachable.
  const [me, setMe] = useState<Me | null>(null);
  const [about, setAbout] = useState<AboutInfo | null>(null);
  // The version line holds its place with a dim bar until /about answers,
  // so Collapse does not move up when the line lands. A failed read takes
  // the line away.
  const [aboutFailed, setAboutFailed] = useState(false);
  // Lazy initializer: read the persisted preference once on mount, same
  // "localStorage read once" idiom as ShellContext's navCollapsed (there it's
  // hydrated via an effect; here a lazy initializer avoids a post-mount flash
  // since there's no SSR concern for this value).
  const [operateStoredCollapsed, setOperateStoredCollapsed] = useState<boolean>(readStoredOperateCollapsed);

  // What waits on the analyst, as badges on the four entries that hold it.
  // Every badge is a part of the one needs-you count, which the Dashboard tile
  // and the bell read from the same provider. A failed read is not a zero. The
  // badge went away on a 503, and the nav then read exactly like a quiet day.
  //
  // The amber badges count decisions. The unread shadow hits are review work,
  // and their badge on Hunts is grey (production review 2026-11-12, ui-core
  // 4). The Investigations badge counts the runs of the list's Needs you view,
  // with the same query, so the badge and the view state one number (ui-core 7).
  //
  // A badge is text of its entry, and the entry opens its page (panel 1.6.2,
  // O13). To open only the items that wait, use a line of the bell or the type
  // filter of the Needs you page.
  const needsYou = useNeedsYouCount();
  // The count of system warnings on the Operations entry. The mark is a
  // triangle with a number and no chip: a count chip in this list is a
  // decision that waits on the analyst.
  // For a role with no admin controls, the mark and its words leave out the
  // setup checks: only an admin can read and repair them (panel 1.6.2, O11).
  // A dependency that is down still counts, because it makes the numbers of
  // each page wrong.
  const shared = useSystemState();
  const system = noAdmin ? { ...shared, preflight: null } : shared;
  const systemWarnings = systemWarningCount(system);
  const systemDown = downDeps(system.health).some((d) => d.tone === 'danger');
  // A failed read of the count keeps the last number for a moment. When the
  // health read fails too, soc-ai does not answer, and an old number is no
  // count of now (dogfood 2026-12-27, SS-18). The two reads are apart, so a
  // health read that fails alone keeps the number.
  const badgeFailed = needsYou.failed && (shared.healthFailed || !needsYou.data);
  // The count has a poll of 60 seconds. A health read that fails or answers
  // again starts a read of the count at once, and so does a change of
  // Elasticsearch: the header said "connected", and the badge of Alerts kept
  // its "?" (dogfood 2026-12-27, WK2-02).
  const refetchCount = needsYou.refetch;
  const countSource = shared.health ? `${shared.healthFailed}:${shared.health.es.ok}` : null;
  const seenSource = useRef(countSource);
  useEffect(() => {
    const before = seenSource.current;
    seenSource.current = countSource;
    if (before !== null && before !== countSource) refetchCount();
  }, [countSource, refetchCount]);
  const verdictScope = scopeWords(needsYou.data?.verdict_window ?? '30d');
  const badges: Record<string, NavBadge[]> = {
    // The decision badge counts the threat decisions: the campaigns, the
    // investigations and the leads (bulk plan, decision 41). The rules with
    // open false positives are housekeeping, in the hover text of the
    // entry. 106 rules in the amber number hid 31 threats (production
    // 2026-12-15).
    [NEEDS_YOU_PAGE]: [
      {
        testId: 'sidebar-needs-you-total',
        value: needsYou.data ? threatDecisionCount(needsYou.data) : null,
        floor: needsYou.data ? threatDecisionFloor(needsYou.data) : false,
        scope: 'Decisions on threats that wait on you: campaigns, investigations and leads',
        tone: 'decision',
        noun: (n) => `${n === 1 ? 'decision waits' : 'decisions wait'} on you`,
      },
      {
        testId: 'sidebar-needs-you-rules',
        // An older server sends no rule part: no badge, and no "?".
        value: needsYou.data?.rules_waiting === undefined ? 0 : rulesWaiting(needsYou.data),
        tone: 'review',
        noun: (n) => `${n === 1 ? 'rule' : 'rules'} with open false positives`,
      },
    ],
    '/campaigns': [
      {
        testId: 'sidebar-needs-you-campaigns',
        value: campaignsWaiting(needsYou.data),
        scope: 'Campaigns that wait on your decision, at any age',
        tone: 'decision',
        noun: needYou,
      },
    ],
    '/alerts': [
      {
        testId: 'sidebar-needs-you-alerts',
        value: needsYouPart(needsYou.data, 'untriaged_groups'),
        floor: alertCountLow(needsYou.data),
        scope: `Alert groups with no verdict ${scopeWords(needsYou.data?.alert_window ?? '7d')}. The count hides acknowledged groups`,
        tone: 'decision',
        noun: needYou,
      },
    ],
    '/investigations': [
      {
        testId: 'sidebar-needs-you-investigations',
        value: investigationsWaiting(needsYou.data),
        floor: investigationsFloor(needsYou.data),
        scope: `Investigations that need more info or have a recommended action that waits on you, ${verdictScope}. An investigation of a campaign waits on the campaign`,
        tone: 'decision',
        noun: needYou,
      },
    ],
    '/hunts': [
      {
        testId: 'sidebar-needs-you',
        value: needsYouPart(needsYou.data, 'leads_needing_decision'),
        scope: 'Leads that wait on a decision',
        tone: 'decision',
        noun: needYou,
      },
      {
        testId: 'sidebar-review-hits',
        value: needsYou.data ? reviewCount(needsYou.data) : null,
        tone: 'review',
        noun: (n) => `shadow ${n === 1 ? 'hit' : 'hits'} to review`,
      },
    ],
  };

  useEffect(() => {
    if (!ready) return;
    getMe()
      .then(setMe)
      .catch(() => setMe((cur) => cur ?? ME_PLACEHOLDER));
    getAbout()
      .then(setAbout)
      .catch(() => setAboutFailed(true));
  }, [ready]);

  // Force-expand: while the active route lives inside the Operate group, it
  // always renders expanded, regardless of the stored preference — the
  // user's current location must never be hidden. This OVERRIDES the stored
  // value for display only; it does not write through. A click on the
  // heading while force-expanded still flips + persists the stored flag (see
  // toggleOperateCollapsed) — it just has no visible effect until the route
  // moves elsewhere, at which point the stored preference resumes. Simplest
  // rule that satisfies "never hide the current location" without adding a
  // second persisted state.
  const operateGroup = NAV_GROUPS.find((g) => g.collapsible);
  const operateForceExpanded =
    !!operateGroup && operateGroup.items.some((item) => isItemActive(item, location.pathname, location.search));

  const toggleOperateCollapsed = () => {
    setOperateStoredCollapsed((c) => {
      const next = !c;
      try {
        localStorage.setItem(OPERATE_NAV_KEY, next ? '1' : '0');
      } catch {
        /* ignore */
      }
      return next;
    });
  };

  // A closed drawer takes no room and draws nothing. The menu button of the
  // top bar opens it.
  if (drawer && !drawerOpen) return null;

  return (
    <>
    {/* The dim under the open drawer. A press on it closes the drawer. */}
    {drawer && (
      <div
        aria-hidden
        data-testid="sidebar-drawer-dim"
        className="fixed inset-0 z-[46] bg-black/50"
        onClick={closeDrawer}
      />
    )}
    <div
      ref={panelRef}
      id={SIDEBAR_ID}
      data-testid="sidebar"
      data-mode={drawer ? 'drawer' : collapsed ? 'rail' : 'wide'}
      role={drawer ? 'dialog' : undefined}
      aria-modal={drawer ? true : undefined}
      aria-label={drawer ? 'Menu' : undefined}
      className={
        drawer
          ? 'fixed inset-y-0 left-0 z-[47] flex flex-col overflow-y-auto border-r border-border bg-surface-1 px-3 py-3.5 shadow-drawer'
          : 'flex flex-none flex-col overflow-hidden border-r border-border bg-surface-1 px-3 py-3.5 transition-[width] duration-[180ms] ease-in-out'
      }
      style={{ width: collapsed ? 64 : 212 }}
    >
      {/* The label of a rail entry on hover and on focus. The rail showed a
          label only through the slow native title, so the wrench and the
          gear were a guess (walk 3, 2026-12-06, shell-x14). The tip is fixed,
          because the sidebar clips its overflow. The link keeps its name. */}
      {collapsed && railTip && (
        <span
          aria-hidden
          data-testid="rail-tip"
          className="pointer-events-none fixed left-[70px] z-50 -translate-y-1/2 animate-fadeUp whitespace-nowrap rounded-control border border-border-2 bg-surface-3 px-2 py-1 text-meta text-text shadow-dropdown"
          style={{ top: railTip.y }}
        >
          {railTip.label}
        </span>
      )}
      {/* logo */}
      <div
        className="flex items-center gap-2.5 px-1.5 pb-4 pt-1.5"
        style={{ justifyContent: collapsed ? 'center' : 'flex-start' }}
      >
        <ScopeMark size={28} />
        {!collapsed && <Wordmark />}
      </div>

      {/* Rail mode never shows headings (or hides items — see below), so this
          spacer just preserves the original vertical rhythm above the icons. */}
      {collapsed && <div className="h-3.5" />}

      <nav data-tour="nav">
        {NAV_GROUPS.map((group) => {
          // Only a collapsible group (Operate) ever folds its items; a plain
          // group (Investigate) always shows everything, matching pre-groups
          // behavior exactly.
          const groupCollapsed = group.collapsible ? (operateForceExpanded ? false : operateStoredCollapsed) : false;
          return (
            <div key={group.label}>
              {/* The collapsed rail keeps the group structure: a divider and
                  12 px above the Operations icons (review 2026-12-05,
                  system-21). */}
              {collapsed && group.collapsible && (
                <div data-testid="rail-divider" aria-hidden className="mx-2 mb-2 mt-3 border-t border-border-2" />
              )}
              {!collapsed &&
                (group.collapsible ? (
                  // One entry for the group: the link opens Status, the mark
                  // counts the system warnings and the chevron folds the pages.
                  <div className="relative mt-2 border-t border-border-faint pt-2">
                    <NavLink
                      to={STATUS_PAGE}
                      data-testid="sidebar-operator"
                      title={systemStateSentence(system)}
                      aria-label={systemWarnings ? railLinkName(group.label, undefined, false, true, warningWords(systemWarnings)) : undefined}
                      className="mb-0.5 flex items-center gap-2.5 rounded-control py-2 pl-2 pr-8 text-body font-medium hover:bg-surface-3"
                    >
                      <span className="flex w-[17px] flex-none" style={{ color: operateForceExpanded ? 'rgb(var(--accent))' : 'rgb(var(--faint))' }}>
                        <Wrench size={16} />
                      </span>
                      <span className="flex-1 whitespace-nowrap" style={{ color: operateForceExpanded ? 'rgb(var(--text))' : 'rgb(var(--dim))' }}>
                        {group.label}
                      </span>
                      <SystemWarningMark count={systemWarnings} down={systemDown} />
                    </NavLink>
                    {/* The chevron is a button, so it stays out of the link.
                        The link keeps 32 px free for it. */}
                    <span className="absolute right-[5px] top-[calc(50%+4px)] flex -translate-y-1/2">
                      <button
                        type="button"
                        onClick={toggleOperateCollapsed}
                        aria-expanded={!groupCollapsed}
                        aria-label={groupCollapsed ? `Show the ${group.label} pages` : `Hide the ${group.label} pages`}
                        className="flex rounded-chip p-1 text-faint hover:bg-surface-3 hover:text-text"
                      >
                        {groupCollapsed ? <ChevronRight size={13} /> : <ChevronDown size={13} />}
                      </button>
                    </span>
                  </div>
                ) : null)}
              {(collapsed || !groupCollapsed) &&
                group.items.filter((n) => !noAdmin || n.to !== SETTINGS_PAGE).map((n) => {
                  const active = isItemActive(n, location.pathname, location.search);
                  const badgeLoaded = needsYou.data !== null;
                  // The link carries its badges in words, on the rail and
                  // in the wide sidebar, because the badges are hidden
                  // from a screen reader.
                  const linkName = railLinkName(
                    n.label,
                    badges[n.to],
                    badgeFailed,
                    badgeLoaded,
                    collapsed && n.to === STATUS_PAGE ? warningWords(systemWarnings) : null,
                  );
                  const named = linkName !== n.label ? linkName : undefined;

                  return (
                    <div key={n.to} className={`relative ${group.collapsible && !collapsed ? 'ml-3 border-l border-border-faint pl-1' : ''}`}>
                      <NavLink
                        to={n.to}
                        // On the rail the tip holds the name, so the native
                        // title does not show a second label a second later.
                        title={collapsed ? undefined : entryHover(n.label, badges[n.to], badgeFailed, badgeLoaded)}
                        aria-label={collapsed ? linkName : named}
                        onMouseEnter={collapsed ? (e) => showRailTip(linkName, e.currentTarget) : undefined}
                        onMouseLeave={collapsed ? hideRailTip : undefined}
                        onFocus={collapsed ? (e) => showRailTip(linkName, e.currentTarget) : undefined}
                        onBlur={collapsed ? hideRailTip : undefined}
                        className="relative mb-0.5 flex items-center gap-2.5 rounded-control px-2 py-2 text-body font-medium hover:bg-surface-3"
                        style={{
                          justifyContent: collapsed ? 'center' : 'flex-start',
                          background: active ? 'rgb(var(--surface-3))' : 'transparent',
                        }}
                      >
                        <span className="flex w-[17px] flex-none" style={{ color: active ? 'rgb(var(--accent))' : 'rgb(var(--faint))' }}>
                          {n.icon}
                        </span>
                        {!collapsed && (
                          <span className="flex-1 whitespace-nowrap" style={{ color: active ? 'rgb(var(--text))' : 'rgb(var(--dim))' }}>
                            {n.label}
                          </span>
                        )}
                        {!collapsed && n.dev && (
                          <span className="text-meta text-faint">dev</span>
                        )}
                        {badges[n.to] && (
                          <NavBadges badges={badges[n.to]} failed={badgeFailed} loaded={badgeLoaded} compact={collapsed} />
                        )}
                        {collapsed && n.to === STATUS_PAGE && (
                          <span className="absolute left-[calc(50%+3px)] top-0 flex">
                            <SystemWarningMark count={systemWarnings} down={systemDown} compact />
                          </span>
                        )}
                      </NavLink>
                    </div>
                  );
                })}
            </div>
          );
        })}
      </nav>

      <div className="flex-1" />

      {/* collapse toggle. In drawer mode it closes the drawer. */}
      <button
        onClick={drawer ? closeDrawer : toggleNav}
        title={drawer ? 'Close the menu' : collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        aria-label={drawer ? 'Close the menu' : collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        className="mb-1.5 flex items-center gap-2.5 rounded-control px-2 py-2 text-faint hover:bg-surface-3 hover:text-text"
        style={{ justifyContent: collapsed ? 'center' : 'flex-start' }}
      >
        <span className="flex w-[17px] flex-none">
          {collapsed ? <ChevronsRight size={16} /> : <ChevronsLeft size={16} />}
        </span>
        {!collapsed && <span className="flex-1 whitespace-nowrap text-body font-medium">{drawer ? 'Close' : 'Collapse'}</span>}
      </button>

      {/* version line — quiet, always-visible, deep-links to the About panel */}
      {!about && !aboutFailed && (
        <div
          data-testid="about-pending"
          aria-hidden
          className="mb-1.5 flex items-center gap-2.5 px-2 py-1.5"
          style={{ justifyContent: collapsed ? 'center' : 'flex-start' }}
        >
          <span className="flex h-[18px] w-[17px] flex-none items-center justify-center">
            <SkeletonBar width={14} height={14} className="rounded-full" />
          </span>
          {!collapsed && <SkeletonBar width={84} height={8} />}
        </div>
      )}
      {about && (
        <NavLink
          to="/config#about"
          title={`About soc-ai v${about.version}`}
          aria-label={`About soc-ai, version ${about.version}`}
          className="mb-1.5 flex items-center gap-2.5 rounded-control px-2 py-1.5 text-faint hover:bg-surface-3 hover:text-text"
          style={{ justifyContent: collapsed ? 'center' : 'flex-start' }}
        >
          <span className="flex w-[17px] flex-none justify-center">
            <Info size={15} />
          </span>
          {!collapsed && (
            <span className="flex-1 whitespace-nowrap text-meta">
              soc-ai <span className="font-mono text-faint">v{about.version}</span>
            </span>
          )}
        </NavLink>
      )}

      {/* account — one menu, reachable in BOTH sidebar states */}
      {me ? <AccountMenu me={me} onMe={setMe} /> : <AccountPending />}
    </div>
    </>
  );
}
