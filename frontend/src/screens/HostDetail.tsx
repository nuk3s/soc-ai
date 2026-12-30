import { usePageScroll } from '../lib/pageScroll';
import { AlertTriangle, ChevronLeft, RotateCw } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { Button } from '../components/ui/Button';
import { NavArrow } from '../components/ui/NavArrow';
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { GridGapStrip, REFETCH_MS as GRID_GAPS_REFETCH_MS } from '../components/GridGapStrip';
import { HostActivityRow } from '../components/HostActivityRow';
import { HostAddresses } from '../components/HostAddresses';
import { HostBriefing } from '../components/HostBriefing';
import {
  DeclarationUndo,
  declarationChange,
  type DeclarationChange,
} from '../components/DeclarationUndo';
import { HostFacts, HostUnknowns, RoleDeclare } from '../components/HostFacts';
import { HostThreatStrip, threatsFor, useThreats } from '../components/ConfirmedThreats';
import { HostCampaigns } from '../components/campaign/HostCampaigns';
import { HostHero } from '../components/HostHero';
import { TimeRangeFilter } from '../components/TimeRangeFilter';
import {
  HostInvestigations,
  investigationsHref,
  useHostInvestigations,
} from '../components/HostInvestigations';
import { HostKpis } from '../components/HostKpis';
import { Panel, PanelHeader } from '../components/Panel';
import {
  EmptyState,
  ErrorState,
  ObjectSkeleton,
  NotFoundState,
  Spinner,
  StaleNotice,
} from '../components/States';
import {
  getDossier,
  getDossierRefreshStatus,
  getDossierSummary,
  getHostActivity,
  getLeadCount,
  getGridGaps,
  getLeads,
  getMachine,
  getMe,
  getObservations,
  getSweepHealth,
  isNotFound,
  onNeedsYouChanged,
  resolveMachine,
  startDossierRefresh,
} from '../lib/api';
import { useChatScope } from '../lib/chatScope';
import { useDemo } from '../lib/demo';
import { cn } from '../lib/cn';
import { activityState, quietWindow } from '../lib/hostActivity';
import { HostQuietWindow } from '../components/HostQuietWindow';
import { isMachineKey, isResolved, newerStamp, portsView, relativeAge, roleVocabulary } from '../lib/hostDossier';
import {
  LEADS_READ_FAILED_LINE,
  alertVerdicts,
  behaviorOf,
  investigationCountLine,
  investigationLines,
  leadLines,
  noWorkLine,
  openLeads,
  statedTruePositives,
  verdictLines,
  windowEventsOf,
  workIsClear,
  type ReadState,
  type SituationLine,
} from '../lib/hostSituation';
import { listUrlToReturnTo, machineHref, type HostsLocationState } from '../lib/hostsList';
import { isIpKey } from '../lib/ip';
import { plural } from '../lib/plural';
import { SHOWN_ERRORS, sweepErrorList, sweepFailureSentence } from '../lib/sweepErrors';
import { useHostWindow } from '../lib/useHostWindow';
import { UtcTime } from '../components/UtcTime';
import type {
  Dossier,
  DossierRefreshStatus,
  HostActivity,
  MachineDetail,
  SweepHealth,
} from '../lib/types';
import { entityHref } from '../lib/entityPath';
import { useAsync } from '../lib/useAsync';
import { useChatActionRefresh } from '../lib/chatActions';
import { useTabTitle } from '../lib/useTabTitle';
import { useOptionalShell } from '../shell/ShellContext';
import { BehaviouralProfile } from '../components/BehaviouralProfile';
import { HostObservations, type ObservationsRead } from '../components/HostObservations';
import { LeadsStrip } from '../components/LeadsStrip';
import { pageFrame } from '../components/ui/PageFrame';

/** What the route segment resolved to. Each carries the segment it answers
 *  for, because useAsync keeps the last answer while the next one loads. */
type Resolution =
  | { param: string; kind: 'skip' }
  | { param: string; kind: 'machine'; key: string }
  | { param: string; kind: 'none' };

/** The page's main read: a machine, or one address dossier. */
interface HostRead {
  param: string;
  machine: MachineDetail | null;
  dossier: Dossier | null;
  /** A machine key from before a merge, and the key that holds it now. */
  moved?: string;
}

/** The row limit of the open leads read. It is the ceiling of the server. */
const HOST_LEAD_LIMIT = 200;

// ---------------------------------------------------------------------------
// Sweep health for a NON-admin: GET /api/v1/dossiers/sweep-health.
//
// `GET /dossiers/refresh` is admin-gated because its `last_summary` carries the
// sweep's raw failure strings; the projection is the CLOSED four-field record
// (running / degraded / last_run / error count) the backend serves to any
// authenticated caller, so the never-seen panel below can stop describing a
// dead sweep as a sensor that looked. The read is getSweepHealth in lib/api.ts.
// No login redirect on a failure either: a failed read leaves the sweep
// 'unreadable', and every other request on this page still goes through the
// expiry handoff of lib/api.
// ---------------------------------------------------------------------------

/** One shape for BOTH status reads, so the panel keys off what is known rather
 *  than which route this caller was allowed to ask. `errors` is the admin
 *  read's extra; the projection leaves it empty and `errorCount` carries the
 *  piece of the verdict that crosses the role boundary. */
interface SweepStatusRead {
  running: boolean;
  last_run: string | null;
  degraded: boolean;
  errors: string[];
  errorCount: number;
}

const fromFullStatus = (s: DossierRefreshStatus): SweepStatusRead => {
  const errors = sweepErrorList(s.last_summary);
  return {
    running: s.running,
    last_run: s.last_run,
    degraded: errors.length > 0,
    errors,
    errorCount: errors.length,
  };
};

const fromProjection = (h: SweepHealth): SweepStatusRead => ({
  running: h.running,
  last_run: h.last_run,
  degraded: h.degraded,
  errors: [],
  errorCount: h.error_count,
});

/** The ports a host answers on, per the sweep, or null when the field never
 *  resolved. "We do not know" is not "none", and they send an operator to
 *  different places — which is why null survives to the KPI tile. */
function servicePorts(dossier: Dossier): string[] | null {
  const f = dossier.fields.find((row) => row.field === 'services_offered');
  if (!f || !isResolved(f)) return null;
  // Through the same normalizer the fact row reads, so the tile and the row
  // cannot disagree about a payload shape. Payload order is kept, not sorted:
  // the collector ranks by connection count, so the head is the busiest.
  return portsView(f.value_json)?.ports ?? null;
}

/** The ports of a services fact the resolver withheld, with the age of the
 *  sweep that found them. The Services card said "the sweep has no answer"
 *  while the API held tcp/389, udp/53 and tcp/135 from a 17-day-old sweep
 *  (dogfood 2026-10-19, R4-D11). Null when the field holds no guess. */
export function staleServicePorts(dossier: Dossier): { ports: string[]; age: string | null } | null {
  const f = dossier.fields.find((row) => row.field === 'services_offered');
  if (!f || isResolved(f) || f.overridden) return null;
  if (f.reason !== 'stale' && f.reason !== 'low_confidence') return null;
  const ports = portsView(f.inferred_value_json)?.ports ?? [];
  if (ports.length === 0) return null;
  const age = f.reason === 'stale' && f.last_run_at ? relativeAge(f.last_run_at) : null;
  return { ports, age: f.reason === 'stale' ? age : null };
}

/** The Services card inputs: the profile's ports, else the sweep's fact,
 *  else the sweep's withheld guess marked stale. */
function servicesView(dossier: Dossier): {
  services: string[] | null;
  servicesSource: 'profile' | 'dossier';
  servicesStale: string | null;
} {
  const profile = profileServedPorts(dossier);
  if (profile != null) return { services: profile, servicesSource: 'profile', servicesStale: null };
  const fact = servicePorts(dossier);
  if (fact != null) return { services: fact, servicesSource: 'dossier', servicesStale: null };
  const guess = staleServicePorts(dossier);
  if (guess == null) return { services: null, servicesSource: 'dossier', servicesStale: null };
  return { services: guess.ports, servicesSource: 'dossier', servicesStale: guess.age ?? 'low confidence' };
}

/**
 * The ports the BEHAVIOURAL PROFILE has this host serving, or null when no
 * plane on the grid can answer the dimension.
 *
 * The profile is the longer read: the panel further down the page builds it
 * from up to 30 days of history, while the services fact above is one sweep's
 * conclusion. On the range they disagreed by a port, and the page printed 7 in
 * the card and 8 in the panel (dogfood 2026-09-17).
 *
 * `measured` over an empty set is an ANSWER — this host serves nothing — so it
 * returns an empty list rather than falling through to the sweep. Only
 * coverage the profile cannot speak for returns null.
 *
 * The members are bare port numbers. The aggregation keys on
 * `destination.port` alone, so nothing here knows the protocol, and the "tcp/"
 * the sweep's own payload carries would be invented.
 */
function profileServedPorts(dossier: Dossier): string[] | null {
  const d = dossier.profile?.find((row) => row.dimension === 'served_ports');
  if (!d) return null;
  if (d.coverage !== 'measured' && d.top.length === 0) return null;
  // Busiest first, the order the wire already holds them in.
  return d.top.map(([port]) => port);
}

/** The last time the live read saw the host: the newest connection record.
 *  "last seen" read the start of the newest chart bucket, so it said "40m
 *  ago" for a host with a connection a minute old (dogfood 2026-10-19,
 *  R4-D9). An older server sends no `newest_event`, and the newest bucket
 *  stands in. */
export function lastSeenOf(activity: HostActivity | null | undefined): string | null {
  if (!activity) return null;
  return activity.newest_event || newestActivity(activity.volume);
}

/** The start of the newest volume bar that holds an event, or null. The
 *  activity read is live; the dossier's last_seen is as old as the last sweep. */
export function newestActivity(volume: { ts: string; events: number }[] | undefined): string | null {
  let best: string | null = null;
  for (const point of volume ?? []) {
    if (point.events > 0 && (best == null || point.ts > best)) best = point.ts;
  }
  return best;
}

/**
 * One host: what it IS (swept, cached, survives a grid outage) and what it is
 * DOING (read live off Security Onion, degrades on its own).
 *
 * The page leads with the composed answer — identity sentence, then the KPI
 * cards that size the machine, then the why-care strip (policy note,
 * criticality, coverage, open disagreements) — because the analyst arriving
 * from an alert needs "what is this machine and why should I care" in seconds,
 * not a tour of the schema. Everything resolved gets a row; everything unknown
 * collapses to one line.
 *
 * There is no stored "current value" anywhere in this feature — every answer
 * is the resolver's read-time output, operator declarations first. Each
 * mutation answers with the WHOLE re-resolved host, so the response replaces
 * the page rather than patching a field.
 */
export function HostDetail() {
  const { key: rawParam = '' } = useParams();
  const param = rawParam.trim();
  const demo = useDemo();
  const navigate = useNavigate();
  const location = useLocation();
  const [searchParams] = useSearchParams();
  // Deep-link target: the conflicts queue and the reconsider notifications
  // point at one field; landing with no sign of which was meant is the same as
  // not linking at all.
  const focusField = searchParams.get('field');
  // The address a link named. Old links, /entity redirects and bookmarks name
  // an address; the page resolves it to the machine and keeps it in focus.
  const focusAddress = searchParams.get('address');
  const keyed = isMachineKey(param);
  const paramIsIp = isIpKey(param);
  // The record page of one address. The machine page links here, so a
  // declaration on an address that is not the primary has a page to live on.
  const addressOnly = !keyed && paramIsIp && searchParams.get('view') === 'address';

  // An address or a name resolves to a machine key first.
  const resolution = useAsync<Resolution>(
    () =>
      keyed || !param
        ? Promise.resolve({ param, kind: 'skip' as const })
        : resolveMachine(param).then(
            (r) => ({ param, kind: 'machine' as const, key: r.key }),
            (err: unknown) => {
              if (isNotFound(err)) return { param, kind: 'none' as const };
              throw err;
            },
          ),
    [param, keyed],
  );
  const resolved = resolution.data && resolution.data.param === param ? resolution.data : null;
  // The resolve read failed for a reason other than "no machine". A FOREGROUND
  // failure for this segment.
  const resolveFailed = !keyed && !resolved && !!resolution.error && !resolution.loading;

  // Replace the URL with the machine key. `replace` keeps the address URL out
  // of history, and the router state rides along so the breadcrumb still
  // knows the list is the entry behind this one.
  const redirectTo = !addressOnly && resolved?.kind === 'machine' ? resolved.key : null;
  useEffect(() => {
    if (!redirectTo) return;
    const next = new URLSearchParams(searchParams);
    if (paramIsIp && !next.has('address')) next.set('address', param);
    const qs = next.toString();
    navigate(`${machineHref(redirectTo)}${qs ? `?${qs}` : ''}`, {
      replace: true,
      state: location.state,
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [redirectTo, param]);

  // An address that no machine holds, or whose machine could not be read,
  // keeps the page of the address alone. A 404 from the resolve read lands
  // here, and the address dossier then says "never seen" when the sweep has
  // no record.
  const addressMode =
    !keyed && paramIsIp && (addressOnly || resolved?.kind === 'none' || resolveFailed);
  const mode: 'machine' | 'address' | null = keyed ? 'machine' : addressMode ? 'address' : null;
  // A name that no machine answers to.
  const unknownName = !keyed && !paramIsIp && resolved?.kind === 'none';
  const nameResolveFailed = !keyed && !paramIsIp && resolveFailed;

  const read = useAsync<HostRead | null>(() => {
    if (mode === 'machine') {
      return getMachine(param).then(
        (m) => ({ param, machine: m, dossier: m.dossier }),
        async (err: unknown) => {
          if (!isNotFound(err)) throw err;
          // A key from before a merge: the value it carries may resolve to the
          // machine that absorbed it.
          const tail = param.slice(param.indexOf(':') + 1);
          const r = await resolveMachine(tail).catch(() => null);
          if (r && r.key !== param) return { param, machine: null, dossier: null, moved: r.key };
          throw err;
        },
      );
    }
    if (mode === 'address') {
      return getDossier(param).then((d) => ({ param, machine: null, dossier: d }));
    }
    return Promise.resolve(null);
  }, [param, mode]);
  const current = read.data && read.data.param === param ? read.data : null;
  const { loading, error, refetch, lastUpdated } = read;
  const data = current?.dossier ?? null;
  const machine = current?.machine ?? null;
  const moved = current?.moved ?? null;
  useEffect(() => {
    if (!moved) return;
    navigate(`${machineHref(moved)}${location.search}`, { replace: true, state: location.state });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [moved]);

  // The address every per-address read below uses: the machine's primary
  // address, or the address of an address page. The server expands the
  // observations read to every address of the machine.
  const ip = data?.ip ?? machine?.primary_ip ?? (mode === 'address' ? param : '');

  // The classifier's role vocabulary, from the network summary (best-effort,
  // unpolled). It feeds the declare editor's role datalist so this form offers
  // the same roles the host list's filter does — both read one wire source
  // instead of each carrying its own copy. A slow or failed summary just leaves
  // the editor on its ROLE_VOCABULARY fallback.
  const summary = useAsync(() => getDossierSummary(), []);
  const roleVocab = roleVocabulary(summary.data?.role_vocabulary);

  // The live half, fetched SEPARATELY from the dossier above — different
  // freshness contracts, so each gets its own request, error and degraded
  // state. Not polled: this is a page you land on to read, and a background
  // poll here is a repeated multi-aggregation grid query per open tab.
  // The window lives in the URL, so a reload and a shared link keep it
  // (dogfood 2026-10-19, R4-D17). 24h is the default and leaves no parameter.
  // The page takes the time filter of the console: 24 hours, 7 days, 30
  // days and a custom window (bulk plan, decision 45; lane D2). A change of
  // the window keeps the router state of the entry, so the crumb holds.
  const page = useHostWindow();
  const win = page.window;
  // The response carries the window it was asked for, so a panel is always
  // labelled with the window its data actually describes — not the one just
  // clicked while the request is still in flight. Each read takes the bounds
  // of the window at the call.
  const activity = useAsync(
    () =>
      ip
        ? getHostActivity(ip, win.range === '7d' ? '7d' : '24h', win.query()).then((payload) => ({
            payload,
            win,
          }))
        : Promise.resolve(null),
    [ip, win.key],
  );
  const shown = activity.data?.payload ?? null;
  const shownWin = activity.data?.win ?? win;
  const state = activityState(shown, activity.error);

  // The recorded grid gaps of the window. The Connections rate leaves out
  // their hours (dogfood round 2, V2-1). A failed read leaves the rate as is.
  // The gap strip of the page shows the same read, and it polls at the pace
  // of the strip (host page speed, 2026-11-24). While a gap is open the strip
  // polls this read faster.
  const windowGaps = useAsync(
    () => getGridGaps(shownWin.query()),
    [shownWin.key],
    { refetchInterval: GRID_GAPS_REFETCH_MS },
  );

  // The last mutation response, which supersedes the fetched copy until a
  // fresh GET lands (the effect drops it when `data` is replaced).
  const [applied, setApplied] = useState<Dossier | null>(null);
  useEffect(() => setApplied(null), [data]);
  const dossier = applied ?? data;

  // A declaration answers with the re-resolved address. The machine read
  // holds the role badge and the name, so the page re-reads the machine too:
  // the badge read "stale 17d: server" after a declared domain controller
  // (dogfood 2026-10-19, R4-D12). The one field the write changed stays
  // undoable until the next change or a close (R4-I4).
  const [undo, setUndo] = useState<DeclarationChange | null>(null);
  useEffect(() => setUndo(null), [param]);
  // The declare form of the role under the header (objects-15).
  const [declaringRole, setDeclaringRole] = useState(false);
  const applyDeclaration = (next: Dossier) => {
    setUndo(declarationChange(dossier, next));
    setApplied(next);
    if (machine) refetch();
  };
  const applyUndo = (next: Dossier) => {
    setUndo(null);
    setApplied(next);
    if (machine) refetch();
  };

  // The first screen leads with what waits on this host and what the
  // verdicts of the last seven days found (dogfood 2026-10-06, S3). The leads
  // strip and the observations panel below read the same two sources; these
  // reads feed the hero sentence and the Alerts card. A failed read leaves
  // the lines out and the panels below say why.
  //
  // The server keeps the open leads on this host, under every key of the
  // machine, before its row limit. The page read the newest 50 leads of the
  // estate and kept the ones on this host, so an older host lead never
  // reached the hero (2026-10-14). The count is the true total of the open
  // leads, and each line states its scope in words: the time filter does
  // not change these lines.
  const situationKey = dossier?.found ? ip : '';
  const leadsRead = useAsync(
    () =>
      situationKey
        ? getLeads('open_or_hunting', { entity: situationKey, limit: HOST_LEAD_LIMIT }).then((rows) => ({
            key: situationKey,
            rows,
          }))
        : Promise.resolve(null),
    [situationKey],
    { refetchInterval: 60_000 },
  );
  // A list under its row limit holds every open lead, so the rows are the
  // count. The page reads the count only for a full list: the count was one
  // of the twelve reads that a host page sent at once, and each one expanded
  // the host on the server (host page speed, 2026-11-24).
  const leadsFull =
    leadsRead.data?.key === situationKey && leadsRead.data.rows.length >= HOST_LEAD_LIMIT;
  const leadTotal = useAsync(
    async () =>
      situationKey && leadsFull
        ? getLeadCount('open_or_hunting', { entity: situationKey }).then((res) => ({
            key: situationKey,
            total: res.total,
          }))
        : null,
    [situationKey, leadsFull],
    { refetchInterval: 60_000 },
  );
  // The verdict lines and the Alerts card read the observations of the page
  // window (dogfood 2026-11-17, AB1). The lead lines keep their own scope:
  // an open lead is work that waits, whatever its age.
  const verdictScope = { days: win.days, scope: win.label };
  const observationsRead = useAsync(
    () =>
      situationKey
        ? getObservations(situationKey, win.days, win.query()).then((res) => ({
            key: situationKey,
            days: win.days,
            win,
            rows: res.observations,
          }))
        : Promise.resolve(null),
    [situationKey, win.key],
    { refetchInterval: 300_000 },
  );
  const hostLeads = leadsRead.data && leadsRead.data.key === situationKey ? leadsRead.data.rows : [];
  // With no total the lead lines count the rows, and a list that is not full
  // holds them all.
  const hostLeadTotal =
    leadsFull && leadTotal.data && leadTotal.data.key === situationKey ? leadTotal.data.total : null;
  const hostObservations =
    observationsRead.data && observationsRead.data.key === situationKey ? observationsRead.data.rows : [];
  // The observations panel below shows the same rows. It sent the same read a
  // second time (host page speed, 2026-11-24).
  const observationsShared: ObservationsRead = {
    data:
      observationsRead.data && observationsRead.data.key === situationKey
        ? { days: observationsRead.data.days, observations: observationsRead.data.rows, win: observationsRead.data.win }
        : null,
    error: observationsRead.error,
  };
  const hostObservationsScope = observationsRead.data?.win.label ?? win.label;
  // The observations of the window on screen answer for the window of the page.
  const observationsOfWindow =
    observationsRead.data?.key === situationKey && observationsRead.data.win.key === win.key;
  const verdictCount = alertVerdicts(hostObservations).length;
  // A window with an alert verdict on this host is not empty, even when the
  // grid read holds nothing (system-19).
  const quiet = quietWindow(shown, state) && verdictCount === 0;
  // The live read of another window does not count (walk O3).
  const windowActivity = activity.data && activity.data.win.key === win.key ? activity.data.payload : null;

  // The chat panel's scope line prefers the name a human uses: the SAME
  // derivation HostHero applies, so the header and the panel cannot disagree
  // about what this machine is called. The address is the fallback.
  const hostnameField = dossier?.fields.find((f) => f.field === 'hostname');
  const hostname =
    (machine?.name ?? '').trim() ||
    (hostnameField && isResolved(hostnameField)
      ? (hostnameField.value ?? '').trim() || null
      : null);

  // Every investigation of the machine, over all time and every key of the
  // machine. The page of a domain controller with 6 true positives showed
  // no investigation at all (dogfood 2026-10-19, R4-D3). The machine key
  // reads every address and name. An address page reads its address.
  // The browser tab names the machine: its name, else its address.
  useTabTitle(hostname ?? (ip || null));

  const investigationKey = machine ? machine.key : situationKey;
  const investigations = useHostInvestigations(investigationKey);
  // The Investigations block counts and lists the investigations whose event
  // falls in the page window (dogfood 2026-11-17, AB1). The hero line above
  // keeps the read of all time and says so.
  const windowInvestigations = useHostInvestigations(investigationKey, shownWin);
  // A quiet window with no investigation and no observation is one line.
  // Three bordered strips each said "nothing" under a Work part that said it
  // too (walk 2026-12-06, objects-w13). Each read must have answered for the
  // window of the page, so a strip never shows and then folds away while a
  // read is in work.
  const windowList =
    windowInvestigations.data &&
    windowInvestigations.data.key === investigationKey &&
    windowInvestigations.data.windowKey === shownWin.key
      ? windowInvestigations.data.list
      : null;
  const nothingElse =
    quiet &&
    windowList !== null &&
    windowList.total === 0 &&
    observationsShared.data !== null &&
    observationsOfWindow &&
    observationsShared.data.observations.length === 0;
  // The confirmed threats of this host in the page window: the same route
  // and the same row the Dashboard panel lists for it. The strip under the
  // header shows nothing when the host has no row. It read 30 days under a
  // 24h toggle (dogfood 2026-11-17, AB1).
  const threatsKey = `host|${shownWin.key}|${investigationKey}`;
  const hostThreats = useThreats(
    threatsKey,
    () => (investigationKey ? { ...shownWin.query(), host: investigationKey } : null),
    300_000,
  );
  // A press, an undo or a discard of a chat card changes this record and what
  // waits on the host. The page read the machine alone, so the Work box and
  // the Investigations block said that a true positive waits for 5 minutes
  // after an archive of it (dogfood 2026-12-15, F11; HHC2-03).
  useChatActionRefresh(() => {
    refetch();
    observationsRead.refetch();
    investigations.refetch();
    windowInvestigations.refetch();
    hostThreats.refetch();
  });
  // Each decision on a lead sends this event, from the leads list of this page
  // and from a chat card. The lead lines of the Work box follow the list.
  const { refetch: refetchLeads } = leadsRead;
  const { refetch: refetchLeadTotal } = leadTotal;
  useEffect(
    () =>
      onNeedsYouChanged(() => {
        refetchLeads();
        refetchLeadTotal();
      }),
    [refetchLeads, refetchLeadTotal],
  );
  const investigationList =
    investigations.data && investigations.data.key === investigationKey ? investigations.data.list : null;
  const investigationsTo = investigationsHref(investigationKey, hostname ?? ip);
  const situation: SituationLine[] = [
    ...leadLines(hostLeads, hostLeadTotal, demo),
    ...verdictLines(
      hostObservations,
      Date.now(),
      hostObservationsScope,
      investigationList
        ? statedTruePositives(investigationList.truePositives, investigationList.truePositiveParts)
        : 0,
    ),
    ...(investigationList
      ? investigationLines(
          investigationList.total,
          investigationList.truePositives,
          investigationsTo,
          investigationList.truePositiveParts,
          machine ? new Set((machine.campaigns ?? []).map((c) => c.id)) : null,
        )
      : []),
  ];
  // A row of lines states the investigations of all time when no true
  // positive waits. The row with no line states them in noWorkLine, and a
  // lead line hid them (walk O17).
  const countLine =
    situation.length > 0 && investigationList
      ? investigationCountLine(
          investigationList.total,
          investigationList.truePositives,
          investigationsTo,
          investigationList.truePositiveParts,
        )
      : null;
  if (countLine) situation.push(countLine);
  // A failed lead read gave no lead line, and the row of the other lines
  // read as if no lead waited (walk 3, objects-x1). The row with no line
  // states the failed read in noWorkLine.
  const leadsFailed = leadsRead.error !== null && leadsRead.data?.key !== situationKey;
  if (leadsFailed && situation.length > 0) situation.unshift(LEADS_READ_FAILED_LINE);
  // The Work row with no line states each read in its scope (review of the
  // design refresh, R5). An empty list also stood for a read in work and a
  // failed read, and the row then claimed that nothing was on record.
  const readState = (settled: boolean, error: Error | null): ReadState =>
    settled ? 'read' : error ? 'failed' : 'loading';
  const observationsSettled = observationsOfWindow;
  const leadsState = readState(leadsRead.data?.key === situationKey, leadsRead.error);
  const investigationsState = readState(investigationList !== null, investigations.error);
  const noWork = noWorkLine({
    leads: leadsState,
    investigations: investigationsState,
    verdicts: readState(observationsSettled, observationsRead.error),
    investigationCount: investigationList?.total ?? 0,
    truePositives: investigationList?.truePositives ?? 0,
    verdictScope: verdictScope.scope,
  });
  // Whether the machine behaves as usual in the window of the page. The line
  // states no result while the read of the observations is in work.
  const behavior = behaviorOf(
    hostObservations,
    dossier?.profile,
    verdictScope.scope,
    observationsOfWindow,
    observationsRead.error !== null,
    windowEventsOf(windowActivity, activity.error === null),
    workIsClear({
      leads: leadsState,
      investigations: investigationsState,
      openLeads: Math.max(openLeads(hostLeads).length, hostLeadTotal ?? 0),
      truePositives: investigationList?.truePositives ?? 0,
      campaigns: machine?.campaigns?.length ?? 0,
      observations: hostObservations,
    }),
  );
  // A field named in the URL describes the primary address unless the link
  // also named another address. That address opens in the Addresses section
  // with the field marked there.
  const primaryFocusField =
    !machine || !focusAddress || focusAddress === machine.primary_ip ? focusField : null;

  // The SPA's only role source is /me (Sidebar does the same). A failure
  // leaves the role UNKNOWN rather than "analyst": hiding the controls on a
  // network blip would look like the feature is missing, so the write is
  // allowed to go and the 403 speaks for itself.
  const [role, setRole] = useState<string | null>(null);
  useEffect(() => {
    let alive = true;
    getMe()
      .then((m) => {
        if (alive) setRole(m.role);
      })
      .catch(() => {
        if (alive) setRole('unknown');
      });
    return () => {
      alive = false;
    };
  }, []);
  const canDeclare = role === 'admin' || role === 'unknown';
  const adminBlocked = role !== null && role !== 'admin' && role !== 'unknown';

  // The on-page sweep: the build-error banner's retry and the never-seen
  // page's one action.
  const [sweeping, setSweeping] = useState(false);
  const [sweepNote, setSweepNote] = useState<string | null>(null);
  useEffect(() => setSweepNote(null), [ip]);

  // THE SWEEP'S OWN HEALTH, read wherever this page speaks for the sweep — the
  // never-seen panel and the failed-build banner. Both used to describe the
  // sweep as a working sensor without ever asking it: the never-seen copy
  // promised that "the next sweep will pick it up" while every sweep was coming
  // back blind against a grid that could not be read, and the page after a
  // kickoff was byte-identical to the same page on a healthy estate.
  //
  // The FULL status is an admin-gated GET, exactly as on the Hosts screen; a
  // role that cannot read it asks the closed sweep-health projection instead,
  // so the answer is no longer UNKNOWN for an analyst — the blind spot the
  // admin-only read left open was this page's own bug, narrowed to the one
  // audience least able to check. An unknown role (getMe failed) tries the full
  // read, same as the declare controls: hiding on a blip would misreport, and
  // the 403 lands in `sweepUnreadable`, which is honest. Nothing is asked until
  // the role is known.
  //
  // Polling is armed but paused unless a sweep is in flight: a sweep is a rare
  // operator-initiated act, not a live console. The kickoff below unpauses it.
  const speaksForTheSweep = !!dossier && (!dossier.found || !!dossier.build_error);
  const wantSweepHealth = speaksForTheSweep && role !== null;
  const canReadFullSweep = canDeclare;
  const sweepRunningRef = useRef(false);
  const sweepHealth = useAsync<SweepStatusRead | null>(
    () => {
      if (!wantSweepHealth) return Promise.resolve(null);
      if (canReadFullSweep) return getDossierRefreshStatus().then(fromFullStatus);
      return getSweepHealth().then(fromProjection);
    },
    [wantSweepHealth, canReadFullSweep],
    { refetchInterval: 4000, pauseWhen: () => !sweepRunningRef.current },
  );
  const sweepRunning = !!sweepHealth.data?.running;
  sweepRunningRef.current = sweepRunning;
  const sweepErrors = sweepHealth.data?.errors ?? [];
  const sweepErrorCount = sweepHealth.data?.errorCount ?? 0;
  // The last sweep came back blind and no newer one is in flight to overturn
  // that. A sweep that IS running supersedes the last one's verdict — the same
  // rule the Hosts screen's degraded note follows — so the healthy explanation
  // stands until there is an outcome to report.
  const sweepBlind = !!sweepHealth.data?.degraded && !sweepRunning;
  // The page asked after the sweep and got nothing back. Distinct from the
  // 'unknown' below it, which is a page that has not asked yet: "we could not
  // check" and "we did not check" are both short of a record, but only the
  // first is something to tell the reader, and neither supports the promise. A
  // FOREGROUND failure only — useAsync keeps last-good data through a failed
  // background poll, and a record read once is better evidence than the blip
  // that followed it.
  const sweepUnreadable = !!sweepHealth.error && !sweepHealth.data;
  // What the page KNOWS about the sweep, on the panel that speaks for it.
  // 'unknown' is a real answer — the state before the role (and so the route)
  // is known — and it is the state a test has to be able to wait past, or a
  // control asserting the healthy copy passes on a page that has not finished
  // asking yet.
  const sweepFacet = sweepBlind
    ? 'blind'
    : sweepRunning
      ? 'running'
      : sweepUnreadable
        ? 'unreadable'
        : sweepHealth.data
          ? 'read'
          : 'unknown';

  // A sweep ends, and the host it may have just built is worth re-reading: that
  // re-read is the reload this page used to ask the operator to perform by
  // hand, into copy that had no way of knowing how the sweep went. Two ways to
  // see one end, because there are two ways to have a sweep to watch:
  //
  //   * THIS PAGE WATCHED IT RUN — its own or anyone's. The running note is
  //     printed off the server's status, so it appears for a sweep started from
  //     the Hosts list and for one already in flight when the analyst arrived,
  //     and "this page updates when it finishes" has to be true for those too.
  //     An admin who starts a sweep on Hosts, clicks into a never-seen host and
  //     waits as instructed used to sit on "never seen" after the sweep had
  //     built that very host. Mirrors the Hosts screen's own transition.
  //   * A SWEEP THIS PAGE STARTED ended without any poll catching it running.
  //     `last_run` advances when a run completes, and comparing against the run
  //     we clicked over is what stops the first status read after the kickoff
  //     (which may still describe the PREVIOUS run) retiring the note the click
  //     had just posted.
  //
  // Only the second clears the kickoff receipt. That note belongs to this tab's
  // click, and its other answers — 'dossier disabled' above all — describe a
  // run that never started and so will never end to retire it.
  const startedSweep = useRef<string | null | undefined>(undefined);
  const watchedSweep = useRef(false);
  useEffect(() => {
    const status = sweepHealth.data;
    if (sweepHealth.loading || !status) return;
    if (status.running) {
      watchedSweep.current = true;
      return;
    }
    const watched = watchedSweep.current;
    watchedSweep.current = false;
    const startedFrom = startedSweep.current;
    const ours = startedFrom !== undefined && status.last_run !== startedFrom;
    if (ours) {
      startedSweep.current = undefined;
      setSweepNote(null);
    }
    // Every other status read is a poll reporting no change, and re-reading the
    // host on those would put a four-second query loop on every host page left
    // open.
    if (!watched && !ours) return;
    refetch();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sweepHealth.data, sweepHealth.loading]);

  const sweepNow = async () => {
    setSweeping(true);
    try {
      // The run the click is measured against, read at the click and before the
      // POST. A click can land before the page's first status read (CI pipeline
      // 4233, a slow runner). The page then knew no `last_run`, took null, and
      // the next read of the same finished run retired the receipt the click
      // had just posted. So ask the server for the baseline the page lacks.
      const startedFrom = sweepHealth.data
        ? sweepHealth.data.last_run
        : await getDossierRefreshStatus().then(
            (s) => s.last_run ?? null,
            () => null,
          );
      const status = await startDossierRefresh();
      if (status.note === 'dossier disabled') {
        // Nothing was started, so there is no run to follow.
        setSweepNote('No sweep started. The host dossier is off in Settings.');
      } else if (status.note === 'already running') {
        startedSweep.current = startedFrom;
        setSweepNote('A sweep is already running. This page updates after the sweep finishes.');
      } else {
        startedSweep.current = startedFrom;
        setSweepNote('The sweep runs in the background. This page updates after the sweep finishes.');
      }
      // Arm the poll now rather than waiting out an interval: the POST claims
      // the running slot before it schedules anything, so the next status read
      // already knows a sweep is up.
      sweepHealth.refetch();
    } catch (err) {
      setSweepNote(err instanceof Error ? err.message : String(err));
    } finally {
      setSweeping(false);
    }
  };

  // The segment is still resolving, or the page is on its way to the machine
  // key. Either way there is nothing of this page's own to show yet.
  const settling =
    !!redirectTo ||
    !!moved ||
    (mode === null && !unknownName && !nameResolveFailed && (resolution.loading || !resolved));
  // Three ways to have no activity row: a name no machine answers to, an
  // address the sweep has never seen, and a read that failed. Keying on the
  // row's own precondition covers all three without flickering the toolbar in
  // during the initial load.
  const showActivityControls =
    !unknownName &&
    !nameResolveFailed &&
    (settling || loading ? !dossier || dossier.found : !!dossier && dossier.found);

  // Scroll the deep-linked field into view once it exists, ONCE per link and
  // not per render: every write replaces the dossier, and re-scrolling under an
  // operator mid-edit would fight them. Guarded: jsdom has no scrollIntoView.
  const scrolledFor = useRef<string | null>(null);
  useEffect(() => {
    if (!primaryFocusField || !dossier) return;
    const key = `${ip}:${primaryFocusField}`;
    if (scrolledFor.current === key) return;
    scrolledFor.current = key;
    const el = document.getElementById(`field-${primaryFocusField}`);
    (el as HTMLElement | null)?.scrollIntoView?.({ behavior: 'auto', block: 'center' });
  }, [primaryFocusField, dossier, ip]);

  // The way back to the list. When the list opened this page, the entry
  // behind this one IS the list, with its scroll position: go back to it.
  // Otherwise open the list URL the screen last held.
  const fromList = (location.state as HostsLocationState | null)?.fromList ?? null;
  const backTo = fromList ?? listUrlToReturnTo();
  // A host page opened from a campaign names the campaign in the crumb, and
  // the crumb goes back to it (review 2026-12-05, objects-5).
  const fromCampaign = (location.state as HostsLocationState | null)?.fromCampaign ?? null;
  // The top bar names the machine too. It read the raw key.
  const setCrumbName = useOptionalShell()?.setCrumbName;
  const crumbName = machine ? (machine.name ?? machine.primary_ip) : null;
  useEffect(() => {
    if (!setCrumbName || !crumbName) return;
    setCrumbName({ key: param, name: crumbName });
    return () => setCrumbName(null);
  }, [setCrumbName, param, crumbName]);

  // The Ask soc-ai panel's host scope. Present for a never-seen host too:
  // "has this address appeared in the logs at all?" is a question the agent
  // can still answer from the grid. Absent only when there is no host to be
  // about (not an address, or the dossier read failed).
  useChatScope(dossier && ip ? { scope: { kind: 'host', id: ip, name: hostname ?? ip } } : null);

  // The place of the page on Back (lib/pageScroll.ts). The panels below
  // the Brief read after it, and the restore tries again as they land.
  const pageScrollRef = usePageScroll(!!dossier);
  return (
    <div ref={pageScrollRef} className={pageFrame('object', 'font-sans text-text')}>
      {/* The back row is one line of text tall, 12 px above the Brief, as on
          the campaign page: the h1 of every object page starts at one height.
          The window toggle and Refresh are 28 px tall, so they overhang the
          row by 4 px above and below and do not set its height. The h1 sat
          at 139 px here and at 125 px on the campaign page (review
          2026-12-06, round 3, O9). */}
      <div data-testid="host-back-row" className="mb-3 flex min-h-5 flex-wrap items-center gap-3">
        {fromCampaign ? (
          <Link
            to={fromCampaign.to}
            // The link means Back: the list opens at the place that the
            // analyst left (lib/pageScroll.ts, triage-x4).
            state={{ back: true }}
            data-testid="campaign-crumb"
            onClick={(e) => {
              e.preventDefault();
              navigate(-1);
            }}
            className="flex items-center gap-1.5 text-body text-dim hover:text-text"
          >
            <ChevronLeft size={13} /> {fromCampaign.label}
          </Link>
        ) : (
          <Link
            to={backTo}
            // The link means Back: the list opens at the place that the
            // analyst left (lib/pageScroll.ts, triage-x4).
            state={{ back: true }}
            data-testid="hosts-crumb"
            onClick={(e) => {
              if (!fromList) return;
              e.preventDefault();
              navigate(-1);
            }}
            className="flex items-center gap-1.5 text-body text-dim hover:text-text"
          >
            <ChevronLeft size={13} /> Hosts
          </Link>
        )}
        {/* One back control. The top bar holds the crumb "Hosts / name" and
            the Brief holds the one heading, so the page named the machine a
            third time in a second crumb (review 2026-12-06, objects-18). */}
        <div className="flex-1" />
        {showActivityControls && (
          <div data-testid="host-back-row-controls" className="-my-1.5 flex items-center gap-3">
            {/* The time filter of the console (decision 45). It scopes the
                activity, the alerts, the investigations, the observations
                and the threats of the page. The facts and the profile state
                the machine now. */}
            <TimeRangeFilter {...page.filterProps} />
            <Button
              onClick={() => {
                // BOTH halves of the page. This re-read the activity charts
                // alone, which left the identity — the half a sweep changes,
                // and the half the page is named after — exactly as stale as
                // before the click, directly under a banner telling the
                // operator to "reload this page" once their sweep lands. It is
                // also the only control that makes a failed foreground read of
                // the dossier reachable, which is what the marker below says.
                refetch();
                activity.refetch();
              }}
              // 32 px, as the time segment beside it (walk 4, shell-y4).
              size="md"
              loading={loading || activity.loading}
              icon={<RotateCw size={12} />}
              title="Re-read this host and its activity"
              aria-label="Refresh host"
            >
              Refresh
            </Button>
          </div>
        )}
      </div>

      <div className="mx-auto max-w-workstation">
        {/* The machine read failed, so this page cannot say which machine
            holds the address. It says so above the page of the address,
            the "never seen" page included. */}
        {mode === 'address' && resolveFailed && (
          <div
            data-testid="host-resolve-failed"
            role="status"
            className="mb-3 flex flex-wrap items-start gap-x-3 gap-y-2 rounded-panel border border-warn/30 bg-warn/[0.06] px-3.5 py-2.5 text-body leading-[1.5] text-text-2"
          >
            <div className="min-w-0 flex-1">
              This page could not find the machine that holds this address. The page shows the
              address alone.
              <span className="mt-0.5 block text-meta text-dim">{resolution.error?.message}</span>
            </div>
            <Button onClick={resolution.refetch} icon={<RotateCw size={11} aria-hidden />}>
              Retry
            </Button>
          </div>
        )}
        {unknownName ? (
          <Panel>
            <PanelHeader title="No machine has this name" />
            <EmptyState>
              <div data-testid="host-unknown-name">
                No machine answers to <span className="font-mono text-dim">{param}</span>. The
                search reads every name, address, MAC and agent of every machine. Search the{' '}
                <Link to={`/hosts?q=${encodeURIComponent(param)}`} className="text-accent hover:underline">
                  Hosts list
                </Link>
                , or open the{' '}
                <Link to={`/entity/${encodeURIComponent(param)}`} className="text-accent hover:underline">
                  entity page
                </Link>{' '}
                for the investigations and findings that name it.
              </div>
            </EmptyState>
          </Panel>
        ) : nameResolveFailed ? (
          <ErrorState error={resolution.error!} onRetry={resolution.refetch} label="this host" />
        ) : settling || (loading && !dossier) ? (
          <ObjectSkeleton label="Loading host" back={false} />
        ) : error && !dossier && isNotFound(error) ? (
          // The route itself 404'd. That is a different answer from "the sweep
          // has never seen this address" (200 + found:false, below), and from
          // a real outage, which keeps the alarm card and its Retry.
          <>
            <NotFoundState what="host" id={param} backTo="/hosts" backLabel="Back to Hosts" />
            {/* A host id of an address that no machine holds: the address
                page exists, and the page offered only "Back to Hosts" (walk
                3, objects-x15). */}
            {/^ip:/.test(param) && (
              <div className="mt-3 flex justify-center">
                <NavArrow data-testid="host-not-found-address" to={entityHref(param.slice(3))}>
                  Open the address page
                </NavArrow>
              </div>
            )}
          </>
        ) : error && !dossier ? (
          <ErrorState error={error} onRetry={refetch} label="this host" />
        ) : !dossier ? null : !dossier.found ? (
          // 200 + found:false is a real answer, not a failure: the sweep has no
          // row for this address — different from "nothing notable", and the
          // page says so in exactly those words.
          //
          // What it may NOT do is go on to describe the sweep as a sensor that
          // looked. "Has never seen this address" and "the next sweep will pick
          // it up" are claims about a sweep this page had never asked after, and
          // over a blind one they are the reassurance that ends the
          // investigation. So the reassuring half is spoken only when the sweep
          // record supports it, and the database fact is spoken either way.
          <Panel>
            <PanelHeader title={ip} />
            <EmptyState>
              <div
                data-testid="host-never-seen"
                data-sweep={sweepFacet}
                className="mx-auto max-w-[560px] text-left"
              >
                {sweepBlind ? (
                  <>
                    <div
                      data-testid="host-never-seen-lead"
                      className="mb-2 text-body leading-[1.6] text-dim"
                    >
                      The network sweep has no record of this address. The last sweep could not
                      read the network. The address may still be on your network.
                    </div>
                    <div
                      data-testid="host-sweep-blind"
                      className="rounded-panel border border-warn/30 bg-warn/[0.06] px-3.5 py-2.5"
                    >
                      <div className="text-body leading-[1.6] text-text-2">
                        The last sweep hit {plural(sweepErrorCount, 'error')}. The sweep could not
                        read the whole network. The sweep may never have looked at{' '}
                        <span className="font-mono">{ip}</span>. This page cannot say if the address
                        is on your network until a sweep reads the whole network.{' '}
                        {sweepErrors.length > 0
                          ? 'Another sweep runs the same queries. Read what failed first:'
                          : 'An admin can read what failed. An admin can start another sweep from the Hosts screen.'}
                      </div>
                      {/* The strings, not just how many — the same reason the
                          Hosts list prints them. This channel carries local
                          faults as well as grid ones, and a bare count sends the
                          operator off to wait on Security Onion for something
                          Security Onion will never fix. Admin only: the strings
                          are the reason the full status is gated, so the
                          projection a non-admin reads never carries them — for
                          that reader the verdict and the count stand alone. */}
                      {sweepErrors.length > 0 && (
                        <ul className="mt-1.5 space-y-0.5 text-meta text-dim">
                          {sweepErrors.slice(0, SHOWN_ERRORS).map((e, i) => (
                            <li key={i} className="break-words" title={e}>
                              {sweepFailureSentence(e)}
                            </li>
                          ))}
                          {sweepErrors.length > SHOWN_ERRORS && (
                            <li className="text-faint">
                              and {(sweepErrors.length - SHOWN_ERRORS).toLocaleString()} more
                            </li>
                          )}
                        </ul>
                      )}
                    </div>
                  </>
                ) : sweepUnreadable ? (
                  <>
                    {/* The page asked how the sweep is doing and the read
                        failed. The absence is still a fact about the database
                        and is still worth stating; what may not follow it is a
                        promise about a sensor whose health this page had just
                        failed to establish. */}
                    <div
                      data-testid="host-never-seen-lead"
                      className="mb-2 text-body leading-[1.6] text-dim"
                    >
                      The network sweep has no record of this address. This page has nothing to
                      report about the address. That is different from "nothing notable".
                    </div>
                    <div
                      data-testid="host-sweep-unreadable"
                      className="text-body leading-[1.6] text-faint"
                    >
                      This page could not check the last sweep. The address{' '}
                      <span className="font-mono">{ip}</span> may be outside the ranges Security
                      Onion monitors. The last sweep may also have missed the address.
                      <span className="mt-0.5 block font-mono text-meta text-dim">
                        {sweepHealth.error?.message}
                      </span>
                    </div>
                  </>
                ) : (
                  <>
                    <div
                      data-testid="host-never-seen-lead"
                      className="mb-2 text-body leading-[1.6] text-dim"
                    >
                      The network sweep has never seen this address. This page has nothing to
                      report about the address. That is different from "nothing notable".
                    </div>
                    <div className="text-body leading-[1.6] text-faint">
                      The next sweep records <span className="font-mono">{ip}</span> if the address
                      is inside the ranges Security Onion monitors. The address must also show
                      enough traffic. The address never appears here if it is outside those ranges.
                    </div>
                  </>
                )}
                {/* The investigations, leads and observations that name an
                    address live on the entity page, census or no census
                    (dogfood 2026-10-06, S2). */}
                <div data-testid="host-never-seen-entity" className="mt-2 text-body leading-[1.6]">
                  <Link
                    to={`/entity/${encodeURIComponent(ip)}?view=entity`}
                    className="font-semibold text-accent hover:underline"
                  >
                    Open the entity page for {ip}
                  </Link>
                  <span className="text-faint">
                    . The entity page lists the investigations, leads and observations that name it.
                  </span>
                </div>
                {/* THE OTHER LANE, on the one page with no room for it. The
                    copy above is about the sweep's DATABASE and survives an
                    outage; this page also put a LIVE question to Security Onion
                    — "is this address showing traffic right now" — and on a
                    host with a body the answer, or the failure to get one,
                    lands in HostActivityRow. A never-seen host has no row to
                    degrade, so a 503 here changed nothing at all on screen: the
                    pre-click capture in `stalled` waited twelve seconds for
                    this read, got a 503, and rendered a page identical to the
                    same page on a healthy estate.
                    Its own line rather than a rewrite of the sweep copy above:
                    the two lanes fail independently by design, and folding a
                    live-read failure into the sweep's verdict is how the page
                    would start reporting an outage it has not observed. */}
                {state === 'down' && (
                  <div
                    data-testid="host-activity-unread"
                    role="status"
                    className="mt-3 flex flex-wrap items-start gap-x-3 gap-y-2 rounded-panel border border-border-2 px-3.5 py-2.5"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="text-body leading-[1.6] text-text-2">
                        This page could not read the live activity for{' '}
                        <span className="font-mono">{ip}</span>. This page cannot say if the address
                        carries traffic now.
                      </div>
                      <div className="mt-0.5 text-meta leading-[1.5] text-dim">
                        {activity.error?.message}
                      </div>
                    </div>
                    {/* The page toolbar's Refresh is hidden on a host with no
                        body, so without this the failed read has no retry
                        anywhere on the screen. */}
                    <Button onClick={activity.refetch} loading={activity.loading} icon={<RotateCw size={11} aria-hidden />}>
                      Retry
                    </Button>
                  </div>
                )}
                {/* A running sweep outranks the click's receipt: it comes off
                    the server, so it cannot go stale the way a note written at
                    kickoff can. The note below it carries the answers that mean
                    nothing started at all. */}
                {sweepRunning ? (
                  <div
                    data-testid="host-sweep-running"
                    className="mt-3 flex items-center gap-1.5 text-body text-text-2"
                  >
                    <Spinner size={12} />A sweep is running now. This page updates after the sweep
                    finishes.
                  </div>
                ) : sweepNote ? (
                  <div className="mt-3 text-body text-text-2">{sweepNote}</div>
                ) : (
                  canDeclare && (
                    <Button
                      className="mt-3"
                      onClick={() => {
                        void sweepNow();
                      }}
                      loading={sweeping}
                      icon={<RotateCw size={12} aria-hidden />}
                    >
                      Sweep the network now
                    </Button>
                  )
                )}
              </div>
            </EmptyState>
          </Panel>
        ) : (
          // One gap of 24 px between the blocks of the page, as on the
          // campaign page. The blocks kept their own margins of 12 and 16 px
          // (walk 3, shell-x10). The gap replaces each outer margin.
          <div data-testid="host-blocks" className="flex flex-col gap-6 [&>*]:!m-0">
            {/* The rebound warning outranks everything on the page: "this may
                not be the machine you think" has to be read BEFORE the line
                asserting which machine it is. */}
            {dossier.identity_rebound_at && (
              <div
                role="alert"
                className="mb-3 flex items-start gap-2 rounded-panel border border-warn/40 bg-warn/[0.08] px-3.5 py-2.5 text-body leading-[1.5] text-warn"
              >
                <AlertTriangle size={14} className="mt-0.5 flex-none" />
                <span>
                  A different machine may hold this address since{' '}
                  <UtcTime iso={dossier.identity_rebound_at} />. The declarations below may describe a host
                  that no longer holds this address.
                </span>
              </div>
            )}

            {/* A failed foreground read with the page already populated. The
                `!dossier` gates above deliberately keep the content — but that
                left the failure with nowhere to appear at all, so the analyst
                went on reading a host page that had silently stopped being
                refreshed. Below the two alerts above, which are claims about
                the MACHINE; this is a claim about the page, and the rebound
                warning outranks everything by design. */}
            {error && (
              <StaleNotice
                since={lastUpdated}
                onRefresh={refetch}
                reason="refresh-failed"
                className="mb-3"
              />
            )}

            {/* The address page says why it is not the machine page. */}
            {mode === 'address' && !addressOnly && resolved?.kind === 'none' && (
              <div data-testid="host-no-machine" className="mb-3 text-meta text-faint">
                No machine holds this address. This page shows the address alone.
              </div>
            )}
            {addressOnly && (
              <div data-testid="host-address-only" className="mb-3 text-meta text-faint">
                This page shows one address and its record.{' '}
                {resolved?.kind === 'machine' && (
                  <Link
                    to={`${machineHref(resolved.key)}?address=${encodeURIComponent(param)}`}
                    className="font-semibold text-accent hover:underline"
                  >
                    Open the machine page
                  </Link>
                )}
              </div>
            )}

            <HostHero
              dossier={dossier}
              machine={machine}
              adminBlocked={adminBlocked}
              lastActivity={lastSeenOf(shown)}
              situation={situation}
              behavior={behavior}
              noWork={noWork}
              campaigns={machine?.campaigns}
              onDeclareRole={canDeclare ? () => setDeclaringRole(true) : undefined}
              // A failed build, with the stored error and the retry. "Never
              // looked" and "looked and it broke" demand different operator
              // actions. A failed sweep is a fault, not a threat, so the line
              // is neutral (review 2026-12-06, shell-f8). The notice stood
              // framed above the brief, and an object page opens with one
              // framed block. It is now one line of the brief, and Sweep
              // again is an action of its head (walk 2026-12-06, shell-w10).
              notice={
                dossier.build_error ? (
                  <div
                    role="alert"
                    data-testid="host-build-failed"
                    className="-mt-2 flex items-start gap-2 text-body leading-[1.5]"
                  >
                    <AlertTriangle size={14} aria-hidden className="mt-0.5 flex-none text-dim" />
                    <div className="min-w-0 flex-1">
                      <span className="font-medium text-text">The last sweep failed. The facts may be out of date.</span>{' '}
                      {/* A sentence, with the stored string in the tooltip.
                          The banner printed "<address>: TimeoutError:"
                          (dogfood 2026-10-06). */}
                      <span
                        data-testid="host-build-error"
                        className="break-words text-text-2"
                        title={dossier.build_error}
                      >
                        {sweepFailureSentence(dossier.build_error)}
                      </span>
                      {sweepNote && <div className="mt-1 text-meta text-dim">{sweepNote}</div>}
                    </div>
                  </div>
                ) : undefined
              }
              toolbar={
                dossier.build_error && canDeclare && !sweepNote ? (
                  <Button
                    onClick={() => {
                      void sweepNow();
                    }}
                    loading={sweeping}
                    icon={<RotateCw size={11} aria-hidden />}
                  >
                    Sweep again
                  </Button>
                ) : undefined
              }
            />
            {/* The receipt of a declaration sits under the header, where the
                declare form of the role opens (review 2026-12-06,
                objects-r7). It stood under the Campaigns panel. */}
            {undo && !declaringRole && (
              <DeclarationUndo change={undo} onUndone={applyUndo} />
            )}
            {declaringRole && (
              <RoleDeclare
                dossier={dossier}
                onApplied={applyDeclaration}
                onClose={() => setDeclaringRole(false)}
                roleVocabulary={roleVocab}
                hostLabel={hostname ?? ip}
              />
            )}
            {/* The campaigns of the machine lead: the campaign is the unit
                of work (owner, 2026-11-14). The threats of the host add the
                decisions that wait to each campaign. */}
            <HostCampaigns
              campaigns={machine?.campaigns}
              threats={threatsFor(hostThreats, threatsKey)?.campaigns}
            />
            {/* The threat on this host and its one next step, directly under
                the header (review 2026-11-12, ui-hunt 7). */}
            <HostThreatStrip
              read={hostThreats}
              readKey={threatsKey}
              windowLabel={shownWin.label}
            />
            <GridGapStrip range={shownWin.range} custom={shownWin.custom} className="mb-3" read={windowGaps} />

            {/* The picture follows the header (design refresh 2026-11-22): the
                peers of the machine and its volume, with a mark for each
                departure from the baseline. The row sat under the addresses,
                two screens down. */}
            {/* A window that holds nothing is one line with the last
                activity of the machine, not three empty panels and four zero
                tiles (review 2026-12-05, system-19). */}
            {quiet ? (
              <div className={cn('mb-3 grid grid-cols-1 gap-3', servicesView(dossier).services != null && 'lg:grid-cols-4')}>
                <HostQuietWindow
                  ip={dossier.ip}
                  win={shownWin}
                  lastSeen={newerStamp(machine?.last_seen, dossier.last_seen)}
                  onShowWeek={() => page.set('7d')}
                  beside={servicesView(dossier).services != null}
                  nothingElse={nothingElse}
                />
                {/* The Services card is a fact of the machine, not of the
                    window, so it stays beside the line. A card with no
                    service data says nothing, so it does not show. */}
                {servicesView(dossier).services != null && <HostKpis
                  only="services"
                  ip={dossier.ip}
                  {...servicesView(dossier)}
                  servicesWindowDays={dossier.profile?.[0]?.window_days}
                  activity={shown}
                  state={state}
                  win={shownWin}
                />}
              </div>
            ) : (
              <HostActivityRow
                ip={dossier.ip}
                activity={shown}
                state={state}
                error={activity.error}
                loading={activity.loading}
                win={shownWin}
                onRetry={activity.refetch}
                departures={behavior.departures}
                noAgent={machine ? !machine.agent : false}
                name={hostname}
              />
            )}

            {/* The cards lead (the owner's ask: KPIs and charts at the top),
                and the why-care strip sits directly under them — still above
                the fold, because "why should I care" cannot rank below a peer
                graph. */}
            {/* The profile's own served-ports set where it has one, so the
                card and the profile panel below it count the same ports. */}
            {!quiet && <HostKpis
              besidePanels
              ip={dossier.ip}
              {...servicesView(dossier)}
              servicesWindowDays={dossier.profile?.[0]?.window_days}
              activity={shown}
              state={state}
              win={shownWin}
              alertVerdicts={verdictCount}
              gaps={windowGaps.data?.gaps ?? undefined}
            />}

            <HostBriefing
              dossier={dossier}
              canDeclare={canDeclare}
              onApplied={applyDeclaration}
              focusField={primaryFocusField}
              agent={machine ? machine.agent : undefined}
            />

            {/* The leads and the observations sit above the peer graph: they
                are the open work on this host, and the graph is context
                (dogfood 2026-10-06, architecture change 4). All leads, not
                New. A lead under a hunt and a lead already closed both
                belong to this host. A repeated single signal is visible in
                the observations before it forms a lead. */}
            {/* One block for the page tour. A plain block in block flow: the
                panels keep their margins and the layout does not change. */}
            <div data-tour="host-work">
              {investigationKey && !nothingElse && (
                <HostInvestigations
                  entityKey={investigationKey}
                  label={hostname ?? ip}
                  read={windowInvestigations}
                />
              )}
              <LeadsStrip entityKey={ip} entityLabel={hostname ?? ip} status="all" className="mb-3" />
              {/* The row "Behavior" of the header scrolls to this panel. */}
              <div id="host-observations" tabIndex={-1} className="outline-none">
                {!nothingElse && (
                  <HostObservations
                    entityKey={ip}
                    className="mb-3"
                    days={verdictScope.days}
                    win={win}
                    read={observationsShared}
                  />
                )}
              </div>
            </div>

            {/* Every address of the machine, and its containers. */}
            {machine && (
              <HostAddresses
                machine={machine}
                focusAddress={focusAddress}
                focusField={focusField}
                lastActivity={lastSeenOf(shown)}
                windowDays={dossier.lookback_days}
                builtAt={dossier.last_built_at}
              />
            )}

            <HostFacts
              dossier={dossier}
              canDeclare={canDeclare}
              onApplied={applyDeclaration}
              focusField={primaryFocusField}
              roleVocabulary={roleVocab}
              address={machine ? dossier.ip : undefined}
            />

            {/* Directly beneath the facts and their traffic pattern, because
                it is the same shape of claim with better provenance -- and
                because the two are currently computed separately and an
                analyst needs to see both to notice when they disagree. */}
            <div data-tour="host-profile">
              <BehaviouralProfile
                profile={dossier.profile ?? []}
                profilesEnabled={dossier.profiles_enabled}
                events={machine?.events ?? null}
              />
            </div>

            <HostUnknowns
              dossier={dossier}
              canDeclare={canDeclare}
              onApplied={applyDeclaration}
              focusField={primaryFocusField}
              roleVocabulary={roleVocab}
            />
          </div>
        )}
      </div>

    </div>
  );
}
