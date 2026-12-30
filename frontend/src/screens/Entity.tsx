import { usePageScroll } from '../lib/pageScroll';
import { Brief } from '../components/ui/Brief';
import { StateChip } from '../components/ui/Chip';
import { Row } from '../components/ui/Row';
import { Panel } from '../components/Panel';
import { ChevronLeft, Globe, Server, User } from 'lucide-react';
import { useEffect } from 'react';
import { TimeRangeFilter } from '../components/TimeRangeFilter';
import { Link, Navigate, useLocation, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { SeverityTag, VerdictPill } from '../components/Badges';
import { AddressActivity } from '../components/entity/AddressActivity';
import { RecordTimeline } from '../components/entity/RecordTimeline';
import { alertsHref } from '../components/HostKpis';
import { investigationsHref } from '../components/HostInvestigations';
import { HostObservations } from '../components/HostObservations';
import { LeadsStrip } from '../components/LeadsStrip';
import { ErrorState, ObjectSkeleton, StaleNotice } from '../components/States';
import { getEntity, getHostActivity, isNotFound, onNeedsYouChanged, resolveMachine } from '../lib/api';
import { cn } from '../lib/cn';
import {
  ENTITY_TYPE_LABEL,
  answerLeads,
  countWindowWords,
  entityType,
  entityWaitLine,
  entityWaitLinks,
  factsStatedAbove,
  identityLine,
  identityRestatesType,
  machineKeysLine,
  machineKeysShown,
  nothingKnown,
  nothingKnownLine,
  worryLines,
} from '../lib/entityIdentity';
import { activityState } from '../lib/hostActivity';
import { machineHref } from '../lib/hostsList';
import { isIpKey } from '../lib/ip';
import { plural } from '../lib/plural';
import { TimeText } from '../components/TimeText';
import { UtcTime } from '../components/UtcTime';
import { ENTITY_ADDRESS, ENTITY_NAME } from '../lib/tooltips';
import type { HostWindow } from '../lib/hostWindow';
import { useHostWindow } from '../lib/useHostWindow';
import type {
  EntityDetail,
  EntityTimelineItem,
  EntityType,
  HostActivity,
  Severity,
  Verdict,
} from '../lib/types';
import { useAsync } from '../lib/useAsync';
import { useOptionalShell } from '../shell/ShellContext';
import { pageFrame } from '../components/ui/PageFrame';

// The narrow frontend severity union the pill understands; a hunt finding can
// carry "info" (or an odd value) — coerce so the chip never sees an off-union sev.
// An unrecognized or absent severity lands on 'unknown', not 'low': the SPA-side
// twin of the backend's _sev, and for the same reason. Calling something Low is
// a claim about it; this is the absence of one.
// 'info' is on the list because a hunt finding that says "info" told us
// something; relabelling it would be the same invention one rung down.
const FE_SEV: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
function feSev(sev?: string | null): Severity {
  const v = (sev ?? '').toLowerCase() as Severity;
  return FE_SEV.includes(v) ? v : 'unknown';
}

/** One record of the entity: an investigation or a hunt finding, as the one
 *  row of a list (design system, 2026-12-05). The records were four bordered
 *  cards, and the Leads list of the host page is one panel with dividers
 *  (walk 2026-12-06, objects-w11). The state column holds the verdict or the
 *  severity, the headline is the link, and line 2 states the type and the
 *  time in UTC. The type keeps its neutral state chip (round 3, O7). */
function RecordRow({ item }: { item: EntityTimelineItem }) {
  const isInv = item.kind === 'investigation';
  const kind = isInv ? 'Investigation' : 'Hunt finding';
  return (
    <Row
      data-testid="entity-record"
      // The verdict chips are up to 121 px wide: "Needs more info".
      stateWidth="wide"
      state={
        isInv ? (
          <VerdictPill verdict={(item.verdict ?? 'untriaged') as Verdict} showConf={false} />
        ) : (
          <SeverityTag sev={feSev(item.severity)} />
        )
      }
      headline={item.title || kind}
      to={item.link.replace(/^\/app/, '')}
      data={
        <>
          <StateChip tone="neutral" testId="entity-row-type" data-type={item.kind}>
            {kind}
          </StateChip>
          <UtcTime testId="entity-row-time" className="font-mono text-meta text-faint" iso={item.ts} />
          {/* The confidence has its word: a bare number beside the verdict
              read as a score (review 2026-12-06, decide-f8). */}
          {isInv && item.confidence != null && (
            <span data-testid="entity-row-confidence" className="text-meta text-dim">
              confidence <span className="font-mono tabular-nums">{item.confidence.toFixed(2)}</span>
            </span>
          )}
        </>
      }
    />
  );
}

/** The icon of each type. A user page wore the server icon of a host
 *  (dogfood 2026-10-19, R4-D23). */
function TypeIcon({ type }: { type: EntityType }) {
  const chrome = type === 'user' ? 'user' : type === 'domain' || type === 'external_address' ? 'globe' : 'host';
  return (
    <span data-testid="entity-icon" data-type={chrome} className="text-dim">
      {chrome === 'user' ? <User size={18} /> : chrome === 'globe' ? <Globe size={18} /> : <Server size={18} />}
    </span>
  );
}

/** The machine read: a key, "no machine", or a read that failed. Each answer
 *  carries the value it answers for, because useAsync keeps the last answer
 *  while the next one loads. */
interface MachineRead {
  value: string;
  key: string | null;
  primaryIp: string | null;
}

/**
 * Entity page: "who is this, and should I worry" for one address, host name,
 * user or domain (dogfood 2026-10-06, S1, S2, S5).
 *
 * Every entity link in the console opens this route. A value a machine holds
 * moves on to the machine page: that page is the answer for a machine. An
 * address no machine holds, an external address, a user and a domain stay
 * here. `?view=entity` keeps a machine's value on this page, for its timeline.
 * `?type=user` or `?type=domain` says what the value is, so an account that
 * shares a name with a machine never opens the machine.
 */

/** The name of the page for each type: the first part of the breadcrumb. An
 *  external address read "Hosts / 198.51.100.44", and it is no host
 *  (usability study 2026-11-22). */
export const ENTITY_PAGE_NAME: Record<EntityType, string> = {
  address: 'Address',
  external_address: 'External address',
  host: 'Host name',
  user: 'User',
  domain: 'Domain',
  name: 'Name',
};

/** The noun of the panels for each type: "Observations on this address".
 *  The panels read "entity", a word of the code (review 2026-12-05,
 *  objects-18). */
export const ENTITY_NOUN: Record<EntityType, string> = {
  address: 'address',
  external_address: 'address',
  host: 'host',
  user: 'user',
  domain: 'domain',
  name: 'name',
};


/** Router state of the address page. `firstPage` holds the decision of the
 *  back link across a change of the window (walk 4, objects-y1). */
interface EntityLocationState {
  firstPage?: boolean;
}

/** The address params of the page window (`usePageWindow`). */
const WINDOW_PARAMS = ['range', 'from', 'to'] as const;

export function Entity() {
  const { value = '' } = useParams();
  const [params] = useSearchParams();
  const navigate = useNavigate();
  // The first page of the session: the router gives it the key "default",
  // and no earlier page of the console lies behind it. A press on 24h or 7d
  // replaces the entry, and the router gives the new entry a new key. The
  // link then read Back and left the console (walk 4, objects-y1). So the
  // replace carries the decision in the router state, and the link holds.
  const location = useLocation();
  const firstPage =
    location.key === 'default' || (location.state as EntityLocationState | null)?.firstPage === true;
  const hint = params.get('type');
  const stay = params.get('view') === 'entity';
  const notMachine = hint === 'user' || hint === 'domain';
  const trimmed = value.trim();

  // The machine this name or address belongs to. A value that names no
  // machine is a 404. A failed read keeps the entity page.
  const machineRead = useAsync<MachineRead>(
    () =>
      notMachine || !trimmed
        ? Promise.resolve({ value, key: null, primaryIp: null })
        : resolveMachine(trimmed).then(
            (r) => ({ value, key: r.key, primaryIp: r.primary_ip }),
            (err: unknown) => {
              if (isNotFound(err)) return { value, key: null, primaryIp: null };
              throw err;
            },
          ),
    [value, notMachine],
  );
  const machine = machineRead.data?.value === value ? machineRead.data : null;
  const machineSettled = !!machine || (!!machineRead.error && !machineRead.loading);
  // The time filter of the console: 24 hours by default, as on the host page
  // (bulk plan, decision 45; lane D2). The timeline, the counts, the traffic
  // and the alert count read the window. The page opened on 7 days with a
  // toggle of two literals for an address only. A change of the window
  // keeps the decision of the back link in the router state (walk 4,
  // objects-y1).
  const page = useHostWindow({ ...(location.state as EntityLocationState | null), firstPage });
  const win = page.window;
  // Each answer keeps the window that it read. The read keeps the last
  // answer while the next read is in work, and the counts of the old window
  // stood under the words of the new window (review of lane H 2026-12-15).
  // The host page does the same with `shownWin`.
  const read = useAsync(() => {
    const asked = win;
    return getEntity(value, notMachine ? hint : null, asked.query()).then((payload) => ({ win: asked, payload }));
  }, [value, hint, win.key]);
  const { loading, error, refetch } = read;
  // This page has no timer. Each write that changes what waits sends this
  // event: a chat card, and a decision on a lead of the page. The answer said
  // that an investigation waits until a reload (HHC2-03).
  useEffect(() => onNeedsYouChanged(refetch), [refetch]);
  const data = read.data?.payload ?? null;
  const dataWin = read.data?.win ?? win;
  const type = data && data.value === value ? entityType(data) : null;
  // A read after a write can fail. The answer on screen is then still the
  // answer for this value and this window, so the page keeps it and says so.
  const keepsAnswer = type !== null && dataWin.key === win.key;

  // The traffic of an address that no machine holds, from the grid. A user
  // and a domain have no such read. The read waits for the type, so a value
  // that moves on to a machine page asks the grid nothing here.
  const isAddress = (type === 'address' || type === 'external_address') && !(machine?.key && !stay);
  const activityKey = `${trimmed}|${win.key}`;
  const activity = useAsync<{ key: string; activity: HostActivity } | null>(
    () =>
      isAddress
        ? getHostActivity(trimmed, win.range === '7d' ? '7d' : '24h', win.query()).then((a) => ({
            key: activityKey,
            activity: a,
          }))
        : Promise.resolve(null),
    [trimmed, win.key, isAddress],
  );
  const shownActivity = activity.data?.key === activityKey ? activity.data.activity : null;

  // The top bar names the page by the type of the value.
  const setCrumbName = useOptionalShell()?.setCrumbName;
  const pageName = type ? ENTITY_PAGE_NAME[type] : null;
  useEffect(() => {
    if (!setCrumbName || !pageName) return;
    setCrumbName({ key: value, name: value, page: pageName });
    return () => setCrumbName(null);
  }, [setCrumbName, value, pageName]);

  // The place of the page on Back (lib/pageScroll.ts). The traffic of an
  // address reads after the entity, and the restore tries again as it lands.
  const pageScrollRef = usePageScroll(type !== null);

  // The window of this page goes with the move to the machine page: the
  // two pages share the window and its presets. The move dropped it, and
  // the machine page opened at 24 hours (dogfood 2026-12-15).
  const keep = new URLSearchParams();
  for (const name of WINDOW_PARAMS) {
    const v = params.get(name);
    if (v) keep.set(name, v);
  }

  // A machine holds the value: its page is the answer.
  if (machine?.key && !stay) {
    if (isIpKey(trimmed)) keep.set('address', trimmed);
    const query = keep.toString();
    return <Navigate to={`${machineHref(machine.key)}${query ? `?${query}` : ''}`} replace />;
  }

  const kept = keep.toString();
  const hostLink = machine?.key
    ? { to: `${machineHref(machine.key)}${kept ? `?${kept}` : ''}`, ip: machine.primaryIp ?? '' }
    : null;

  return (
    <div ref={pageScrollRef} className={pageFrame('object', 'font-sans text-text')}>
      {/* The back row is one line of text tall, 12 px above the Brief, as on
          the campaign and the host page. The window toggle is 28 px tall. It
          overhangs the row by 4 px above and below and does not set its height (review
          2026-12-06, round 3, O9). */}
      <div data-testid="entity-back-row" className="mb-3 flex min-h-5 flex-wrap items-center gap-3">
        {/* A direct load has no earlier page of the console, and Back left
            the console for a blank tab (walk 3, objects-x15). The link then
            names the list of the machines, as the host page does. */}
        {firstPage ? (
          <Link
            data-testid="entity-back-hosts"
            to="/hosts"
            className="flex items-center gap-1.5 text-body text-dim hover:text-text"
          >
            <ChevronLeft size={13} /> Hosts
          </Link>
        ) : (
          <button
            type="button"
            onClick={() => navigate(-1)}
            className="flex items-center gap-1.5 text-body text-dim hover:text-text"
          >
            <ChevronLeft size={13} /> Back
          </button>
        )}
        {/* One back control, as on the host page. The top bar holds the
            crumb: the type of the value, then the value. The chip of the
            Brief names the type too, so the page named the value a third
            time in a second crumb (review 2026-12-06, objects-18). */}
        {/* The time filter of the console (decision 45). It overhangs the
            row by 6 px above and below. Every type of value has it: the
            timeline and the counts read the window. */}
        <div className="-my-1.5 ml-auto">
          <div data-testid="entity-range">
            <TimeRangeFilter {...page.filterProps} />
          </div>
        </div>
      </div>

      <div className="mx-auto max-w-workstation">
        {!machineSettled || (loading && !data) ? (
          <ObjectSkeleton label="Loading entity" back={false} />
        ) : error && !keepsAnswer ? (
          <ErrorState error={error} onRetry={refetch} label="this entity" />
        ) : !data ? (
          <ErrorState error={new Error('Entity not found')} />
        ) : (
          <>
            {error && (
              <StaleNotice
                since={read.lastUpdated}
                onRefresh={refetch}
                reason="refresh-failed"
                className="mb-3"
              />
            )}
            <EntityBody
              data={data}
              hostLink={hostLink}
              win={dataWin}
              pageWin={win}
              traffic={
                isAddress
                  ? {
                      win,
                      activity: shownActivity,
                      error: activity.error,
                      loading: activity.loading,
                      onRetry: activity.refetch,
                    }
                  : null
              }
            />
          </>
        )}
      </div>
    </div>
  );
}

/** The traffic read of an address page, and its window. */
interface Traffic {
  win: HostWindow;
  activity: HostActivity | null;
  error: Error | null;
  loading: boolean;
  onRetry: () => void;
}

/** The line that opens the alerts of an address. It states the count of the
 *  window when the grid answered. A read in work states no count. */
function AlertsLine({ value, traffic }: { value: string; traffic: Traffic }) {
  const window = traffic.win.label;
  const count = traffic.activity ? (traffic.activity.alerts ?? null) : null;
  const to = alertsHref(value, traffic.win);
  return (
    <p data-testid="entity-alerts" className="text-body text-text-2">
      {count === null ? (
        <Link to={to} className="font-semibold text-accent hover:underline">
          Open the alerts that name this address in the {window}.
        </Link>
      ) : count === 0 ? (
        `No alert names this address in the ${window}.`
      ) : (
        <>
          {`${plural(count, 'alert names', 'alerts name')} this address in the ${window}. `}
          <Link to={to} className="font-semibold text-accent hover:underline">
            Open the alerts.
          </Link>
        </>
      )}
    </p>
  );
}

function EntityBody({
  data,
  hostLink,
  win,
  pageWin,
  traffic,
}: {
  data: EntityDetail;
  hostLink: { to: string; ip: string } | null;
  /** The window that `data` read. The timeline and the counts name it. */
  win: HostWindow;
  /** The window of the page. The observations panel reads it on its own. */
  pageWin: HostWindow;
  traffic: Traffic | null;
}) {
  const type = entityType(data);
  const empty = nothingKnown(data);
  const worry = worryLines(data, win.label);
  // An external address, a user and a domain lead with the answer: what
  // soc-ai found on it. The lead sentence gave the type, which the chip and
  // the top bar say too, and the finding stood in small text (walk 3,
  // objects-x13; dogfood 2026-12-25, HHC-20).
  const answerFirst = answerLeads(data);
  // When the answer leads, a sentence that says no more than the type is out
  // (walk 4, objects-y7). A loopback and a link-local address keep it: it
  // names another class. A domain keeps it when it counts joined addresses.
  const identity =
    answerFirst && identityRestatesType(data) ? null : (
      <p data-testid="entity-identity" className={answerFirst ? 'text-body text-text-2' : 'text-lead text-text'}>
        {identityLine(data)}
      </p>
    );
  const keys = machineKeysShown(data);
  const s = data.summary;
  const noun = ENTITY_NOUN[type];
  // What waits on the analyst for this value (walk 2026-12-06, objects-w6).
  // An investigation that names the value was an item of Needs you, and the
  // page could not say so. The count reads every age, so a window with no
  // record still states a wait (review of lane H 2026-12-15). A value with
  // no record in the window and no wait keeps the one line of the window.
  const waiting = s.waitingCount ?? null;
  const waits = (waiting ?? 0) > 0;
  const waitLine = !empty || (waiting ?? 0) > 0 ? entityWaitLine(waiting, noun, { anyAge: true }) : null;
  const waitLinks = entityWaitLinks(s, `${investigationsHref(data.value)}&view=needs_you`);
  const stated = factsStatedAbove(s);
  const facts = countWindowWords(s, win.label).filter(
    (c) => !((c.key === 'investigations' || c.key === 'observations') && stated[c.key]),
  );
  const showsVerdict = !!s.latestVerdict && !stated.latestVerdict;
  return (
    <>
      {/* Header: the value, what it is, and the answer to "should I worry",
          as one Brief (design system, 2026-12-05). */}
      <Brief
        testId="entity-header"
        tour="entity-header"
        // The amber rail only while an open lead names the value. worryLines
        // always holds one line for a known value ("No open lead names
        // it."), so every known value wore the wait rail (review
        // 2026-12-06, objects-f12).
        tone={(!empty && (s.openLeadCount ?? 0) > 0) || (waiting ?? 0) > 0 ? 'waits' : 'neutral'}
        className="mb-6"
        asideLabel="What waits on you"
        asideTestId="entity-waits"
        asideWaits={(waiting ?? 0) > 0}
        aside={
          waitLine ? (
            <p
              data-testid="entity-wait-line"
              className={cn('text-body', (waiting ?? 0) > 0 ? 'font-medium text-text' : 'text-text-2')}
            >
              {waitLine}
              {waitLinks.length === 1 && (
                <>
                  {' '}
                  <Link to={waitLinks[0].to} className="font-normal text-accent hover:underline">
                    {waitLinks[0].text}
                  </Link>
                </>
              )}
              {waitLinks.length > 1 &&
                waitLinks.map((link) => (
                  <Link
                    key={link.to}
                    to={link.to}
                    className="mt-1 block font-normal text-accent [overflow-wrap:anywhere] hover:underline"
                  >
                    {link.text}
                  </Link>
                ))}
            </p>
          ) : undefined
        }
        title={
          <span className="inline-flex max-w-full items-center gap-2.5">
            <TypeIcon type={type} />
            <span className="min-w-0 break-all font-mono">{data.value}</span>
          </span>
        }
        chips={
          <>
            <StateChip
              tone="neutral"
              testId="entity-type"
              title={type === 'address' || type === 'external_address' ? ENTITY_ADDRESS : ENTITY_NAME}
            >
              {ENTITY_TYPE_LABEL[type]}
            </StateChip>
            {hostLink && (
              <Link
                data-testid="entity-host-link"
                to={hostLink.to}
                title="This entity belongs to a machine. The machine page holds its addresses, profile, observations and leads."
                className="text-meta font-medium text-accent transition-colors duration-120 ease-out hover:underline"
              >
                machine {hostLink.ip} →
              </Link>
            )}
          </>
        }
        footer={
          <>
            <div
              data-testid="entity-seen"
              data-tour="entity-seen"
              className="flex flex-wrap items-center gap-x-4 gap-y-1 text-meta text-dim"
            >
              {/* The line names the window of the page one time, at its start.
                  The counts, the verdict and the times all read it. A count
                  of 0 and a count that the lines above state stay out
                  (walk P8, lane D2, objects-w6, decision D-18). */}
              {facts.length > 0 || showsVerdict || data.first_seen || data.last_seen ? (
                <>
                  <span>In the {win.label}:</span>
                  {facts.map((c) => (
                    <span
                      key={c.key}
                      data-count={c.key}
                      title={c.key === 'observations' ? 'Observations from every source.' : undefined}
                    >
                      {c.text}
                    </span>
                  ))}
                  {showsVerdict && (
                    <span data-testid="entity-latest-verdict" className="flex items-center gap-1.5">
                      latest verdict
                      <VerdictPill verdict={s.latestVerdict as Verdict} showConf={false} />
                    </span>
                  )}
                  {/* The time is when soc-ai wrote the record. The chart below
                      puts an investigation at the time of its event, and the
                      two read as one contradiction (walk O10). Every time is
                      in UTC, with the age in the hover (walk 2026-12-06,
                      objects-w9). */}
                  {data.first_seen && (
                    <span data-testid="entity-first-record">
                      first record written{' '}
                      <UtcTime iso={data.first_seen} seconds={false} age className="font-mono text-text-2" />
                    </span>
                  )}
                  {data.last_seen && (
                    <span data-testid="entity-last-record">
                      last record written{' '}
                      <UtcTime iso={data.last_seen} seconds={false} age className="font-mono text-text-2" />
                    </span>
                  )}
                </>
              ) : (
                <span>No record in the {win.label}.</span>
              )}
            </div>
            {/* The counts read every key of the machine. The address and the
                name of one machine gave two sets of counts (dogfood
                2026-10-19, R4-D2). */}
            {keys.length > 0 && (
              <p data-testid="entity-keys" className="mt-1 break-words text-meta text-faint">
                {machineKeysLine(keys)}
              </p>
            )}
          </>
        }
      >
        <div className="flex max-w-[80ch] flex-col gap-1">
          {!answerFirst && identity}
          {/* The feed that lists the value leads the records of soc-ai. An
              unlisted value gets no line: a miss needs the scope of the
              feeds (panel 1.6.2, I08). */}
          {data.feed_line && (
            <p data-testid="entity-feed" className={answerFirst ? 'text-lead text-text' : 'text-body text-text'}>
              {data.feed_line}
            </p>
          )}
          {empty ? (
            <p data-testid="entity-nothing-known" className="text-body text-dim">
              {nothingKnownLine(data.value, win.label)}
            </p>
          ) : (
            <ul data-testid="entity-worry" className={answerFirst ? 'text-lead text-text' : 'text-body text-text-2'}>
              {worry.map((line) => (
                <li key={line}>
                  <TimeText text={line} />
                </li>
              ))}
            </ul>
          )}
          {answerFirst && identity}
          {traffic && <AlertsLine value={data.value} traffic={traffic} />}
        </div>
      </Brief>

      {/* The picture follows the bottom line (owner rule: a graph and a
          timeline lead a page). The records on a time axis, then the machines
          that talked with an address. */}
      {(data.timeline.length > 0 || traffic) && (
        // One gap of 24 px between the panels of an object page, as on the
        // campaign page (walk 3, shell-x10).
        <div data-testid="entity-picture" data-tour="entity-picture" className="mb-6 flex flex-col gap-6">
          <RecordTimeline items={data.timeline} value={data.value} investigationTotal={s.investigationCount} />
          {traffic && (
            <AddressActivity
              ip={data.value}
              activity={traffic.activity}
              state={activityState(traffic.activity, traffic.error)}
              error={traffic.error}
              loading={traffic.loading}
              win={traffic.win}
              onRetry={traffic.onRetry}
            />
          )}
        </div>
      )}

      {/* The leads and the observations that name the entity are the open
          work. The list of the records is the history. */}
      <div data-testid="entity-hunting" data-tour="entity-hunting">
        <LeadsStrip entityKey={data.value} status="all" noun={ENTITY_NOUN[type]} className="mb-6" />
        {/* The panel follows the time filter of the page, as the host
            page does. It kept 7 days under 24h (walk 2026-12-06,
            objects-w14). */}
        <HostObservations entityKey={data.value} noun={ENTITY_NOUN[type]} win={pageWin} />
      </div>

      <div data-tour="entity-timeline" className="mt-6">
        {data.timeline.length === 0 && (empty || waits) && !hostLink ? null : data.timeline.length === 0 ? (
          // One left dim line, the one empty style of the console (review
          // 2026-12-05, system-19). A value that soc-ai knows nothing about
          // says so in the header, so the line does not say it again. The
          // sentence is out while an investigation waits: the box at the top
          // names one, and the two read as a contradiction (HHC2-01).
          <p data-testid="entity-records-empty" className="break-words text-body text-dim">
            {!waits && (
              <>
                No hunt finding and no investigated alert of the {win.label} names{' '}
                <span className="font-mono text-text-2">{data.value}</span>.
              </>
            )}
            {hostLink && (
              <>
                {!waits && ' '}
                <Link to={hostLink.to} className="text-accent hover:underline">
                  Open the machine page for {hostLink.ip}.
                </Link>
              </>
            )}
          </p>
        ) : (
          <Panel>
            <ul data-testid="entity-records" aria-label="Records">
              {data.timeline.map((item, i) => (
                <RecordRow key={`${item.kind}-${item.link}-${i}`} item={item} />
              ))}
            </ul>
          </Panel>
        )}
      </div>
    </>
  );
}
