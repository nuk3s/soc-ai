import { AlertTriangle, ArrowUpRight, RotateCw } from 'lucide-react';
import { Fragment, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  type AuthorizedThreatGroup,
  type ThreatCampaign,
  type ThreatImpact,
  type ThreatList,
  type ThreatQuery,
  type ThreatRow,
  type ThreatTarget,
  getThreats,
} from '../lib/api';
import { gridReadWords, lastActivityOf, moreWords, sinceThreatLine } from '../lib/campaignWords';
import { needsYouTypeLink } from '../lib/needsYou';
import { earlierPartWords } from '../lib/truePositiveParts';
import { stageColor } from '../lib/campaignViz';
import { plural } from '../lib/plural';
import { timeLabel, utcStamp } from '../lib/timeRange';
import {
  CHIP_IMPACT,
  DEFINE_CONFIRMED_THREATS,
  THREAT_ACTIONS_WAIT,
  THREAT_AUTHORIZED,
  THREAT_CAMPAIGN_AUTHORIZED,
  THREAT_DECIDED,
  THREAT_OPEN,
} from '../lib/tooltips';
import { useAsync } from '../lib/useAsync';
import { CampaignBeyondChip, CampaignStateChip, PartyLinks } from './campaign/shared';
import { StageMeter } from './campaign/StageMeter';
import { Panel, PanelHeader } from './Panel';
import { LoadingInline, StaleNotice } from './States';
import { UtcTime } from './UtcTime';
import { StateChip, type StateTone } from './ui/Chip';
import { TimeText } from './TimeText';

// ---------------------------------------------------------------------------
// Confirmed threats: is anything bad happening, on which host, how bad, and
// what waits on the analyst.
//
// The review of 2026-11-12 (ui-core 3, ui-hunt 1 and 7) found the answer in
// three wrong places. The Dashboard said "True positives 3" in a tile and
// "True positive 0" in a card for the same window, and named no host. The Hunt
// Console put its one confirmed exploit chain 10,900 px down the page. The
// page of the attacked host listed three false positives first.
//
// One route answers all three surfaces, so the tile, the panel and the host
// strip state one count. The server merges the true positives by target host
// and orders the rows worst first. This file keeps that order.
//
// The campaign is the unit of work (owner, 2026-11-14). The server sends the
// campaigns of the window, worst stage first, and the rows then hold only the
// investigations in no campaign. The campaigns lead the panel.
// ---------------------------------------------------------------------------

/** The rows the panel shows before "Show N more hosts". The panel is the
 *  first block of two pages, and a long list would push the rest of the
 *  first screen down. The worst rows come first, so the cut hides the least. */
export const THREAT_ROWS_SHOWN = 5;

/** One answer, tagged with the window or the host it answers for. useAsync
 *  keeps the last answer while the next one loads, and a window change must
 *  not show the rows of the old window. */
export interface ThreatsAnswer {
  key: string;
  list: ThreatList;
}

/** The read behind a panel or a strip. `query` runs on every poll, so a
 *  preset window moves with the clock. A null query reads nothing. */
export function useThreats(key: string, query: () => ThreatQuery | null, refetchInterval = 60_000) {
  return useAsync<ThreatsAnswer | null>(
    () => {
      const q = query();
      return q ? getThreats(q).then((list) => ({ key, list })) : Promise.resolve(null);
    },
    [key],
    { refetchInterval },
  );
}

export type ThreatsRead = ReturnType<typeof useThreats>;

/** The answer for this key, or null while the read for the key runs. */
export function threatsFor(read: ThreatsRead, key: string): ThreatList | null {
  return read.data && read.data.key === key ? read.data.list : null;
}

/** A stored time may carry no offset. It is UTC, and `new Date` would read it
 *  in the browser zone. */
function asUtc(iso: string): string {
  return /T\d{2}:\d{2}/.test(iso) && !/(?:[zZ]|[+-]\d{2}:?\d{2})$/.test(iso) ? `${iso}Z` : iso;
}

/** The server writes in-app paths. Drop the mount prefix if one comes along,
 *  so the router does not add it twice. */
function appPath(href: string): string {
  return href.replace(/^\/app(?=\/)/, '');
}

/** "web01 (web server)" with the address beside it, or the address alone. */
export function threatTargetWords(t: ThreatTarget): { main: string; address: string | null } {
  const name = t.name?.trim();
  const role = t.role?.trim();
  if (name) return { main: role ? `${name} (${role})` : name, address: t.address };
  return { main: role ? `${t.address} (${role})` : t.address, address: null };
}

/** "mainsrv, 10.40.50.7 +2": each source by its name, or by its address. */
export function sourcesWords(sources: ThreatRow['sources'], more: number): string {
  const names = sources.map((s) => s.name?.trim() || s.address);
  if (!names.length) return more > 0 ? plural(more, 'source') : '';
  return `${names.join(', ')}${more > 0 ? ` +${more.toLocaleString()}` : ''}`;
}

/** "12 investigations: 9 alerts, 3 findings". */
export function runsWords(row: Pick<ThreatRow, 'runs' | 'alertRuns' | 'findingRuns'>): string {
  const parts: string[] = [];
  if (row.alertRuns > 0) parts.push(plural(row.alertRuns, 'alert'));
  if (row.findingRuns > 0) parts.push(plural(row.findingRuns, 'finding'));
  const head = plural(row.runs, 'investigation');
  return parts.length ? `${head}: ${parts.join(', ')}` : head;
}

/** The one link of a row: the actions that wait, or the investigations. */
export function primaryLink(row: ThreatRow): { to: string; label: string; title: string; waiting: boolean } {
  if (row.waitingActions > 0 && row.newestInvestigationId) {
    return {
      to: `/investigation/${encodeURIComponent(row.newestInvestigationId)}`,
      label: `${plural(row.waitingActions, 'action')} ${row.waitingActions === 1 ? 'waits' : 'wait'}`,
      title: THREAT_ACTIONS_WAIT,
      waiting: true,
    };
  }
  return { to: appPath(row.investigationsHref), label: 'Open', title: THREAT_OPEN, waiting: false };
}

/** "Authorized activity: Red team test. 4 investigations on web01. Expires 2026-11-20 09:00 UTC." */
export function authorizedLine(g: AuthorizedThreatGroup): string {
  const target = g.target.name?.trim() || g.target.address;
  const when = utcStamp(asUtc(g.authorization.expiresAt));
  const expiry = g.authorization.state === 'expired' ? `Expired ${when}.` : `Expires ${when}.`;
  return `Authorized activity: ${g.authorization.label}. ${plural(g.runs, 'investigation')} on ${target}. ${expiry}`;
}

/** The count of a campaign row: its alert events, or its true positive
 *  investigations when the campaign holds no stored events. */
export function campaignCountWords(
  c: Pick<ThreatCampaign, 'alerts' | 'investigations' | 'alertsBehind' | 'alertsReadAt'>,
): string {
  return typeof c.alerts === 'number'
    ? `${plural(c.alerts, 'alert')}${gridReadWords(c)}`
    : plural(c.investigations, 'true positive investigation');
}

/** The plain label over the rows that are in no campaign. */
export const OTHERS_LABEL = 'Not in a campaign';

/** The count of the header and the tile: "12 true positives wait". */
export function waitingWords(n: number): string {
  return `${plural(n, 'true positive')} ${n === 1 ? 'waits' : 'wait'}`;
}

/** The count of the header and the tile with its split, when a campaign
 *  with no decision holds some of the true positives that wait: "6 true
 *  positives wait: 4 on their own, 2 in 1 campaign." Else `waitingWords`. */
export function waitingSplitWords(
  list: Pick<ThreatList, 'waiting' | 'total' | 'waitingInCampaigns' | 'waitingCampaigns'>,
): string {
  const n = waitingCount(list);
  const inCampaigns = list.waitingInCampaigns ?? 0;
  if (inCampaigns <= 0 || inCampaigns > n) return waitingWords(n);
  const campaigns = Math.max(1, list.waitingCampaigns ?? 1);
  return `${waitingWords(n)}: ${(n - inCampaigns).toLocaleString()} on their own, ${inCampaigns.toLocaleString()} in ${plural(campaigns, 'campaign')}.`;
}

/** The count that the header and the tile state: the true positives that
 *  wait, or the total from an older server that sends no such count. */
export function waitingCount(list: Pick<ThreatList, 'waiting' | 'total'>): number {
  return typeof list.waiting === 'number' ? list.waiting : list.total;
}

/** The panel with no campaign and no row: nothing waits on the analyst. It
 *  shows only when no older true positive waits (SH1). */
export const NOTHING_WAITS = 'No confirmed threat waits for a decision.';

/** The list that holds the older true positives that wait: the
 *  investigations of Needs you. */
export const OLDER_HREF = needsYouTypeLink('investigation');
export const OLDER_LINK_WORDS = 'Open Needs you.';

/** "1 day", "3 hours", "less than a minute": the age of an event. */
function ageWords(ms: number): string {
  const minutes = Math.floor(Math.max(0, ms) / 60_000);
  if (minutes < 1) return 'less than a minute';
  if (minutes < 60) return plural(minutes, 'minute');
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return plural(hours, 'hour');
  return plural(Math.floor(hours / 24), 'day');
}

/**
 * "18 older true positives wait. The newest event is 1 day old." The true
 * positives of Needs you whose event is before the window (SH1). The block
 * said "No confirmed threat waits for a decision." while Needs you held 18
 * of them (usability study 2026-11-22, A1). Null when none waits, and for an
 * older server that sends no count.
 */
export function olderWaitingWords(
  list: Pick<ThreatList, 'olderWaiting' | 'olderNewestEventAt'>,
  now = Date.now(),
): string | null {
  const n = list.olderWaiting ?? 0;
  if (n <= 0) return null;
  const head = `${plural(n, 'older true positive')} ${n === 1 ? 'waits' : 'wait'}.`;
  const at = list.olderNewestEventAt ? Date.parse(asUtc(list.olderNewestEventAt)) : Number.NaN;
  return Number.isFinite(at) ? `${head} The newest event is ${ageWords(now - at)} old.` : head;
}

/**
 * The line of a panel with no campaign and no row. With older true positives
 * that wait, it states the window and then the older count. Else it is the
 * line of before: NOTHING_WAITS from a server that sends `decided`.
 */
export function emptyWords(
  list: Pick<ThreatList, 'authorized' | 'decided' | 'total' | 'olderWaiting' | 'olderNewestEventAt'>,
  windowLabel: string,
  now = Date.now(),
): string {
  const outside = `No confirmed threat outside authorized activity in the ${windowLabel}.`;
  const older = olderWaitingWords(list, now);
  if (!older) {
    return list.decided ? NOTHING_WAITS : list.authorized.length > 0 ? outside : `No confirmed threat in the ${windowLabel}.`;
  }
  // A decided true positive of the window is a confirmed threat that waits
  // on nothing, so the line does not say that the window holds none.
  const head =
    list.authorized.length > 0
      ? outside
      : list.total > 0
        ? `No confirmed threat in the ${windowLabel} waits for a decision.`
        : `No confirmed threat in the ${windowLabel}.`;
  return `${head} ${older}`;
}

/** The link after the older count. It opens the investigations of Needs you. */
function OlderLink() {
  return (
    <Link data-testid="threat-older-link" to={OLDER_HREF} className="text-accent hover:underline">
      {OLDER_LINK_WORDS}
    </Link>
  );
}

/** The quiet line under the list: "Decided: 1 campaign with 12 true positive
 *  investigations in this window." */
export function decidedLine(d: { campaigns: number; investigations: number }): string {
  return `Decided: ${plural(d.campaigns, 'campaign')} with ${plural(d.investigations, 'true positive investigation')} in this window.`;
}

/** The campaigns list with the filter of the decided campaigns. */
export const DECIDED_CAMPAIGNS_HREF = '/campaigns?decision=decided';

/** The link after the Decided line. The line counts the window, and the list
 *  holds every decided campaign of any time, so the link says "all"
 *  (dogfood 2026-11-17, N15). */
export const DECIDED_LINK_WORDS = 'Open all decided campaigns.';

// Only Succeeded and Attempted are a state chip. Succeeded is the threat tone:
// red is for a confirmed impact only. Attempted is the neutral tone, because
// amber is for a wait on the analyst and an attempt waits on nobody. Unknown
// and none are no state: one dim word with no chip, so red keeps one meaning
// and a missing value reads quiet (design system, 2026-12-05, findings
// system-3 and the amber rule).
const IMPACT_TONE: Partial<Record<ThreatImpact, StateTone>> = {
  succeeded: 'threat',
  attempted: 'neutral',
};

/** The word that each chip of a confirmed or an attempted attack starts with. */
const ATTACK = 'Attack ';

/** `short` shows "Succeeded" for "Attack succeeded", beside a verdict. A screen
 *  reader and the hover keep the whole words. */
export function ImpactChip({ impact, short = false }: { impact: ThreatImpact; short?: boolean }) {
  // An impact off the union reads as its own dim word.
  const meta = CHIP_IMPACT[impact] ?? { label: String(impact), title: '' };
  const tone = IMPACT_TONE[impact];
  if (!tone) {
    return (
      <span
        data-testid="impact-chip"
        data-impact={impact}
        title={meta.title || undefined}
        className="flex-none whitespace-nowrap text-meta text-dim"
      >
        {meta.label}
      </span>
    );
  }
  return (
    <StateChip
      tone={tone}
      testId="impact-chip"
      data-impact={impact}
      title={meta.title || undefined}
      className="whitespace-nowrap"
    >
      {short && meta.label.startsWith(ATTACK) ? (
        <>
          <span className="sr-only">{ATTACK}</span>
          <span className="inline-block first-letter:uppercase">{meta.label.slice(ATTACK.length)}</span>
        </>
      ) : (
        meta.label
      )}
    </StateChip>
  );
}

function ThreatRowLink({ row }: { row: ThreatRow }) {
  const target = threatTargetWords(row.target);
  const link = primaryLink(row);
  const sources = sourcesWords(row.sources, row.sourcesMore);
  const newest = timeLabel(asUtc(row.lastSeen));
  return (
    <Link
      data-testid="threat-row"
      to={link.to}
      title={link.title}
      className="flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-panel border border-border bg-surface-2 px-3 py-2.5 hover:border-accent"
    >
      <span className="min-w-0 flex-[1_1_24rem]">
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <ImpactChip impact={row.impact} />
          <span data-testid="threat-target" className="break-words text-body font-semibold text-text">
            {target.main}
          </span>
          {target.address && (
            <span className="font-mono text-meta text-dim">{target.address}</span>
          )}
        </span>
        {row.headline && (
          <span data-testid="threat-headline" className="mt-1 block break-words text-body leading-[1.5] text-text-2">
            {row.headline}
          </span>
        )}
        <span data-testid="threat-meta" className="mt-1 block break-words text-meta text-faint">
          {sources && <>{row.direction === 'outbound' ? 'To' : 'From'} {sources} · </>}
          {runsWords(row)} · Newest event <span title={newest.title}>{newest.text}</span>
        </span>
      </span>
      <span
        data-testid="threat-primary"
        className={`flex flex-none items-center gap-1 text-meta font-semibold ${link.waiting ? 'text-warn' : 'text-accent'}`}
      >
        {link.label}
        <ArrowUpRight size={13} />
      </span>
    </Link>
  );
}

/**
 * One quiet line under a row that holds authorized runs: "9 of 22 runs are
 * authorized activity: <label>." Each label links to its runs. The row read
 * "22 runs: 9 alerts, 13 findings" and nothing said that 9 of them sit inside
 * an authorized activity record (polish review 2026-11-13). The line sits
 * outside the row link, so a link is never inside a link.
 */
function AuthorizedRunsLine({ row }: { row: ThreatRow }) {
  const count = row.authorizedRuns ?? 0;
  const records = row.authorizations ?? [];
  if (count <= 0 || records.length === 0) return null;
  return (
    <p data-testid="threat-authorized-runs" title={THREAT_AUTHORIZED} className="mt-1 px-3 text-meta text-faint">
      {count} of {plural(row.runs, 'investigation')} {count === 1 ? 'is' : 'are'} authorized activity:{' '}
      {records.map((record, i) => (
        <Fragment key={record.id}>
          {i > 0 && ', '}
          <Link to={appPath(record.runsHref)} className="text-text-2 underline hover:text-accent">
            {record.label}
          </Link>
        </Fragment>
      ))}
      .
    </p>
  );
}

/**
 * One campaign of the window: the stage meter, the title as the link to the
 * campaign, its one state chip, the actors and the targets,
 * the alerts, the period,
 * and the investigations that wait on a decision or that an authorization
 * holds. The machine names are links of their own, so the row is no link.
 */
export function ThreatCampaignRow({ c }: { c: ThreatCampaign }) {
  const more = moreWords(c.targetsMore);
  return (
    <div
      data-testid="threat-campaign"
      data-campaign={c.id}
      className="flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-panel border border-l-[3px] border-border bg-surface-2 px-3 py-2.5"
      style={{ borderLeftColor: stageColor(c.stage) }}
    >
      <span className="min-w-0 flex-[1_1_24rem]">
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <StageMeter stage={c.stage} />
          <Link
            data-testid="threat-campaign-title"
            to={`/campaigns/${c.id}`}
            className="min-w-0 break-words text-body font-semibold text-text hover:text-accent hover:underline"
          >
            {c.title}
          </Link>
          <CampaignStateChip campaign={c} />
          <CampaignBeyondChip beyond={c.beyond} />
        </span>
        <span data-testid="threat-campaign-parties" className="mt-1 block break-words text-body text-text-2">
          From <PartyLinks parties={c.actors} /> to <PartyLinks parties={c.targets} />
          {more && ` ${more}`}
        </span>
        <span data-testid="threat-campaign-meta" className="mt-1 block break-words text-meta text-faint">
          {campaignCountWords(c)} · <UtcTime iso={c.firstEvent} to={lastActivityOf(c)} seconds={false} />
        </span>
        {/* A campaign that opened again states it and the count of its new
            investigations (SD3). */}
        {c.sinceDecision && (
          <span data-testid="threat-campaign-since" className="mt-1 block break-words text-meta font-semibold text-warn">
            <TimeText text={sinceThreatLine(c.sinceDecision)} />
          </span>
        )}
      </span>
      {/* The campaign waits, and its investigations do not: the decision
          chip states it. The count of the investigations that wait can no
          longer show, because the server counts none for an investigation
          that a campaign holds. */}
      {c.authorized > 0 && (
        <span className="flex flex-none flex-col items-end gap-0.5 text-meta">
          <span data-testid="threat-campaign-authorized" title={THREAT_CAMPAIGN_AUTHORIZED} className="text-faint">
            {c.authorized.toLocaleString()} authorized
          </span>
        </span>
      )}
    </div>
  );
}

/** The line of a failed read. It must not read as "no threat". */
function ThreatsReadFailed({ onRetry, what }: { onRetry: () => void; what: string }) {
  return (
    <div
      data-testid="confirmed-threats-error"
      className="flex flex-wrap items-center gap-x-3 gap-y-1.5 px-4 py-3 text-body text-warn"
    >
      <AlertTriangle size={14} className="flex-none" />
      <span>Could not read {what}. This is not an all-clear.</span>
      <button
        type="button"
        onClick={onRetry}
        className="flex items-center gap-1.5 rounded-control border border-border-strong px-2.5 py-1 text-meta font-semibold text-text-2 hover:border-accent"
      >
        <RotateCw size={11} /> Retry
      </button>
    </div>
  );
}

/**
 * The panel of the Dashboard and of the Hunt Console. `windowLabel` is the
 * window in words, "last 24 hours", and the panel title and the empty line
 * both state it.
 */
export function ConfirmedThreats({
  read,
  readKey,
  windowLabel,
  className = 'mb-4',
}: {
  read: ThreatsRead;
  readKey: string;
  windowLabel: string;
  className?: string;
}) {
  const list = threatsFor(read, readKey);
  const campaigns = list?.campaigns ?? [];
  const failed = !!read.error && !read.loading;
  const [showAll, setShowAll] = useState(false);
  const older = list ? olderWaitingWords(list) : null;
  return (
    <section data-testid="confirmed-threats" aria-label="Confirmed threats" className={className}>
      <Panel>
        <PanelHeader
          title={
            <span data-testid="confirmed-threats-title" title={DEFINE_CONFIRMED_THREATS}>
              Confirmed threats · {windowLabel}
            </span>
          }
          right={
            list ? (
              <span data-testid="confirmed-threats-total" className="text-meta text-faint">
                {typeof list.waiting === 'number' ? waitingSplitWords(list) : plural(list.total, 'true positive')}
              </span>
            ) : undefined
          }
        />
        {!list ? (
          failed ? (
            <ThreatsReadFailed onRetry={read.refetch} what="the confirmed threats" />
          ) : (
            <div className="px-4 py-3 text-body text-dim">
              <LoadingInline>Reading the confirmed threats</LoadingInline>
            </div>
          )
        ) : (
          <>
            {/* The rows stay on screen when a later read fails, with the
                time they are from. */}
            {failed ? (
              <StaleNotice since={read.lastUpdated} onRefresh={read.refetch} reason="refresh-failed" retrying className="mx-4 mt-3" />
            ) : read.failCount >= 2 ? (
              <StaleNotice since={read.lastUpdated} onRefresh={read.refetch} className="mx-4 mt-3" />
            ) : null}
            {campaigns.length > 0 && (
              <ul data-testid="threat-campaigns" className={`flex flex-col gap-1.5 px-4 pt-3 ${list.rows.length ? 'pb-1' : 'pb-3'}`}>
                {campaigns.map((c) => (
                  <li key={c.id}>
                    <ThreatCampaignRow c={c} />
                  </li>
                ))}
              </ul>
            )}
            {campaigns.length > 0 && list.rows.length > 0 && (
              <div
                data-testid="threat-others-label"
                className="px-4 pt-2 text-meta text-dim"
              >
                {OTHERS_LABEL}
              </div>
            )}
            {list.rows.length === 0 ? (
              campaigns.length > 0 ? null : (
              <div data-testid="confirmed-threats-empty" className="px-4 py-3 text-body text-dim">
                {emptyWords(list, windowLabel)}
                {older && (
                  <>
                    {' '}
                    <OlderLink />
                  </>
                )}
              </div>
              )
            ) : (
              <ul className={`flex flex-col gap-1.5 px-4 ${campaigns.length ? 'pb-3 pt-1.5' : 'py-3'}`}>
                {(showAll ? list.rows : list.rows.slice(0, THREAT_ROWS_SHOWN)).map((row) => (
                  <li key={row.target.machineKey ?? row.target.address}>
                    <ThreatRowLink row={row} />
                    <AuthorizedRunsLine row={row} />
                  </li>
                ))}
                {list.rows.length > THREAT_ROWS_SHOWN && (
                  <li>
                    <button
                      type="button"
                      data-testid="confirmed-threats-more"
                      aria-expanded={showAll}
                      onClick={() => setShowAll((v) => !v)}
                      className="text-meta font-semibold text-accent hover:underline"
                    >
                      {showAll
                        ? 'Show fewer hosts'
                        : `Show ${plural(list.rows.length - THREAT_ROWS_SHOWN, 'more host', 'more hosts')}`}
                    </button>
                  </li>
                )}
              </ul>
            )}
            {list.authorized.length > 0 && (
              <ul className={`flex flex-col gap-1 px-4 pb-3 ${list.rows.length ? '' : '-mt-1'}`}>
                {list.authorized.map((g) => (
                  <li key={`${g.authorization.id}-${g.target.machineKey ?? g.target.address}`}>
                    <Link
                      data-testid="threat-authorized"
                      to={appPath(g.runsHref)}
                      title={THREAT_AUTHORIZED}
                      className="text-meta text-faint hover:text-text-2 hover:underline"
                    >
                      <TimeText text={authorizedLine(g)} />
                    </Link>
                  </li>
                ))}
              </ul>
            )}
            {/* The true positives of Needs you with an event before the
                window (SH1). The empty line states them itself. */}
            {older && (list.rows.length > 0 || campaigns.length > 0) && (
              <p data-testid="threat-older" className="px-4 pb-1.5 text-meta text-text-2">
                {older} <OlderLink />
              </p>
            )}
            {/* The decided campaigns left the red list. One quiet line counts
                them and opens the campaigns list with their filter. */}
            {/* The true positives that the earlier decision of a reopened
                campaign covered: they left the count that waits (W2). */}
            {(list.earlier?.investigations ?? 0) > 0 && list.earlier && (
              <p data-testid="threat-earlier" className="px-4 pb-1.5 text-meta text-faint">
                <TimeText text={earlierPartWords(list.earlier)} />
              </p>
            )}
            {(list.decided?.investigations ?? 0) > 0 && list.decided && (
              <p className={`px-4 pb-3 text-meta text-faint ${list.rows.length || campaigns.length || list.authorized.length ? '' : '-mt-1'}`}>
                <span data-testid="threat-decided">{decidedLine(list.decided)}</span>{' '}
                <Link
                  data-testid="threat-decided-link"
                  to={DECIDED_CAMPAIGNS_HREF}
                  title={THREAT_DECIDED}
                  className="text-text-2 hover:underline"
                >
                  {DECIDED_LINK_WORDS}
                </Link>
              </p>
            )}
          </>
        )}
      </Panel>
    </section>
  );
}

/** The panel with its own read of the last `days` days, for a page with no
 *  window of its own to lend it. The Hunt Console uses 7 days. */
export function RecentConfirmedThreats({ days, className }: { days: number; className?: string }) {
  const key = `recent|${days}`;
  const read = useThreats(key, () => ({ since: new Date(Date.now() - days * 86_400_000).toISOString() }));
  return (
    <ConfirmedThreats
      read={read}
      readKey={key}
      windowLabel={`last ${days === 1 ? 'day' : `${days} days`}`}
      className={className}
    />
  );
}

/**
 * The strip under the header of a host page. It states the host's group and
 * its one next step. It shows nothing when the host has no confirmed threat,
 * and a failed read says so.
 */
export function HostThreatStrip({
  read,
  readKey,
  windowLabel = 'last 30 days',
  className = 'mb-3',
}: {
  read: ThreatsRead;
  readKey: string;
  windowLabel?: string;
  className?: string;
}) {
  const list = threatsFor(read, readKey);
  if (!list) {
    if (!readKey || !read.error || read.loading) return null;
    return (
      <div className={`rounded-panel border border-border bg-surface-1 ${className}`}>
        <ThreatsReadFailed onRetry={read.refetch} what="the confirmed threats of this host" />
      </div>
    );
  }
  const worst = list.rows[0];
  if (!worst) return null;
  // A machine with two addresses can hold two rows. The sentence counts
  // them all, and the worst row gives the impact, the headline and the link.
  const sum = (pick: (r: ThreatRow) => number) => list.rows.reduce((n, r) => n + pick(r), 0);
  const runs = sum((r) => r.runs);
  const split = [
    ...(sum((r) => r.alertRuns) > 0 ? [plural(sum((r) => r.alertRuns), 'alert')] : []),
    ...(sum((r) => r.findingRuns) > 0 ? [plural(sum((r) => r.findingRuns), 'finding')] : []),
  ];
  const link = primaryLink(worst);
  const newest = timeLabel(asUtc(worst.lastSeen));
  return (
    <section
      data-testid="host-threats"
      aria-label="Confirmed threats on this host"
      className={`flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-panel border border-border bg-surface-1 px-3.5 py-2.5 ${className}`}
    >
      <span className="min-w-0 flex-[1_1_24rem]">
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <ImpactChip impact={worst.impact} />
          <span data-testid="host-threats-count" className="text-body font-semibold text-text" title={DEFINE_CONFIRMED_THREATS}>
            This host has {plural(runs, 'true positive investigation')}
            {list.campaigns?.length ? ' outside a campaign' : ''} in the {windowLabel}.
          </span>
        </span>
        {worst.headline && (
          <span className="mt-1 block break-words text-body leading-[1.5] text-text-2">{worst.headline}</span>
        )}
        <span className="mt-1 block text-meta text-faint">
          {split.length > 0 && <>{split.join(', ')} · </>}
          Newest event <span title={newest.title}>{newest.text}</span>
        </span>
      </span>
      <Link
        data-testid="host-threats-primary"
        to={link.to}
        title={link.title}
        className={`flex flex-none items-center gap-1 text-meta font-semibold hover:underline ${link.waiting ? 'text-warn' : 'text-accent'}`}
      >
        {link.label}
        <ArrowUpRight size={13} />
      </Link>
    </section>
  );
}
