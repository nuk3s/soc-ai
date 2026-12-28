import { RotateCw, ShieldAlert } from 'lucide-react';
import { Button } from './ui/Button';
import { Fragment } from 'react';
import { Link } from 'react-router-dom';
import { listInvestigations } from '../lib/api';
import { isFailedStatus, noVerdictText } from '../lib/labels';
import { plural } from '../lib/plural';
import { absTime, localTitle, utcStamp } from '../lib/timeRange';
import { partPhrases, partTone } from '../lib/truePositiveParts';
import type { InvestigationRow, TruePositiveParts } from '../lib/types';
import { useAsync } from '../lib/useAsync';
import { PipelineErrorChip, VerdictPill } from './Badges';
import type { HostWindow } from '../lib/hostWindow';
import { Panel, PanelHeader } from './Panel';
import { LoadingState } from './States';

// ---------------------------------------------------------------------------
// The investigations of one machine, on its host page.
//
// The host page of a domain controller with 7 investigations, 6 of them true
// positives, showed no investigation count, list or link. Its Alerts card
// read "0 nothing fired" for the last 7 days. A search for the host name
// found 1 of the 7 runs (dogfood 2026-10-19, R4-D3 and R4-I1). The server
// filter reads every address and name of the machine, all time, so the
// count here and the filtered list agree.
// ---------------------------------------------------------------------------

/** The runs the block lists. The list link holds the rest. */
export const HOST_INVESTIGATIONS_SHOWN = 3;

// The worst verdict first. The page of an attacked host with 42 true
// positives listed its three newest runs, three false positives (review
// 2026-11-12, ui-hunt 7).
const VERDICT_RANK: Record<string, number> = {
  true_positive: 0,
  needs_more_info: 1,
  inconclusive: 2,
  untriaged: 3,
  false_positive: 4,
};
const rankOf = (v: string): number => VERDICT_RANK[v] ?? 5;

/** The rows to show: the newest true positives first when the newest runs
 *  hold fewer of them than the block can show, then the newest of the rest,
 *  worst verdict first. The sort is stable, so newer runs stay above older
 *  ones of the same verdict. */
export function worstFirst(newest: InvestigationRow[], truePositives: InvestigationRow[] = []): InvestigationRow[] {
  const seen = new Set<string>();
  const merged: InvestigationRow[] = [];
  for (const r of [...truePositives.filter((r) => r.verdict === 'true_positive'), ...newest]) {
    if (seen.has(r.id)) continue;
    seen.add(r.id);
    merged.push(r);
  }
  return merged
    .map((r, i) => ({ r, i }))
    .sort((a, b) => rankOf(a.r.verdict) - rankOf(b.r.verdict) || a.i - b.i)
    .map(({ r }) => r)
    .slice(0, HOST_INVESTIGATIONS_SHOWN);
}

/** The Investigations list, filtered on the machine, over all time or over
 *  the window of the host page. */
export function investigationsHref(
  entityKey: string,
  label?: string | null,
  range: 'all' | '24h' | '7d' | HostWindow = 'all',
): string {
  const p = new URLSearchParams();
  p.set('entity', entityKey);
  if (label?.trim()) p.set('entity_label', label.trim());
  // The window of the page: a preset, or the two bounds of a custom window
  // (lane D2).
  if (typeof range === 'string') p.set('range', range);
  else for (const [k, v] of Object.entries(range.params)) p.set(k, v);
  return `/investigations?${p.toString()}`;
}

/** The start of a host page window, as ISO. */
export function windowSince(range: '24h' | '7d', now = Date.now()): string {
  return new Date(now - (range === '7d' ? 7 : 1) * 86_400_000).toISOString();
}

/** The hover text of a row time: the event and the investigation, in UTC. */
export function rowTimeTitle(inv: Pick<InvestigationRow, 'eventAt' | 'ts'>): string | undefined {
  // The tooltip of an absolute time states the local time with its zone
  // (round 3, T3). It follows the time that the row shows.
  if (!inv.eventAt) return inv.ts ? `Investigated ${utcStamp(inv.ts)}. ${localTitle(inv.ts)}.` : undefined;
  return inv.ts
    ? `Event ${utcStamp(inv.eventAt)}. ${localTitle(inv.eventAt)}. Investigated ${utcStamp(inv.ts)}.`
    : `Event ${utcStamp(inv.eventAt)}. ${localTitle(inv.eventAt)}.`;
}

/** "7 investigations name this host. 6 reached a true positive verdict." */
export function investigationsCountLine(total: number, truePositives: number): string {
  if (total === 0) return 'No investigation names this host.';
  const head = `${plural(total, 'investigation')} ${total === 1 ? 'names' : 'name'} this host.`;
  if (truePositives === 0) return `${head} None reached a true positive verdict.`;
  return `${head} ${truePositives.toLocaleString()} reached a true positive verdict.`;
}

/** The true positives of the host, split (DC5, round "decide once"): "139
 *  investigations name this host. 51 reached a true positive verdict. 3 wait.
 *  46 are in a decided campaign: <campaign>. 2 are superseded." The count that
 *  waits wears the danger color. The count in a decided campaign reads neutral
 *  and links to the campaign. On production the whole line read red for 51
 *  true positives, and each of them was in a closed campaign. */
export function TruePositiveSplit({ total, parts }: { total: number; parts: TruePositiveParts }) {
  const head = `${plural(total, 'investigation')} ${total === 1 ? 'names' : 'name'} this host.`;
  const reached = `${parts.total.toLocaleString()} reached a true positive verdict.`;
  return (
    <span data-testid="host-tp-split">
      {head} {reached}
      {partPhrases(parts).map((part) => (
        <Fragment key={part.key}>
          {' '}
          <span data-part={part.key} className={partTone(part)}>
            {part.key === 'decided' && parts.campaigns.length > 0 ? (
              <>
                {`${part.n.toLocaleString()} ${part.n === 1 ? 'is' : 'are'} in ${parts.campaigns.length > 1 ? 'decided campaigns' : 'a decided campaign'}: `}
                {parts.campaigns.map((c, i) => (
                  <Fragment key={c.id}>
                    {i > 0 && ', '}
                    <Link
                      data-testid="host-tp-decided-campaign"
                      to={`/campaigns/${c.id}`}
                      title={`${plural(c.investigations, 'true positive investigation')} of this host. State: ${c.state}.`}
                      className="text-accent hover:underline"
                    >
                      {c.title}
                    </Link>
                  </Fragment>
                ))}
                .
              </>
            ) : (
              part.text
            )}
          </span>
        </Fragment>
      ))}
    </span>
  );
}

/** The read behind the block, for the block and the hero line. Each answer
 *  carries the key it answers for: useAsync keeps the last answer while the
 *  next one loads. */
export function useHostInvestigations(entityKey: string, win?: HostWindow) {
  return useAsync(
    async () => {
      if (!entityKey) return null;
      // The page window bounds the time of the event, the clock of the
      // Investigations list (dogfood 2026-11-17, AB1 and AB2). The parts of
      // the true positives are the count that waits and the count in a
      // decided campaign (round "decide once", DC5). A custom window sends
      // its end too (lane D2).
      const { since, until } = win ? win.query() : { since: undefined, until: undefined };
      const list = await listInvestigations({
        entity: entityKey,
        since,
        until,
        limit: HOST_INVESTIGATIONS_SHOWN,
        tpParts: true,
      });
      // A second read only when true positives exist that the newest runs
      // do not show. The count and the total stay those of the first read.
      const shownTp = list.rows.filter((r) => r.verdict === 'true_positive').length;
      const wantTp = Math.min(list.truePositives, HOST_INVESTIGATIONS_SHOWN);
      const tps =
        shownTp < wantTp
          ? (
              await listInvestigations({
                entity: entityKey,
                since,
                until,
                verdict: ['true_positive'],
                limit: HOST_INVESTIGATIONS_SHOWN,
              }).catch(() => null)
            )?.rows ?? []
          : [];
      return {
        key: entityKey,
        windowKey: win?.key ?? null,
        win: win ?? null,
        list: { ...list, rows: worstFirst(list.rows, tps) },
      };
    },
    [entityKey, win?.key],
    { refetchInterval: 300_000 },
  );
}

export type HostInvestigationsRead = ReturnType<typeof useHostInvestigations>;

/** The verdict mark of one row, by the rule of the verdict cell of the
 *  Investigations list. A failed run, status error with no verdict, read
 *  "Untriaged" here and "Failed" on the list (walk of production 2026-11-23,
 *  P3). A pipeline fallback and a stopped run read "Failed", and a run in
 *  progress reads "Running". */
export function HostRowVerdict({ inv }: { inv: InvestigationRow }) {
  if (inv.fallback) return <PipelineErrorChip />;
  if (inv.verdict !== 'untriaged') return <VerdictPill verdict={inv.verdict} conf={inv.conf} />;
  if (inv.status === 'running') {
    return <span className="flex-none text-meta text-faint">{noVerdictText(inv)}</span>;
  }
  if (isFailedStatus(inv.status)) return <PipelineErrorChip hint={noVerdictText(inv)} />;
  return <VerdictPill verdict={inv.verdict} conf={inv.conf} />;
}

/** The window of the block in the form of the other host panels: "Last
 *  24h", "Last 7d", or "At any age" (HostKpis windowNote, shell-w10). */
function windowNoteOf(win: HostWindow | null | undefined): string {
  return win ? win.note : 'At any age';
}

export function HostInvestigations({
  entityKey,
  label,
  read,
  className = 'mb-3',
}: {
  /** Any key of the machine: its machine key, an address or a name. */
  entityKey: string;
  /** The name of the machine, for the filter chip on the list. */
  label?: string | null;
  read: HostInvestigationsRead;
  className?: string;
}) {
  const data = read.data && read.data.key === entityKey ? read.data.list : null;
  // The head names the window of the rows on screen in the form of the
  // other host panels: a note "Last 24h", and the count as the badge of the
  // head. The title read "Investigations on this host · 24h · 0" (review
  // 2026-12-06, shell-w10).
  const win = read.data?.win ?? null;
  const title = 'Investigations on this host';
  // An empty window is one line: the title and the sentence, with no panel
  // body (review 2026-12-05, system-19).
  if (data && win && data.total === 0) {
    return (
      <Panel className={className}>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5">
          <ShieldAlert size={14} aria-hidden className="flex-none text-faint" />
          <span data-testid="host-investigations-title" className="text-body font-semibold text-text-2">
            {title}
          </span>
          <span data-testid="host-investigations-count" className="min-w-0 break-words text-body text-dim">
            {`No investigation of this host judges an event of the ${win.label}.`}
          </span>
        </div>
      </Panel>
    );
  }
  return (
    <Panel className={className}>
      <PanelHeader
        title={
          <span data-testid="host-investigations-title">{title}</span>
        }
        count={data ? data.total : read.error ? undefined : null}
        // The window shows with the read: before it, the block knows no
        // window and would state "At any age".
        note={read.data ? <span data-testid="host-investigations-window">{windowNoteOf(win)}</span> : undefined}
        right={
          data && data.total > 0 ? (
            <Link
              data-testid="host-investigations-all"
              to={investigationsHref(entityKey, label, win ?? 'all')}
              className="text-meta font-semibold text-accent hover:underline"
            >
              {data.total === 1 ? 'Open the investigation' : `Open the ${data.total.toLocaleString()} investigations`}
            </Link>
          ) : undefined
        }
      />
      {!data ? (
        read.error && !read.loading ? (
          <div
            data-testid="host-investigations-error"
            className="flex flex-wrap items-center gap-3 px-4 py-3 text-body text-dim"
          >
            <span>This page could not read the investigations of this host.</span>
            <Button onClick={read.refetch} icon={<RotateCw size={11} aria-hidden />}>
              Retry
            </Button>
          </div>
        ) : (
          <LoadingState label="Reading the investigations" />
        )
      ) : (
        <>
          <div
            data-testid="host-investigations-count"
            className={`px-4 pt-3 text-body ${data.truePositives > 0 && !data.truePositiveParts ? 'text-danger' : 'text-text-2'} ${data.rows.length ? '' : 'pb-3'}`}
          >
            {win && data.total === 0 ? (
              `No investigation of this host judges an event of the ${win.label}.`
            ) : data.truePositiveParts && data.truePositives > 0 ? (
              <TruePositiveSplit total={data.total} parts={data.truePositiveParts} />
            ) : (
              investigationsCountLine(data.total, data.truePositives)
            )}
          </div>
          {data.rows.length > 0 && (
            <ul className="flex flex-col gap-1.5 px-4 pb-3 pt-2">
              {data.rows.map((inv) => (
                <li key={inv.id}>
                  <Link
                    data-testid="host-investigation-row"
                    to={`/investigation/${encodeURIComponent(inv.id)}`}
                    className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-panel border border-border bg-surface-2 px-3 py-2 hover:border-accent lg:flex-nowrap"
                  >
                    {/* Under the lg width the name has a line of its own. It
                        was 0 px wide beside the time and the verdict at 390 px. */}
                    <span className="min-w-0 flex-1 break-words text-body text-text max-lg:basis-full">
                      {inv.name || 'Investigation'}
                    </span>
                    {/* The time of the event that the investigation judges,
                        the time the Investigations list shows. The row showed
                        the time of the investigation (dogfood 2026-11-17, AB2). */}
                    <span
                      data-testid="host-investigation-when"
                      className="flex-none font-mono text-micro text-faint"
                      title={rowTimeTitle(inv)}
                    >
                      {inv.eventAt || inv.ts ? absTime(inv.eventAt || inv.ts || '') : (inv.eventWhen || inv.when)}
                    </span>
                    <HostRowVerdict inv={inv} />
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </Panel>
  );
}
