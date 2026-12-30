import { Link } from 'react-router-dom';

import { getObservations, type EntityObservation } from '../lib/api';
import { useChatActionRefresh } from '../lib/chatActions';
import { plainEvidence } from '../lib/hostDossier';
import { kindLabel, sourceLabel, sourceTitle } from '../lib/kinds';
import { anchoredSummary } from '../lib/observationWords';
import { plural } from '../lib/plural';
import { isZScore, statisticSentence, summaryStatesStatistic } from '../lib/statistics';
import { ago, timeTitle } from '../lib/timeRange';
import type { HostWindow } from '../lib/hostWindow';
import {
  CHIP_IN_LEAD,
  CHIP_NO_LEAD,
  CHIP_SWEEPS,
  CHIP_TYPE,
  COUNT_OBSERVATIONS,
  LEAD_RULE,
  OBSERVATION_STATISTIC,
  SIGHTING_HALF_WEIGHT,
  UNREAD_DOT,
} from '../lib/tooltips';
import { useAsync } from '../lib/useAsync';
import { Panel } from './Panel';
import { SectionHead } from './ui/SectionHead';
import { LoadingState } from './States';
import { TimeText } from './TimeText';

// ---------------------------------------------------------------------------
// Observations on one host, from every source.
//
// The profile layer, the catalog, the alert layer and hunt findings each wrote
// to their own table before the spine. One host then had three partial stories
// and no list. One table holds all observations now, and this panel is where a
// repeated single signal is visible before it forms a lead.
// ---------------------------------------------------------------------------

const DAYS = 7;

// "live weight decays with a 48 h half-life" named the scoring machinery in
// analyst text (dogfood 2026-10-06). The sentence says what it means, in the
// words of lib/tooltips.ts that the lead page reads too.
const WEIGHT_TITLE = `The weight of this observation now, from 0.00 to its weight at first sighting. ${SIGHTING_HALF_WEIGHT} ${LEAD_RULE}`;

/** The header note: what the weight means, in one plain sentence. */
export const WEIGHT_NOTE = `all sources · ${SIGHTING_HALF_WEIGHT.charAt(0).toLowerCase()}${SIGHTING_HALF_WEIGHT.slice(1, -1)}`;

function Row({ observation }: { observation: EntityObservation }) {
  return (
    <li
      data-testid={`observation-${observation.id}`}
      className="flex flex-wrap items-center gap-x-2.5 gap-y-1 px-4 py-2.5 text-body"
    >
      <span
        className="font-mono text-micro text-dim"
        title={observation.born_at ? timeTitle(observation.born_at) : undefined}
      >
        {ago(observation.born_at)}
      </span>
      {/* One chip, one word. A shadow row read "shadow" beside "candidate",
          and "candidate" is a status that writes nothing. */}
      <span
        className={
          observation.shadow
            ? 'rounded-chip border px-1.5 py-px text-micro'
            : 'rounded-chip border border-border-faint px-1 py-px text-micro text-faint'
        }
        style={
          observation.shadow
            ? { color: '#d29922', borderColor: 'rgba(210,153,34,.35)' }
            : undefined
        }
        title={sourceTitle(observation.source, observation.shadow)}
      >
        {sourceLabel(observation.source, observation.shadow)}
      </span>
      <span
        className="rounded-chip border border-border-strong bg-surface-2 px-1.5 py-px text-micro text-text-2"
        title={CHIP_TYPE}
      >
        {kindLabel(observation.kind, observation.kind_label)}
      </span>
      {/* Under the lg width the sentence has a line of its own. It was 10 px
          wide beside the chips and the weight at 390 px. */}
      <span data-testid={`observation-text-${observation.id}`} className="min-w-0 flex-1 text-text-2 max-lg:basis-full">
        <TimeText text={plainEvidence(anchoredSummary(observation.summary ?? '', observation.born_at))} />
        {/* The statistic the row carries. A row written before it existed
            states none. */}
        {/* A z score stays out of the line: the summary states the count and
            the expected count. "A residual z of -52.0" asked the analyst to
            know what a residual z is (dogfood 2026-10-19, R4 STE). */}
        {/* So does a statistic that the summary states (HHC-15). */}
        {!isZScore(observation.statistic) &&
          !summaryStatesStatistic(
            observation.summary,
            observation.statistic,
            observation.statistic_value,
            observation.baseline_value,
          ) &&
          statisticSentence(
          observation.statistic,
          observation.statistic_value,
          observation.baseline_value,
        ) && (
          <span
            className="block text-meta text-dim"
            data-testid={`observation-statistic-${observation.id}`}
            title={OBSERVATION_STATISTIC}
          >
            {statisticSentence(
              observation.statistic,
              observation.statistic_value,
              observation.baseline_value,
            )}
          </span>
        )}
      </span>
      {observation.occurrences > 1 && (
        <span className="text-micro text-dim" title={CHIP_SWEEPS} data-testid={`observation-sweeps-${observation.id}`}>
          seen on {plural(observation.occurrences, 'sweep')}
          {observation.first_seen_at ? `, first seen ${ago(observation.first_seen_at)}` : ''}
        </span>
      )}
      <span className="font-mono text-micro text-dim" title={WEIGHT_TITLE}>
        weight {observation.weight_now.toFixed(2)}
      </span>
      {observation.shadow && !observation.read && (
        <span className="text-micro" style={{ color: '#d29922' }} title={UNREAD_DOT}>
          shadow hit · unread
        </span>
      )}
      {observation.lead_id !== null ? (
        <Link
          to={`/leads/${observation.lead_id}`}
          title={CHIP_IN_LEAD}
          className="text-meta text-accent hover:underline"
        >
          in lead {observation.lead_id}
        </Link>
      ) : (
        <span className="text-meta text-faint" title={CHIP_NO_LEAD}>
          not yet in a lead
        </span>
      )}
    </li>
  );
}

/** "last 7 days", "last 24 hours": the window of the panel in words. */

/** "24h", "7d": the window of the panel in the short form of the page. */
function shortWindow(days: number): string {
  return days === 1 ? '24h' : `${days}d`;
}

function windowLabel(days: number): string {
  return days === 1 ? 'last 24 hours' : `last ${days} days`;
}

/** A read of the observations that the page already holds. */
export interface ObservationsRead {
  /** The rows and the days they answer for. Null while the read is in work.
   *  `win` is the page window of the rows, when the page has one. */
  data: { days: number; observations: EntityObservation[]; win?: HostWindow | null } | null;
  error: Error | null;
}

export function HostObservations({
  entityKey,
  noun = 'host',
  className = 'mt-4',
  days = DAYS,
  win,
  read,
}: {
  entityKey: string;
  /** The word for the thing the panel is mounted on. A user account is not a
   *  host, and the heading said host on both. */
  noun?: string;
  className?: string;
  /** The days the panel reads. The host page passes the window of its 24h
   *  and 7d buttons (dogfood 2026-11-17, AB1). */
  days?: number;
  /** The window of the page (lib/hostWindow.ts). With it the panel reads the
   *  observations of the window and names it (lane D2). */
  win?: HostWindow;
  /** The read of the page, when the page holds the same rows. The panel then
   *  sends no read of its own. The host page sent the same read twice. */
  read?: ObservationsRead;
}) {
  const readDays = win ? win.days : days;
  const own = useAsync(
    () =>
      read
        ? Promise.resolve(null)
        : (win ? getObservations(entityKey, win.days, win.query()) : getObservations(entityKey, days)).then(
            (res) => ({ days: readDays, observations: res.observations, win: win ?? null }),
          ),
    [entityKey, win ? win.key : days, read === undefined],
    { refetchInterval: read ? undefined : 300_000 },
  );
  // A chat card can change the verdict and the lead of a row. The page that
  // holds the read sends it again itself.
  useChatActionRefresh(() => {
    if (!read) own.refetch();
  });
  const data = read ?? own;
  // The label states the window of the rows it shows, not the one just asked
  // for while the read is in flight.
  const shownDays = data.data?.days ?? readDays;
  const shownWin = data.data ? (data.data.win ?? null) : (win ?? null);
  const note = shownWin ? shownWin.note : `Last ${shortWindow(shownDays)}`;
  const label = shownWin ? shownWin.label : windowLabel(shownDays);
  const rows = data.data?.observations ?? [];
  // The head is the framed SectionHead: the title, the count of the rows and
  // the window in the note role (review 2026-12-06, round 4, fC). The title
  // held the window and the count as one string.
  const head = (divider: boolean) => (
    <SectionHead
      framed
      divider={divider}
      title={<span title={COUNT_OBSERVATIONS}>{`Observations on this ${noun}`}</span>}
      count={data.data ? rows.length : null}
      // The form of the notes of the other panels of the page: "Peers  Last
      // 24h". The panel said "Last 24 hours" for the same window (walk
      // 2026-12-06, shell-w10).
      note={note}
      actions={
        divider ? (
          <span data-testid="observations-weight-note" className="text-micro text-dim" title={WEIGHT_TITLE}>
            {WEIGHT_NOTE}
          </span>
        ) : undefined
      }
    />
  );
  // An empty window has no panel body: the head and one sentence under it
  // (review 2026-12-05, system-19).
  if (data.data && rows.length === 0) {
    return (
      <Panel className={className}>
        {head(false)}
        <div data-testid="observations-empty" className="-mt-1 px-4 pb-3">
          <span className="min-w-0 break-words text-body text-dim">
            No observations on this {noun} in the {label}.{' '}
            <Link to="/operate#catalog" className="text-accent hover:underline">
              The Status page shows the analytics that could not score it.
            </Link>
          </span>
        </div>
      </Panel>
    );
  }
  return (
    <Panel className={className}>
      {head(true)}
      {!data.data ? (
        data.error ? (
          <div className="px-4 py-3 text-body text-dim">
            Could not read the observations.
          </div>
        ) : (
          <LoadingState label="Reading the observations" />
        )
      ) : rows.length === 0 ? (
        <div className="px-4 py-3 text-body text-dim">
          No observations on this {noun} in the {label}.{' '}
          <Link to="/operate#catalog" className="text-accent hover:underline">
            The Status page shows the analytics that could not score it.
          </Link>
        </div>
      ) : (
        <ul className="divide-y divide-border-faint">
          {rows.map((observation) => (
            <Row key={observation.id} observation={observation} />
          ))}
        </ul>
      )}
    </Panel>
  );
}
