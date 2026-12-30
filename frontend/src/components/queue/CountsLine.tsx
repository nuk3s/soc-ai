import { ChevronRight } from 'lucide-react';
import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { VERDICT_ORDER } from '../../lib/alertMetrics';
import { cn } from '../../lib/cn';
import type { Verdict } from '../../lib/types';
import { VERDICT } from '../../lib/tokens';
import { SkeletonBar } from '../States';
import { Button } from '../ui/Button';

// The counts of the alerts in one line above the list of Needs you (plan
// 1.7.0-rc2, P-01 to P-03). The line reads no API. The page passes the counts
// of its own time filter, and each link opens the list that gives the count.

/** One count. `atLeast` marks a minimum: the read was incomplete. */
export interface LineCount {
  n: number;
  atLeast?: boolean;
}

export interface VerdictCount extends LineCount {
  verdict: Verdict;
  /** The Alerts list with the filter that gives this count. */
  to: string;
}

export interface CountsLineData {
  groups: LineCount;
  events: LineCount;
  /** The Alerts list that holds the groups and the events. */
  alertsTo: string;
  /** The line puts them in the order of `VERDICT_ORDER`. */
  verdicts: readonly VerdictCount[];
}

export interface CountsLineByItself {
  /** What soc-ai did, "soc-ai closed 9 by itself". Null while the read is on
   *  its way. The words are the name of the button. */
  words: string | null;
  open: boolean;
  onToggle: () => void;
  /** The `id` of the `ByItselfList` that the button opens. */
  controls: string;
}

export interface CountsLineProps {
  /** The range of the page, "Last 7 days". */
  rangeLabel: string;
  /** Null until the first read lands. */
  data: CountsLineData | null;
  /** A sentence about a failed read. It replaces the counts when there are
   *  none, and it follows old counts. */
  error?: string | null;
  /** Absent when the page has no list to open. */
  byItself?: CountsLineByItself | null;
  className?: string;
}

/** The verdicts that hold a place while the counts load. */
const EXPECTED: readonly Verdict[] = VERDICT_ORDER.filter((v) => v !== 'inconclusive');

const verdictWords = (v: Verdict): string => (v === 'untriaged' ? 'no verdict' : VERDICT[v].label.toLowerCase());

/** The number in mono, with "at least" before a minimum. */
function Count({ count, first = false }: { count: LineCount | null; first?: boolean }) {
  // The bar has the width of a number, so no word moves when the count lands.
  if (!count) return <SkeletonBar width={16} />;
  return (
    <>
      {count.atLeast && (first ? 'At least ' : 'at least ')}
      <span className="font-mono font-semibold tabular-nums text-text">{count.n.toLocaleString('en-US')}</span>
    </>
  );
}

const noun = (count: LineCount | null, word: string): string => (count?.n === 1 ? word : `${word}s`);

const LINK = 'rounded-chip py-1 text-text-2 transition-colors duration-120 ease-out hover:text-text hover:underline';

function VerdictItem({ verdict, count, to }: { verdict: Verdict; count: LineCount | null; to?: string }) {
  const body: ReactNode = (
    <>
      <span
        aria-hidden
        className="mr-1.5 inline-block h-[7px] w-[7px] rounded-full align-middle"
        style={{ background: VERDICT[verdict].color }}
      />
      <Count count={count} /> {verdictWords(verdict)}
    </>
  );
  return (
    <li data-testid={`counts-line-${verdict}`}>
      {to ? (
        <Link to={to} className={LINK}>
          {body}
        </Link>
      ) : (
        <span className="py-1 text-dim">{body}</span>
      )}
    </li>
  );
}

function VerdictBar({ verdicts }: { verdicts: readonly VerdictCount[] }) {
  const total = verdicts.reduce((sum, v) => sum + v.n, 0);
  return (
    // The links beside the bar state the same counts in words, so a screen
    // reader does not read the bar.
    <span
      aria-hidden
      data-testid="counts-line-bar"
      className="flex h-1.5 w-12 flex-none overflow-hidden rounded-chip bg-surface-3"
    >
      {total > 0 &&
        verdicts.map((v) =>
          v.n > 0 ? (
            <span key={v.verdict} style={{ width: `${(v.n / total) * 100}%`, background: VERDICT[v.verdict].color }} />
          ) : null,
        )}
    </span>
  );
}

function ByItselfButton({ words, open, onToggle, controls }: CountsLineByItself) {
  if (words === null) {
    return (
      <span data-testid="counts-line-by-itself-loading" className="flex min-h-7 items-center">
        <span className="sr-only">Reading what soc-ai did by itself</span>
        <SkeletonBar width={168} />
      </span>
    );
  }
  return (
    // `aria-expanded` and the chevron give the state one time, so the words
    // stay the same in both states. The words wrap on a narrow page.
    <Button
      variant="quiet"
      data-testid="counts-line-by-itself"
      aria-expanded={open}
      aria-controls={open ? controls : undefined}
      onClick={onToggle}
      className="!h-auto min-h-7 min-w-0 max-w-full !flex-initial !whitespace-normal py-1 text-left"
      icon={
        <ChevronRight
          size={13}
          className={cn('text-faint transition-transform duration-120 ease-out', open && 'rotate-90')}
        />
      }
    >
      <span className="min-w-0 break-words">{words}</span>
    </Button>
  );
}

/** The range, the alert groups and events, the verdicts, and what soc-ai did
 *  by itself. One line on a wide page, and whole rows on a narrow page. */
export function CountsLine({ rangeLabel, data, error, byItself, className }: CountsLineProps) {
  const loading = !data && !error;
  const verdicts = data
    ? VERDICT_ORDER.flatMap((v) => data.verdicts.filter((c) => c.verdict === v)).filter(
        // The console sets no inconclusive verdict now, so the word shows only
        // when an older investigation has it.
        (c) => c.verdict !== 'inconclusive' || c.n > 0,
      )
    : [];
  return (
    <section
      aria-label={`Alert counts: ${rangeLabel}`}
      aria-busy={loading || undefined}
      data-testid="counts-line"
      data-tour="counts-line"
      className={cn(
        'flex min-h-11 flex-wrap items-center gap-x-4 gap-y-1 rounded-panel border border-border bg-surface-1 px-4 py-2 text-meta text-dim',
        className,
      )}
    >
      <span data-testid="counts-line-range">{rangeLabel}</span>
      {loading && <span className="sr-only">Counting the alerts</span>}
      {(data || loading) && (
        <>
          <AlertCounts data={data} />
          <span className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
            <VerdictBar verdicts={verdicts} />
            <ul aria-label="Alert groups by verdict" className="contents">
              {data
                ? verdicts.map((v) => <VerdictItem key={v.verdict} verdict={v.verdict} count={v} to={v.to} />)
                : EXPECTED.map((v) => <VerdictItem key={v} verdict={v} count={null} />)}
            </ul>
          </span>
        </>
      )}
      {error && (
        <span role="status" data-testid="counts-line-error" className="min-w-0 break-words text-text-2">
          {error}
        </span>
      )}
      {byItself && (
        // The button text starts at the left edge of the other rows.
        <div className={cn('flex min-w-0 max-w-full min-[1400px]:ml-auto', byItself.words !== null && '-ml-2.5')}>
          <ByItselfButton {...byItself} />
        </div>
      )}
    </section>
  );
}

/** The groups and the events of one list, so they are one link. */
function AlertCounts({ data }: { data: CountsLineData | null }) {
  const body = (
    <>
      <Count count={data?.groups ?? null} first /> alert {noun(data?.groups ?? null, 'group')},{' '}
      <Count count={data?.events ?? null} /> {noun(data?.events ?? null, 'event')}
    </>
  );
  return data ? (
    <Link to={data.alertsTo} data-testid="counts-line-alerts" className={LINK}>
      {body}
    </Link>
  ) : (
    <span className="py-1">{body}</span>
  );
}
