import { useId } from 'react';
import { Panel } from '../Panel';
import { SkeletonRows } from '../States';
import { TimeText } from '../TimeText';
import { NavArrow } from '../ui/NavArrow';
import { SectionHead } from '../ui/SectionHead';
import { UtcTime } from '../UtcTime';

// What soc-ai did with no person, in the range of the page (plan 1.7.0-rc2,
// P-03 and P-04). `CountsLine` opens the list. The list reads no API.

export const BY_ITSELF_TITLE = 'What soc-ai did by itself';
export const BY_ITSELF_EMPTY = 'soc-ai did no work by itself in this range.';
/** The words of a row whose time soc-ai did not store. */
export const BY_ITSELF_NO_TIME = 'No exact time';

export interface ByItselfLink {
  /** The words of the link, "Open Campaigns". */
  label: string;
  to: string;
}

export interface ByItselfRow {
  id: string;
  /** The newest time of the work, ISO UTC. Null when soc-ai stored none. */
  newestAt: string | null;
  /** The work, "Automatic acknowledge". */
  work: string;
  /** What came of it, in one or two sentences. */
  result: string;
  link?: ByItselfLink | null;
}

export interface ByItselfListProps {
  /** The `controls` of the button of `CountsLine`. */
  id: string;
  /** One sentence for the range: "Last 7 days. soc-ai investigated 23 alerts." */
  summary?: string | null;
  /** Null until the first read lands. An empty list is the zero state. */
  rows: readonly ByItselfRow[] | null;
  /** What the list cannot say, in one or two sentences. */
  limit?: string | null;
  /** A sentence about a failed read. It takes the place of the rows. */
  error?: string | null;
  /** The link at the right of the heading, "Open Notifications". */
  more?: ByItselfLink | null;
  className?: string;
}

// The time is the start of an investigation or a hunt, so no column says
// "Finished".
const COLUMNS = ['Newest', 'Work', 'Result', 'Open'] as const;
/** The columns of a wide page. A row of a narrow page is a stack. */
const GRID =
  'lg:grid lg:grid-cols-[10rem_11rem_minmax(0,1fr)_11rem] lg:gap-x-4';

export function ByItselfList({ id, summary, rows, limit, error, more, className }: ByItselfListProps) {
  const titleId = useId();
  return (
    <section id={id} aria-labelledby={titleId} data-testid="by-itself-list" className={className}>
      <Panel>
        <SectionHead
          framed
          title={BY_ITSELF_TITLE}
          titleId={titleId}
          note={summary ? <TimeText text={summary} /> : undefined}
          actions={more ? <NavArrow to={more.to}>{more.label}</NavArrow> : undefined}
        />
        {error ? (
          <p role="status" data-testid="by-itself-error" className="px-4 py-3 text-meta text-text-2">
            {error}
          </p>
        ) : rows === null ? (
          <SkeletonRows label="Reading what soc-ai did by itself" rows={3} />
        ) : rows.length === 0 ? (
          <p data-testid="by-itself-empty" className="px-4 py-3 text-meta text-dim">
            {BY_ITSELF_EMPTY}
          </p>
        ) : (
          // The roles stay on the elements: a table that CSS draws as a grid
          // loses its own roles in some browsers.
          <table role="table" aria-labelledby={titleId} className="block w-full text-left text-meta">
            <thead role="rowgroup" className="sr-only lg:not-sr-only lg:block">
              <tr role="row" className={`${GRID} lg:border-b lg:border-border-2 lg:px-4 lg:py-1.5`}>
                {COLUMNS.map((c) => (
                  <th key={c} role="columnheader" scope="col" className="label-caps p-0 lg:last:text-right">
                    {c}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody role="rowgroup" className="block">
              {rows.map((row) => (
                <tr
                  key={row.id}
                  role="row"
                  data-testid="by-itself-row"
                  className={`flex flex-col gap-0.5 border-b border-border-2 px-4 py-2 last:border-b-0 ${GRID}`}
                >
                  <td role="cell" className="p-0 text-dim">
                    {row.newestAt ? (
                      <UtcTime className="font-mono" iso={row.newestAt} seconds={false} />
                    ) : (
                      BY_ITSELF_NO_TIME
                    )}
                  </td>
                  <td role="cell" className="p-0 font-medium text-text">
                    {row.work}
                  </td>
                  <td role="cell" className="min-w-0 p-0 text-text-2 [overflow-wrap:anywhere]">
                    <TimeText text={row.result} />
                  </td>
                  <td role="cell" className="p-0 lg:text-right">
                    {row.link && <NavArrow to={row.link.to}>{row.link.label}</NavArrow>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {limit && !error && rows !== null && (
          <p data-testid="by-itself-limit" className="border-t border-border-2 px-4 py-2 text-meta text-dim">
            <TimeText text={limit} />
          </p>
        )}
      </Panel>
    </section>
  );
}
