import { Fragment, useState } from 'react';
import { ChevronRight, ExternalLink } from 'lucide-react';
import type { TimelineStep } from '../lib/types';
import { plural } from '../lib/plural';
import { Button } from './ui/Button';
import { INLINE_LINK } from './ui/NavArrow';

/** The rows of one table page. */
export const STEP_ROWS_PAGE = 10;

/** The fields that lead the table when a row holds them, in this order. */
const LEAD_FIELDS = [
  '@timestamp',
  'ts',
  'timestamp',
  'event.dataset',
  'source.ip',
  'source.port',
  'destination.ip',
  'destination.port',
  'network.transport',
  'http.uri',
  'dns.query.name',
  'ssl.server_name',
  'rule.name',
];
const LEAD_MAX = 4;
/** A value longer than this wraps in its cell. A shorter one keeps one line. */
const LONG_VALUE = 24;

/** The columns of the table: the lead fields that a row holds, else the first
 *  fields of the first row. Each row shows all of its fields on a press. */
export function leadColumns(rows: NonNullable<TimelineStep['rows']>): string[] {
  const present = new Set(rows.flatMap((r) => Object.keys(r.fields)));
  const cols = LEAD_FIELDS.filter((f) => present.has(f)).slice(0, LEAD_MAX);
  for (const key of Object.keys(rows[0]?.fields ?? {})) {
    if (cols.length >= LEAD_MAX) break;
    if (!cols.includes(key)) cols.push(key);
  }
  return cols;
}

/** The sentences of the bounds that apply to the rows of a step, or none. */
export function stepRowsBounds(
  step: Pick<TimelineStep, 'rows' | 'rowsSeen' | 'rowsFound' | 'rowsFoundAtLeast' | 'rowsBound'>,
): string[] {
  const shown = step.rows?.length ?? 0;
  const seen = step.rowsSeen ?? shown;
  const out: string[] = [];
  if (step.rowsFound != null && step.rowsFound > seen) {
    const bound = step.rowsFoundAtLeast ? 'at least ' : '';
    out.push(`The tool found ${bound}${plural(step.rowsFound, 'record')}. The model saw ${seen} of them.`);
  }
  if (step.rowsBound != null && seen > shown) {
    out.push(`This page shows the first ${shown} of the ${seen} rows that the model saw.`);
  }
  return out;
}

/** The rows that a tool returned to the model for one step of the timeline
 *  (review 1, F1). A paged table with the lead fields. A press on a row
 *  shows all of its fields. A long value wraps and is never cut. A row with
 *  a document id opens the document. The link opens the same query on the
 *  Hunt page of Security Onion when the server knows the grid address. */
export function StepRows({
  step,
  citedIds,
  onOpenDocument,
}: {
  step: TimelineStep;
  citedIds?: ReadonlySet<string>;
  onOpenDocument?: (id: string) => void;
}) {
  const rows = step.rows ?? [];
  const [page, setPage] = useState(0);
  const [openRow, setOpenRow] = useState<number | null>(null);
  const pages = Math.max(1, Math.ceil(rows.length / STEP_ROWS_PAGE));
  const at = Math.min(page, pages - 1);
  const slice = rows.slice(at * STEP_ROWS_PAGE, (at + 1) * STEP_ROWS_PAGE);
  const cols = rows.length > 0 ? leadColumns(rows) : [];
  const bounds = stepRowsBounds(step);
  const huntLink = step.huntUrl ? (
    <a
      href={step.huntUrl}
      target="_blank"
      rel="noopener noreferrer"
      data-testid="step-hunt-link"
      className={`inline-flex items-center gap-1 ${INLINE_LINK}`}
    >
      Open this query in Security Onion
      <ExternalLink size={12} aria-hidden />
    </a>
  ) : null;
  if (rows.length === 0) {
    return huntLink ? (
      <div data-testid="step-rows" className="text-meta">
        {huntLink}
      </div>
    ) : null;
  }
  return (
    <div data-testid="step-rows" className="space-y-2 text-meta">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <span className="font-medium text-text-2">
          {rows.length === 1 ? 'The row that the tool returned' : `The ${rows.length} rows that the tool returned`}
        </span>
        {huntLink}
      </div>
      {bounds.length > 0 && (
        <p data-testid="step-rows-bound" className="max-w-[80ch] text-dim">
          {bounds.join(' ')}
        </p>
      )}
      <div className="overflow-x-auto rounded-control border border-border bg-bg">
        <table className="w-full border-collapse text-left">
          <thead>
            <tr className="border-b border-border-faint">
              <th scope="col" className="w-6 px-2 py-1.5" aria-label="Fields" />
              {cols.map((c) => (
                <th key={c} scope="col" className="px-2 py-1.5 font-mono font-normal text-faint">
                  {c}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {slice.map((row, i) => {
              const n = at * STEP_ROWS_PAGE + i;
              const isOpen = openRow === n;
              const fields = Object.entries(row.fields);
              const cited = !!row.id && !!citedIds?.has(row.id);
              return (
                <Fragment key={n}>
                  <tr data-testid="step-row" data-cited={cited || undefined} className="border-b border-border-faint align-top last:border-b-0">
                    <td className="px-1 py-1">
                      <Button
                        variant="quiet"
                        size="sm"
                        aria-expanded={isOpen}
                        aria-label={isOpen ? `Hide the fields of row ${n + 1}` : `Show the ${fields.length} fields of row ${n + 1}`}
                        title={isOpen ? 'Hide the fields' : `Show all ${plural(fields.length, 'field')}`}
                        onClick={() => setOpenRow(isOpen ? null : n)}
                        icon={<ChevronRight size={13} className={`transition-transform duration-120 ${isOpen ? 'rotate-90' : ''}`} />}
                      />
                    </td>
                    {cols.map((c) => {
                      const value = row.fields[c] ?? '';
                      // A short value keeps its line: a narrow column broke
                      // "2020900" into two lines. A long value wraps.
                      return (
                        <td
                          key={c}
                          className={`px-2 py-1.5 font-mono text-text-2 ${value.length > LONG_VALUE ? '[overflow-wrap:anywhere]' : 'whitespace-nowrap'}`}
                        >
                          {value}
                        </td>
                      );
                    })}
                  </tr>
                  {isOpen && (
                    <tr data-testid="step-row-fields" className="border-b border-border-faint last:border-b-0">
                      <td colSpan={cols.length + 1} className="px-3 py-2">
                        <dl className="grid grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-[minmax(8rem,auto)_1fr]">
                          {fields.map(([k, v]) => (
                            <div key={k} className="contents">
                              <dt className="font-mono text-faint [overflow-wrap:anywhere]">{k}</dt>
                              <dd className="font-mono text-text-2 [overflow-wrap:anywhere]">{v}</dd>
                            </div>
                          ))}
                        </dl>
                        {row.id && onOpenDocument && (
                          <Button
                            variant="quiet"
                            size="sm"
                            className="-ml-2 mt-1"
                            data-testid="step-row-open"
                            onClick={() => onOpenDocument(row.id as string)}
                          >
                            {cited ? 'Open the document. The report cites it.' : 'Open the document'}
                          </Button>
                        )}
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
      {pages > 1 && (
        <div className="flex flex-wrap items-center gap-2 text-dim">
          <span data-testid="step-rows-page">
            Rows {at * STEP_ROWS_PAGE + 1} to {at * STEP_ROWS_PAGE + slice.length} of {rows.length}
          </span>
          <Button variant="secondary" size="sm" disabled={at === 0} onClick={() => setPage(at - 1)}>
            Previous
          </Button>
          <Button variant="secondary" size="sm" disabled={at >= pages - 1} onClick={() => setPage(at + 1)}>
            Next
          </Button>
        </div>
      )}
    </div>
  );
}
