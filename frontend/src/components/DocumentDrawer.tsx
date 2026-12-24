import { useEffect, useRef, useState, type ReactNode } from 'react';
import { X } from 'lucide-react';

import {
  ApiError,
  getEvent,
  isRequestTimeout,
  type EventDocument,
  type EventScope,
} from '../lib/api';
import { DemoRefusal, demoRefusal } from '../lib/demo';
import { citationWords } from '../lib/toolLabels';
import { useAsync } from '../lib/useAsync';
import { Drawer } from './Drawer';
import { LoadingInline, Spinner } from './States';
import { Button } from './ui/Button';

// ---------------------------------------------------------------------------
// One document from the grid, as the sensor wrote it.
//
// An evidence id is the proof an analytic works. Every surface that held one
// — the shadow-hit receipts, the lead timeline, a finding's citations — showed
// it as a dashed chip that did nothing, beside a comment saying the app had no
// document viewer. So the one thing that settles "did this analytic match the
// right thing" was the one thing an analyst could not read.
//
// The source is flattened to dotted keys and sorted. A raw JSON blob answers
// "what is in this document" only for the person who already knows the schema.
// ---------------------------------------------------------------------------

// One sentence for the aged-out note on each state of the drawer. It read
// "It may have aged out." here and "The document may have aged out." below
// (review 2026-12-12, round 3).
const NOT_FOUND = 'The grid holds no document with this id. The document may have aged out.';

/** The reason of a 404 when both windows around the event time answered with
 *  no hit, and the last search with no window did not answer in its short
 *  bound. The hint of the server names the window in days. On the range the
 *  chip of a document that aged out waited 12 s and said "Could not read the
 *  document." (round 3 of review 2026-12-12). */
const NOT_NEAR_REASON = 'not_found_near_event_time';
const NOT_NEAR =
  'The grid holds no document with this id near the event time. The document may have aged out.';

/** An empty id is not a document that aged out. A finding that cites nothing
 *  opened the drawer on an empty id, and the drawer blamed the grid. */
const NO_ID = 'No document id was given.';

const READ_FAILED = 'Could not read the document.';

/** The grid did not answer in the bound of the server, or the console stopped
 *  waiting. On the range 3 of 21 first reads answered 503 at the 12 s bound,
 *  and each loaded on a later press (round 3 of review 2026-12-12). */
const GRID_SLOW = 'The grid did not answer in time. The first read of a document can be slow.';

/** The reason of a 504 when soc-ai knew no time of the document, and the
 *  search with no window did not finish in the bound of the server. On the
 *  range the read waited 12 s and said "The grid did not answer in time." for
 *  a recent document and for a missing one (review 2026-12-13). The hint of
 *  the server states the bound and the next step. The step named the page of
 *  an investigation or a hunt, and showed for a chip on such a page (walk
 *  2026-12-13). It now names the Retry button below it. The server holds the
 *  same sentence with the bound (routes_events.unfinished_hint, held by
 *  tests/test_events_api.py). */
const SEARCH_UNFINISHED_REASON = 'document_search_unfinished';
const SEARCH_UNFINISHED =
  'The grid did not finish the search for this document. soc-ai does not know the time of the document, so the search had no time window. Press Retry. A second search can be faster.';

function gridWasSlow(error: Error | null): boolean {
  if (isRequestTimeout(error)) return true;
  return (
    error instanceof ApiError &&
    (error.reason === 'grid_unavailable' || error.status === 503 || error.status === 504)
  );
}

/** The state of a read that the grid did not answer, with a way to read again. */
function GridSlow({ onRetry }: { onRetry: () => void }) {
  return (
    <span data-testid="document-grid-slow" className="flex flex-col items-start gap-2">
      <span>{GRID_SLOW}</span>
      <Button onClick={onRetry}>Retry</Button>
    </span>
  );
}

/** The state of a search with no known time that did not finish. The text is
 *  the hint of the server. A later read can finish on a warm grid. */
function SearchUnfinished({ text, onRetry }: { text: string; onRetry: () => void }) {
  return (
    <span data-testid="document-search-unfinished" className="flex flex-col items-start gap-2">
      <span>{text || SEARCH_UNFINISHED}</span>
      <Button onClick={onRetry}>Retry</Button>
    </span>
  );
}

export const DOCUMENT_TITLE =
  'This is an Elasticsearch document id. Open it to read the document.';

/** One value, as one line. An array is joined, because one key with four rows
 *  under it reads as four separate facts. */
function scalar(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

function walk(value: unknown, prefix: string, out: Array<[string, string]>): void {
  if (Array.isArray(value)) {
    out.push([prefix, value.map(scalar).join(', ')]);
    return;
  }
  if (value !== null && typeof value === 'object') {
    for (const [key, inner] of Object.entries(value as Record<string, unknown>)) {
      walk(inner, prefix ? `${prefix}.${key}` : key, out);
    }
    return;
  }
  out.push([prefix, scalar(value)]);
}

/** The source object as dotted key and value pairs, sorted by key. */
export function flattenSource(
  source: Record<string, unknown> | null | undefined,
): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  walk(source ?? {}, '', out);
  return out.filter(([key]) => key !== '').sort((a, b) => a[0].localeCompare(b[0]));
}

function CopyJson({ source }: { source: Record<string, unknown> }) {
  const [copied, setCopied] = useState(false);
  // The clipboard API is undefined in an insecure context, and a plain-http
  // LAN install would otherwise get a button that silently does nothing.
  const canCopy = typeof navigator !== 'undefined' && !!navigator.clipboard;
  if (!canCopy) return null;
  return (
    <Button
      onClick={() => {
        navigator.clipboard
          .writeText(JSON.stringify(source, null, 2))
          .then(() => {
            setCopied(true);
            window.setTimeout(() => setCopied(false), 1500);
          })
          .catch(() => {});
      }}
    >
      {copied ? 'Copied' : 'Copy JSON'}
    </Button>
  );
}

/** A field that a report cites, for the drawer to show first. `label` is
 *  the field in words, `path` the raw path the model wrote, and `value` the
 *  value the run read. `valueTruncated` is true when the server cut the
 *  value at 2,000 characters. */
export interface CitedField {
  label: string;
  path: string;
  value: string | null;
  valueTruncated?: boolean;
}

/** The line under a cited value that the server cut. */
export const CITED_VALUE_CUT = 'The value is cut at 2,000 characters.';

/** The rows of the document that hold the cited field: a key with the same
 *  leaf, or the same value. The run stores a field under its own name, and
 *  the grid can name it another way (`zeek_http_status`, `http.status_code`). */
export function citedRows(rows: Array<[string, string]>, cited: CitedField): Set<string> {
  const leaf = cited.path.split('.').filter((p) => !/^\d+$/.test(p)).pop() ?? '';
  const value = (cited.value ?? '').trim();
  const out = new Set<string>();
  for (const [key, v] of rows) {
    const keyLeaf = key.split('.').pop() ?? '';
    if ((leaf && keyLeaf === leaf) || (value !== '' && v.trim() === value)) out.add(key);
  }
  return out;
}

function CitedBlock({ cited }: { cited: CitedField }) {
  return (
    <div
      data-testid="document-cited"
      className="mt-3 rounded-panel border border-accent/40 bg-accent/[.06] px-3 py-2"
    >
      <div className="text-micro text-faint">
        The report cites this field: <span className="font-semibold text-text-2">{cited.label}</span>
      </div>
      <div className="mt-0.5 break-all font-mono text-micro text-faint">{cited.path}</div>
      {cited.value != null && cited.value !== '' ? (
        <div
          data-testid="document-cited-value"
          className="mt-1.5 max-h-[240px] overflow-auto whitespace-pre-wrap break-all font-mono text-meta text-text-2"
        >
          {cited.value}
        </div>
      ) : (
        <div className="mt-1.5 text-meta text-dim">soc-ai stored no value for this field.</div>
      )}
      {cited.value != null && cited.value !== '' && cited.valueTruncated && (
        <div data-testid="document-cited-cut" className="mt-1 text-micro text-dim">
          {CITED_VALUE_CUT}
        </div>
      )}
    </div>
  );
}

function Body({ doc, cited }: { doc: EventDocument; cited?: CitedField }) {
  const rows = flattenSource(doc.source);
  const marked = cited ? citedRows(rows, cited) : new Set<string>();
  const firstMarked = useRef<HTMLLIElement | null>(null);
  useEffect(() => {
    firstMarked.current?.scrollIntoView?.({ block: 'center' });
  }, [doc]);
  const firstKey = rows.find(([key]) => marked.has(key))?.[0];
  return (
    <div className="p-4 text-body">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
        <span className="inline-flex items-center gap-1.5">
          <span className="text-micro text-faint">Dataset</span>
          <span className="font-mono text-meta text-text-2">{doc.dataset ?? 'unknown'}</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="text-micro text-faint">Timestamp</span>
          <span className="font-mono text-meta text-text-2">{doc.timestamp ?? 'unknown'}</span>
        </span>
        <span className="ml-auto">
          <CopyJson source={doc.source} />
        </span>
      </div>
      {rows.length === 0 ? (
        <div className="mt-3 text-dim">This document has no fields.</div>
      ) : (
        <ul data-testid="document-source" className="mt-3 divide-y divide-border-faint">
          {rows.map(([key, value]) => {
            const hit = marked.has(key);
            return (
            <li
              key={key}
              ref={key === firstKey ? firstMarked : undefined}
              data-cited={hit ? 'true' : undefined}
              className={`grid grid-cols-[minmax(0,34%)_minmax(0,1fr)] gap-3 py-1.5 ${hit ? 'bg-accent/[.08]' : ''}`}
            >
              <span
                data-testid="document-key"
                className="break-all font-mono text-meta text-faint"
              >
                {key}
              </span>
              <span className="whitespace-pre-wrap break-all font-mono text-meta text-text-2">
                {value}
              </span>
            </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

/** How long a read runs before the drawer says where the time goes. */
export const SLOW_READ_MS = 2000;

/** The read in progress. The grid can take 3 to 15 s for one raw event, and a
 *  still line of text read as a stuck drawer (dogfood 2026-10-06, W3). After
 *  two seconds a spinner and the source of the wait appear. */
function SlowRead() {
  const [slow, setSlow] = useState(false);
  useEffect(() => {
    const t = window.setTimeout(() => setSlow(true), SLOW_READ_MS);
    return () => window.clearTimeout(t);
  }, []);
  return slow ? (
    <span data-testid="document-slow" className="flex items-center gap-2">
      {/* The read goes to the grid, and the error of the drawer calls it the
          grid. The line said "from Security Onion" (walk 2026-12-13). */}
      <Spinner size={13} /> soc-ai reads the document from the grid.
    </span>
  ) : (
    <LoadingInline size={13}>Reading the document</LoadingInline>
  );
}

/** The scope of a read, with no empty key. A chip with no record reads with
 *  the id and the time alone, as before. */
function scopeOf(observationId?: number | null, huntId?: string | null): EventScope | null {
  const scope: EventScope = {};
  if (observationId != null) scope.observation = observationId;
  if (huntId) scope.hunt = huntId;
  return Object.keys(scope).length ? scope : null;
}

function readEvent(id: string, at: string | null | undefined, scope: EventScope | null) {
  if (scope) return getEvent(id, at ?? null, scope);
  return at ? getEvent(id, at) : getEvent(id);
}

/** The drawer for one document id. `documentId` null keeps it closed and reads
 *  nothing, so a chip can mount it and never fetch until it is clicked. */
export function DocumentDrawer({
  documentId,
  onClose,
  cited,
  at,
  observationId,
  huntId,
}: {
  documentId: string | null;
  onClose: () => void;
  /** The field a report cites. The drawer shows it first and marks its row. */
  cited?: CitedField;
  /** A time near the time of the document (lib/api.ts getEvent). */
  at?: string | null;
  /** The observation that cites the document. The server searches its span. */
  observationId?: number | null;
  /** The hunt that cites the document. The server searches its span. */
  huntId?: string | null;
}) {
  // An empty id reads nothing. GET /events/ is a route that answers 404 for a
  // reason that has nothing to do with this document.
  const blank = documentId !== null && documentId.trim() === '';
  const doc = useAsync(
    () =>
      documentId && documentId.trim()
        ? readEvent(documentId, at, scopeOf(observationId, huntId))
        : Promise.resolve(null),
    [documentId, at, observationId, huntId],
  );
  const data = doc.data;
  // A 404 on this route is an answer and not a fault. The grid ages documents
  // out, and an id that has aged out must read as a document that is gone.
  const gone =
    doc.error instanceof ApiError &&
    (doc.error.reason === 'event_not_found' || doc.error.status === 404);
  const notNear = doc.error instanceof ApiError && doc.error.reason === NOT_NEAR_REASON;
  const unfinished = doc.error instanceof ApiError && doc.error.reason === SEARCH_UNFINISHED_REASON;
  // A limit of the demo is no slow grid: the demo states its own reason.
  const refused = demoRefusal(doc.error);
  const slow = !gone && !unfinished && gridWasSlow(doc.error);
  return (
    <Drawer
      open={documentId !== null}
      onClose={onClose}
      // The name of the dialog is the word alone. The header holds the id
      // and the Close button, which are no part of the name.
      ariaLabel="Document"
      header={
        <>
          <span className="min-w-0 flex-1">
            <span className="block text-body font-semibold">Document</span>
            <span data-testid="document-id" className="block break-all font-mono text-micro text-faint">
              {documentId ?? ''}
            </span>
          </span>
          {/* The close button of the alert drawer. The drawer had none:
              only Escape and a press outside closed it (review 2026-12-06,
              triage-x13). */}
          <Button variant="quiet" onClick={onClose} aria-label="Close" icon={<X size={16} />} />
        </>
      }
    >
      {/* The cited field shows while the document loads, and when the grid
          no longer holds the document: the value is what the run read. */}
      {cited && (
        <div className="px-4 pt-1 text-body">
          <CitedBlock cited={cited} />
        </div>
      )}
      {!data ? (
        <div className="p-4 text-body text-dim">
          {blank ? (
            NO_ID
          ) : refused ? (
            <span className="flex flex-col items-start gap-2">
              <DemoRefusal text={refused} />
              <Button onClick={doc.refetch}>Retry</Button>
            </span>
          ) : notNear ? (
            <span data-testid="document-not-near">{doc.error?.message || NOT_NEAR}</span>
          ) : unfinished ? (
            <SearchUnfinished text={doc.error?.message ?? ''} onRetry={doc.refetch} />
          ) : slow ? (
            <GridSlow onRetry={doc.refetch} />
          ) : doc.error ? (
            gone ? NOT_FOUND : READ_FAILED
          ) : (
            <SlowRead key={documentId} />
          )}
        </div>
      ) : (
        <Body doc={data} cited={cited} />
      )}
    </Drawer>
  );
}

/** A field name and a colon at the start of a text: "event.dataset:" or
 *  "source.ip:". It is the syntax of a query, not of an id. */
const FIELD_SYNTAX = /^[A-Za-z_@][\w@-]*(?:\.[\w@-]+)+:/;

/** True when a citation can be a document id. A document id holds no space
 *  and no field syntax. A model can cite the query that it ran,
 *  "event.dataset:zeek.conn groupby destination.ip": that text is no id, and
 *  a press asked the grid for a document with it as its id, waited 12 s and
 *  failed (range walk 2026-12-12). */
export function isDocumentId(text: string): boolean {
  const t = text.trim();
  return t !== '' && !/\s/.test(t) && !FIELD_SYNTAX.test(t);
}

/** One evidence id, as a control that opens the document. Every surface that
 *  cites a document id mounts this, so one id behaves the same everywhere. */
export function DocumentChip({
  id,
  className,
  label,
  cited,
  title,
  at,
  observationId,
  huntId,
  struck = false,
}: {
  id: string;
  /** The record cites the document and the check did not resolve it. */
  struck?: boolean;
  /** A time near the time of the document: the time of the observation or
   *  of the hunt. The read searches a window around it (lib/api.ts getEvent). */
  at?: string | null;
  /** The observation that cites the document. The server searches the span
   *  of time that its documents can come from. */
  observationId?: number | null;
  /** The hunt that cites the document. The server searches its span. */
  huntId?: string | null;
  className?: string;
  /** The words of the control in place of the id, such as the name of a
   *  cited field. The id stays in the drawer. */
  label?: ReactNode;
  /** The field that the record cites: the drawer shows it first. */
  cited?: CitedField;
  title?: string;
}) {
  const [open, setOpen] = useState(false);
  // A model can cite a tool call, "t_query_events_oql BPFDoor groupby". It is
  // no document, so it reads in words from the one label map and opens
  // nothing. The tooltip keeps the tool name (dogfood 2026-11-17, AB5).
  const words = citationWords(id);
  if (words) {
    // The tool word is a word, in sans. The argument is data, in mono
    // (review 2026-12-06, L-H1). The chip row can set mono on its parent.
    const at = words.indexOf(': ');
    return (
      <span
        data-testid="citation-words"
        title={`The record cites a tool result: ${id}`}
        className={`font-sans text-meta ${struck ? 'text-faint line-through' : 'text-dim'}`}
      >
        {at > 0 ? (
          <>
            {words.slice(0, at + 1)} <span className="font-mono">{words.slice(at + 2)}</span>
          </>
        ) : (
          words
        )}
      </span>
    );
  }
  // A citation that is a query text, and no id, is plain data: no chip and
  // no press. Each query text takes a line of its own: two of them sat on one
  // line with a gap of 6 px and read as one string (range walk 2026-12-12,
  // round 4). `block` gives the line in running text, and `w-full` in a flex
  // row that wraps, such as the evidence row of a hunt finding.
  if (!isDocumentId(id)) {
    return (
      <span
        data-testid="citation-text"
        title="The record cites a query text. It is no document."
        className={`block w-full break-words font-mono text-meta ${struck ? 'text-faint line-through' : 'text-dim'}`}
      >
        {id}
      </span>
    );
  }
  return (
    <>
      <button
        type="button"
        title={title ?? DOCUMENT_TITLE}
        onClick={() => setOpen(true)}
        className={
          className ??
          // The look of a DataToken that is a link (design system, 2026-12-05).
          `rounded-chip bg-surface-3 px-1.5 font-mono text-meta transition-colors duration-120 ease-out hover:text-text ${
            struck ? 'text-faint line-through' : 'text-text-2 hover:underline'
          }`
        }
      >
        {label ?? id}
      </button>
      {/* Mounted only while it is open. `Drawer` registers with the modal stack
          before it renders, so a closed drawer left mounted would put every
          screen that cites a document inside the shell context. */}
      {open && (
        <DocumentDrawer
          documentId={id}
          cited={cited}
          at={at}
          observationId={observationId}
          huntId={huntId}
          onClose={() => setOpen(false)}
        />
      )}
    </>
  );
}
