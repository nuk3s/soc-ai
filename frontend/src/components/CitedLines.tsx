import type { EventTimelineEntry } from '../lib/types';
import { cn } from '../lib/cn';
import { DocumentChip } from './DocumentDrawer';
import { UtcTime } from './UtcTime';

// The records that a verdict cites, one readable line for each record (plan
// 1.7.0-rc2, P-10). The page showed one bare id for each record, so the
// analyst had to open each one to learn what it was.

/** The facts of one cited record. An entry of the event timeline fits. */
export type CitedLineEntry = Pick<
  EventTimelineEntry,
  'id' | 'at' | 'dataset' | 'source' | 'destination' | 'host'
> & {
  /** What happened, "GET /index.html, status 200". */
  label?: string | null;
};

export interface CitedLinesProps {
  /** The ids that the verdict cites. */
  ids: readonly string[];
  /** The entries that the page holds. An entry with no cited id does not show. */
  entries: readonly CitedLineEntry[];
  /** The name of the list for a screen reader. */
  ariaLabel?: string;
  /** A time near the records, for the read of an id with no entry. */
  at?: string | null;
  /** The observation or the hunt that cites the records (`DocumentChip`). */
  observationId?: number | null;
  huntId?: string | null;
  className?: string;
}

const SOURCE_TYPES: ReadonlyMap<string, string> = new Map([
  ['sigma.alert', 'Sigma alert'],
  ['suricata.alert', 'Suricata alert'],
  ['zeek.conn', 'Connection'],
  ['zeek.dce_rpc', 'DCE-RPC'],
  ['zeek.dns', 'DNS'],
  ['zeek.file', 'File'],
  ['zeek.files', 'File'],
  ['zeek.http', 'HTTP'],
  ['zeek.kerberos', 'Kerberos'],
  ['zeek.notice', 'Zeek notice'],
  ['zeek.ntlm', 'NTLM'],
  ['zeek.rdp', 'RDP'],
  ['zeek.smb_files', 'SMB file'],
  ['zeek.smb_mapping', 'SMB share'],
  ['zeek.smtp', 'SMTP'],
  ['zeek.ssh', 'SSH'],
  ['zeek.ssl', 'TLS'],
  ['zeek.x509', 'TLS certificate'],
]);

/** The source type in the words of an analyst. A dataset with no words here
 *  shows its own name. */
export function sourceTypeWords(dataset: string): string {
  return SOURCE_TYPES.get(dataset) ?? dataset;
}

/** What happened, or null when the source type says it already. Some labels
 *  start with the words of the source type, "DNS query example.test" after
 *  "DNS". The line then drops those words from the label. */
function eventWords(entry: CitedLineEntry): string | null {
  // The server uses the dataset as the label of a record with no words of its
  // own.
  if (!entry.label || entry.label === entry.dataset) return null;
  const type = entry.dataset ? sourceTypeWords(entry.dataset) : '';
  if (!type || !entry.label.startsWith(type)) return entry.label;
  const rest = entry.label.slice(type.length);
  if (!rest) return null;
  // A longer word that starts with the source type is another word.
  return /^,?\s+\S/.test(rest) ? rest.replace(/^,?\s+/, '') : entry.label;
}

function endsWords(e: CitedLineEntry): string | null {
  if (e.source && e.destination) return `${e.source} to ${e.destination}`;
  if (e.source) return `from ${e.source}`;
  if (e.destination) return `to ${e.destination}`;
  return e.host ? `on ${e.host}` : null;
}

function LineWords({ entry }: { entry: CitedLineEntry }) {
  const ends = endsWords(entry);
  const label = eventWords(entry);
  // The commas are text, so the name of the control reads as a sentence part
  // and a copied line stays readable.
  return (
    <>
      <UtcTime className="font-mono text-dim" iso={entry.at} />
      {entry.dataset && `, ${sourceTypeWords(entry.dataset)}`}
      {ends && (
        <>
          , <span className="font-mono">{ends}</span>
        </>
      )}
      {/* Text of the network, shown whole. React escapes it. */}
      {label && (
        <>
          , <span className="text-text">{label}</span>
        </>
      )}
    </>
  );
}

const LINE =
  'max-w-full rounded-chip py-0.5 text-left text-meta text-text-2 [overflow-wrap:anywhere] ' +
  'transition-colors duration-120 ease-out hover:text-text hover:underline';

/** One line for each cited record, oldest first. A press opens the record. An
 *  id with no entry keeps its `DocumentChip`, after the lines. */
export function CitedLines({
  ids,
  entries,
  ariaLabel = 'Cited records',
  at,
  observationId,
  huntId,
  className,
}: CitedLinesProps) {
  const cited = [...new Set(ids)];
  if (cited.length === 0) return null;
  const byId = new Map(entries.map((e) => [e.id, e]));
  const lines = cited
    .flatMap((id) => byId.get(id) ?? [])
    .sort((a, b) => new Date(a.at).getTime() - new Date(b.at).getTime());
  const bare = cited.filter((id) => !byId.has(id));
  return (
    <ul aria-label={ariaLabel} data-testid="cited-lines" className={cn('flex min-w-0 flex-col gap-0.5', className)}>
      {lines.map((entry) => (
        <li key={entry.id} data-testid="cited-line" className="min-w-0">
          <DocumentChip
            id={entry.id}
            at={entry.at}
            observationId={observationId}
            huntId={huntId}
            label={<LineWords entry={entry} />}
            title="Open the record."
            className={LINE}
          />
        </li>
      ))}
      {bare.map((id) => (
        <li key={id} data-testid="cited-bare" className="min-w-0 [overflow-wrap:anywhere]">
          <DocumentChip id={id} at={at} observationId={observationId} huntId={huntId} />
        </li>
      ))}
    </ul>
  );
}
