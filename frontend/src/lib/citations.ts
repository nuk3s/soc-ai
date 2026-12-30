import { plural } from './plural';
import { citationWords, toolLabel } from './toolLabels';
import type { CitationCount } from './types';
import { utcTimesInText } from './timeRange';

// ---------------------------------------------------------------------------
// A cited field of an investigation report, in words.
//
// The cited evidence chips printed the raw path the model wrote:
// "alert.payload_printable", "community_id_events.0.zeek_http_status". A chip
// was a span that did nothing, and the payload that made the verdict was not
// on the page (review 2026-11-12, console finding 6). A chip now names the
// field in words, with its value when the value is short, and it opens the
// grid document that holds the field. The raw path stays in the tooltip.
// ---------------------------------------------------------------------------

/** The words for the leaf of a field path the model cites. */
const FIELD_WORDS: Record<string, string> = {
  payload_printable: 'Payload',
  payload: 'Payload',
  message: 'Message',
  rule_name: 'Rule name',
  signature_severity: 'Rule severity',
  metadata_tags: 'Rule tags',
  severity_label: 'Alert severity',
  alert_action: 'Alert action',
  event_action: 'Event action',
  classtype: 'Rule class',
  source_ip: 'Source address',
  source_port: 'Source port',
  destination_ip: 'Destination address',
  destination_port: 'Destination port',
  host_name: 'Host name',
  user_name: 'User name',
  dns_query: 'DNS query',
  dns_rcode_name: 'DNS answer code',
  zeek_conn_state: 'Connection state',
  zeek_conn_duration: 'Connection duration',
  zeek_conn_history: 'Connection history',
  zeek_conn_orig_bytes: 'Bytes sent',
  zeek_conn_resp_bytes: 'Bytes received',
  zeek_conn_service: 'Service',
  zeek_dns_query: 'DNS query',
  zeek_dns_rcode_name: 'DNS answer code',
  zeek_dns_qtype: 'DNS query type',
  zeek_ssl_server_name: 'TLS server name',
  zeek_ssl_ja3: 'JA3',
  zeek_ssl_ja3s: 'JA3S',
  zeek_ssl_established: 'TLS established',
  zeek_http_method: 'HTTP method',
  zeek_http_host: 'HTTP host',
  zeek_http_uri: 'HTTP URI',
  zeek_http_status: 'HTTP status',
  zeek_http_user_agent: 'User agent',
  zeek_files_mime_type: 'File type',
  zeek_files_sha256: 'File SHA-256',
  zeek_files_md5: 'File MD5',
  file_hash_sha256: 'File SHA-256',
  as_source: 'Alerts as source',
  as_destination: 'Alerts as destination',
  planes: 'Coverage planes',
};

/** What a field is, for a field that a reader can mix up with another. The
 *  alert severity and the severity of the rule metadata are two fields, and a
 *  card showed "High" beside "Informational" (round 3 part 2, P4). */
const FIELD_NOTES: Record<string, string> = {
  signature_severity:
    'The author of the rule writes this level in the rule metadata. It can differ from the alert severity.',
  severity_label: 'Security Onion records this level on the alert. It can differ from the rule metadata severity.',
};

/** The fields whose value the sender of the traffic writes as free text. A
 *  value that a sensor computes or observes, such as a hash, a JA3, a state
 *  or a byte count, is not one, and neither is the metadata of the rule. */
const SENDER_TEXT: ReadonlySet<string> = new Set([
  'payload',
  'payload_printable',
  'dns_query',
  'zeek_dns_query',
  'zeek_ssl_server_name',
  'zeek_http_host',
  'zeek_http_uri',
  'zeek_http_user_agent',
  'zeek_smb_name',
  'zeek_kerberos_service',
  'zeek_dce_rpc_endpoint',
  'zeek_dce_rpc_operation',
  'zeek_ssh_client',
]);

/** The same fields in the Suricata event that Security Onion keeps under
 *  `message`. Their leaves, such as "url", are too common to stand alone. */
const SENDER_MESSAGE_TEXT =
  /(?:^|\.)message\.(?:http\.(?:http_user_agent|url|hostname|http_refer)|tls\.sni|dns\.(?:\w+\.)*rrname)$/;

/** The hover of a field that holds such text. */
const SENDER_NOTE = 'The sender of the traffic sets this text. It does not prove who the sender is.';

/** The leaf of a path that names something. An index names nothing. */
function leafOf(path: string): string {
  const parts = path.split('.').filter((p) => p !== '' && !/^\d+$/.test(p));
  return parts[parts.length - 1] ?? path;
}

/** True when a field holds text that the sender of the traffic sets. A
 *  resolved citation says that the field holds the value. It does not say
 *  that the value is true (panel 1.6.2, L11). */
export function isSenderText(path: string): boolean {
  return SENDER_TEXT.has(leafOf(path)) || SENDER_MESSAGE_TEXT.test(path);
}

/** The words for a field path: "community_id_events.0.zeek_http_status"
 *  reads "HTTP status". A leaf with no entry reads as its words. */
export function fieldWords(path: string): string {
  const leaf = leafOf(path);
  const known = FIELD_WORDS[leaf];
  if (known) return known;
  const words = leaf.replace(/^zeek_/, '').replace(/_/g, ' ').trim();
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : path;
}

/** A value short enough to sit on a chip: one line, at most 32 characters. */
const SHORT_VALUE = 32;

/** The chip label: the words, and the value when it is short. */
export function fieldChipLabel(path: string, value: string | null | undefined): string {
  const words = fieldWords(path);
  const v = (value ?? '').trim();
  if (!v || v.length > SHORT_VALUE || /[\r\n]/.test(v) || v.startsWith('{') || v.startsWith('[')) {
    return words;
  }
  return `${words} ${v}`;
}

/** Which document of the run a path names, in words. */
export function fieldDocumentWords(path: string): string {
  const parts = path.split('.');
  if (parts[0] === 'alert') return 'the alert';
  if (parts.length > 1 && /^\d+$/.test(parts[1])) {
    const n = Number(parts[1]) + 1;
    if (parts[0] === 'community_id_events') return `session event ${n}`;
    return `document ${n} of ${parts[0].replace(/_/g, ' ')}`;
  }
  return 'the context of the investigation';
}

/** The hover of a citation that the citation check did not find. "Did not
 *  resolve" read as "does not exist" beside a record that opened (pilot
 *  item 7). The check knows the evidence of the investigation alone. */
export const UNRESOLVED_CITATION =
  'This citation is not in the evidence of this investigation. The citation check gives it no credit.';

/** The hover of a cited document that the check did not find. Its chip opens
 *  any document of the grid. */
export const UNRESOLVED_DOCUMENT =
  'This investigation has no record that it read this document. The citation check gives it no credit. The grid can still hold the document.';

/** The tooltip of a field chip. It keeps the raw path. */
export function fieldChipTitle(
  path: string,
  opts: { documentId?: string | null; value?: string | null; resolved?: boolean | null },
): string {
  const sender = opts.resolved !== false && isSenderText(path);
  const note = sender ? SENDER_NOTE : FIELD_NOTES[leafOf(path)];
  const raw = note ? `Field ${path}. ${note}` : `Field ${path}.`;
  if (opts.resolved === false) {
    return `${raw} ${UNRESOLVED_CITATION}`;
  }
  if (opts.documentId) return `${raw} Open ${fieldDocumentWords(path)} at this field.`;
  if (opts.value != null && opts.value !== '') {
    return `${raw} soc-ai read this value from the context of the investigation. No grid document holds it.`;
  }
  return `${raw} soc-ai cannot find this field in a stored document, so the chip opens nothing.`;
}

/** The words of a list row whose verdict rests in part on citations that are
 *  not in the evidence, or null when each one is there. The investigation page
 *  states the same fact under its headline (panel 1.6.2, M7). */
export function missingCitationsLine(count: CitationCount | null | undefined): string | null {
  const missing = count ? count.total - count.resolved : 0;
  if (!count || missing <= 0) return null;
  return `${missing} of ${plural(count.total, 'citation')} ${missing === 1 ? 'is' : 'are'} not in the evidence.`;
}

/** One citation of a hunt finding, as the page shows it. */
export type FindingCitation =
  | { kind: 'document'; id: string }
  | { kind: 'text'; label: string; title: string };

/**
 * A citation of a hunt finding. A finding cites grid documents by id, and it
 * also cites tool results and queries in the words of the model:
 * "t_rule_prevalence ET CINS ... group 148", "t_enrich_ip 10.20.30.5". The
 * page showed each one as a document chip, which printed the tool name and
 * opened a drawer that found no document (review 2026-11-12, console
 * finding 15). A tool result reads in words, and a query or a flow id is a
 * plain chip that says why it opens nothing.
 */
export function findingCitation(raw: string): FindingCitation {
  const text = raw.trim();
  const tool = text.match(/^(t_[a-z0-9_]+)\b[:\s]*(.*)$/);
  if (tool) {
    const head = toolLabel(tool[1]);
    return {
      kind: 'text',
      // The words of the one citation reader (lib/toolLabels citationWords),
      // so a tool and its argument read in one form on every page (seam
      // X6). A form that reader leaves alone keeps the words of the tool.
      // A time in the citation reads in the UTC form of the page (F15).
      label: citationWords(text) ?? utcTimesInText(tool[2] ? `${head}: ${tool[2]}` : head),
      title: `A tool result that the finding cites. It names no single document. The finding wrote: ${text}`,
    };
  }
  if (/^\d+:[A-Za-z0-9+/]+=*$/.test(text)) {
    return {
      kind: 'text',
      label: `Connection ${text}`,
      title: 'A community id. It names a connection, and no single event.',
    };
  }
  if (/\s/.test(text)) {
    return {
      kind: 'text',
      label: utcTimesInText(text),
      title: 'A query result that the finding cites. It names no single document.',
    };
  }
  return { kind: 'document', id: text };
}
