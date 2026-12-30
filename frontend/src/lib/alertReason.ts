// The reason line of a list row, in plain words (triage-15).
//
// A row printed the stored headline raw: "(alert.payload_printable,
// alert.rule_metadata.metadata_tags)", "community_id_events.1.payload_printable",
// "per t_rule_prevalence" and "(host_alert_profile)". The verdict card already
// maps the same citations to words. plainHeadline takes out a parenthesised
// list of field paths and words the t_ tool ids. This adds two cases that
// the row met on the range:
//   - a parenthesised list of tool names without the t_ prefix, which goes;
//   - a field path in the sentence, which becomes its words. A path that
//     vanished would break the sentence ("confirms in with").
import { fieldWords } from './citations';
import { closeSigns, isContextKey, isFieldPath, plainHeadline, splitHeadline } from './headline';
import { isKnownTool } from './toolLabels';

// The roots of a field path in a sentence. A version such as "v4.1" or a
// name such as "java.lang.Runtime" is no field path.
const INLINE_ROOTS = /^(alert|event|source|destination|network|process|host|user|file|dns|http|tls|zeek|suricata|winlog|rule|observer|payload|community_id_events|agent|kerberos|smb|connection|data_stream)\./;

function isInlinePath(token: string): boolean {
  return isFieldPath(token) && (INLINE_ROOTS.test(token) || /_/.test(token.split('.')[0]));
}

// A tool or a part of the alert context named by its id, such as
// host_alert_profile. An account such as svc_backup has the same form, so the
// known names decide.
function isToolName(token: string): boolean {
  const t = token.trim();
  return isKnownTool(t) || isContextKey(t);
}

// A grid document id, as Elasticsearch writes it: 20 characters of
// base64url. A word of prose has no mix of cases and digits like this.
const DOC_ID = String.raw`[A-Za-z0-9_-]{20}`;
// The word in front of a cited id: "cites", "citations", "id", "ids", "doc",
// "document" or "event", with or without a colon. One list, because two
// lists differed and a row ended in "(citations:)." (panel 1.6.2, L4).
const CITE_WORDS = 'cites?|cited|citations?|ids?|docs?|documents?|events?';
const CITE_WORD = new RegExp(`^(?:${CITE_WORDS}):?\\s+`, 'i');
// A bracket that lists the citations of the verdict, and a tool result in it:
// "tool t_enrich_ip:ip=192.0.2.77".
const CITATION_LIST = /^\s*citations?:\s*/i;
const TOOL_RESULT = /^(?:tool\s+)?t_\w+(?::.*)?$/;
// "Citations: a, b and c" with no bracket. The words start the text or follow
// a sentence or a clause, and the list ends the sentence. "The report has no
// citations: alert.severity is low." is prose.
const CITED = String.raw`(?:tool\s+)?[^\s,;()[\]]+`;
const BARE_CITATION_LIST = new RegExp(
  String.raw`(?:^|(?<=[.!?])\s+|\s*[,;]\s*)citations?:\s*(${CITED}(?:(?:[,;]\s*(?:and\s+)?|\s+and\s+)${CITED})*)(?=\s|$)`,
  'gi',
);

// The end of a line after a list. A next line that starts with a lower case
// letter goes on with the sentence: "citations: alert.severity\nis low."
const LINE_END = /^[ \t]*\r?\n\s*(?![\sa-z])/;

/** The text with each bracket, round or square, that *change* gives for its
 *  inner text. A null keeps the bracket whole. */
function mapBrackets(text: string, change: (inner: string, square: boolean) => string | null): string {
  return text.replace(/\s*(?:\(([^()]*)\)|\[([^[\]]*)\])/g, (whole, round?: string, square?: string) => {
    const inner = change(round ?? square ?? '', round === undefined);
    if (inner === null) return whole;
    if (inner === '') return '';
    return round === undefined ? ` [${inner}]` : ` (${inner})`;
  });
}

function isCitation(x: string): boolean {
  return isDocId(x) || isFieldPath(x) || TOOL_RESULT.test(x);
}

function isDocId(token: string): boolean {
  if (!new RegExp(`^${DOC_ID}$`).test(token)) return false;
  if (/[A-Z]/.test(token) && /[a-z]/.test(token) && /[0-9_-]/.test(token)) return true;
  // An id of letters alone, such as FwlrbKABrLbNECWiJCVA. A word in camel
  // case changes case at most two times (the rule of the Needs you rows).
  return (token.match(/[a-z](?=[A-Z])/g) ?? []).length >= 3;
}

/** The note of an analyst, with no "Verdict set by <user>:" in front. The
 *  server writes that prefix into the headline of an analyst verdict, and
 *  each list row began with it (review of triage-15). */
function withoutSetBy(text: string): string {
  const m = text.match(/^Verdict set by ([^:]+?)(?::\s*|\.$)/);
  if (!m) return text;
  const rest = text.slice(m[0].length).trim();
  return rest || `${m[1]} set the verdict.`;
}

/** The text with no list of citations alone: "(citations: alert.x.y, tool
 *  t_z:a=1)", the same in square brackets, and "Citations: alert.x.y." at the
 *  end of a sentence or of a line (leftover L-06). The Cited evidence block holds them. */
function withoutCitationLists(text: string): string {
  const out = mapBrackets(text, (inner) => {
    if (!CITATION_LIST.test(inner)) return null;
    const items = inner.replace(CITATION_LIST, '').split(/[,;]\s*/).map((x) => x.trim()).filter(Boolean);
    return items.every(isCitation) ? '' : null;
  });
  return out.replace(BARE_CITATION_LIST, (whole, list: string, at: number, all: string) => {
    const items = list.replace(/\.$/, '').split(/[,;]\s*(?:and\s+)?|\s+and\s+/).map((x) => x.trim()).filter(Boolean);
    const ends = list.endsWith('.') || at + whole.length === all.length || LINE_END.test(all.slice(at + whole.length));
    if (!ends || !items.every(isCitation)) return whole;
    // The sentence in front keeps one full stop.
    return at === 0 || /[.!?]$/.test(all.slice(0, at)) || !list.endsWith('.') ? '' : '.';
  });
}

/** The text with no grid document id. A list in brackets of ids goes, a
 *  preposition with an id goes, and a bare id goes. The row read "at
 *  fm-F_KABTo2F4V2Z8heJ, confirming" and "(Ofg17qABpw46kEFmkrec)". */
function withoutDocIds(text: string): string {
  // "(cites A, B)" goes too: the row read "cites,, FwlrbKABrLbNECWiJCVA"
  // (review 2026-12-06, triage-x7).
  // "(id X)", "(ids X, Y)" and "(doc X)" go too. The evidence layer cites
  // "(id <es_id>)", and the model copies the form: the row read "was mapped
  // (id )" (review 2 A3). In a mixed list, the id item goes and the rest
  // stays: "(id X, path P)" reads "(path P)".
  let out = mapBrackets(text, (inner) => {
    const items = inner
      .split(/[,;]\s*|\s+and\s+/)
      .map((x) => x.trim())
      .filter(Boolean);
    const kept = items.filter((x) => !isDocId(x.replace(CITE_WORD, '')));
    if (items.length === 0 || kept.length === items.length) return null;
    return kept.join(', ');
  });
  out = out.replace(
    new RegExp(String.raw`\s+(?:at|in|by|from|per|see|of|on)\s+(?:(?:the\s+)?(?:document|event)\s+)?(${DOC_ID})(?![\w-])`, 'g'),
    (whole, id: string) => (isDocId(id) ? '' : whole),
  );
  out = out.replace(new RegExp(String.raw`(?<![\w-])\s?(${DOC_ID})(?![\w-])`, 'g'), (whole, id: string) =>
    isDocId(id) ? '' : whole,
  );
  // A bracket that the id passes left empty, or with a cite word and commas
  // alone, goes: "(id )", "(ids,)" and "(doc )".
  const empty = new RegExp(String.raw`^\s*(?:(?:${CITE_WORDS})(?::|(?=[\s,;])))?[\s,;]*$`, 'i');
  return mapBrackets(out, (inner) => (empty.test(inner) ? '' : null));
}

/** The reason of a row with no field path, no tool id, no tool name and no
 *  document id. */
export function plainReason(text: string | null | undefined): string {
  if (!text) return '';
  let out = withoutDocIds(plainHeadline(withoutCitationLists(withoutSetBy(text.trim()))).text);
  // Square brackets also hold a technique or a domain, "[T1071.001]", so a
  // path in them needs the root of a grid field.
  out = mapBrackets(out, (inner, square) => {
    const items = inner.split(/[,;]\s*|\s+and\s+/).map((x) => x.trim()).filter(Boolean);
    return items.length > 0 && items.every((x) => isToolName(x) || (square ? isInlinePath(x) : isFieldPath(x))) ? '' : null;
  });
  // A field path after a preposition names where the model read a fact.
  // In words it repeated the noun before it: "exploit payload in payload".
  // The phrase goes, and the sentence holds.
  out = out.replace(/\s+(?:in|from|via|per)\s+((?<![\w.-])[A-Za-z_][\w]*(?:\.[\w]+)+)/g, (whole, token: string) =>
    isInlinePath(token) ? '' : whole,
  );
  out = out.replace(/(?<![\w.-])[A-Za-z_][\w]*(?:\.[\w]+)+/g, (token, at: number, all: string) => {
    if (!isInlinePath(token)) return token;
    const words = fieldWords(token);
    // A sentence start keeps its capital, the middle of a sentence reads in
    // lower case: "the payload printable shows".
    const start = at === 0 || /[.!?]\s+$/.test(all.slice(0, at));
    return start ? words : words.charAt(0).toLowerCase() + words.slice(1);
  });
  return closeSigns(out).replace(/\s{2,}/g, ' ').trim();
}

/** The first whole sentence of a reason, and the rest. A list row states the
 *  line, and the expanded row or the page states the whole text. A row with
 *  no stored rationale printed the whole summary, up to 1,072 characters
 *  (review 2, finding 3). No sentence is cut: the line is a whole sentence,
 *  and a text of one sentence has no rest. */
export function firstSentence(text: string): { line: string; rest: string } {
  const { headline, body } = splitHeadline(text, text);
  return { line: headline || text, rest: body };
}
