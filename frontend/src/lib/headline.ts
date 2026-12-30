import { isKnownTool, toolNoun } from './toolLabels';
// ---------------------------------------------------------------------------
// The verdict headline in plain words.
//
// The headline is the sentence an analyst reads first. On the range it held
// field paths "(alert.rule_metadata.metadata_tags,
// community_id_events.1.payload_printable)" and tool ids "per
// t_rule_prevalence" (dogfood 2026-10-06, investigation C1). The paths move
// to the cited evidence chips. A tool id reads as what the tool is.
// ---------------------------------------------------------------------------

/** The roots that name a field with each second part: the alert record, a
 *  Zeek log and the records of the sensors. */
const RECORD_ROOTS = new Set(['alert', 'zeek', 'suricata', 'winlog']);

/** The other roots of the alert and event fields, each with the second parts
 *  that Security Onion writes. The root alone does not decide: "dns.google" is
 *  a domain and "user.smith" is an account (review 2 of the lane action-cards). */
const FIELD_PARTS: ReadonlyMap<string, ReadonlySet<string>> = new Map(
  Object.entries({
    agent: 'ephemeral_id id name type version',
    client: 'address bytes domain ip ip_bytes mac oui packets port user',
    connection: 'bytes history local state state_description',
    data_stream: 'dataset namespace type',
    dce_rpc: 'endpoint named_pipe operation',
    destination: 'address as bytes domain geo ip mac packets port user',
    dns: 'answers authoritative highest_registered_domain id parent_domain query query_name query_type_name question rcode rcode_name recursion reserved resolved_ip response response_code response_code_name rrname subdomain top_level_domain truncated ttls type',
    event: 'acknowledged action category code created dataset duration end escalated id ingested kind module original outcome payload provider reason sequence severity severity_label start timezone type url',
    file: 'analyzer bytes directory extension extracted hash is_orig local_orig mime_type name owner path size source target_path type',
    hash: 'hassh ja3 ja3s ja4 ja4h ja4l ja4s md5 sha1 sha256 ssdeep',
    host: 'architecture domain hostname id ip mac name os type uptime',
    http: 'client cookie host hostname http_refer http_user_agent method proxied referrer request response server status_code status_message trans_depth uri url user_agent useragent version virtual_host',
    kerberos: 'cipher client error_message msg_type_name realm request_type service service_name success ticket',
    message: 'alert dns flow http payload_printable tls',
    network: 'application bytes community_id data direction name packets protocol transport type vlan',
    observer: 'hostname ingress ip name product serial_number type vendor version',
    payload: 'printable',
    process: 'args args_count command_line entity_id executable exit_code hash name parent pe pid thread title uptime user working_directory',
    rule: 'action author category classtype description gid id metadata name reference rev rule ruleset severity signature signature_id uuid version',
    server: 'address bytes domain ip ip_bytes mac packets port user',
    smb: 'file host_name mapping name path service share_type',
    source: 'address as bytes domain geo ip mac packets port user',
    ssh: 'auth_attempts auth_success authentication client direction hassh server user version',
    ssl: 'cipher curve established ja3 ja3s next_protocol resumed server_name subject validation_status version',
    tls: 'cipher client curve established ja3 ja3s next_protocol resumed server server_name sni subject version version_protocol',
    user: 'changes domain effective email full_name group hash id name roles target',
  }).map(([root, parts]) => [root, new Set(parts.split(' '))]),
);

/** The parts of the alert context that a report cites (AlertContext in
 *  soc_ai/tools/get_alert_context.py), and the actions of soc-ai. A list, not a
 *  form: "svc_sql_prod" and "sql_injection_attempt" have the form of a context
 *  key, and they are evidence. */
const CONTEXT_KEYS = new Set([
  'event_raw',
  'community_id_events',
  'host_events',
  'user_events',
  'process_events',
  'file_events',
  'subject_documents',
  'pivot_summary',
  'host_alert_profile',
  'host_alert_profiles',
  'host_alert_window_hours',
  'host_coverage',
  'host_pivot_note',
  'prefetch_gaps',
  'target_follow_on',
  'typed_zeek',
  'network_community_id',
  'escalate_to_case',
  'add_case_comment',
]);

/** The fields of the alert record that a report names with no path (SoAlert
 *  and RuleMetadata in soc_ai/so_client/models.py), and the columns of the
 *  sensors. A field of one plain word, such as "message", is a word of prose,
 *  so it is not here. */
const BARE_FIELDS = new Set(
  (
    'alert_action app_proto attack_target auth_attempts auth_success command_line community_id conn_state dest_ip ' +
    'dest_port destination_ip destination_port dns_query dns_rcode_name event_action event_category event_dataset ' +
    'event_module file_hash_sha256 flow_id host_ip host_name metadata_tags mime_type orig_bytes orig_pkts ' +
    'payload_printable performance_impact prefetch_parse_errors process_entity_id qtype_name query_name rcode_name ' +
    'request_type resp_bytes resp_pkts rule_metadata rule_name rule_uuid server_name service_name ' +
    'severity_label severity_score signature_id signature_severity source_ip source_port src_ip src_port ' +
    'status_code total_bytes user_agent user_name virtual_host'
  ).split(' '),
);

/** A context key, a field of the alert record, or a field of a Zeek log such as
 *  `zeek_dns_query`. */
export const isContextKey = (x: string): boolean =>
  CONTEXT_KEYS.has(x) || BARE_FIELDS.has(x) || /^zeek_[a-z0-9_]+$/.test(x);

// The endings of a file name and of a domain. An ending of two letters is one
// too (".py", ".de"), except the few that are fields ("host.ip"). The endings
// "name", "type" and "code" are fields, so they are not here.
const FILE_ENDINGS =
  '7z|apk|asp|aspx|bak|bat|bin|bz2|cab|cer|cfg|cmd|com|conf|config|cpl|crt|csv|dat|deb|dll|dmg|dmp|doc|docm|docx|elf|eml|etl|evtx|exe|gif|hta|htm|html|ico|inf|ini|iso|jar|jpeg|jpg|jse|json|jsonl|jsp|jspx|kdbx|key|lnk|log|mdb|msc|msg|msi|msix|ocx|old|one|ova|p12|pcap|pcapng|pdf|pem|pfx|php|png|ppt|pptm|pptx|ps1|psd1|psm1|rar|reg|rpm|rtf|rules|scr|sql|sqlite|svg|swf|sys|tar|tgz|tmp|toml|txt|vbe|vbs|vhd|vhdx|vmdk|war|wsf|xls|xlsm|xlsx|xml|yaml|yml|zip';
const DOMAIN_ENDINGS =
  'app|arpa|biz|buzz|cloud|club|corp|dev|edu|example|gov|home|icu|info|internal|intranet|invalid|lan|live|local|localdomain|localhost|mil|net|onion|online|org|pro|shop|site|space|store|tech|test|top|vip|website|work|xyz';
const NAME_ENDING = new RegExp(String.raw`\.(?:${FILE_ENDINGS}|${DOMAIN_ENDINGS}|(?!(?:as|id|ip|os|ts)$)[a-z]{2})$`, 'i');

/** One dotted field path, such as `alert.rule_metadata.metadata_tags`. Its root
 *  and its second part are known ones, or it holds an index before a field. A file name and a
 *  domain are no path, also with an underscore or a known root in them:
 *  "update_svc.exe" and "host.corp.local" are evidence (second visual dogfood,
 *  review 1 of CI2-01). */
export function isFieldPath(token: string): boolean {
  const t = token.trim();
  if (!/^[A-Za-z_][\w]*(\.[\w]+)+$/.test(t) || NAME_ENDING.test(t)) return false;
  const [root, part] = t.split('.');
  if (RECORD_ROOTS.has(root) || isContextKey(root) || isKnownTool(root)) return true;
  return (FIELD_PARTS.get(root)?.has(part) ?? false) || /\.\d+\.[A-Za-z_]\w*$/.test(t);
}

/** The words for a tool a headline names: "the event search". They come from
 *  the one label map of the tools (lib/toolLabels, AB5). A tool the map does
 *  not hold reads as "the <name> check". */
export function toolWords(id: string): string {
  return isKnownTool(id) ? `the ${toolNoun(id)}` : `the ${id.replace(/^t_/, '').replace(/_/g, ' ')} check`;
}

// A tool id in prose, with the citation form around it: "t_beacon_profile",
// "tool t_web_search:result.results" or "t_prevalence:result.is_novel". The
// word "tool" and the result path are mechanics, and the words of the tool
// replace all of it (dogfood 2026-11-17, F20 and N9).
//
// The result path can hold a hyphen, "rarity=first-seen", and it never ends
// with a full stop: that stop ends the sentence.
const RESULT_PATH = String.raw`(?::[A-Za-z0-9_.=\[\]-]*[A-Za-z0-9_=\]])?`;
const TOOL_REF = new RegExp(String.raw`(?:\btool\s+)?\b(t_[a-z][a-z0-9_]*)(${RESULT_PATH})`, 'g');
const TOOL_CITATION = new RegExp(`^t_[a-z][a-z0-9_]*(${RESULT_PATH})$`);

// The text after the colon can also be the result in words: "no DNS records",
// "0 hits" or "none". "(tool t_query_zeek_logs:no DNS records)" read "(the Zeek
// logs DNS records)", the opposite of the record (review 2 of the lane
// action-cards). Such a text stays.
const RESULT_FIELD = /^(?:count|events|hits|internal|noisiness|observations|observed|rarity|results?|total)$/;
const NO_WORD = /^(?:no|not|non|none|nil|null|never|nothing|empty|zero|false|absent|missing|without|failed|error)(?![a-z])/i;
const NO_VALUE = /^(?:\[\]|0(?![\d.]*[1-9]))/;

/** True when the text after a tool id is the path of a result, which the words
 *  of the tool replace. *next* is the text after it. Absent, the citation
 *  stands alone in a bracket, and a pair such as "total=0" is a part of it. */
function isResultPath(result: string, next?: string): boolean {
  if (result === '') return true;
  const at = result.lastIndexOf('=');
  if (at >= 0) {
    const value = result.slice(at + 1);
    return next === undefined || !(NO_WORD.test(value) || NO_VALUE.test(value));
  }
  if (/^\d/.test(result) || NO_WORD.test(result.slice(result.lastIndexOf('.') + 1))) return false;
  if (/^results?(?:[.[]|$)/.test(result)) return true;
  // "t_enrich_domain:cdn.example.com" names a domain.
  if (/[._[]/.test(result)) return !NAME_ENDING.test(result);
  return RESULT_FIELD.test(result) && !/^\s+\w/.test(next ?? '');
}

/** One citation of a tool, with the path of its result. */
function isToolCitation(x: string): boolean {
  const m = TOOL_CITATION.exec(x);
  return m !== null && isResultPath(m[1].slice(1));
}

// The word in front of a citation in a bracket: "(id X)", "(tool t_x)" and
// "(citations: X, Y)" (second visual dogfood, CI2-01).
const CITE_LABEL = /^(?:cites?|citations?|ids?|tools?|paths?|fields?)\b:?\s*/i;

/** One part of a text: plain text, or the words of a tool with the text that
 *  the model wrote for it. */
export interface ToolSegment {
  text: string;
  /** The text that the model wrote, for the tooltip. Absent on plain text. */
  tool?: string;
}

/** A text split at each tool id it names. The console renders the words of
 *  the tool, and the tooltip keeps what the model wrote. A tool id at the
 *  start of a sentence reads with a capital: "The beacon profile flagged". */
export function toolSegments(text: string): ToolSegment[] {
  const out: ToolSegment[] = [];
  let last = 0;
  for (const m of text.matchAll(TOOL_REF)) {
    const at = m.index ?? 0;
    // "t_update.exe" is a file name.
    if (!isKnownTool(m[1]) && /^\.\w/.test(text.slice(at + m[0].length))) continue;
    if (at > last) out.push({ text: text.slice(last, at) });
    const before = text.slice(0, at);
    const words = toolWords(m[1]);
    const start = /(^|[.!?]\s+)$/.test(before);
    out.push({ text: start ? words.charAt(0).toUpperCase() + words.slice(1) : words, tool: m[0] });
    last = at + m[0].length;
    if (!isResultPath(m[2].slice(1), text.slice(last))) out.push({ text: `: ${m[2].slice(1)}` });
  }
  if (last < text.length) out.push({ text: text.slice(last) });
  return out;
}

/** The stored verdict keys, as the console words them. */
const VERDICT_WORDS: Record<string, string> = {
  true_positive: 'true positive',
  false_positive: 'false positive',
  needs_more_info: 'needs more info',
};

/** A text with its tool ids and stored verdict keys in words. A headline
 *  read "a prior true_positive stands on this same session", and a finding
 *  read "Evidence: t_rule_prevalence ..." (review 2026-11-12, console
 *  finding 15). */
export function plainText(text: string, opts: { tools?: boolean } = {}): string {
  const tools = opts.tools ?? true;
  const worded = tools ? toolSegments(text).map((seg) => seg.text).join('') : text;
  return (
    worded
      .replace(/\b(true_positive|false_positive|needs_more_info)\b/g, (key) => VERDICT_WORDS[key])
      // The machine words of a run that the model copied into its text: the
      // tag of an older Oracle answer, "the local <verdict> verdict" and the
      // status code of the host-name check (dogfood 2026-11-17, N9).
      .replace(/^\s*\[oracle adjudicated\]\s*/i, '')
      .replace(/\blocal (true positive|false positive|needs more info) verdict\b/gi, 'soc-ai $1 verdict')
      .replace(/\bskipped_field_absent\b/g, 'no host name on the alert')
  );
}

// The first sentence of a text: up to the first full stop, question mark or
// exclamation mark that ends a word. A dotted address or a field path holds
// no stop of that kind, so it stays inside its sentence.
const SENTENCE_END = /[.!?](?=\s|$)/g;
// The abbreviations whose full stop does not end a sentence. A headline was
// cut at "e.g." and at "vs." (review 2026-11-13, post wave 2).
const ABBREVIATION = /(?:^|[\s([])(?:e\.g|i\.e|vs|etc|cf|approx)$/i;
// "No." ends no sentence when a number follows it: "No. 4".
const NUMBER_SIGN = /(?:^|[\s([])no$/i;

function collapse(s: string): string {
  return s.replace(/\s+/g, ' ').trim();
}

function endsSentence(text: string, index: number): boolean {
  if (text[index] !== '.') return true;
  const before = text.slice(0, index);
  if (ABBREVIATION.test(before)) return false;
  return !(NUMBER_SIGN.test(before) && /^\s*\d/.test(text.slice(index + 1)));
}

function firstOf(text: string): { first: string; rest: string } {
  for (const m of text.matchAll(SENTENCE_END)) {
    if (!endsSentence(text, m.index)) continue;
    return { first: text.slice(0, m.index + 1).trim(), rest: text.slice(m.index + 1).trim() };
  }
  return { first: text, rest: '' };
}

/**
 * The headline of a run, and the body text under it.
 *
 * The headline is one sentence. A run whose stored headline was missing or
 * held the whole summary printed the summary in the headline type and then
 * a second time as the body (review 2026-11-13, post wave 1). The headline
 * is the stored headline when it is one sentence that is not the summary,
 * else the first sentence of the summary. The body is the summary without
 * a leading copy of the headline, so the page never prints the headline
 * twice.
 */
export function splitHeadline(
  stored: string | null | undefined,
  summary: string | null | undefined,
): { headline: string; body: string } {
  const head = collapse(stored ?? '');
  const sum = collapse(summary ?? '');
  const source = head && head !== sum ? head : sum;
  const { first, rest } = firstOf(source);
  if (!sum) return { headline: first, body: source === head ? rest : '' };
  return { headline: first, body: bodyAfter(sum, first) };
}

/** The summary without a leading copy of the headline.
 *
 *  A stored headline with no full stop left the stop of the summary behind,
 *  and the body read ". At 2026-10-31T20:15:42Z blue ran" (dogfood
 *  2026-11-17, AB5). The copy counts only when a sentence end or a space
 *  follows it: a headline that stops inside the first sentence of the
 *  summary leaves the whole summary as the body. */
function bodyAfter(sum: string, first: string): string {
  if (!first || !sum.startsWith(first)) return sum;
  const after = sum.slice(first.length);
  if (after === '') return '';
  const stop = after.match(/^[.!?]+(?=\s|$)/);
  if (stop) return after.slice(stop[0].length).trim();
  return /^\s/.test(after) ? after.trim() : sum;
}

/** The text with no space before a sign that ends a word. A space before a
 *  sign that starts a word stays: the rule name "DNS Query for .click TLD"
 *  read "for.click TLD" (visual dogfood, CI-46). */
export function closeSigns(text: string): string {
  return text.replace(/\s+([.,;:])(?!\w)/g, '$1');
}

/** The headline with its field paths and tool ids out. `paths` holds the
 *  paths it took out, for the cited evidence chips.
 *
 *  `cited` holds the document ids that the record cites. A parenthesis of
 *  cited ids or of known tool names goes too, with a "cites" in front of
 *  it: the answer read "confirm command execution (X5-PX6ABvPAn45WM9juR,
 *  Rp-cX6ABvPAn45WMoUt2)" and "(host_alert_profile)" (review 2026-12-06,
 *  triage-x7). The Cited evidence block holds the ids. A parenthesis such as
 *  (CVE-2023-46604) stays. The word in front of a citation, such as "tool" or
 *  "id", goes with it. A bracket that holds one other word stays whole. */
export function plainHeadline(
  text: string,
  cited: Iterable<string> = [],
): { text: string; paths: string[] } {
  const paths: string[] = [];
  const citedSet = new Set(cited);
  const quiet = (x: string) => citedSet.has(x) || isToolCitation(x) || isKnownTool(x) || isContextKey(x);
  let out = text.replace(/(\s+cit(?:es|ing|ed))?\s*\(([^()]*)\)/g, (whole, _word: string | undefined, inner: string) => {
    const items = inner
      .trim()
      .replace(CITE_LABEL, '')
      .split(/[,;]\s*|\s+and\s+/)
      .map((x) => x.trim().replace(CITE_LABEL, ''))
      .filter(Boolean);
    if (items.length > 0 && items.every(isFieldPath)) {
      paths.push(...items);
      return '';
    }
    if (items.length > 0 && items.every((x) => isFieldPath(x) || quiet(x))) {
      paths.push(...items.filter(isFieldPath));
      return '';
    }
    // A plain parenthesis keeps its word in front.
    return whole;
  });
  out = plainText(out);
  return { text: closeSigns(out).trim(), paths };
}

/** A Security Onion document id: 20 letters, digits, "_" or "-", in two
 *  cases. */
const DOC_ID = /^[A-Za-z0-9_-]{20}$/;
const isDocId = (x: string) => DOC_ID.test(x) && /[a-z]/.test(x) && /[A-Z]/.test(x);

/** The reason of an action in plain words, with no citation. The decision line
 *  printed "a confirmed Kerberoasting signature (yQRpbKABrLbNECWivgi1)" (review
 *  2026-12-06, triage-y5), and a reason with no document id kept
 *  "(alert.rule_name, event_raw.signature_severity)" and "(tool t_prevalence)"
 *  (second visual dogfood, CI2-01). A bracket that holds a word other than a
 *  citation stays. */
export function withoutDocIds(text: string): string {
  return plainHeadline(text, (text.match(/[A-Za-z0-9_-]{20}/g) ?? []).filter(isDocId)).text;
}
