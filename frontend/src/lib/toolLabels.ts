import { utcTimesInText } from './timeRange';
// ---------------------------------------------------------------------------
// The one label map of the agent tools, for the analyst.
//
// A model cites a tool call as evidence: "t_origin_chain(10.99.0.40)" or
// "t_query_events_oql BPFDoor groupby". The chips printed the tool name, and
// three surfaces kept three maps of tool words (dogfood 2026-11-17, AB5). A
// chip now shows the words of this map and keeps the tool name in its
// tooltip. The headline words of the investigation page read the same map.
// ---------------------------------------------------------------------------

/** The noun of each tool, by its name without the `t_` prefix. */
export const TOOL_LABELS: Record<string, string> = {
  origin_chain: 'Origin chain',
  decode_payload: 'Decoded payload',
  host_dossier: 'Host record',
  host_summary: 'Host summary',
  query_events_oql: 'Event search',
  search_events: 'Event search',
  query_zeek_logs: 'Zeek logs',
  get_event_raw: 'Document',
  get_alert_context: 'Alert context',
  get_rule_content: 'Rule text',
  prevalence: 'Prevalence check',
  rule_prevalence: 'Rule history',
  first_seen: 'First sighting',
  beacon_profile: 'Beacon profile',
  dns_entropy_scan: 'DNS entropy scan',
  run_analytic: 'Analytic run',
  describe_dataset: 'Dataset description',
  enrich_ip: 'Address look-up',
  enrich_domain: 'Domain look-up',
  enrich_hash: 'File-hash look-up',
  search_tools: 'Tool search',
  suggest_rule_tuning: 'Rule tuning check',
  query_cases: 'Case search',
  get_playbooks: 'Playbooks',
  lookup_runbook: 'Runbook',
  web_search: 'Web search',
  crawl_page: 'Web page read',
  cve_lookup: 'CVE look-up',
  dcerpc_histogram: 'DCE-RPC histogram',
  field_values: 'Field values',
  get_pcap: 'Packet capture',
  greynoise: 'GreyNoise look-up',
  query_detections: 'Detection search',
  shodan_host: 'Shodan look-up',
  shodan_internetdb: 'Shodan look-up',
};

/** A noun that keeps its capital inside a sentence. */
const PROPER = /^(Zeek|DNS|CVE|DCE-RPC|GreyNoise|Shodan)\b/;

/** The noun of a tool: from the map, else its name in words. */
export function toolLabel(name: string): string {
  const key = name.replace(/^t_/, '').toLowerCase();
  return TOOL_LABELS[key] ?? key.replace(/_/g, ' ').replace(/^./, (ch) => ch.toUpperCase());
}

/** The noun of a tool inside a sentence: "the event search", "the Zeek logs". */
export function toolNoun(name: string): string {
  const label = toolLabel(name);
  return PROPER.test(label) ? label : label.replace(/^./, (ch) => ch.toLowerCase());
}

/** True when the map holds the tool. */
export function isKnownTool(name: string): boolean {
  return name.replace(/^t_/, '').toLowerCase() in TOOL_LABELS;
}

/** The known result pairs of a tool answer, in words. The keys are the values
 *  of `rarity` (_classify_rarity in soc_ai/tools/prevalence.py) and an empty
 *  `blocklist_hits`. The evidence printed "rarity=first-seen" (visual dogfood,
 *  NY-11).
 *
 *  The tool gives `first-seen` for a pair with one day of events and for a pair
 *  with no event, so the words state what the two share. An empty
 *  `blocklist_hits` is no clean result: the look-up gives it also when no feed
 *  was checked (reputation_status in soc_ai/tools/enrichment.py). The look-ups
 *  of an address, a domain and a file hash all give it. */
const RESULT_PAIR_WORDS: Record<string, string> = {
  'rarity=first-seen': 'No baseline in the window',
  'rarity=rare': 'Rare',
  'rarity=concentrated': 'Many events on few days',
  'rarity=common': 'Common',
  'blocklist_hits=[]': 'No blocklist hit in the result',
};

/** A result of a tool, or a list of results, with each known pair in words. An
 *  unknown pair stays, because it can hold a fact. */
export function resultPairWords(text: string): string {
  return text
    .split(/([,;]\s*)/)
    .map((part) => RESULT_PAIR_WORDS[part.trim().replace(/^result\./, '')] ?? part)
    .join('');
}

const CALL_FORM = /^t_([a-z][a-z0-9_]*)\s*\((.*)\)\s*$/i;
const SPACE_FORM = /^t_([a-z][a-z0-9_]*)\s+(\S.*)$/;
const BARE_FORM = /^t_([a-z][a-z0-9_]*)$/;
/** "t_host_dossier:10.1.10.254": the tool, a colon, then its argument. The
 *  hunt cards showed the raw token as a document control that opened a
 *  drawer for a document that does not exist (review 2026-12-05, hunt-f11). */
const COLON_FORM = /^t_([a-z][a-z0-9_]*):(\S.*)$/;
/** "t_query_cases: 10.1.10.254": the tool, a colon and a space, then its
 *  argument. A document id holds no space, so this form reads in words for
 *  every tool, and an unknown tool reads its name in words. The Lead 2 hunt
 *  showed "t_query_cases: 10.1.10.254" raw (round 3, H3). */
const COLON_SPACE_FORM = /^t_([a-z][a-z0-9_]*):\s+(\S.*)$/;
/** "window 2026-10-23T21:12Z to 2026-11-22T21:12Z (t_query_events_oql)": the
 *  argument first, then the tool in parentheses. A document id holds no
 *  space, so this form reads in words for every tool. The Campaign 3 hunt
 *  showed the chip raw (review 2026-12-06, round 3 H3). */
const TRAILING_TOOL_FORM = /^(\S.*\s.*?)\s*\(t_([a-z][a-z0-9_]*)\)\s*$/;

/**
 * A tool citation in words, or null for a document id.
 *
 * "t_origin_chain(10.99.0.40)" reads "Origin chain: 10.99.0.40".
 * "t_query_events_oql BPFDoor groupby" reads "Event search: BPFDoor groupby".
 * A bare "t_first_seen" reads "First sighting" when the map holds the tool.
 * "t_host_dossier:10.1.10.254" reads "Host record: 10.1.10.254" for a tool
 * that the map holds. A
 * document id holds no space and no parenthesis, so an id that starts with
 * "t_" stays an id unless the map names it.
 */
export function citationWords(citation: string): string | null {
  // A time in the citation reads in the UTC form of the page (F15).
  const words = toolCitationWords(citation);
  return words === null ? null : utcTimesInText(words);
}

function toolCitationWords(citation: string): string | null {
  const text = citation.trim();
  const call = text.match(CALL_FORM);
  if (call) {
    const args = call[2]
      .split(',')
      .map((a) => resultPairWords(a).replace(/^\s*[a-z_]+\s*=\s*/i, '').replace(/^["']|["']$/g, '').trim())
      .filter(Boolean);
    const noun = toolLabel(call[1]);
    // One form for a tool with its argument on every surface: the noun, a
    // colon, the argument. "Host record of X" on one hunt page and "Host
    // record: X" on another read as two things (seam X6).
    return args.length ? `${noun}: ${args.join(', ')}` : noun;
  }
  const trailing = text.match(TRAILING_TOOL_FORM);
  if (trailing) return `${toolLabel(trailing[2])}: ${resultPairWords(trailing[1].trim())}`;
  const colonSpaced = text.match(COLON_SPACE_FORM);
  if (colonSpaced) return `${toolLabel(colonSpaced[1])}: ${resultPairWords(colonSpaced[2].trim())}`;
  const spaced = text.match(SPACE_FORM);
  if (spaced) return `${toolLabel(spaced[1])}: ${resultPairWords(spaced[2].trim())}`;
  const bare = text.match(BARE_FORM);
  if (bare && isKnownTool(bare[1])) return toolLabel(bare[1]);
  // A document id can hold a colon, so the colon form reads in words only
  // for a tool that the map holds.
  const colon = text.match(COLON_FORM);
  if (colon && isKnownTool(colon[1])) return `${toolLabel(colon[1])}: ${resultPairWords(colon[2].trim())}`;
  return null;
}
