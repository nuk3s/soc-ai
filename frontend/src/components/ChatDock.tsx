import { Send, Wrench } from 'lucide-react';
import { Button } from './ui/Button';
import { type MouseEvent, type ReactNode, type RefObject, useEffect, useRef } from 'react';
import { Link } from 'react-router-dom';
import { DocumentChip } from './DocumentDrawer';
import { Markdown } from './Markdown';
import { safeConsolePath } from '../lib/chatActions';
import { linkifyChatAnswer } from '../lib/chatLinks';
import { findEventIds } from '../lib/eventIds';

// ---------------------------------------------------------------------------
// Shared chat rendering. The console has one chat, the Ask soc-ai panel
// (AskPanel.tsx), and every scope renders its thread through ChatThreadView
// below. The THREAD state (loading, polling while the assistant works,
// posting a turn) lives in useChatThread.
// ---------------------------------------------------------------------------

/** The message shape the shared renderer needs; screens may carry richer types. */
export interface ChatDockMessage {
  role: 'user' | 'assistant';
  text?: string | null;
  tools?: string | null;
  /** The chat action cards of an answer. The panel renders them through
   *  `renderSpecial` (AskPanel.tsx, ActionProposalCard). */
  actions?: { id: number; token?: string }[] | null;
  /** The console list of the last list that the answer read. */
  consoleHref?: string | null;
  /** The tool of each read of the answer that the grid did not answer. */
  failedTools?: string[] | null;
  /** The tool of each query of the answer that the grid rejected. */
  rejectedTools?: string[] | null;
}

interface ChatThreadViewProps<M extends ChatDockMessage> {
  /** The accessible name of the message list. */
  label: string;
  placeholder: string;
  messages: M[];
  pending: boolean;
  /** Tools the in-flight turn has called so far (oldest first). */
  progressTools?: string[];
  draft: string;
  onDraft: (v: string) => void;
  onSend: () => void;
  /** Optional hint rendered when the thread is empty and idle. */
  emptyHint?: ReactNode;
  /**
   * Screen-specific message kinds (e.g. the investigation chat's verdict
   * proposals): return a node (carrying its own key) to replace the default
   * bubble for that message, or null to fall through to it.
   *
   * It replaces the WHOLE row, so a card that should appear ALONGSIDE the
   * agent's prose composes {@link AssistantBubble} itself rather than
   * re-implementing it. The hunt proposal rides on the same row as the
   * answer, and dropping that prose would throw away the half of the reply
   * the analyst judges the proposal by.
   */
  renderSpecial?: (m: M, i: number) => ReactNode | null;
  /** Document ids the scope already cites. An answer that names one, or any
   *  id with the Elasticsearch shape, lists it as a control that opens it. */
  linkIds?: string[];
  /** Move the focus into the input on mount. The panel opens with it. */
  autoFocus?: boolean;
  /** Render addresses, leads and investigation ids in answers as links. */
  linkEntities?: boolean;
  /** Why a send cannot work now. The send control is off while it is set. */
  blockedReason?: string | null;
  /** A state the answer depends on, said above the input. */
  stateNote?: string | null;
  /** The input, for a caller that moves the focus into it. */
  inputRef?: RefObject<HTMLTextAreaElement>;
  /** The card that arrived: the element with this `data-chat-card` comes into
   *  view. A new object asks again. */
  showCard?: { id: number } | null;
}

/** The space around the messages in the list, in px: the class `p-4`. */
const LIST_PAD = 16;
/** The px from the end of the list that still count as its end. */
const END_GAP = 4;

// Tool name -> what the analyst would call it, as a step in progress. Unknown
// tools fall back to "Running <name>" so a new tool still reads as a step.
// The panel showed "Host dossier" and "Field values" for two tools this map
// did not hold (dogfood 2026-10-19, R1-D23).
const TOOL_LABELS: Record<string, string> = {
  t_query_events_oql: 'Querying events',
  t_query_zeek_logs: 'Reading Zeek logs',
  t_describe_dataset: 'Reading the dataset fields',
  t_field_values: 'Reading field values',
  t_get_event_raw: 'Reading the raw event',
  t_run_analytic: 'Running an analytic',
  t_enrich_ip: 'Enriching IP',
  t_enrich_domain: 'Enriching domain',
  t_enrich_hash: 'Enriching hash',
  t_host_summary: 'Profiling host',
  t_host_dossier: 'Reading the dossier',
  t_origin_chain: 'Checking who used the host',
  t_prevalence: 'Checking prevalence',
  t_rule_prevalence: 'Checking rule prevalence',
  t_beacon_profile: 'Measuring the beacon cadence',
  t_dns_entropy_scan: 'Scanning DNS names',
  t_dcerpc_histogram: 'Counting DCE/RPC calls',
  t_first_seen: 'Checking the first sighting',
  t_suggest_rule_tuning: 'Checking the rule tuning',
  t_shodan_internetdb: 'Looking up the address on Shodan',
  t_shodan_host: 'Looking up the address on Shodan',
  t_greynoise: 'Looking up the address on GreyNoise',
  t_cve_lookup: 'Looking up the CVE',
  t_get_pcap: 'Fetching PCAP',
  t_decode_payload: 'Decoding payload',
  t_get_rule_content: 'Reading the rule',
  t_query_cases: 'Searching cases',
  t_query_detections: 'Searching detections',
  t_lookup_runbook: 'Consulting runbooks',
  t_get_playbooks: 'Reading the playbook',
  t_web_search: 'Searching the web',
  t_crawl_page: 'Reading a page',
  propose_verdict: 'Drafting a verdict',
  propose_hunt: 'Drafting a hunt',
  // The store tools of the chat actions.
  t_soc_list: 'Reading the soc-ai lists',
  t_soc_get: 'Reading a soc-ai record',
  t_action_catalog: 'Finding the action',
  propose_bulk: 'Preparing a proposed change',
  propose_action: 'Preparing a proposed change',
  // The server's step when the time ran out and the model writes an answer
  // from the results so far (chat_turn.PARTIAL_ANSWER_STEP).
  partial_answer: 'Writing an answer from the results so far',
};

// Tool name -> the noun for one call and for several. The footer counts
// calls by tool. It printed the raw identifiers before, for example
// "t_query_events_oql, t_query_events_oql, ..." (fleet P11, 2026-10-01).
const TOOL_NOUNS: Record<string, [string, string]> = {
  t_query_events_oql: ['event query', 'event queries'],
  t_query_zeek_logs: ['Zeek log query', 'Zeek log queries'],
  t_describe_dataset: ['dataset read', 'dataset reads'],
  t_field_values: ['field value read', 'field value reads'],
  t_run_analytic: ['analytic run', 'analytic runs'],
  t_beacon_profile: ['beacon check', 'beacon checks'],
  t_dns_entropy_scan: ['DNS scan', 'DNS scans'],
  t_dcerpc_histogram: ['DCE/RPC count', 'DCE/RPC counts'],
  t_first_seen: ['first-sighting check', 'first-sighting checks'],
  t_suggest_rule_tuning: ['rule tuning check', 'rule tuning checks'],
  t_shodan_internetdb: ['Shodan lookup', 'Shodan lookups'],
  t_shodan_host: ['Shodan lookup', 'Shodan lookups'],
  t_greynoise: ['GreyNoise lookup', 'GreyNoise lookups'],
  t_cve_lookup: ['CVE lookup', 'CVE lookups'],
  propose_hunt: ['hunt draft', 'hunt drafts'],
  t_enrich_ip: ['IP lookup', 'IP lookups'],
  t_enrich_domain: ['domain lookup', 'domain lookups'],
  t_enrich_hash: ['hash lookup', 'hash lookups'],
  t_host_summary: ['host summary', 'host summaries'],
  t_host_dossier: ['dossier read', 'dossier reads'],
  t_origin_chain: ['origin check', 'origin checks'],
  t_prevalence: ['prevalence check', 'prevalence checks'],
  t_rule_prevalence: ['rule prevalence check', 'rule prevalence checks'],
  t_get_pcap: ['PCAP fetch', 'PCAP fetches'],
  t_decode_payload: ['payload decode', 'payload decodes'],
  t_get_rule_content: ['rule read', 'rule reads'],
  t_get_event_raw: ['raw event read', 'raw event reads'],
  t_query_cases: ['case search', 'case searches'],
  t_query_detections: ['detection search', 'detection searches'],
  t_lookup_runbook: ['runbook lookup', 'runbook lookups'],
  t_get_playbooks: ['playbook read', 'playbook reads'],
  t_web_search: ['web search', 'web searches'],
  t_crawl_page: ['page read', 'page reads'],
  propose_verdict: ['verdict draft', 'verdict drafts'],
  t_soc_list: ['list read', 'list reads'],
  t_soc_get: ['record read', 'record reads'],
  t_action_catalog: ['action lookup', 'action lookups'],
  propose_bulk: ['proposed change', 'proposed changes'],
  propose_action: ['proposed change', 'proposed changes'],
};

/** "Tools used: 14 event queries, 2 IP lookups" from the stored tool list. */
export function toolsSummary(tools: string | null | undefined): string | null {
  const names = (tools ?? '')
    .split(',')
    .map((t) => t.trim())
    .filter(Boolean);
  if (names.length === 0) return null;
  const counts = new Map<string, number>();
  // By noun: the two tools that propose a change are one thing to the analyst.
  const manyOf = new Map<string, string>();
  for (const name of names) {
    const bare = name.replace(/^t_/, '').replace(/_/g, ' ');
    const [one, many] = TOOL_NOUNS[name] ?? [`${bare} call`, `${bare} calls`];
    counts.set(one, (counts.get(one) ?? 0) + 1);
    manyOf.set(one, many);
  }
  const parts = [...counts.entries()].map(([one, n]) => `${n} ${n === 1 ? one : manyOf.get(one)}`);
  return `Tools used: ${parts.join(', ')}`;
}

/** The tools that put a card under an answer. */
const CARD_TOOLS = new Set(['propose_bulk', 'propose_action']);

/** The tools of an answer with no card. A refused proposal leaves no card, and the
 *  footer "Tools used: 1 proposed change" stated a change that the answer denied
 *  (visual dogfood, HHC2-12). */
function toolsWithNoCard(tools: string | null | undefined): string {
  return (tools ?? '')
    .split(',')
    .filter((t) => !CARD_TOOLS.has(t.trim()))
    .join(',');
}

/** The line under an answer that lacks data, because the grid did not answer a
 *  read or rejected a query that no later query repaired. The model can write "no record" after such a read, and the footer then
 *  named the read as a whole one (visual dogfood, HHC-27). */
export function lostReadsLine(
  tools: string[] | null | undefined,
  head: 'The grid did not answer' | 'The grid rejected',
): string | null {
  const n = tools?.length ?? 0;
  if (!tools || n === 0) return null;
  if (n > 1) return `${head} ${n} queries. The answer does not hold their data.`;
  return `${head} 1 ${TOOL_NOUNS[tools[0]]?.[0] ?? 'query'}. The answer does not hold its data.`;
}

export function toolLabel(name: string): string {
  return TOOL_LABELS[name] ?? `Running ${name.replace(/^t_/, '').replace(/_/g, ' ')}`;
}

/**
 * What the agent said: the markdown bubble plus the tools footer under it.
 *
 * Exported because a caller that decorates a row (a proposal card) still has to
 * render the prose, and a private copy is exactly how this project's chat
 * surfaces drift — the hunt chat forked its manager and missed every feature
 * shipped after. Emits a fragment, so the CALLER owns the row wrapper (width,
 * self-alignment, fade-in) and supplies the vertical rhythm as `gap-1.5`.
 *
 * Renders nothing for an empty turn rather than an empty bubble: a proposal row
 * whose agent proposed without prose should show the card alone.
 */
export function AssistantBubble({
  text,
  tools,
  linkIds,
  linkEntities = false,
  consoleHref,
  failedTools,
  rejectedTools,
}: {
  text?: string | null;
  tools?: string | null;
  /** The tool of each read that the grid did not answer. */
  failedTools?: string[] | null;
  /** The tool of each query that the grid rejected. */
  rejectedTools?: string[] | null;
  linkIds?: string[];
  /** Render addresses, leads and investigation ids as links to their pages. */
  linkEntities?: boolean;
  /** The console list of the last list that the answer read. The server
   *  writes it, as a card holds its own link (dogfood 2026-12-15, F3). */
  consoleHref?: string | null;
}) {
  const summary = toolsSummary(tools);
  const failed = lostReadsLine(failedTools, 'The grid did not answer');
  const rejected = lostReadsLine(rejectedTools, 'The grid rejected');
  const listPath = safeConsolePath(consoleHref);
  // Ids only when the caller asked for them: the Dashboard chat has no scope
  // to cite, and its answers name datasets that can share the id shape.
  const ids = linkIds && text ? findEventIds(text, linkIds) : [];
  return (
    <>
      {text ? (
        <div
          className="overflow-hidden break-words rounded-panel rounded-bl-chip border border-border-2 bg-surface-3 px-3 py-2.5 text-body leading-[1.55] text-text-2 [&_pre]:max-w-full [&_pre]:overflow-x-auto"
          style={{ textWrap: 'pretty' }}
        >
          {linkEntities ? <Markdown appLinks>{linkifyChatAnswer(text)}</Markdown> : <Markdown>{text}</Markdown>}
        </div>
      ) : null}
      {failed ? (
        <div data-testid="chat-failed-reads" className="break-words text-meta text-warn">
          {failed}
        </div>
      ) : null}
      {rejected ? (
        <div data-testid="chat-rejected-reads" className="break-words text-meta text-warn">
          {rejected}
        </div>
      ) : null}
      {ids.length > 0 ? (
        <div className="flex flex-wrap items-center gap-1.5 text-micro text-faint">
          <span>Cited events:</span>
          {ids.map((id) => (
            <DocumentChip key={id} id={id} />
          ))}
        </div>
      ) : null}
      {listPath ? (
        <div className="text-meta">
          <Link data-testid="chat-answer-console" to={listPath} className="text-accent hover:underline">
            Open the list with this filter
          </Link>
        </div>
      ) : null}
      {summary ? (
        <div className="flex items-center gap-1.5 text-micro text-faint">
          <span className="text-accent">
            <Wrench size={11} />
          </span>
          {summary}
        </div>
      ) : null}
    </>
  );
}

/**
 * One thread: the scrolling bubble list (with autoscroll and a fade-in on
 * messages that arrive after mount), the typing indicator and the input row.
 * It fills its parent. The panel owns the header.
 */
export function ChatThreadView<M extends ChatDockMessage>({
  label,
  placeholder,
  messages,
  pending,
  progressTools,
  draft,
  onDraft,
  onSend,
  emptyHint,
  renderSpecial,
  linkIds,
  autoFocus,
  linkEntities = false,
  blockedReason = null,
  stateNote = null,
  inputRef: givenInputRef,
  showCard = null,
}: ChatThreadViewProps<M>) {
  const blocked = !!blockedReason;
  const listRef = useRef<HTMLDivElement>(null);
  const ownInputRef = useRef<HTMLTextAreaElement>(null);
  const inputRef = givenInputRef ?? ownInputRef;
  const didMountRef = useRef(false);
  // Tracks the highest message index seen at mount-time so subsequent new
  // messages (added while the panel is open) can receive a fade-in.
  const seedLengthRef = useRef(-1);

  // Whether the reader scrolled up, away from the end of the thread. A card that
  // arrives then moves nothing. A scroll of the panel itself goes to `goal`.
  const away = useRef(false);
  const lastTop = useRef(0);
  const goal = useRef<number | null>(null);
  // The scroll to a card, again. An earlier card that loads on the way moves the card.
  const aim = useRef<(() => void) | null>(null);
  // Whether the list is at its end, or on its way there. False at the top of a card
  // that does not fit, where the reader did not scroll up.
  const atEnd = useRef(true);
  // Whether the reader opened more content in the thread, for example "Show the sample
  // records". That content then moves nothing. The button of a card opens nothing, so
  // the reason of a refused press comes into view.
  const opened = useRef(false);
  // Whether the reader pressed something and did not scroll after it.
  const waits = useRef(false);
  const bodyRef = useRef<HTMLDivElement>(null);
  const scrollList = (el: HTMLElement, top: number) => {
    const end = el.scrollHeight - el.clientHeight;
    goal.current = Math.min(top, end);
    aim.current = null;
    atEnd.current = end - goal.current <= END_GAP;
    el.scrollTo({ top, behavior: 'smooth' });
  };
  const onListScroll = () => {
    const el = listRef.current;
    if (!el) return;
    const top = el.scrollTop;
    const was = lastTop.current;
    lastTop.current = top;
    const ours = goal.current != null && Math.abs(goal.current - top) < Math.abs(goal.current - was);
    if (!ours && top !== was) waits.current = false;
    if (!ours || goal.current === top) goal.current = null;
    if (el.scrollHeight - el.clientHeight - top <= END_GAP) {
      away.current = false;
      atEnd.current = true;
      opened.current = false;
    } else if (top < was && !ours) {
      away.current = true;
      atEnd.current = false;
    }
  };

  // autoscroll on new messages / typing indicator (skip the initial mount)
  useEffect(() => {
    const el = listRef.current;
    if (!didMountRef.current) {
      didMountRef.current = true;
      seedLengthRef.current = messages.length;
      if (el) atEnd.current = el.scrollHeight - el.clientHeight - el.scrollTop <= END_GAP;
      return;
    }
    if (!el) return;
    away.current = false;
    opened.current = false;
    scrollList(el, el.scrollHeight);
  }, [messages.length, pending]);

  // A card loads after its answer and grows, so the scroll above ended at its
  // title bar and the buttons were out of view (visual dogfood, HHC-23). The
  // whole card comes into view. A card that does not fit shows its top, which
  // holds the buttons.
  const toCard = (id: number) => {
    const el = listRef.current;
    const card = el?.querySelector(`[data-chat-card="${id}"]`);
    if (!el || !card || away.current) return;
    const box = card.getBoundingClientRect();
    const top = box.top - el.getBoundingClientRect().top + el.scrollTop;
    const fits = box.height + 2 * LIST_PAD <= el.clientHeight;
    scrollList(el, Math.max(0, fits ? top + box.height + LIST_PAD - el.clientHeight : top - LIST_PAD));
    aim.current = () => toCard(id);
  };
  useEffect(() => {
    if (showCard) toCard(showCard.id);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- a new object asks again, a render does not
  }, [showCard]);

  useEffect(() => {
    if (autoFocus) inputRef.current?.focus();
  }, [autoFocus, inputRef]);

  // Grow the draft box with its content (up to a cap) so a long question stays
  // fully visible instead of scrolling off a single line.
  useEffect(() => {
    const el = inputRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${Math.min(el.scrollHeight, 120)}px`;
  }, [draft, inputRef]);

  // The last line stays whole. The state line above the input and the first step of a
  // turn hid 20 to 25 px of it (visual dogfood, HHC2-04), and so did a longer question.
  // The list goes to its end again when it was there. This effect stands after the one that
  // sets the height of the input, because it measures the list.
  const step = pending ? (progressTools?.length ?? 0) : 0;
  const lastView = useRef({ height: 0, step: 0 });
  useEffect(() => {
    const el = listRef.current;
    if (!el) return;
    const was = lastView.current;
    lastView.current = { height: el.clientHeight, step };
    if (atEnd.current && (el.clientHeight < was.height || step > was.step)) scrollList(el, el.scrollHeight);
  });

  // Away from the end, a press at the lower edge has its refusal under that edge.
  const toRefusal = (el: HTMLElement) => {
    const foot = el.getBoundingClientRect().bottom;
    for (const line of el.querySelectorAll('[role="alert"]')) {
      const box = line.getBoundingClientRect();
      const under = box.bottom - foot;
      if (under > 0 && box.top - foot < LIST_PAD) scrollList(el, el.scrollTop + under + LIST_PAD);
    }
  };

  // The content also grows with no render of this list: a card loads, and the text of an
  // answer takes its form. A window that gets lower takes room too. The last line stood
  // out of view when the panel opened again on a thread with cards.
  useEffect(() => {
    const el = listRef.current;
    const body = bodyRef.current;
    if (!el || !body || typeof ResizeObserver === 'undefined') return;
    let was = { body: body.offsetHeight, view: el.clientHeight };
    const sizes = new ResizeObserver(() => {
      const now = { body: body.offsetHeight, view: el.clientHeight };
      const grew = now.body > was.body;
      const lower = now.view < was.view;
      const shrank = now.body < was.body;
      was = now;
      if (grew && opened.current) atEnd.current = false;
      // The content that opened can close again with no scroll event.
      if (shrank && goal.current == null && el.scrollHeight - el.clientHeight - el.scrollTop <= END_GAP) {
        away.current = false;
        atEnd.current = true;
        opened.current = false;
      }
      if (atEnd.current && (grew || lower)) scrollList(el, el.scrollHeight);
      else if (grew && !opened.current && goal.current != null && aim.current) aim.current();
      else if (waits.current && (grew || lower)) toRefusal(el);
    });
    sizes.observe(body);
    sizes.observe(el);
    return () => sizes.disconnect();
  }, []);
  const onPress = (e: MouseEvent<HTMLElement>) => {
    waits.current = true;
    if ((e.target as Element).closest('[aria-expanded]')) opened.current = true;
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {/* role="log" makes the list a polite live region: a screen reader
          announces each new answer without moving focus (fleet P13). */}
      <div
        ref={listRef}
        onScroll={onListScroll}
        role="log"
        aria-live="polite"
        aria-label={label}
        className="flex min-h-0 flex-1 flex-col overflow-y-auto p-4"
      >
        <div ref={bodyRef} onClickCapture={onPress} className="flex flex-none flex-col gap-3">
          {emptyHint != null && messages.length === 0 && !pending && emptyHint}
          {messages.map((m, i) => {
            // Messages that arrived after the panel mounted get a subtle fade-in.
            // History / seed messages (present at mount) render immediately.
            const isNew = i >= seedLengthRef.current;

            const special = renderSpecial?.(m, i);
            if (special != null) return special;

            return m.role === 'user' ? (
              <div
                key={i}
                className="max-w-[82%] min-w-0 self-end break-words rounded-panel rounded-br-chip border border-accent-deep bg-accent-deep/30 px-3 py-2 text-body leading-[1.5]"
              >
                {m.text}
              </div>
            ) : (
              <div
                key={i}
                className={`flex min-w-0 max-w-[88%] flex-col gap-1.5 self-start${isNew ? ' animate-fadeUp' : ''}`}
              >
                <AssistantBubble
                  text={m.text}
                  tools={toolsWithNoCard(m.tools)}
                  linkIds={linkIds}
                  linkEntities={linkEntities}
                  consoleHref={m.consoleHref}
                  failedTools={m.failedTools}
                  rejectedTools={m.rejectedTools}
                />
              </div>
            );
          })}
          {pending && (
            <div className="flex flex-col items-start gap-1 self-start">
              <div className="flex items-center gap-1 rounded-panel rounded-bl-chip border border-border-2 bg-surface-3 px-3.5 py-3">
                <span className="h-1.5 w-1.5 animate-blink rounded-full bg-faint" />
                <span className="h-1.5 w-1.5 animate-blink rounded-full bg-faint" style={{ animationDelay: '.2s' }} />
                <span className="h-1.5 w-1.5 animate-blink rounded-full bg-faint" style={{ animationDelay: '.4s' }} />
              </div>
              {/* What the agent is actually DOING. A long multi-tool turn used to
                  look identical to a hung one (dogfood 2026-08-06). */}
              {progressTools != null && progressTools.length > 0 && (
                <span className="pl-1 text-micro text-faint">
                  {toolLabel(progressTools[progressTools.length - 1])}
                  {progressTools.length > 1 && ` · ${progressTools.length} steps`}
                </span>
              )}
            </div>
          )}
        </div>
      </div>
      {(blockedReason || stateNote) && (
        <div
          data-testid="chat-state"
          role="status"
          className={`flex-none border-t border-border px-3 pt-2 text-meta leading-[1.45] ${blocked ? 'text-warn' : 'text-faint'}`}
        >
          {blockedReason ?? stateNote}
          {blockedReason && stateNote ? ` ${stateNote}` : ''}
        </div>
      )}
      <div
        className={`flex items-end gap-2 px-3 py-3${blockedReason || stateNote ? '' : ' border-t border-border'}`}
      >
        <textarea
          ref={inputRef}
          rows={1}
          aria-label="Your question"
          value={draft}
          onChange={(e) => onDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey) {
              e.preventDefault();
              if (!blocked) onSend();
            }
          }}
          placeholder={placeholder}
          className="max-h-[120px] flex-1 resize-none overflow-y-auto rounded-control border border-border-input bg-bg px-3 py-2 text-body leading-[1.45] text-text outline-none focus:border-accent"
        />
        {/* The one primary of the panel. White on the bright accent was 3.33
            to 1 (review 2026-12-05, B1). */}
        <Button
          variant="primary"
          size="md"
          onClick={onSend}
          aria-label="Send"
          disabled={blocked}
          title={blockedReason ?? undefined}
          className="h-9 w-[38px] flex-none px-0"
        >
          <Send size={16} />
        </Button>
      </div>
    </div>
  );
}
