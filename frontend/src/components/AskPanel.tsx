import { MessageSquare, Triangle, X } from 'lucide-react';
import { type ReactNode, useEffect, useRef, useState } from 'react';
import { VerdictPill } from './Badges';
import { ChatThreadView } from './ChatDock';
import { huntProposalRow, useHuntLaunch } from './HuntProposalCard';
import { Panel, PanelHeader } from './Panel';
import {
  type ChatThread,
  type HuntChatThread,
  clearGeneralChat,
  clearHostChat,
  clearLeadChat,
  getChatThread,
  getGeneralChat,
  getHostChat,
  getHuntChat,
  getLeadChat,
  postChat,
  postGeneralChat,
  postHostChat,
  postHuntChat,
  postLeadChat,
  resolveInvestigation,
} from '../lib/api';
import {
  ASK_BUTTON_ATTR,
  ASK_SHORTCUT,
  type ChatRegistration,
  type ChatScope,
  type ChatScopeKind,
  type PendingAsk,
  askLabel,
  scopeKey,
  useChat,
} from '../lib/chatScope';
import { useChatReadiness } from '../lib/chatReadiness';
import type { ChatMessage, Investigation } from '../lib/types';
import { useChatThread } from '../lib/useChatThread';
import { useToast } from '../lib/toast';
import { useOptionalShell } from '../shell/ShellContext';
import { Button } from './ui/Button';

// ---------------------------------------------------------------------------
// Ask soc-ai: the console's one chat.
//
// A right-side panel. It has one width and one header on every page, and one
// button in the top bar opens it. The panel is on the scope of the object the
// page shows (an investigation, a host, a lead or a hunt) and offers a switch
// to the general thread. Each scope keeps its own thread on the server, and
// its draft in the tab.
//
// Docked or over the page (review 2026-12-05, system-17, triage-18 and
// shell-r1): where the page column keeps about 1000 px beside the panel, the
// shell column takes a right margin of the panel width (AppShell,
// ShellColumn), so the top bar and the page reflow beside the panel and no
// row action or verdict line lies under it. That is ASK_DOCK_MIN_PX with the
// sidebar open and ASK_DOCK_MIN_COLLAPSED_PX with the sidebar collapsed.
// Below that width the column would fall under the narrowest page width that
// the console supports, so the panel lies over the page. It draws no dim: the
// page stays live and bright, because the chat is about that page. A dim told
// the analyst that the page was off (walk 3, 2026-12-06, shell-x2). The
// border and the drawer shadow keep the panel as a layer above the page.
//
// The panel is not modal. The page under it stays live, because the inline
// Escalate opens the confirm on the page. A drawer can sit under the panel:
// the Alerts drawer opens it from its own header, because the drawer covers
// the top bar.
// ---------------------------------------------------------------------------

/** The width of the panel on every page. */
export const ASK_PANEL_WIDTH = 'w-[440px]';

/** The viewport width at which the panel docks and the page reflows, with the
 *  sidebar open: 212 + 440 + 1000. The rules of index.css and the classes
 *  `min-[1652px]:` below hold the same number. */
export const ASK_DOCK_MIN_PX = 1652;

/** The same width with the sidebar collapsed: 64 + 440 + 936. The rules of
 *  index.css and the classes `min-[1440px]:` below hold the same number. */
export const ASK_DOCK_MIN_COLLAPSED_PX = 1440;

/** The class of the panel shadow, which hides where the panel docks, and of
 *  the top of the panel. Below the dock width the panel starts under the top
 *  bar of 52 px, so the search, the clock, the health chip and the bell stay
 *  in view (walk 4, 2026-12-07, shell-y1). Where it docks, the top bar ends
 *  at its left edge and the panel takes the whole height. Literal strings,
 *  so Tailwind sees them. */
const DOCK_CLASSES = {
  open: { shadow: 'min-[1652px]:shadow-none', top: 'top-[52px] min-[1652px]:top-0' },
  collapsed: { shadow: 'min-[1440px]:shadow-none', top: 'top-[52px] min-[1440px]:top-0' },
} as const;

/** The general scope's openers. The Dashboard card shows the same three. */
export const GENERAL_STARTERS = [
  'What datasets do I have?',
  'What is my noisiest rule this week?',
  'What did overnight look like?',
];

const HOST_STARTERS = [
  'What is this host?',
  'Who has it talked to today?',
  'Any alerts involving it this week?',
];

const LEAD_STARTERS = [
  'Why did this lead form?',
  'What else did these entities do this week?',
  'Is this pattern normal here?',
];

const HUNT_STARTERS = [
  'Which host was worst?',
  'What did this hunt not check?',
  'What should I check next?',
];

/** Starter questions that fit the verdict. "Why not a false positive?" on a
 *  false positive verdict asks the chat to argue against itself (P16). */
export function investigationStarters(verdict: Investigation['verdict'] | undefined): string[] {
  const first =
    verdict === 'false_positive'
      ? 'Why not a true positive?'
      : verdict === 'true_positive'
        ? 'Why not a false positive?'
        : 'What evidence would settle this verdict?';
  return [first, 'What evidence supports this verdict?', 'What should I check next?'];
}

/** The scope line's words for each kind. */
const SCOPE_TITLE: Record<ChatScopeKind, string> = {
  general: 'General',
  investigation: 'This investigation',
  host: 'This host',
  lead: 'This lead',
  hunt: 'This hunt',
};

// Normalise the hunt thread's wire shape to the shared hook's ChatThread. The
// only difference is HuntChatMessage.tools is `string | null` where
// ChatMessage.tools is `string | undefined`, so drop the null.
function toChatThread(t: HuntChatThread): ChatThread {
  return {
    messages: t.messages.map((m) => ({ role: m.role, text: m.text, tools: m.tools ?? undefined })),
    pending: t.pending,
    progress_tools: t.progress_tools,
  };
}

/** How one scope talks to the server, and what its empty thread says. */
interface ScopeAdapter {
  fetch: () => Promise<ChatThread>;
  send: (text: string) => Promise<ChatThread>;
  /** The scopes with a stored per-scope thread to discard. */
  clear?: () => Promise<ChatThread>;
  placeholder: string;
  hint: string;
  starters: string[];
}

function adapterFor(scope: ChatScope, verdict: Investigation['verdict'] | undefined): ScopeAdapter {
  const id = scope.id;
  switch (scope.kind) {
    case 'investigation': {
      const starters = investigationStarters(verdict);
      return {
        fetch: () => getChatThread(id),
        send: (text) => postChat(id, text),
        placeholder: `Ask a follow-up. Example: ${starters[0].toLowerCase()}`,
        hint: 'No messages yet. Ask a follow-up about this investigation.',
        starters,
      };
    }
    case 'host':
      return {
        fetch: () => getHostChat(id),
        send: (text) => postHostChat(id, text),
        clear: () => clearHostChat(id),
        placeholder: 'Ask about this host. Example: who has it talked to today?',
        hint:
          'Ask about this host. soc-ai answers from its dossier and its live telemetry. ' +
          'A question that needs a sweep comes back as a hunt for you to confirm.',
        starters: HOST_STARTERS,
      };
    case 'lead':
      return {
        fetch: () => getLeadChat(id),
        send: (text) => postLeadChat(id, text),
        clear: () => clearLeadChat(id),
        placeholder: 'Ask about this lead. Example: why did this lead form?',
        hint:
          'Ask about this lead. soc-ai answers from its observations and the live telemetry. ' +
          'A question that needs a sweep comes back as a hunt for you to confirm.',
        starters: LEAD_STARTERS,
      };
    case 'hunt':
      return {
        fetch: () => getHuntChat(id).then(toChatThread),
        send: (text) => postHuntChat(id, text).then(toChatThread),
        placeholder: 'Ask a follow-up question. Example: which host was worst?',
        hint:
          'Ask a follow-up question about this hunt. soc-ai answers from the evidence of this hunt. ' +
          'The chat cannot change the result.',
        starters: HUNT_STARTERS,
      };
    default:
      return {
        fetch: () => getGeneralChat(),
        send: (text) => postGeneralChat(text),
        clear: () => clearGeneralChat(),
        placeholder: 'Ask about your grid. Example: what datasets do I have?',
        hint:
          'Ask about your grid. soc-ai answers here. ' +
          'A question that needs a sweep comes back as a hunt for you to confirm.',
        starters: GENERAL_STARTERS,
      };
  }
}

/**
 * The one button that opens the panel. The top bar holds it on every page. A
 * drawer that covers the top bar holds a second copy in its header.
 *
 * The button reads "Ask soc-ai" on every page and has one width, so the top
 * bar does not move when the page changes (review 2026-12-05, system-14). The
 * object of the page is in the accessible name and the title, and the panel
 * names it in its scope line. While the chat is not available (the /about
 * read is not back, or the general chat is off on a page with no object) an
 * invisible copy holds the place, so the search field does not move either.
 * While the /about read is not back, a dim bar covers that copy.
 *
 * `quiet` is for the copy in a drawer toolbar: the quiet variant at the small
 * size, with no accent icon. The drawer then holds one primary at most, and
 * the copy matches the other toolbar buttons. The secondary copy was the
 * loudest control of the alert drawer, and the toolbar wrapped. The top bar
 * keeps the secondary look.
 */
export function AskSocAiButton({ quiet = false }: { quiet?: boolean } = {}) {
  const chat = useChat();
  if (!chat) return null;
  const variant = quiet ? 'quiet' : 'secondary';
  const size = quiet ? 'sm' : 'md';
  if (!chat.available(chat.pageScope)) {
    const placeholder = (
      <Button
        variant={variant}
        size={size}
        aria-hidden
        tabIndex={-1}
        disabled
        data-testid="ask-placeholder"
        icon={<MessageSquare size={14} />}
        className="invisible"
      >
        Ask soc-ai
      </Button>
    );
    if (chat.generalKnown) return placeholder;
    // The /about read is not back: a dim bar of the size of the button holds
    // its place, so the top bar has its full shape from the first paint
    // (review 2026-12-06, decide-w13). The bar pulses only when the reader
    // allows motion.
    return (
      <span data-testid="ask-pending" className="relative inline-flex flex-none">
        {placeholder}
        <span
          aria-hidden
          data-skeleton-bar=""
          className="absolute inset-0 rounded-control bg-surface-3 motion-safe:animate-skeleton"
        />
      </span>
    );
  }
  const label = askLabel(chat.pageScope.kind);
  const onPage = scopeKey(chat.activeScope) === scopeKey(chat.pageScope);
  return (
    <Button
      variant={variant}
      size={size}
      data-tour="ask"
      {...{ [ASK_BUTTON_ATTR]: '' }}
      aria-expanded={chat.open && onPage}
      aria-keyshortcuts={ASK_SHORTCUT}
      aria-label={label}
      title={`${label}. The shortcut is ${ASK_SHORTCUT.toUpperCase()}.`}
      onClick={() => (chat.open && onPage ? chat.closeChat() : chat.openChat())}
      icon={<MessageSquare size={quiet ? 13 : 14} className={quiet ? undefined : 'text-accent'} />}
    >
      Ask soc-ai
    </Button>
  );
}

const FOCUSABLE =
  'a[href],button:not([disabled]),textarea:not([disabled]),input:not([disabled]),select:not([disabled]),[tabindex]:not([tabindex="-1"])';

/**
 * The panel itself, mounted once in the shell. Nothing renders while it is
 * closed, so a closed panel costs no request.
 */
export function AskPanel() {
  const chat = useChat();
  if (!chat || !chat.open) return null;
  return <OpenPanel />;
}

function OpenPanel() {
  const chat = useChat()!;
  const shell = useOptionalShell();
  const panelRef = useRef<HTMLElement>(null);
  // The modal count when the panel opened. A modal opened after the panel is
  // the newer layer, and Escape is its key.
  const baseModals = useRef(shell?.modalCount ?? 0);
  const modalCount = shell?.modalCount ?? 0;
  const paletteOpen = shell?.paletteOpen ?? false;
  const shortcutsOpen = shell?.shortcutsOpen ?? false;
  const { closeChat } = chat;
  // The toast docks at the left of the open panel, clear of Send.
  const { reserveRight } = useToast();
  useEffect(() => {
    reserveRight(true);
    return () => reserveRight(false);
  }, [reserveRight]);

  // Capture phase, so a drawer under the panel does not also take the key.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const node = panelRef.current;
      if (!node) return;
      const active = document.activeElement;
      const inside = node.contains(active);
      if (e.key === 'Escape') {
        if (paletteOpen || shortcutsOpen || modalCount > baseModals.current) return;
        // Focus on the page belongs to the page: an open menu there takes
        // its own Escape. Focus in the panel, or nowhere, closes the panel.
        if (!inside && active && active !== document.body) return;
        e.stopPropagation();
        closeChat();
        return;
      }
      if (e.key === 'Tab' && inside && modalCount > 0) {
        // A modal drawer under the panel pulls Tab back into itself. Keep
        // the focus in the panel while it is there.
        const items = Array.from(node.querySelectorAll<HTMLElement>(FOCUSABLE));
        if (items.length === 0) return;
        e.stopPropagation();
        const first = items[0];
        const last = items[items.length - 1];
        if (e.shiftKey && active === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && active === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [closeChat, modalCount, paletteOpen, shortcutsOpen]);

  const scope = chat.activeScope;
  const reg = scope.kind !== 'general' ? chat.page : null;
  const dock = DOCK_CLASSES[shell?.collapsed ? 'collapsed' : 'open'];
  return (
    <>
      <aside
        ref={panelRef}
        data-ask-panel
        role="dialog"
        aria-modal="false"
        aria-labelledby="ask-panel-title"
        // `backwards`, not `both`: a transform kept after the slide-in would make
        // the panel the containing block of every fixed child, and the document
        // drawer a cited event opens would then draw inside the panel.
        className={`fixed bottom-0 right-0 ${dock.top} z-[45] flex ${ASK_PANEL_WIDTH} max-w-[100vw] animate-[slideIn_.24s_cubic-bezier(.2,.8,.2,1)_backwards] flex-col border-l border-border-2 bg-surface-1 shadow-drawer ${dock.shadow}`}
      >
        <ScopedChat
          key={scopeKey(scope)}
          scope={scope}
          reg={reg && scopeKey(reg.scope) === scopeKey(scope) ? reg : null}
          pendingAsk={chat.pendingAsk}
        />
      </aside>
    </>
  );
}

/** Header, scope line and thread for one scope. Keyed on the scope, so a
 *  switch starts the next thread clean and moves the focus to its input. */
function ScopedChat({
  scope,
  reg,
  pendingAsk,
}: {
  scope: ChatScope;
  reg: ChatRegistration | null;
  pendingAsk: PendingAsk | null;
}) {
  const ctx = useChat()!;
  const verdict = reg?.verdict;
  const adapter = adapterFor(scope, verdict);
  const key = scopeKey(scope);
  const chat = useChatThread({
    subject: key,
    // The scope's id rides in the adapter. The key is the hook's identity.
    fetchThread: () => adapter.fetch(),
    sendMessage: (_subject, text) => adapter.send(text),
    seed: reg?.hooks.current?.seed,
  });
  const launch = useHuntLaunch();
  const [clearError, setClearError] = useState<string | null>(null);
  // A dead model gateway blocks the send, and the panel says why. A dead or
  // slow grid gets a note (H1-D13).
  const readiness = useChatReadiness();
  const blocked = readiness.blocked;

  // A question asked from outside the panel: "Resolve in chat", a Dashboard
  // starter. It waits for the thread read, so a turn already running gets the
  // text in the box and no 409.
  const { consumeAsk } = ctx;
  useEffect(() => {
    if (!pendingAsk || pendingAsk.key !== key || !chat.synced) return;
    consumeAsk(pendingAsk.n);
    if (chat.pending || blocked) chat.setDraft(pendingAsk.text);
    else chat.send(pendingAsk.text);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingAsk, key, chat.synced]);

  const ask = (q: string) => (chat.pending || blocked ? chat.setDraft(q) : chat.send(q));

  const clear = adapter.clear;
  const clearThread = () => {
    if (!clear) return;
    setClearError(null);
    clear()
      // The DELETE returns the emptied thread, but the hook owns the thread
      // state and exposes only a re-read.
      .then(() => chat.refresh())
      .catch(() => setClearError('Could not clear the conversation. Try again.'));
  };

  const count = chat.messages.length;
  const pageKind = ctx.pageScope.kind;
  const renderSpecial =
    scope.kind === 'investigation'
      ? (m: ChatMessage, i: number) =>
          m.role === 'user' || m.kind !== 'verdict_proposal' ? null : (
          <VerdictProposalRow
            key={i}
            m={m}
            i={i}
            invId={scope.id}
            verdict={verdict}
            canEscalate={!!reg?.canEscalate}
            onEscalate={() => reg?.hooks.current?.onEscalate?.()}
            onResolved={() =>
              chat
                .refresh()
                .catch(() => {})
                .finally(() => reg?.hooks.current?.onVerdictApplied?.())
            }
          />
        )
      : scope.kind === 'hunt'
        ? undefined
        : (m: ChatMessage, i: number) => huntProposalRow(m, i, launch);

  return (
    <>
      <div className="flex flex-none items-center gap-2.5 border-b border-border-2 px-4 py-3">
        <span className="flex text-accent">
          <MessageSquare size={15} />
        </span>
        <h2 id="ask-panel-title" className="text-lead font-semibold text-text">
          Ask soc-ai
        </h2>
        {count > 0 && (
          <span className="text-meta tabular-nums text-faint">
            {/* The whole word: "msgs" was the one cut word of the panel. */}
            {count} message{count !== 1 ? 's' : ''}
          </span>
        )}
        <div className="flex-1" />
        {clear && count > 0 && (
          <Button variant="quiet" size="sm" onClick={clearThread}>
            Clear conversation
          </Button>
        )}
        <Button
          variant="quiet"
          size="sm"
          onClick={ctx.closeChat}
          aria-label="Close Ask soc-ai"
          title="Close. The shortcut is Esc."
          icon={<X size={16} />}
          className="px-1.5"
        />
      </div>
      {/* The scope: what the panel talks about. The top bar button reads
          "Ask soc-ai" on every page, so the object of the page shows here,
          in a line of its own, in sans (review 2026-12-05, system-14 and
          triage-18). */}
      <div data-testid="ask-scope" className="flex flex-none flex-col gap-0.5 border-b border-border-2 px-4 py-2.5">
        <div className="flex items-center gap-2 text-meta">
          <span className="text-faint">Scope</span>
          <span data-testid="ask-scope-title" className="font-medium text-text-2">
            {SCOPE_TITLE[scope.kind]}
          </span>
          <div className="flex-1" />
          {scope.kind !== 'general' && ctx.generalEnabled && (
            <Button variant="quiet" size="sm" onClick={ctx.showGeneral} className="-mr-2.5">
              Switch to general
            </Button>
          )}
          {scope.kind === 'general' && pageKind !== 'general' && (
            <Button variant="quiet" size="sm" onClick={ctx.showPage} className="-mr-2.5">
              Back to this {pageKind}
            </Button>
          )}
        </div>
        {scope.kind !== 'general' && scope.name && (
          <p data-testid="ask-scope-name" className="break-words text-body text-text" title={scope.name}>
            {scope.name}
          </p>
        )}
      </div>
      <ChatThreadView
        label={`Ask soc-ai, ${SCOPE_TITLE[scope.kind].toLowerCase()}`}
        placeholder={adapter.placeholder}
        autoFocus
        emptyHint={
          <div className="flex flex-col gap-2.5 py-1 text-body">
            <div className="flex items-start gap-1.5 text-faint">
              <span className="mt-1 flex flex-none">
                <MessageSquare size={13} />
              </span>
              <span>{adapter.hint}</span>
            </div>
            <StarterChips questions={adapter.starters} onAsk={ask} disabledReason={blocked} />
          </div>
        }
        messages={chat.messages}
        pending={chat.pending}
        progressTools={chat.progressTools}
        draft={chat.draft}
        onDraft={chat.setDraft}
        onSend={chat.send}
        linkIds={scope.kind === 'investigation' ? (reg?.linkIds ?? []) : undefined}
        linkEntities
        blockedReason={blocked}
        stateNote={readiness.note}
        renderSpecial={renderSpecial}
      />
      {clearError && (
        <div className="flex-none px-4 pb-2 text-right text-micro text-danger">{clearError}</div>
      )}
    </>
  );
}

/** The question chips. A click asks the question outright. With a
 *  `disabledReason` the chips are off, and the reason is their title. */
function StarterChips({
  questions,
  onAsk,
  disabledReason = null,
}: {
  questions: string[];
  onAsk: (q: string) => void;
  disabledReason?: string | null;
}) {
  return (
    <div className="flex flex-wrap gap-1.5">
      {questions.map((q) => (
        <button
          key={q}
          type="button"
          onClick={() => onAsk(q)}
          disabled={!!disabledReason}
          title={disabledReason ?? undefined}
          // The look of a secondary Button. A question can be long and must
          // wrap (no cut label), and Button does not wrap, so this one stays a
          // plain button with the same classes for colour, radius and weight.
          className="rounded-control border border-border-strong bg-surface-3 px-2.5 py-1 text-left text-meta font-medium text-text-2 transition-colors duration-120 ease-out hover:border-faint hover:text-text disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:border-border-strong disabled:hover:text-text-2"
        >
          {q}
        </button>
      ))}
    </div>
  );
}

/**
 * A verdict the chat proposed for this investigation, with its Apply control.
 *
 * The card REPLACES its row: the proposal's rationale is the model's answer
 * restated, so the prose as well would say it twice. The hunt card composes
 * the bubble instead. There the answer and the proposed sweep are two halves
 * of one reply.
 */
function VerdictProposalRow({
  m,
  i,
  invId,
  verdict,
  canEscalate,
  onEscalate,
  onResolved,
}: {
  m: ChatMessage;
  i: number;
  invId: string;
  verdict: Investigation['verdict'] | undefined;
  canEscalate: boolean;
  onEscalate: () => void;
  onResolved: () => void;
}): ReactNode {
  const [applying, setApplying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // The caller passes a verdict proposal only. The check narrows the type.
  if (m.kind !== 'verdict_proposal' || !m.proposal) return null;
  const p = m.proposal;

  const apply = () => {
    if (m.messageId == null || !m.token || applying) return;
    setApplying(true);
    setError(null);
    resolveInvestigation(invId, m.messageId, m.token)
      .then(onResolved)
      .catch((err: unknown) =>
        setError(err instanceof Error ? err.message : 'soc-ai could not apply the verdict. Try again.'),
      )
      .finally(() => setApplying(false));
  };

  return (
    <div
      key={i}
      data-testid="chat-verdict-proposal"
      className="max-w-[88%] min-w-0 self-start break-words rounded-panel border border-border-strong bg-surface-3/40 px-3 py-2.5"
    >
      <div className="mb-1 flex items-center gap-2 text-meta font-semibold text-text-2">
        Proposed verdict
        <VerdictPill verdict={p.verdict} conf={p.confidence} />
      </div>
      <div className="mb-2 text-body text-text-2">{p.rationale}</div>
      {p.verdict === verdict && !m.applied ? (
        // The proposal is the verdict the page already has (K4).
        <div data-testid="proposal-current" className="text-meta text-dim">
          This is the current verdict.
        </div>
      ) : m.validation === 'pass' && !m.applied ? (
        <>
          <Button variant="primary" size="md" loading={applying} onClick={apply}>
            Apply verdict
          </Button>
          {error && <div className="mt-1.5 text-meta text-danger">{error}</div>}
        </>
      ) : m.applied ? (
        <div className="text-meta font-semibold text-success">✓ Applied</div>
      ) : (
        <div className="text-meta text-warn">Not evidence-backed{m.objection ? `. ${m.objection}` : ''}</div>
      )}
      {/* The action the answer points at, inline (C4). A true positive goes to
          a case. The button opens the confirm on the page. */}
      {canEscalate &&
        (p.verdict === 'true_positive' ||
          (p.recommended_actions ?? []).some((a) => a.tool_name === 'escalate_to_case')) && (
          <Button
            size="md"
            onClick={onEscalate}
            data-testid="chat-escalate"
            icon={<Triangle size={13} />}
            className="mt-2"
          >
            Escalate to case
          </Button>
        )}
    </div>
  );
}

/**
 * The Dashboard's Ask soc-ai card. It holds the panel's place in a saved
 * layout (`assistant`) and opens the panel on the general scope. A starter
 * asks its question on click.
 */
export function AskSocAiCard() {
  const chat = useChat();
  const readiness = useChatReadiness();
  if (!chat || !chat.generalEnabled) return null;
  return (
    <div data-testid="ask-card">
      <Panel>
        <PanelHeader
          title="Ask soc-ai"
          right={
            <Button variant="quiet" size="sm" onClick={() => chat.openChat({ general: true })}>
              Open
            </Button>
          }
          className="py-3"
        />
        <div className="flex flex-col gap-2.5 px-4 pb-4 pt-1 text-body">
          <div className="text-faint">
            Ask about your grid. The answer opens in the Ask soc-ai panel.
          </div>
          {(readiness.blocked || readiness.note) && (
            <div
              data-testid="ask-card-state"
              role="status"
              className={`leading-[1.45] ${readiness.blocked ? 'text-warn' : 'text-faint'}`}
            >
              {[readiness.blocked, readiness.note].filter(Boolean).join(' ')}
            </div>
          )}
          <StarterChips
            questions={GENERAL_STARTERS}
            onAsk={(q) => chat.openChat({ general: true, ask: q })}
            disabledReason={readiness.blocked}
          />
        </div>
      </Panel>
    </div>
  );
}
