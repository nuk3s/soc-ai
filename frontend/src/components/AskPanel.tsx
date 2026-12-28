import { MessageSquare, Trash2, Triangle, Undo2, X } from 'lucide-react';
import { Fragment, type ReactNode, useEffect, useRef, useState } from 'react';
import { ActionProposalCard } from './ActionProposalCard';
import { VerdictPill } from './Badges';
import { AssistantBubble, ChatThreadView } from './ChatDock';
import { huntProposalRow, useHuntLaunch } from './HuntProposalCard';
import { Panel, PanelHeader } from './Panel';
import {
  ApiError,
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
  undoResolveInvestigation,
} from '../lib/api';
import {
  type ChatRegistration,
  type ChatScope,
  type ChatScopeKind,
  type PendingAsk,
  scopeKey,
  useChat,
} from '../lib/chatScope';
import { useChatReadiness } from '../lib/chatReadiness';
import { type ChatActionCard, type ChatActionRef, actionRefs, emitChatActionDone } from '../lib/chatActions';
import type { ChatMessage, Investigation } from '../lib/types';
import { demoRefusal, useDemo } from '../lib/demo';
import { useDemoCopy } from '../lib/demoCopy';
import { useChatThread } from '../lib/useChatThread';
import { useToast } from '../lib/toast';
import { useInlineConfirmFocus } from '../lib/useInlineConfirmFocus';
import { useOptionalShell } from '../shell/ShellContext';
import { Button } from './ui/Button';
import { PressError } from './PressError';
import { LoadingInline } from './States';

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

/** How a recorded answer of the demo starts (scripts/demo/demo_answers.py). */
const RECORDED_ANSWER = 'Recorded sample answer.';

/** Under a recorded answer, in the demo with private copies, once the visitor
 *  has a copy. The answer cannot know what the visitor changed. */
export const DEMO_ANSWER_OLDER = 'This answer describes the sample data before your change.';

/** The questions and answers of this page visit, by scope. The server of the demo
 *  stores no thread and answers with the last exchange only. A test empties it,
 *  because all tests of a file share one page visit. */
export const demoThreads = new Map<string, ChatMessage[]>();

/** The width of the panel on every page. */
export const ASK_PANEL_WIDTH = 'w-[440px]';

/** The viewport width at which the panel docks and the page reflows, with the
 *  sidebar open: 212 + 440 + 1000. The rules of index.css and the classes
 *  `min-[1652px]:` below hold the same number. */
export const ASK_DOCK_MIN_PX = 1652;

/** The same width with the sidebar collapsed: 64 + 440 + 936. The rules of
 *  index.css and the classes `min-[1440px]:` below hold the same number. */
export const ASK_DOCK_MIN_COLLAPSED_PX = 1440;

/** The class of the panel shadow, which hides where the panel docks, of the
 *  width of the panel on a narrow window, and of the top of the panel. Where
 *  the page keeps less than about 200 px beside the panel, the panel takes
 *  the whole width. At 720 px the page kept 68 px, and the panel lay over
 *  each control of the bulk bar (recheck of round 2, RC-CON-07). The rules
 *  of index.css for the bar hold the same numbers. Below the dock width the panel starts under the top
 *  bar of 52 px, so the search, the clock, the health chip and the bell stay
 *  in view (walk 4, 2026-12-07, shell-y1). Where it docks, the top bar ends
 *  at its left edge and the panel takes the whole height. Literal strings,
 *  so Tailwind sees them. */
const DOCK_CLASSES = {
  open: { shadow: 'min-[1652px]:shadow-none', top: 'top-[52px] min-[1652px]:top-0', narrow: 'max-[859px]:w-screen' },
  collapsed: {
    shadow: 'min-[1440px]:shadow-none',
    top: 'top-[52px] min-[1440px]:top-0',
    narrow: 'max-[703px]:w-screen',
  },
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

// Normalise the hunt thread's wire shape to the shared hook's ChatThread.
// HuntChatMessage.tools is `string | null` where ChatMessage.tools is
// `string | undefined`, so drop the null. The cards of an answer ride along:
// the hunt chat carries `actions` as every other chat does.
export function toChatThread(t: HuntChatThread): ChatThread {
  return {
    messages: t.messages.map((m) => {
      const actions: ChatActionRef[] | null | undefined = m.actions;
      return {
        role: m.role,
        text: m.text,
        tools: m.tools ?? undefined,
        consoleHref: m.consoleHref ?? null,
        failedTools: m.failedTools ?? null,
        rejectedTools: m.rejectedTools ?? null,
        ...(actions && actions.length > 0 ? { actions } : {}),
      };
    }),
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

// The button of the top bar lives in AskSocAiButton.tsx, so the top bar
// does not load this panel (review 1, C4). Earlier callers import it here.
export { AskSocAiButton } from './AskSocAiButton';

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
        // The question of Clear conversation is the newer layer. It takes the
        // key itself (lib/useInlineConfirmFocus.ts).
        if (node.querySelector('[data-ask-confirm]')) return;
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
        className={`fixed bottom-0 right-0 ${dock.top} z-[45] flex ${ASK_PANEL_WIDTH} ${dock.narrow} max-w-[100vw] animate-[slideIn_.24s_cubic-bezier(.2,.8,.2,1)_backwards] flex-col border-l border-border-2 bg-surface-1 shadow-drawer ${dock.shadow}`}
      >
        <ScopedChat
          key={scopeKey(scope)}
          scope={scope}
          reg={reg && scopeKey(reg.scope) === scopeKey(scope) ? reg : null}
          pendingAsk={chat.pendingAsks.find((a) => a.key === scopeKey(scope)) ?? null}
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
  const { mode, copy } = useDemoCopy();
  const demo = useDemo();
  const chat = useChatThread({
    subject: key,
    // The scope's id rides in the adapter. The key is the hook's identity.
    fetchThread: () => adapter.fetch(),
    sendMessage: (_subject, text) => adapter.send(text),
    seed: reg?.hooks.current?.seed,
    keep: demo ? demoThreads : undefined,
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
    if (!pendingAsk || !chat.synced) return;
    consumeAsk(pendingAsk.n);
    if (chat.pending || blocked) chat.addToDraft(pendingAsk.text);
    else chat.send(pendingAsk.text);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingAsk, chat.synced]);

  // A quick question leaves the page with its press, and the browser dropped the
  // focus on the body (visual dogfood, obs-10). The box takes it.
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const ask = (q: string) => {
    if (chat.pending || blocked) chat.addToDraft(q);
    else chat.send(q);
    inputRef.current?.focus();
  };

  const clear = adapter.clear;
  const count = chat.messages.length;
  // One press deleted the thread, and a thread of a host or a lead holds the
  // messages of all analysts (visual dogfood, HHC-47). The panel asks one time.
  const [clearAsked, setClearAsked] = useState(false);
  const asking = clearAsked && !!clear && count > 0;
  const confirm = useInlineConfirmFocus(asking ? 'clear' : null, () => setClearAsked(false));
  const shared = scope.kind === 'host' || scope.kind === 'lead';
  const clearThread = () => {
    if (!clear) return;
    setClearAsked(false);
    setClearError(null);
    inputRef.current?.focus();
    clear()
      // The DELETE returns the emptied thread, but the hook owns the thread
      // state and exposes only a re-read.
      .then(() => chat.refresh())
      .catch((e: unknown) => setClearError(demoRefusal(e) ?? 'Could not clear the conversation. Try again.'));
  };

  const pageKind = ctx.pageScope.kind;
  const scopeSpecial =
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
  // A press of a card changed records: read the thread again, and tell the
  // page (lib/chatActions.ts, CHAT_ACTION_EVENT).
  const onActionDone = () => {
    chat.refresh().catch(() => {});
    emitChatActionDone();
  };
  // A later answer that brings a card can end an earlier card on the server.
  const cardIds = chat.messages.flatMap((m) => (m.role === 'assistant' ? actionRefs(m).map((ref) => ref.id) : []));
  const newestCardId = cardIds.length > 0 ? Math.max(...cardIds) : undefined;
  // The thread shows the last card of the last answer that waits for a press.
  const waiting = useRef(new Set<number>());
  const [showCard, setShowCard] = useState<{ id: number } | null>(null);
  const onCardLoaded = (card: ChatActionCard | null, refs: ChatActionRef[]) => {
    if (card?.state !== 'open' || new Date(card.expiresAt).getTime() <= Date.now()) return;
    waiting.current.add(card.id);
    const last = refs.filter((ref) => waiting.current.has(ref.id)).pop();
    if (last) setShowCard({ id: last.id });
  };
  const renderSpecial = (m: ChatMessage, i: number): ReactNode | null =>
    actionRow(m, i, scopeSpecial?.(m, i) ?? null, {
      linkIds: scope.kind === 'investigation' ? (reg?.linkIds ?? []) : undefined,
      onDone: onActionDone,
      newestCardId,
      onLoaded: i === count - 1 ? onCardLoaded : undefined,
    });

  return (
    <div ref={confirm.rootRef} tabIndex={-1} className="flex min-h-0 flex-1 flex-col outline-none">
      <div className="flex flex-none items-center gap-2.5 border-b border-border-2 px-4 py-3">
        <span className="flex text-accent">
          <MessageSquare size={15} />
        </span>
        {/* The name of the product stays whole: "Ask soc-" and "ai" stood on
            two lines at 390 px (final review F17). */}
        <h2 id="ask-panel-title" data-testid="ask-panel-title" className="whitespace-nowrap text-lead font-semibold text-text">
          Ask soc-ai
        </h2>
        {count > 0 && (
          <span data-testid="ask-message-count" className="whitespace-nowrap text-meta tabular-nums text-faint max-[399px]:hidden">
            {/* The whole word: "msgs" was the one cut word of the panel. */}
            {count} message{count !== 1 ? 's' : ''}
          </span>
        )}
        <div className="flex-1" />
        {clear && count > 0 && !asking && (
          <Button
            variant="quiet"
            size="sm"
            data-confirm-opener="clear"
            onClick={() => setClearAsked(true)}
            aria-label="Clear conversation"
            title="Clear conversation"
            className="flex-none"
          >
            {/* Under 400 px the words leave no room for the count and for
                Close, so the button shows its icon alone. */}
            <Trash2 size={14} aria-hidden className="min-[400px]:hidden" />
            <span className="max-[399px]:hidden">Clear conversation</span>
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
      {asking && (
        <div
          data-ask-confirm
          data-testid="ask-clear-confirm"
          role="group"
          aria-labelledby="ask-clear-text"
          className="flex flex-none flex-col gap-2 border-b border-border-2 px-4 py-2.5"
        >
          <p id="ask-clear-text" className="text-meta text-text-2">
            {shared
              ? 'All analysts share this conversation. This deletes its messages and its cards. No undo exists.'
              : 'This deletes the messages and the cards of this conversation. No undo exists.'}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="danger" size="sm" onClick={clearThread}>
              Clear conversation
            </Button>
            <Button ref={confirm.cancelRef} variant="quiet" size="sm" aria-describedby="ask-clear-text" onClick={confirm.cancel}>
              Cancel
            </Button>
          </div>
        </div>
      )}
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
          // The questions wait for the read. A stored conversation took a
          // question away under the pointer, and the press asked nothing.
          !chat.synced ? (
            <div data-testid="ask-reading" className="py-1 text-body text-faint">
              <LoadingInline>Reading the conversation</LoadingInline>
            </div>
          ) : (
            <div className="flex flex-col gap-2.5 py-1 text-body">
              <div className="flex items-start gap-1.5 text-faint">
                <span className="mt-1 flex flex-none">
                  <MessageSquare size={13} />
                </span>
                <span>{adapter.hint}</span>
              </div>
              <StarterChips questions={adapter.starters} onAsk={ask} disabledReason={blocked} />
            </div>
          )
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
        stateNote={chat.notice ?? readiness.note}
        renderSpecial={renderSpecial}
        inputRef={inputRef}
        showCard={showCard}
      />
      {(demo || mode === 'open') && count > 0 && !chat.pending && (
        <div data-testid="demo-chat-foot" className="flex flex-none flex-col gap-2 px-4 pb-3 text-meta text-dim">
          {copy === 'active' && chat.messages[count - 1].text?.startsWith(RECORDED_ANSWER) && (
            <p data-testid="demo-chat-older">{DEMO_ANSWER_OLDER}</p>
          )}
          {/* Only these questions have an answer in the demo. */}
          <StarterChips questions={adapter.starters} onAsk={ask} disabledReason={blocked} />
        </div>
      )}
      {clearError && (
        <PressError text={clearError} className="flex-none px-4 pb-2 text-right text-micro text-danger" />
      )}
    </div>
  );
}

/**
 * One answer with its chat action cards, in every scope: the bubble or the
 * row of the scope (a verdict card, a hunt card), then one card per entry of
 * `actions`. An answer with no card keeps the row of its scope.
 */
export function actionRow(
  m: ChatMessage,
  i: number,
  base: ReactNode | null,
  {
    linkIds,
    onDone,
    newestCardId,
    onLoaded,
  }: {
    linkIds?: string[];
    onDone?: () => void;
    /** The highest card id of the thread: an open card reads again when it changes. */
    newestCardId?: number;
    /** The first read of a card of this answer ended. Takes the cards of the answer. */
    onLoaded?: (card: ChatActionCard | null, refs: ChatActionRef[]) => void;
  } = {},
): ReactNode | null {
  const refs = m.role === 'assistant' ? actionRefs(m) : [];
  if (refs.length === 0) return base;
  const cards = refs.map((ref) => (
    <div key={ref.id} data-chat-card={ref.id} className="min-w-0">
      <ActionProposalCard
        actionRef={ref}
        onChanged={onDone}
        newestCardId={newestCardId}
        onLoaded={onLoaded && ((card) => onLoaded(card, refs))}
      />
    </div>
  ));
  if (base != null) {
    return (
      <Fragment key={i}>
        {base}
        <div data-testid="chat-action-cards" className="flex min-w-0 max-w-[88%] flex-col gap-1.5 self-start">
          {cards}
        </div>
      </Fragment>
    );
  }
  return (
    <div
      key={i}
      data-testid="chat-action-cards"
      className="flex min-w-0 max-w-[88%] flex-col gap-1.5 self-start"
    >
      <AssistantBubble text={m.text} tools={m.tools} linkIds={linkIds} linkEntities consoleHref={m.consoleHref} failedTools={m.failedTools} rejectedTools={m.rejectedTools} />
      {cards}
    </div>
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
 *
 * Owner decision of round 2 (plan section 6, item 11). Before the press the
 * card shows the warning that the server built from the store: the verdict
 * that the press replaces, and a leave from Needs you. Apply needs the key of
 * that read (`verdictState`), so the card never offers a press with no
 * warning read. After the press the card offers Undo to the operator who
 * pressed and to an admin: the server sends the token to them only. Apply and
 * Undo both read the thread and the record again.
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
  const [busy, setBusy] = useState<'apply' | 'undo' | null>(null);
  const [error, setError] = useState<string | null>(null);
  // The caller passes a verdict proposal only. The check narrows the type.
  if (m.kind !== 'verdict_proposal' || !m.proposal) return null;
  const p = m.proposal;
  const open = m.validation === 'pass' && !m.applied && p.verdict !== verdict;
  // An applied card that a later verdict replaced carries the line of the
  // server, and no undo token (dogfood round 2, U-5).
  const standing = m.applied && !m.undoneBy && !m.undoneAt;
  const warning = open || standing ? (m.warning ?? []) : [];

  const apply = () => {
    if (m.messageId == null || !m.token || !m.verdictState || busy) return;
    setBusy('apply');
    setError(null);
    resolveInvestigation(invId, m.messageId, m.token, m.verdictState)
      .then(onResolved)
      .catch((err: unknown) => {
        setError(err instanceof Error ? err.message : 'soc-ai could not apply the verdict. Try again.');
        // The investigation changed after the read: read the card again, so
        // it states the warning of the new state.
        if (err instanceof ApiError && err.reason === 'card_changed') onResolved();
      })
      .finally(() => setBusy(null));
  };

  const undo = () => {
    if (m.messageId == null || !m.undoToken || busy) return;
    setBusy('undo');
    setError(null);
    undoResolveInvestigation(invId, m.messageId, m.undoToken)
      .then(onResolved)
      .catch((err: unknown) => {
        setError(err instanceof Error ? err.message : 'soc-ai could not undo the verdict. Try again.');
        // A later verdict replaced this apply: read the card and the page
        // again, so the card states it and drops its Undo.
        if (err instanceof ApiError && err.reason === 'verdict_changed') onResolved();
      })
      .finally(() => setBusy(null));
  };

  return (
    // The answer text stands above the card, as on a hunt card. The text can
    // state a refusal of another proposal of the same answer (dogfood
    // 2026-12-15: the panel showed the verdict card alone).
    <div key={i} className="flex min-w-0 max-w-[88%] flex-col gap-1.5 self-start">
      <AssistantBubble text={m.text} tools={m.tools} linkEntities consoleHref={m.consoleHref} failedTools={m.failedTools} rejectedTools={m.rejectedTools} />
      <div
        data-testid="chat-verdict-proposal"
        className={`min-w-0 break-words rounded-panel border px-3 py-2.5 ${warning.length ? 'border-warn/40 bg-warn/5' : 'border-border-strong bg-surface-3/40'}`}
      >
        <div className="mb-1 flex items-center gap-2 text-meta font-semibold text-text-2">
          Proposed verdict
          <VerdictPill verdict={p.verdict} conf={p.confidence} />
        </div>
        <div className="mb-2 text-body text-text-2">{p.rationale}</div>
        {warning.length > 0 && (
          <div data-testid="verdict-warning" role="note" className="mb-2 flex flex-col gap-0.5">
            {warning.map((line) => (
              <div key={line} className="text-meta font-medium text-warn">
                {line}
              </div>
            ))}
          </div>
        )}
        {p.verdict === verdict && !m.applied ? (
          // The proposal is the verdict the page already has (K4).
          <div data-testid="proposal-current" className="text-meta text-dim">
            This is the current verdict.
          </div>
        ) : open ? (
          m.verdictState ? (
            <Button
              variant="primary"
              size="md"
              data-testid="verdict-apply"
              loading={busy === 'apply'}
              onClick={apply}
            >
              Apply verdict
            </Button>
          ) : null
        ) : m.applied ? (
          <VerdictAppliedLine m={m} busy={busy === 'undo'} onUndo={undo} />
        ) : (
          <div className="text-meta text-warn">Not evidence-backed{m.objection ? `. ${m.objection}` : ''}</div>
        )}
        {error && (
          <PressError alert testId="verdict-error" text={error} className="mt-1.5 text-meta text-danger" />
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
    </div>
  );
}

/** The state of an applied verdict card, with its Undo for the operator who pressed and an admin. */
function VerdictAppliedLine({
  m,
  busy,
  onUndo,
}: {
  m: Extract<ChatMessage, { kind: 'verdict_proposal' }>;
  busy: boolean;
  onUndo: () => void;
}): ReactNode {
  if (m.undoneBy || m.undoneAt) {
    return (
      <div data-testid="verdict-undone" className="text-meta text-text-2">
        {m.undoneBy ? `${m.undoneBy} undid this verdict.` : 'This verdict is undone.'} The earlier verdict is back.
      </div>
    );
  }
  return (
    <div className="flex flex-wrap items-center gap-2">
      <div className="text-meta font-semibold text-success">✓ Applied</div>
      {m.undoToken && (
        <Button
          variant="quiet"
          size="sm"
          data-testid="verdict-undo"
          loading={busy}
          disabled={busy}
          onClick={onUndo}
          icon={<Undo2 size={13} />}
        >
          Undo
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
