import { MessageSquare } from 'lucide-react';
import { ASK_BUTTON_ATTR, ASK_SHORTCUT, askLabel, scopeKey, useChat } from '../lib/chatScope';
import { Button } from './ui/Button';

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
        <span className="topbar-ask-words">Ask soc-ai</span>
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
      {/* The words hide from view on a narrow top bar, and the icon stays
          (index.css). The accessible name is the label. */}
      <span className="topbar-ask-words">Ask soc-ai</span>
    </Button>
  );
}
