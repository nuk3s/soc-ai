import { useEffect, useRef, useState } from 'react';
import { clearChatDraft, joinDraft, loadChatDraft, saveChatDraft } from './chatDraft';
import { ApiError, type ChatThread } from './api';
import { demoRefusal } from './demo';
import type { ChatMessage } from './types';

// Every chat scope (investigation, host, lead, hunt and the general thread)
// speaks the same transport: GET the thread, POST a message, poll while the
// backend runs the turn in the background. Forking that slice per screen is
// what left the hunt chat without tool progress, without the grounding loop,
// and without draft persistence. It drifted because it was a copy, not a
// caller. This hook is the one implementation, and the Ask soc-ai panel
// (components/AskPanel.tsx) is its one caller.

/** How long between polls of an in-flight turn. */
const POLL_MS = 1500;

/**
 * Consecutive poll failures tolerated before a turn is given up on. One
 * dropped GET (a request timeout while the grid is slow, a connection blip)
 * says nothing about the turn, which the backend keeps running regardless —
 * giving up there hides a reply that lands in the DB moments later and frees
 * the composer for a second send the server refuses with a 409. A run of
 * failures is different: the server is gone, and a poll that never stops is
 * the cost bug this hook exists to avoid.
 */
const POLL_MAX_FAILURES = 3;

/** Shown as an assistant bubble when the transport itself fails. */
const NET_ERR_TEXT = 'Could not reach the server. Try again.';

/** Stable empty seed — a fresh array per render would say nothing new. */
const NO_MESSAGES: ChatMessage[] = [];

export interface UseChatThreadOptions {
  /**
   * What the thread is about, and the id its endpoints are scoped to — an
   * investigation id for the investigation chat, a constant thread key for a
   * surface that has no subject (the Dashboard general chat is one rolling
   * per-user thread). It doubles as the draft key and as the identity the
   * stale-response guard compares against, so it must change exactly when the
   * conversation does.
   */
  subject: string;
  /** GET the thread. A surface whose endpoint takes no id may ignore `subject`. */
  fetchThread: (subject: string) => Promise<ChatThread>;
  /** POST a message and return the updated thread (usually still `pending`). */
  sendMessage: (subject: string, text: string) => Promise<ChatThread>;
  /**
   * Messages the screen already has (the investigation's `seedChat`). Rendered
   * until the mount fetch has something better; a screen without one omits it.
   */
  seed?: ChatMessage[];
  /**
   * For a server that stores no thread and answers each question with that one
   * exchange (the demo). The hook then keeps the messages of each subject here,
   * so an earlier answer stays until the page loads again.
   */
  keep?: Map<string, ChatMessage[]>;
}

export interface ChatThreadState {
  messages: ChatMessage[];
  /** A turn is running: show the typing indicator and refuse a second send. */
  pending: boolean;
  /** Tools the in-flight turn has called so far (empty while idle). */
  progressTools: string[];
  /** The mount read has settled, with an answer or a failure. Until then
   *  `pending` is a guess: a queued question waits for it, or a send into a
   *  thread with a turn already running comes back 409. */
  synced: boolean;
  draft: string;
  setDraft: (text: string) => void;
  /** Put a question in the box for a later send. Text in the box stays. */
  addToDraft: (text: string) => void;
  /** Send the trimmed draft, or `textOverride` when given (starter chips). No-op
   *  on empty text or while `pending`. An override leaves the draft in the box. */
  send: (textOverride?: string) => void;
  /**
   * Re-read the thread and apply it — for a screen action that changes the
   * thread server-side (applying a chat verdict proposal). Rejects on a
   * transport failure so the caller can decide; unlike the poll it adds no
   * error bubble.
   */
  refresh: () => Promise<void>;
  /** The hint of a send that the server refused and stored nothing for, for
   *  example a 409 chat_busy. The question is back in the box. Null otherwise. */
  notice: string | null;
}

/**
 * The chat transport slice: mount fetch, pending-only poll, send, and draft.
 *
 * Rendering stays in the screen — this returns state and actions, never JSX,
 * so surfaces that look nothing alike (a drawer panel, a floating dock, a
 * dashboard card) can share one transport.
 *
 * The poll re-arms ONLY while a turn is pending. That is the property that
 * makes an always-resident chat affordable: an idle thread costs exactly one
 * GET on mount, not a heartbeat for as long as the tab is open. While pending
 * it rides out a few failed GETs before it reports the server unreachable.
 */
export function useChatThread({
  subject,
  fetchThread,
  sendMessage,
  seed = NO_MESSAGES,
  keep,
}: UseChatThreadOptions): ChatThreadState {
  const [messages, setMessages] = useState<ChatMessage[]>(() => keep?.get(subject) ?? seed);
  // The messages before the last question, for a server that does not send them.
  const earlier = useRef<ChatMessage[]>(NO_MESSAGES);
  const [pending, setPending] = useState(false);
  const [progressTools, setProgressTools] = useState<string[]>([]);
  const [synced, setSynced] = useState(false);
  // The hint of a send that the server refused and stored nothing for, for
  // example a 409 chat_busy while another analyst's turn works.
  const [notice, setNotice] = useState<string | null>(null);
  // Restore any draft saved before this surface last unmounted (drawer close,
  // or navigating off the Dashboard and back).
  const [draft, setDraft] = useState(() => loadChatDraft(subject));

  // The order of the requests. A read can land after a request that started
  // later: the mount read of a slow server lands after the answer to a question
  // that the analyst sent in the meantime. It then holds an older thread, took
  // the question off the screen, and stopped the poll for its answer.
  const asked = useRef(0);
  const applied = useRef(0);
  // The question that no applied thread holds yet, and the error under it.
  // `read` is the last thread that landed while the send worked.
  const own = useRef<{
    n: number;
    working: boolean;
    messages: ChatMessage[];
    read?: { thread: ChatThread; n: number };
  } | null>(null);

  const pollTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  // Polls of the in-flight turn that have failed back to back. Any thread that
  // applies resets it; a subject change drops it with the poll.
  const pollFailures = useRef(0);
  // False once the surface has unmounted. Guards the poll continuations: an
  // in-flight send/fetch that resolves after unmount must not re-arm pollTimer
  // (a detached loop nothing would ever clear) or setState.
  const aliveRef = useRef(true);
  // The subject the current `draft` belongs to. Lets the persist effect skip
  // the render where `subject` just changed (draft still holds the PREVIOUS
  // subject's text then) so it can't clobber the new subject's stored draft.
  const draftSubjectRef = useRef(subject);
  // The subject whose saved draft has already been restored. Seeded with the
  // mount subject because `useState` above did that restore, so the reset
  // effect must not repeat it and overwrite what the analyst has since typed.
  const restoredDraftFor = useRef(subject);
  // The subject this hook is CURRENTLY on. An in-flight request closes over the
  // subject it was fired for; applyThread compares against this ref so a
  // response that lands after the screen has moved on (an investigation re-hunt
  // before the reply arrives) is dropped instead of clobbering the new thread.
  const currentSubjectRef = useRef(subject);
  // Latest endpoints. The effects below are keyed on `subject` alone, so
  // without this a caller that builds its endpoints inline (a closure over its
  // own state — likely for a surface with no id) would be polled through a
  // stale closure for the life of the thread.
  const fetchRef = useRef(fetchThread);
  const sendRef = useRef(sendMessage);
  // Declared FIRST so every effect below runs against this commit's endpoints.
  useEffect(() => {
    fetchRef.current = fetchThread;
    sendRef.current = sendMessage;
  });

  // Persist the draft so it survives the surface unmounting. Skip the render
  // where `subject` JUST changed: at that point `draft` still holds the
  // PREVIOUS subject's text (the reset effect below hasn't reloaded it yet),
  // and since this effect runs before that one, persisting here would clobber
  // the new subject's stored draft — bleeding the old text into it.
  useEffect(() => {
    if (draftSubjectRef.current !== subject) {
      draftSubjectRef.current = subject;
      return;
    }
    saveChatDraft(subject, draft);
  }, [subject, draft]);

  // Reset transient state only when the subject changes (the drawer is reused
  // across investigations) — never on a re-render of the same conversation.
  useEffect(() => {
    currentSubjectRef.current = subject;
    setMessages(keep?.get(subject) ?? seed);
    earlier.current = NO_MESSAGES;
    own.current = null;
    applied.current = asked.current;
    setPending(false);
    setSynced(false);
    setNotice(null);
    // Restore this subject's saved draft (a reused surface must not bleed the
    // previous conversation's text through) — but ONLY on a real subject
    // change. The initial draft is already loaded by useState above, so on
    // mount this reload is a no-op in the happy case and destructive in the
    // racy one: between the composer becoming visible and this effect flushing,
    // an analyst can already have typed, and reloading then silently replaces
    // their text with the stored (usually empty) draft. `send` bails on an
    // empty draft WITHOUT surfacing anything, so the symptom is a Send button
    // that does nothing at all — no request, no error, no text.
    //
    // That is the whole of task #98: it read as a flaky test ("the reply never
    // appears") and was twice mistaken for a slow-reply race, but the reply
    // never appeared because the send never happened. Probed under load: at
    // failure the composer was still mounted, the user's own message was
    // absent, and postGeneralChat had been called ZERO times.
    if (restoredDraftFor.current !== subject) {
      restoredDraftFor.current = subject;
      setDraft(loadChatDraft(subject));
    }
    if (pollTimer.current) clearTimeout(pollTimer.current);
    pollFailures.current = 0;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subject]);

  // Re-sync from the server on mount / subject change. `seed` is a one-shot
  // snapshot: a reply that completed while this surface was unmounted exists
  // only in the DB, and the poll loop is armed by send() — so without this
  // fetch the reply never appears until the user types (dogfood 2026-08-05).
  // applyThread restores `pending` (re-arming the typing indicator and the poll
  // for an in-flight turn) and is guarded against stale responses. Declared
  // AFTER the reset effect above so its result lands on the reset state, not
  // under it.
  useEffect(() => {
    const n = ++asked.current;
    fetchRef
      .current(subject)
      .then((t) => {
        // An empty, idle thread adds nothing over the seed — applying it would
        // blank a freshly-seeded conversation. Sync only when the server has
        // messages or an in-flight turn to restore.
        if (t.messages.length > 0 || t.pending) applyThread(t, n);
      })
      .catch(() => undefined) // the seed already rendered, so a failed sync is cosmetic
      .finally(() => {
        if (aliveRef.current && currentSubjectRef.current === subject) setSynced(true);
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subject]);

  // Stop any poll when the surface unmounts.
  useEffect(() => {
    aliveRef.current = true;
    return () => {
      aliveRef.current = false;
      if (pollTimer.current) clearTimeout(pollTimer.current);
    };
  }, []);

  // Apply a thread from the API; keep polling while the assistant works. The
  // pending assistant turn comes back with empty text — drop it and let the
  // typing indicator stand in until the real reply lands.
  // `n` is the place of the request in the order of the requests.
  const applyThread = (thread: ChatThread, n: number) => {
    // This closure was created for whichever subject was current when the
    // request fired. If the screen has since moved to another one, applying it
    // would clobber that conversation — drop it.
    if (!aliveRef.current) return; // unmounted mid-flight — don't re-arm the poll
    if (currentSubjectRef.current !== subject) return;
    if (n < applied.current) return; // a later request has answered already
    const mine = own.current;
    if (mine?.read && n !== mine.n && n < mine.read.n) return; // a later read has landed already
    const sent = thread.messages.filter((m) => m.text || m.role === 'user');
    const all = keep ? [...earlier.current, ...sent] : sent;
    keep?.set(subject, all);
    if (mine && n !== mine.n && (mine.working || n < mine.n)) {
      // The thread is from before the question: the question stays under it.
      const last = all[all.length - 1];
      const has = last?.role === 'user' && last.text === mine.messages[0].text;
      setMessages([...all, ...mine.messages.slice(has ? 1 : 0)]);
      // The answer to the send says how the turn goes on. A send that fails
      // says nothing, and then this thread says it.
      if (mine.working) {
        mine.read = { thread, n };
        return;
      }
    } else {
      // A question that did not reach the server leaves the thread here, so it
      // goes back in the box.
      if (mine && !mine.working) {
        const { text } = mine.messages[0];
        const last = all.filter((m) => m.role === 'user').pop();
        if (text && last?.text !== text) addToDraft(text);
      }
      own.current = null;
      setMessages(all);
    }
    applied.current = n;
    setPending(thread.pending);
    // Live tool progress for the in-flight turn — the poll already carries it,
    // so a long turn reads as work-in-progress instead of a hung typing
    // indicator (dogfood 2026-08-06).
    setProgressTools(thread.pending ? (thread.progress_tools ?? []) : []);
    if (pollTimer.current) clearTimeout(pollTimer.current);
    pollFailures.current = 0; // the server answered — whatever failed before is history
    if (thread.pending) armPoll();
  };

  // Arm one poll of the in-flight turn. A reply applies through applyThread,
  // which re-arms while the turn is still pending. A failed GET re-arms too,
  // up to the cap — only a run of failures ends the turn, with one error
  // bubble and no further polling.
  const armPoll = () => {
    pollTimer.current = setTimeout(() => {
      const n = ++asked.current;
      fetchRef.current(subject).then((t) => applyThread(t, n)).catch((e: unknown) => {
        if (!aliveRef.current || currentSubjectRef.current !== subject) return;
        pollFailures.current += 1;
        if (pollFailures.current < POLL_MAX_FAILURES) {
          armPoll();
          return;
        }
        setPending(false);
        // The demo names its own cause, such as too many requests.
        const text = demoRefusal(e) ?? NET_ERR_TEXT;
        // Only push the error message if the last message isn't already it
        // (repeated poll failures must not stack duplicate error bubbles).
        setMessages((c) => {
          const last = c[c.length - 1];
          if (last?.role === 'assistant' && last.text === text) return c;
          return [...c, { role: 'assistant', text }];
        });
      });
    }, POLL_MS);
  };

  const send = (textOverride?: string) => {
    // `typeof` guard, not truthiness: `onClick={onSend}` passes a MouseEvent,
    // which must fall through to the draft, not be stringified.
    const t = (typeof textOverride === 'string' ? textOverride : draft).trim();
    // Block double-submit while a turn is in flight — the backend answers one
    // turn per thread and would 409 the second.
    if (!t || pending) return;
    setNotice(null);
    earlier.current = messages;
    const question: ChatMessage = { role: 'user', text: t };
    const n = ++asked.current;
    own.current = { n, working: true, messages: [question] };
    setMessages((c) => [...c, question]);
    // A suggested question leaves the text that the analyst typed in the box.
    if (typeof textOverride !== 'string' || draft.trim() === t) {
      setDraft('');
      clearChatDraft(subject); // sent — drop the persisted draft
    }
    setPending(true);
    sendRef.current(subject, t).then((thread) => applyThread(thread, n)).catch((e: unknown) => {
      if (currentSubjectRef.current !== subject) return; // screen moved on — don't clobber the new thread
      const read = own.current?.read;
      own.current = null;
      setPending(false);
      if (e instanceof ApiError && ((e.status >= 400 && e.status < 500) || demoRefusal(e))) {
        // The server answered and stored nothing: the question goes back in
        // the box, and the hint of the server stands above it. A 409
        // chat_busy read "Could not reach the server" and showed the
        // question as sent (dogfood 2026-12-15). A refusal of the demo can be
        // a 503, and the server stored nothing for it either.
        setMessages((c) => {
          const at = c.length - 1;
          return at >= 0 && c[at].role === 'user' && c[at].text === t ? c.slice(0, at) : c;
        });
        setDraft((d) => joinDraft(d, t));
        saveChatDraft(subject, joinDraft(loadChatDraft(subject), t));
        setNotice(e.message);
        if (read) applyThread(read.thread, read.n);
        if (e.reason === 'chat_busy') {
          // Show the turn that works now, with its progress.
          const again = ++asked.current;
          fetchRef.current(subject).then((thread) => applyThread(thread, again)).catch(() => undefined);
        }
        return;
      }
      const failed: ChatMessage = { role: 'assistant', text: NET_ERR_TEXT };
      // The error is later than each request so far. A thread from one of them
      // shows with the question and the error under it.
      own.current = { n: ++asked.current, working: false, messages: [question, failed] };
      setMessages((c) => [...c, failed]);
      if (read) applyThread(read.thread, read.n);
    });
  };

  const addToDraft = (text: string) => setDraft((d) => joinDraft(d, text));

  // The server is right about a thread that the analyst cleared.
  const refresh = () => {
    const n = ++asked.current;
    return fetchRef.current(subject).then((thread) => {
      earlier.current = NO_MESSAGES;
      applyThread(thread, n);
    });
  };

  return { messages, pending, progressTools, synced, draft, setDraft, addToDraft, send, refresh, notice };
}
