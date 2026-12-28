// The client of the chat action cards.
//
// A chat answer can carry cards (`ChatMessage.actions`, `[{id, token?}]`).
// Each card names a proposal row on the server. `getChatAction` reads the
// card: the label of the button, the window, the sample, the state and the
// result. Every word on the card comes from the server, so no text of the
// model reaches the button. `confirmChatAction` presses the card with the
// token of the message: only the operator who asked receives it.
//
// The wire of the card routes is camel case, except `result.press`, which is
// the press of the bulk engine in snake case (`BulkPress`).

import { useEffect, useRef } from 'react';
import { apiPost, apiRequest, emitNeedsYouChanged } from './api';
import type { BulkPress, Verb } from './bulkApi';

export type ChatActionState =
  | 'open'
  | 'claimed'
  | 'done'
  | 'partial'
  | 'failed'
  | 'expired'
  | 'superseded'
  | 'discarded';

export type ChatActionStakes = 'store' | 'grid_write' | 'cost' | 'no_undo';

/** One sample row: store fields only. The card renders the title as text. */
export interface ChatActionSample {
  type: string;
  id: string;
  title: string;
  /** A path of the console, built on the server from the id. */
  href: string | null;
  eventAt: string | null;
}

export interface ChatActionWindow {
  since: string | null;
  until: string | null;
  /** The window sentence: "The window ends at 2026-11-15 10:00 UTC." */
  label: string;
}

/** One inner call of a press: its status, and the refusal of the route. */
export interface ChatActionCallResult {
  status: number | null;
  reason: string | null;
  hint: string | null;
  target?: string | null;
}

/** The last undo of a card that is not bulk: its state and its inner calls.
 *  It is no press, so it holds no skipped or failed list. */
export interface ChatActionCallsUndo {
  state: string;
  results?: ChatActionCallResult[];
  cause?: number | null;
  by?: string;
  at?: string;
}

/** The result of a press: the bulk press and its newest undo press, or the inner calls. */
export interface ChatActionResult {
  press?: BulkPress;
  /** The newest undo press of a bulk press, with its progress. A card that is
   *  not bulk holds its last undo here too, as inner calls. */
  undo?: BulkPress | ChatActionCallsUndo;
  results?: ChatActionCallResult[];
  [key: string]: unknown;
}

/** One card, as `GET /chat/actions/{id}` answers it. */
export interface ChatActionCard {
  id: number;
  action: string;
  state: ChatActionState;
  /** True for the operator who asked. Only that operator can press. */
  mine: boolean;
  proposedFor: string;
  /** The button: counts and fixed words only. */
  label: string;
  /** What one press writes, and where. */
  note: string;
  /** The records that the press leaves, one sentence each. */
  lines: string[];
  count: number;
  sample: ChatActionSample[];
  window: ChatActionWindow | null;
  /** The console list with the same filter. */
  consoleHref: string | null;
  stakes: ChatActionStakes;
  writesSo: boolean;
  /** Set for a write to Security Onion, with the count of high or critical alerts.
   *  Also set for a bulk card whose investigations changed after it. */
  warning: string | null;
  highAlerts: number | null;
  canUndo: boolean;
  expiresAt: string;
  /** The bulk verb of a bulk card, else null. */
  verb: Verb | null;
  /** The one record type of a bulk card, else null. Absent on an older server. */
  itemType?: string | null;
  /** A Dismiss of leads or campaigns needs a reason before the press. */
  needsReason: boolean;
  reasons: { value: string; label: string }[];
  /** The reasons of the leads of a Dismiss that holds leads and campaigns.
   *  `reasons` then holds the reasons of the campaigns, and the press sends
   *  one of each. Empty or absent for every other card. */
  leadReasons?: { value: string; label: string }[];
  /** The reason that the request named, when the card offers it. The card
   *  shows it chosen. Absent on an older server. */
  reasonPick?: string | null;
  result: ChatActionResult | null;
  /** The result line of a card that is not bulk. */
  resultLine: string | null;
  pressId: number | null;
  /** True when the setting Chat actions is off. An open card then shows no
   *  button. Absent on an older server. */
  actionsOff?: boolean;
  /** The operator who pressed a card that is not bulk, and the time of the
   *  press. A bulk card holds both on its press. Absent on an older server. */
  claimed_by?: string | null;
  claimed_at?: string | null;
  /** The true positives that a bulk card takes. Null or absent when the plan
   *  counts none. An Archive with a count starts with no reason. */
  truePositives?: number | null;
  /** True when a card that is not bulk holds the reason "other" in its
   *  parameters. The card then asks for a note and sends it with the press.
   *  Absent on an older server. */
  needsNote?: boolean;
}

/** The answer of a press or an undo. A bulk press that works on is `running`. */
export interface ChatActionPress {
  state: string;
  pressId: number | null;
  done: number;
  skipped: { type?: string | null; id?: string | null; reason?: string | null; hint?: string | null }[];
  failed: { type?: string | null; id?: string | null; reason?: string | null; hint?: string | null }[];
  results: ChatActionCallResult[];
}

export interface ChatActionConfirm {
  token: string;
  expected: number;
  reason?: string;
  note?: string;
  /** The reason of the leads of a Dismiss that holds leads and campaigns. */
  lead_reason?: string;
}

/** One reference of a chat answer to a card. `token` only for the operator who asked. */
export interface ChatActionRef {
  id: number;
  token?: string;
}

// A press of 500 records works in the request.
const PRESS_TIMEOUT_MS = 60_000;

/** One card. Every reader of the thread can read it. */
export function getChatAction(id: number): Promise<ChatActionCard> {
  return apiRequest<ChatActionCard>(`/chat/actions/${id}`);
}

/** Press a card: one press, one operator, one time. */
export function confirmChatAction(id: number, body: ChatActionConfirm): Promise<ChatActionPress> {
  return apiPost<ChatActionPress>(`/chat/actions/${id}/confirm`, body, {
    timeoutMs: PRESS_TIMEOUT_MS,
    healthAfter: true,
  });
}

/** Reverse the press of a card. */
export function undoChatAction(id: number): Promise<ChatActionPress> {
  return apiPost<ChatActionPress>(`/chat/actions/${id}/undo`, {}, { timeoutMs: PRESS_TIMEOUT_MS });
}

/** Close an open card with no press. */
export function discardChatAction(id: number): Promise<ChatActionCard> {
  return apiPost<ChatActionCard>(`/chat/actions/${id}/discard`, {});
}

/** The card references of a message, or none. At most three per answer. */
export function actionRefs(m: { actions?: ChatActionRef[] | null }): ChatActionRef[] {
  return (m.actions ?? []).filter((a) => typeof a?.id === 'number').slice(0, 3);
}

/** The window event after a press, an undo or a discard of a card. A page
 *  that lists records listens to it and reads its list again
 *  (`useChatActionRefresh`). */
export const CHAT_ACTION_EVENT = 'soc-ai:chat-action-done';

/** Tell the pages that a card changed records. A card changes what waits in
 *  Needs you, so the badge of the shell and the Needs you page read again. */
export function emitChatActionDone(): void {
  if (typeof window !== 'undefined') window.dispatchEvent(new CustomEvent(CHAT_ACTION_EVENT));
  emitNeedsYouChanged();
}

/** Read the list of a page again after a press, an undo or a discard of a
 *  chat card. `read` can change on each render: the hook calls the newest. */
export function useChatActionRefresh(read: () => void): void {
  const latest = useRef(read);
  latest.current = read;
  useEffect(() => {
    const on = () => latest.current();
    window.addEventListener(CHAT_ACTION_EVENT, on);
    return () => window.removeEventListener(CHAT_ACTION_EVENT, on);
  }, []);
}

/** A link target of the card: a path of the console, never a scheme. */
export function safeConsolePath(href: string | null | undefined): string | null {
  if (!href || !href.startsWith('/') || href.startsWith('//') || href.includes('\\')) return null;
  return href;
}
