import { ChevronRight, Square, Undo2, Wand2 } from 'lucide-react';
import { useCallback, useEffect, useId, useRef, useState, type Ref } from 'react';
import { Link } from 'react-router-dom';
import { ApiError } from '../lib/api';
import { stopBulkPress } from '../lib/bulkApi';
import type { BulkPress } from '../lib/bulkApi';
import { archiveTimeWords } from '../lib/archiveViews';
import { bulkResultLine, bulkTone } from '../lib/bulkWords';
import {
  type ChatActionCard,
  type ChatActionRef,
  type ChatActionSample,
  confirmChatAction,
  discardChatAction,
  getChatAction,
  safeConsolePath,
  undoChatAction,
} from '../lib/chatActions';
import { hasFocus } from '../lib/useInlineConfirmFocus';
import { Spinner } from './States';
import { Button } from './ui/Button';
import { PressError } from './PressError';

// ---------------------------------------------------------------------------
// The card of a chat action.
//
// A chat answer can carry up to three cards. The card IS the confirm: one
// press makes the change, and no dialog opens after it, for every action.
// Every word on the card comes from the server. The button is the label of
// the server, which holds counts and fixed words only. A sample title is a
// text node, and a link goes to a path that the server built from an id. The
// text of the model never reaches the card.
//
// A card is personal. The operator who asked gets the token in the message
// and sees the button. Another reader of a shared thread sees the card with
// the line "Asked by <name>. Ask in your own message to get your own card."
//
// A card has two forms. An open card, or a card that works, is a proposal: the
// effect, the button, the reason and the samples. A finished card is a result:
// the result is its title, then who, when and why, then Undo (visual dogfood,
// HHC-25). The finished card kept the title "Proposed change" and the effect
// in the present tense.
// ---------------------------------------------------------------------------

/** How often the card reads a press that works on in the background. */
export const CARD_POLL_MS = 1500;

/** The line of an expired card. */
export const EXPIRED_LINE = 'This proposal is 15 minutes old. Ask again.';

/** The line of an open card when the setting Chat actions is off. The press
 *  answers the same sentence. */
export const ACTIONS_OFF_LINE = 'Chat actions are off. An admin can turn on Chat actions on the Settings page.';

/** The line of a card that another operator asked for. */
export function askedByLine(name: string): string {
  return `Asked by ${name}. Ask in your own message to get your own card.`;
}

const STATE_LINES: Partial<Record<ChatActionCard['state'], string>> = {
  superseded: 'A newer card replaced this card.',
  discarded: 'The card was discarded. Nothing changed.',
  claimed: 'soc-ai makes the change now.',
};

/** The title of a finished card with no result line: the server hides the
 *  result of some actions from another reader. The words are of the server. */
const FINISHED_LINES: Partial<Record<ChatActionCard['state'], string>> = {
  done: 'The change is done.',
  partial: 'The change is done in part.',
  failed: 'The change failed.',
};

const ISO_MINUTE = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})/;

/** "2026-11-15 10:00 UTC" from the ISO time of a sample row. */
function eventTime(at: string | null): string | null {
  const m = at ? at.match(ISO_MINUTE) : null;
  return m ? `${m[1]} ${m[2]} UTC` : null;
}

/** The undo press of a bulk card. A card that is not bulk has no press, and its
 *  undo is no press either: it holds no skipped or failed list. */
function undoPress(card: ChatActionCard | null): BulkPress | null {
  const undo = card?.result?.undo;
  if (!card?.result?.press || !undo || !('skipped' in undo) || !('failed' in undo)) return null;
  return undo;
}

/** The press that works now: the undo press of a bulk card, or its press. */
function runningPress(card: ChatActionCard | null): BulkPress | null {
  const undo = undoPress(card);
  if (undo?.state === 'running') return undo;
  const press = card?.result?.press;
  return press?.state === 'running' ? press : null;
}

/** Whether the card works now. A bulk card reads its press, never the claim of its row:
 *  a press that a restart stopped leaves no work, whatever the row says. */
function isRunning(card: ChatActionCard | null): boolean {
  if (!card) return false;
  if (card.result?.press) return runningPress(card) != null;
  return card.state === 'claimed';
}

/** The result line of a pressed card: the line of the toast and of the fold of Needs you.
 *  The line states the cause of the press, else the hint of its first failure. The card
 *  read "1 item failed." and no cause (dogfood 2026-12-15, F13). The card also added the
 *  hint of the first failed item after a known cause. That hint counts the alerts of one
 *  group, so the card stated other numbers than the toast (round 2, integration). */
function resultLine(card: ChatActionCard): string | null {
  const press = card.result?.press;
  return press ? bulkResultLine(press, card.itemType) : card.resultLine;
}

/** The line of the undo of a bulk press: its undo press, or the undone mark of the press.
 *  The undo of a card that is not bulk is no press: it holds no skipped or failed list.
 *  The result line of the server states that undo, so the card adds no line. The card
 *  gave that undo to bulkResultLine, which threw, and the Ask panel did not load
 *  (dogfood round 2, U-1). */
function undoLine(card: ChatActionCard): string | null {
  const undo = undoPress(card);
  if (undo) return bulkResultLine(undo, card.itemType, card.verb);
  return card.result?.press?.undone_at ? 'The press is undone.' : null;
}

/** "casey, 2026-12-15 10:00 UTC." The sentence is empty with no person and no time. */
function whoWhen(by: string | null | undefined, at: string | null | undefined): string {
  const parts = [by, at ? archiveTimeWords(at) : null].filter(Boolean);
  return parts.length > 0 ? `${parts.join(', ')}.` : '';
}

/** Who pressed the card, when and why: "casey, 2026-12-15 10:00 UTC. Reason: Old, no action."
 *  A Dismiss of leads and other items takes two reasons. The line names the items of
 *  each one, because it gave the reason of the other items to the leads too (review 1
 *  of lane chat-cards). An older server sends no reason of the leads. */
function pressBy(card: ChatActionCard): string {
  const press = card.result?.press;
  if (!press) return whoWhen(card.claimed_by, card.claimed_at);
  const label = card.reasons.find((r) => r.value === press.reason)?.label;
  const leadReasons = card.leadReasons ?? [];
  const mixed = leadReasons.length > 0;
  const head = mixed ? 'Reason for the items that are not leads' : 'Reason';
  const reason = press.reason ? ` ${head}: ${label ?? press.reason}.` : '';
  const ofLeads = mixed ? press.lead_reason : null;
  const leadLabel = leadReasons.find((r) => r.value === ofLeads)?.label ?? ofLeads;
  const leads = leadLabel ? ` Reason for the leads: ${leadLabel}.` : '';
  const words = press.note.trim();
  const note = words ? ` Note: ${words}${/[.!?]$/.test(words) ? '' : '.'}` : '';
  return `${whoWhen(press.by, press.at)}${reason}${leads}${note}`;
}

/** Who undid the press and when, or null for a card with no undo. */
function undoBy(card: ChatActionCard): string | null {
  const { undo, press } = card.result ?? {};
  if (undo) return whoWhen(undo.by, undo.at);
  return press?.undone_at ? whoWhen(press.undone_by, press.undone_at) : null;
}

function toneOf(state: string | undefined): string {
  if (state === 'failed') return 'text-danger';
  if (state === 'partial' || state === 'stopped') return 'text-warn';
  if (state === 'running') return 'text-dim';
  return 'text-success';
}

const PRESS_TONE: Record<ReturnType<typeof bulkTone>, string> = {
  danger: 'text-danger',
  warn: 'text-warn',
  success: 'text-success',
  // The press wrote nothing, because no alert waited. The line "soc-ai wrote
  // nothing." stood in green (final review F8).
  info: 'text-dim',
};

/** The tone of a line of the card: the tone of the toast of its press, else
 *  the state of the card. A press that works reads dim. */
function lineTone(press: BulkPress | null | undefined, state: string | undefined): string {
  if (!press) return toneOf(state);
  return press.state === 'running' ? 'text-dim' : PRESS_TONE[bulkTone(press)];
}

/** The head of a finished card: the title, then who, when and why. After an
 *  Undo the title is the line of the undo, and the press stands under it. */
function FinishedHead({
  card,
  after,
  undone,
  state,
  lineRef,
}: {
  card: ChatActionCard;
  after: string | null;
  undone: string | null;
  state: string;
  lineRef: Ref<HTMLDivElement>;
}) {
  const undo = undoBy(card);
  const by = undo ?? pressBy(card);
  return (
    <>
      <div
        ref={lineRef}
        tabIndex={-1}
        data-testid={undone ? 'action-undo-line' : 'action-result'}
        role="status"
        className={`break-words text-body font-semibold ${
          undone ? lineTone(undoPress(card), 'done') : lineTone(card.result?.press, state)
        }`}
      >
        {undone ?? after ?? FINISHED_LINES[card.state]}
      </div>
      {by && (
        <div data-testid="action-by" className="mt-1 break-words text-meta text-dim">
          {by}
        </div>
      )}
      {undone && after && (
        <div className="mt-1.5 break-words text-meta">
          <div data-testid="action-result" className="text-dim">
            {after}
          </div>
          <div data-testid="action-press-by" className="text-dim">
            {pressBy(card)}
          </div>
        </div>
      )}
      {/* The line of a bulk press names the change. The result of another card
          does not, and a bulk card whose press never began has no such line. The
          line of an acknowledge names it too: "Acknowledged 1 alert." (HHC2-14). */}
      {(!card.verb || !card.result?.press) && !after?.startsWith('Acknowledged') && (
        <div data-testid="action-label" className="mt-1 break-words text-meta text-text-2">
          {card.label}
        </div>
      )}
    </>
  );
}

function Samples({ rows }: { rows: ChatActionSample[] }) {
  if (rows.length === 0) return null;
  return (
    <ul data-testid="action-sample" className="mt-1.5 flex flex-col gap-0.5 text-meta">
      {rows.map((s) => {
        const path = safeConsolePath(s.href);
        const when = eventTime(s.eventAt);
        return (
          <li key={`${s.type}|${s.id}`} className="flex min-w-0 items-baseline gap-1.5">
            {path ? (
              <Link to={path} className="min-w-0 break-words text-accent hover:underline">
                {s.title || s.id}
              </Link>
            ) : (
              <span className="min-w-0 break-words text-text-2">{s.title || s.id}</span>
            )}
            {when && <span className="flex-none tabular-nums text-faint">{when}</span>}
          </li>
        );
      })}
    </ul>
  );
}

/** The samples of a finished card, closed at first. */
function SampleFold({ rows }: { rows: ChatActionSample[] }) {
  const [open, setOpen] = useState(false);
  const listId = useId();
  return (
    <div data-testid="action-samples" className="mt-2">
      <Button
        variant="quiet"
        size="sm"
        aria-expanded={open}
        aria-controls={open ? listId : undefined}
        onClick={() => setOpen((o) => !o)}
        icon={<ChevronRight size={12} aria-hidden className={open ? 'rotate-90' : undefined} />}
      >
        {open ? 'Hide the sample records' : 'Show the sample records'}
      </Button>
      {open && (
        <div id={listId}>
          <Samples rows={rows} />
        </div>
      )}
    </div>
  );
}

export function ActionProposalCard({
  actionRef,
  onChanged,
  newestCardId,
  onLoaded,
}: {
  actionRef: ChatActionRef;
  /** The highest card id of the thread. A newer card can end this card on the
   *  server, so an open card reads again when the id changes. */
  newestCardId?: number;
  /** Called one time, when the first read ended and the card is on the page.
   *  Null: the read failed. The chat panel then scrolls to the card. */
  onLoaded?: (card: ChatActionCard | null) => void;
  /** Called after a press, an undo or a discard ends, so the page can read its lists again. */
  onChanged?: () => void;
}) {
  const id = actionRef.id;
  const [card, setCard] = useState<ChatActionCard | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [busy, setBusy] = useState<'press' | 'undo' | 'stop' | 'discard' | null>(null);
  const [error, setError] = useState<string | null>(null);
  // One count for each read that ended, with a card or with an error. The poll
  // starts its next timer on it, so one failed read does not end the poll.
  const [reads, setReads] = useState(0);
  const [reason, setReason] = useState<string>('');
  // The reason of the leads of a Dismiss that holds leads and campaigns.
  const [leadReason, setLeadReason] = useState<string>('');
  const [note, setNote] = useState('');
  // One press per card: the ref holds it across renders, so a double click
  // sends one POST.
  const pressed = useRef(false);
  // Whether the card worked at the last read. The end of the work tells the
  // page to read its list again.
  const wasRunning = useRef(false);
  // The focus of a press (visual dogfood, HHC-49). The pressed button goes off
  // and then leaves the page, and the browser drops the focus on the body. The
  // card takes the focus at the press, and the line of the result takes it at
  // the end. Undo never takes it, because Enter would then write. A focus that
  // the analyst moved out of the card stays there.
  const rootRef = useRef<HTMLDivElement>(null);
  const lineRef = useRef<HTMLDivElement>(null);
  const toLine = useRef(false);
  const holdFocus = () => {
    if (hasFocus(rootRef.current)) rootRef.current?.focus({ preventScroll: true });
  };

  // Two reads can cross. The card keeps the answer of the read that started last.
  const started = useRef(0);
  const taken = useRef(0);
  const read = useCallback(() => {
    const turn = ++started.current;
    getChatAction(id)
      .then((c) => {
        if (turn < taken.current) return;
        taken.current = turn;
        setCard(c);
        setLoadError(null);
      })
      .catch((e: unknown) =>
        setLoadError(e instanceof Error ? e.message : 'soc-ai could not read the card.'),
      )
      .finally(() => setReads((n) => n + 1));
  }, [id]);

  useEffect(() => {
    read();
  }, [read]);

  // The server ends an open card when a later answer brings a new card. The old
  // card kept its live button until a reload (visual dogfood, obs-4). The cards
  // of one answer stay open together, so the server states the state.
  const newest = useRef(newestCardId);
  const cardState = card?.state;
  useEffect(() => {
    if (newest.current === newestCardId) return;
    newest.current = newestCardId;
    if (cardState === undefined || cardState === 'open') read();
  }, [newestCardId, cardState, read]);

  // A press or an undo that works on: read the card until it ends. Each read
  // that ends, with an error too, starts the next timer.
  const running = isRunning(card);
  useEffect(() => {
    if (!running) return undefined;
    const timer = setTimeout(read, CARD_POLL_MS);
    return () => clearTimeout(timer);
  }, [running, reads, read]);

  const told = useRef(false);
  useEffect(() => {
    if (reads === 0 || told.current) return;
    told.current = true;
    onLoaded?.(card);
  }, [reads, card, onLoaded]);

  // The work ended: the records changed, so the page reads its list again.
  useEffect(() => {
    if (!card) return;
    if (wasRunning.current && !running) onChanged?.();
    wasRunning.current = running;
  }, [card, running, onChanged]);

  // The card that came after the write, or at the end of its work.
  useEffect(() => {
    if (!toLine.current || running || !lineRef.current) return;
    toLine.current = false;
    if (hasFocus(rootRef.current)) lineRef.current.focus({ preventScroll: true });
  }, [card, running]);

  if (loadError && !card) {
    return (
      <PressError testId="action-card" text={loadError} className="text-meta text-danger" />
    );
  }
  if (!card) {
    return (
      <div data-testid="action-card" className="flex items-center gap-1.5 text-meta text-faint">
        <Spinner size={12} />
        Loading the card
      </div>
    );
  }

  const expired = card.state === 'open' && new Date(card.expiresAt).getTime() <= Date.now();
  const state = expired ? 'expired' : card.state;
  const token = actionRef.token;
  // With the setting off, the press answers 409: the card shows no button
  // and states the switch (dogfood 2026-12-15, F15).
  const off = state === 'open' && card.actionsOff === true;
  const canPress = state === 'open' && card.mine && !!token && !off;
  const bulk = card.verb != null;
  // The reason of the press: the choice of the operator, or the first reason
  // of the server for an archive. An archive that holds a true positive has no
  // default, so one press does not take it out of the lists (visual dogfood,
  // HHC-24, and decision D-16). The default is a value of the render. An
  // effect set it after the first render, and a press in that gap sent no
  // reason (the loaded order of the tests).
  // The reason that the request named is chosen until the operator picks
  // another, so one press writes it (dogfood 2026-12-16).
  const pick = card.reasonPick ?? null;
  const pickIn = (list: readonly { value: string }[]) => (pick && list.some((r) => r.value === pick) ? pick : '');
  const archive = card.verb === 'archive' && card.reasons.length > 0;
  const archiveTps = archive && (card.truePositives ?? 0) > 0;
  const chosenReason =
    reason || pickIn(card.reasons) || (archive && !archiveTps ? card.reasons[0].value : '');
  // A Dismiss of leads and campaigns takes one reason for each type. The card
  // offered the reasons of the campaigns only, and each lead of the press
  // failed (integrated review 2026-12-15).
  const leadReasons = card.verb === 'dismiss' ? (card.leadReasons ?? []) : [];
  const mixed = leadReasons.length > 0;
  const chosenLeadReason = leadReason || pickIn(leadReasons);
  const reasonNeeded =
    (archive && !chosenReason) ||
    (card.verb === 'dismiss' && card.needsReason && (!chosenReason || (mixed && !chosenLeadReason)));
  const noteNeeded =
    chosenReason === 'other' || (mixed && chosenLeadReason === 'other') || card.needsNote === true;
  const asksReason = card.reasons.length > 0 && (card.verb === 'archive' || card.verb === 'dismiss');
  // "Other" with no words gave the line "Reason: Other." and no more. The card
  // asked for the words on a Dismiss of investigations only (L-07).
  const wordsNeeded = noteNeeded && !note.trim();
  const after = resultLine(card);
  const undone = undoLine(card);
  const consolePath = safeConsolePath(card.consoleHref);
  // The press ended. A bulk row can read claimed after a restart, so its press
  // decides. The undo of a finished card works on a result, not on a proposal.
  const pressState = card.result?.press?.state;
  // A bulk card with no press row lost its press. Its line sends the analyst to
  // the records, so the finished card keeps the link to the list.
  const neverBegan = bulk && !card.result?.press;
  const finished = pressState ? pressState !== 'running' : card.state in FINISHED_LINES || after != null;

  const fail = (e: unknown, fallback: string) => {
    setError(e instanceof Error ? e.message : fallback);
    // A count that changed or a card that ended: show the state of the server.
    if (e instanceof ApiError && [409, 410].includes(e.status)) read();
  };

  const press = () => {
    if (!canPress || pressed.current || reasonNeeded || wordsNeeded) return;
    pressed.current = true;
    holdFocus();
    setBusy('press');
    setError(null);
    confirmChatAction(id, {
      token: token!,
      expected: card.count,
      reason: bulk ? chosenReason : '',
      note: noteNeeded ? note : '',
      ...(mixed ? { lead_reason: chosenLeadReason } : {}),
    })
      .then((answer) => {
        // A press that works on in the background tells the page at its end.
        if (answer.state === 'running') wasRunning.current = true;
        else onChanged?.();
        toLine.current = true;
        read();
      })
      .catch((e: unknown) => {
        // A refusal before the work, such as an audit outage, leaves the card
        // open: the press can go again.
        pressed.current = false;
        fail(e, 'soc-ai could not make the change. Try again.');
      })
      .finally(() => setBusy(null));
  };

  const undo = () => {
    holdFocus();
    setBusy('undo');
    setError(null);
    undoChatAction(id)
      .then((answer) => {
        // The card of the server names the undo press and its progress. An
        // undo that works on in the background tells the page at its end.
        if (answer.state === 'running') wasRunning.current = true;
        else onChanged?.();
        toLine.current = true;
        read();
      })
      .catch((e: unknown) => fail(e, 'soc-ai could not undo the change. Try again.'))
      .finally(() => setBusy(null));
  };

  const working = runningPress(card);
  const stop = () => {
    if (working == null) return;
    setBusy('stop');
    stopBulkPress(working.press_id)
      .then(read)
      .catch((e: unknown) => fail(e, 'soc-ai could not stop the press. Try again.'))
      .finally(() => setBusy(null));
  };

  const discard = () => {
    holdFocus();
    setBusy('discard');
    discardChatAction(id)
      .then((c) => {
        toLine.current = true;
        taken.current = ++started.current;
        setCard(c);
      })
      .catch((e: unknown) => fail(e, 'soc-ai could not discard the card. Try again.'))
      .finally(() => setBusy(null));
  };

  // The border and the warning speak of a write to come. A card that ended has
  // none to come: a finished card has the tone of its result (visual dogfood,
  // HHC2-14), and a replaced, expired or discarded card writes nothing.
  const toCome = !finished && (state === 'open' || state === 'claimed');
  const warn = toCome && (card.writesSo || card.stakes === 'grid_write');
  // The reason of a refused press stands under the button that was pressed. A card
  // can be taller than the panel, so the foot of the card can be out of view.
  const lowButtons = card.canUndo || working != null;
  const errorLine = error && (
    <PressError alert testId="action-error" text={error} className="mt-1.5 break-words text-meta text-danger" />
  );
  return (
    <div
      ref={rootRef}
      tabIndex={-1}
      data-testid="action-card"
      data-state={state}
      className={`rounded-panel border px-3 py-2.5 ${warn ? 'border-warn/40 bg-warn/[0.05]' : 'border-border-strong bg-surface-3/40'}`}
    >
      {finished ? (
        <FinishedHead card={card} after={after} undone={undone} state={state} lineRef={lineRef} />
      ) : (
        <div className="mb-1.5 flex items-center gap-1.5 text-meta font-semibold text-text-2">
          <span className="flex text-accent">
            <Wand2 size={13} />
          </span>
          Proposed change
        </div>
      )}

      {/* What one press writes stands above the button (decision D-16). The
          samples stay under it, so the button stays near the top. */}
      {!canPress && !finished && (
        <div data-testid="action-label" className="break-words text-body font-semibold text-text">
          {card.label}
        </div>
      )}
      {!finished && card.note && (
        <div data-testid="action-note-line" className="mt-1 text-meta text-text-2">
          {card.note}
        </div>
      )}
      {toCome && card.warning && (
        <div data-testid="action-warning" className="mt-1 text-meta font-medium text-warn">
          {card.warning}
        </div>
      )}
      {canPress && (
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <Button
            variant="primary"
            size="md"
            data-testid="action-press"
            loading={busy === 'press'}
            disabled={!!busy || reasonNeeded || wordsNeeded}
            title={
              reasonNeeded
                ? mixed
                  ? 'Pick a reason for the leads and a reason for the other items.'
                  : archive
                    ? 'Pick a reason to archive.'
                    : 'Pick a reason to dismiss.'
                : wordsNeeded
                  ? 'Write the reason.'
                  : undefined
            }
            onClick={press}
          >
            {card.label}
          </Button>
          <Button variant="quiet" size="sm" disabled={!!busy} onClick={discard} data-testid="action-discard">
            Discard
          </Button>
        </div>
      )}

      {!lowButtons && errorLine}

      {canPress && (asksReason || noteNeeded) && (
        <div className="mt-2 flex flex-wrap items-center gap-2 text-meta text-text-2">
          {asksReason && (
            <label className="flex items-center gap-1.5">
              Reason
              <select
                data-testid="action-reason"
                value={chosenReason}
                onChange={(e) => setReason(e.target.value)}
                className="rounded-control border border-border-input bg-bg px-2 py-1 text-meta text-text"
              >
                {(card.verb === 'dismiss' || archiveTps) && <option value="">Pick a reason</option>}
                {card.reasons.map((r) => (
                  <option key={r.value} value={r.value}>
                    {r.label}
                  </option>
                ))}
              </select>
            </label>
          )}
          {mixed && (
            <label className="flex items-center gap-1.5">
              Reason for the leads
              <select
                data-testid="action-lead-reason"
                value={chosenLeadReason}
                onChange={(e) => setLeadReason(e.target.value)}
                className="rounded-control border border-border-input bg-bg px-2 py-1 text-meta text-text"
              >
                <option value="">Pick a reason</option>
                {leadReasons.map((r) => (
                  <option key={r.value} value={r.value}>
                    {r.label}
                  </option>
                ))}
              </select>
            </label>
          )}
          {noteNeeded && (
            <input
              data-testid="action-note"
              aria-label="Note"
              value={note}
              maxLength={2000}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Note"
              className="min-w-0 flex-1 rounded-control border border-border-input bg-bg px-2 py-1 text-meta text-text"
            />
          )}
        </div>
      )}

      {!finished && card.window && (
        <div data-testid="action-window" className="mt-1.5 text-meta text-text-2">
          {card.window.label}
        </div>
      )}
      {!finished && <Samples rows={card.sample} />}
      {(!finished || neverBegan) && consolePath && (
        <div className="mt-1.5 text-meta">
          <Link data-testid="action-console" to={consolePath} className="text-accent hover:underline">
            Open the list with this filter
          </Link>
        </div>
      )}
      {!finished &&
        card.lines.map((line) => (
          <div key={line} className="mt-1 text-meta text-dim">
            {line}
          </div>
        ))}

      {off && (
        <div data-testid="action-off" className="mt-2 text-meta text-dim">
          {ACTIONS_OFF_LINE}
        </div>
      )}
      {state === 'open' && !card.mine && !off && (
        <div data-testid="action-asked-by" className="mt-2 text-meta text-dim">
          {askedByLine(card.proposedFor)}
        </div>
      )}
      {state === 'open' && card.mine && !token && !off && (
        <div data-testid="action-no-token" className="mt-2 text-meta text-dim">
          This browser has no key for this card. Ask again to get a card you can press.
        </div>
      )}
      {state === 'expired' && (
        <div data-testid="action-expired" className="mt-2 text-meta text-dim">
          {EXPIRED_LINE}
        </div>
      )}
      {STATE_LINES[state] && (state !== 'claimed' || running) && (
        <div
          ref={state === 'claimed' ? undefined : lineRef}
          tabIndex={-1}
          data-testid="action-state"
          className="mt-2 flex items-center gap-1.5 text-meta text-dim"
        >
          {state === 'claimed' && <Spinner size={12} />}
          {STATE_LINES[state]}
        </div>
      )}

      {!finished && after && (
        <div data-testid="action-result" role="status" className="mt-2 text-meta text-dim">
          {after}
        </div>
      )}
      {lowButtons && (
        <div className="mt-2 flex flex-wrap gap-2">
          {working && (
            <Button
              size="sm"
              data-testid="action-stop"
              loading={busy === 'stop'}
              disabled={!!busy}
              onClick={stop}
              icon={<Square size={12} />}
            >
              Stop
            </Button>
          )}
          {card.canUndo && !running && (
            <Button
              variant="quiet"
              size="sm"
              data-testid="action-undo"
              loading={busy === 'undo'}
              disabled={!!busy}
              onClick={undo}
              icon={<Undo2 size={13} />}
            >
              Undo
            </Button>
          )}
        </div>
      )}
      {lowButtons && errorLine}
      {finished && card.sample.length > 0 && <SampleFold rows={card.sample} />}
    </div>
  );
}
