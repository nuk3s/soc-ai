// The two presses of the notifications: "Dismiss all N of the last 24 hours",
// for the bell and the Notifications page, and "Mark N shadow hits read", for
// the bell only. The panel of the bell has the line "1 shadow hit to review".
// The page has no such line since decision D-31, so the button there named an
// item that the page did not show (dogfood 2026-12-27, SS2-02).
//
// Dismiss is server state for each operator (lib/notifications.ts). The press
// dismisses every dismissible row of the window, the rows that the list did
// not load too, and its toast offers Undo. N is the count of a preview of the
// window on the server, and the press takes the token of that preview, so the
// label states what the press does. The label counted the rows on screen, and
// the press dismissed every row of the window (review of lane D, finding 2).
// A shadow hit is read state of its own: "Mark N shadow hits read" marks
// the unread hits read on the server, and it has no undo. Neither press opens a
// confirm.

import { useEffect, useRef, useState } from 'react';

import { ApiError, emitNeedsYouChanged, markAllShadowHitsRead } from '../lib/api';
import { DemoRefusal, actionsClosed, demoRefusal } from '../lib/demo';
import { reviewCount, type NeedsYouState } from '../lib/needsYou';
import {
  NOTIFICATIONS_MAX,
  dismissAllInWindow,
  previewWindowDismiss,
  undoDismissPress,
  windowDismissCount,
  type WindowDismissPreview,
} from '../lib/notifications';
import type { PageWindow } from '../lib/timeRange';
import { useToast } from '../lib/toast';
import type { Notification } from '../lib/types';
import { Button } from './ui/Button';

function errorText(e: unknown): string {
  return e instanceof Error && e.message ? e.message : 'The request failed. Try again.';
}

/** "Dismiss all 40 of the last 24 hours". With no count of the server,
 *  "Dismiss all of the last 24 hours". The bell has no time control, and
 *  "in this window" read as the panel (dogfood 2026-12-25, SS-34). A custom
 *  window, all time and an older span keep the short words: only the page has
 *  them, and its time control is in view. `cut` says that the server left
 *  rows of the window out of the count: the label then has no "all". */
export function dismissAllLabel(n: number | null, windowLabel: string, cut = false): string {
  const of = windowLabel.startsWith('last ') ? `of the ${windowLabel}` : 'in this window';
  if (n === null) return `Dismiss all ${of}`;
  return `Dismiss ${n === 1 || cut ? '' : 'all '}${n.toLocaleString('en-US')} ${of}`;
}

/** "Mark 14 shadow hits read". */
export function markHitsLabel(n: number): string {
  return n === 1 ? 'Mark 1 shadow hit read' : `Mark ${n.toLocaleString('en-US')} shadow hits read`;
}

export function NotificationDismissControls({
  rows,
  window: win,
  needsYou,
  onDone,
  compact = false,
  onCount,
  cut = false,
}: {
  /** The event rows of the window on screen. */
  rows: ReadonlyArray<Notification>;
  /** The window of the list. The press dismisses the rows of this window. */
  window: PageWindow;
  /** The count of Needs you, from the bell only. With it, the control also
   *  offers the press of the shadow hits. */
  needsYou?: NeedsYouState;
  onDone?: () => void;
  compact?: boolean;
  /** The count of the window from the server, or null before the read. The
   *  bell states it in its header. */
  onCount?: (n: number | null) => void;
  /** True when the window holds more notifications than one press takes, and
   *  null while nobody knows (lib/notifications.ts, windowCut). */
  cut?: boolean | null;
}) {
  const { toast } = useToast();
  const [busy, setBusy] = useState<'dismiss' | 'read' | null>(null);
  const [error, setError] = useState<string | null>(null);
  // The sentence of a press that the demo refused: a status, and no fault.
  const [demoNote, setDemoNote] = useState<string | null>(null);
  const shown = rows.filter((n) => n.dismissible !== false).map((n) => n.id);
  const shownKey = shown.join('\n');
  const hits = (needsYou?.data ? reviewCount(needsYou.data) : null) ?? 0;

  // The preview of the window: the count of the label and the token of the
  // press. It is read again on a change of the window or of the rows on
  // screen, and after a refused press.
  const [frozen, setFrozen] = useState<WindowDismissPreview | null>(null);
  const [previewState, setPreviewState] = useState<'idle' | 'loading' | 'ready' | 'failed'>('idle');
  const [again, setAgain] = useState(0);
  const asked = useRef(0);
  useEffect(() => {
    const n = ++asked.current;
    if (shown.length === 0) {
      setFrozen(null);
      setPreviewState('idle');
      return;
    }
    setPreviewState('loading');
    previewWindowDismiss(win, true)
      .then((answer) => {
        if (n !== asked.current) return;
        setFrozen(answer);
        setPreviewState('ready');
      })
      .catch(() => {
        if (n !== asked.current) return;
        // With no count of the server the label states none. The press then
        // previews the window again and states its own refusal.
        setFrozen(null);
        setPreviewState('failed');
      });
    // The key holds the window and the rows on screen.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [win.key, shownKey, again]);

  const count = previewState === 'ready' ? windowDismissCount(frozen) : null;
  useEffect(() => {
    onCount?.(count);
  }, [count, onCount]);
  // The rows on screen that the operator dismissed before can make a count of
  // 0: the press then changes nothing, and the button goes.
  const offer = shown.length > 0 && previewState !== 'idle' && count !== 0;

  // A press removes its own button, and the focus then fell on the body: the
  // next Tab started at the top of the page (dogfood 2026-12-25, obs-5). After
  // a press that is done, the focus goes to the nearest container: the bell
  // panel or the page. After a refused press it goes back to the button, and
  // waits for the new preview, which holds the button off. A control that the
  // person moved to keeps the focus. The bell is in the entry chunk, so this
  // file does not import lib/useInlineConfirmFocus.
  const rootRef = useRef<HTMLDivElement>(null);
  const dismissRef = useRef<HTMLButtonElement>(null);
  const readRef = useRef<HTMLButtonElement>(null);
  const focusTo = useRef<'container' | 'dismiss' | 'read' | null>(null);
  useEffect(() => {
    const to = focusTo.current;
    if (!to || busy !== null || (to === 'dismiss' && previewState === 'loading')) return;
    focusTo.current = null;
    const active = document.activeElement;
    if (active && active !== document.body && !rootRef.current?.contains(active)) return;
    const button = to === 'dismiss' ? dismissRef.current : to === 'read' ? readRef.current : null;
    (button ?? rootRef.current?.closest<HTMLElement>('[tabindex="-1"]'))?.focus({ preventScroll: true });
  }, [busy, previewState]);

  const dismissWindow = async () => {
    setBusy('dismiss');
    setError(null);
    setDemoNote(null);
    try {
      const press = await dismissAllInWindow(win, shown, previewState === 'ready' ? frozen : null, cut);
      focusTo.current = 'container';
      setFrozen(null);
      onDone?.();
      if (press) {
        // The words of a press load on first use: the bell is in the entry
        // chunk, and the words of every press are not (src/lib/entryBudget.ts).
        const { bulkResultLine, bulkTone } = await import('../lib/bulkWords');
        toast({
          message: bulkResultLine(press, 'notification'),
          tone: bulkTone(press),
          action: press.can_undo
            ? {
                label: 'Undo',
                onClick: () => {
                  undoDismissPress(press.press_id)
                    .then(() => onDone?.())
                    .catch((e: unknown) => toast({ message: errorText(e), tone: 'danger' }));
                },
              }
            : undefined,
        });
      }
    } catch (e) {
      // A token that ended or a count that changed: read the window again.
      if (e instanceof ApiError && [409, 410].includes(e.status)) {
        setPreviewState('loading');
        setAgain((k) => k + 1);
      }
      focusTo.current = 'dismiss';
      // The read-only demo sends no preview, so its refusal has no hint of the API.
      const refused = demoRefusal(e);
      if (refused) setDemoNote(actionsClosed(true) ?? refused);
      else setError(errorText(e));
    } finally {
      setBusy(null);
    }
  };

  const markRead = async () => {
    setBusy('read');
    setError(null);
    setDemoNote(null);
    try {
      const answer = await markAllShadowHitsRead(new Date().toISOString(), hits);
      focusTo.current = 'container';
      emitNeedsYouChanged();
      onDone?.();
      toast({
        message: `${answer.read} shadow hit${answer.read === 1 ? ' is' : 's are'} read.`,
        tone: 'success',
      });
    } catch (e) {
      focusTo.current = 'read';
      const refused = demoRefusal(e);
      if (refused) setDemoNote(refused);
      else setError(errorText(e));
    } finally {
      setBusy(null);
    }
  };

  return (
    <div
      ref={rootRef}
      data-testid="notification-dismiss-controls"
      className={`flex flex-wrap items-center gap-2 ${compact ? '' : 'mt-1 justify-end max-sm:mt-0 max-sm:justify-start'}`}
    >
      {offer && (
        <Button
          ref={dismissRef}
          data-testid="notifications-dismiss-window"
          loading={busy === 'dismiss'}
          disabled={busy !== null || previewState === 'loading'}
          onClick={() => void dismissWindow()}
          title={
            cut !== false
              ? `Dismiss up to ${NOTIFICATIONS_MAX} notifications of the ${win.label} for you. The dismissal follows you to each browser. Undo takes it back.`
              : `Dismiss every notification of the ${win.label} for you. The dismissal follows you to each browser. Undo takes it back.`
          }
        >
          {dismissAllLabel(count, win.label, cut === true)}
        </Button>
      )}
      {hits > 0 && (
        <Button
          ref={readRef}
          data-testid="notifications-mark-hits-read"
          variant="secondary"
          loading={busy === 'read'}
          disabled={busy !== null}
          onClick={() => void markRead()}
          title="Mark every unread shadow hit read. A read hit stays read."
        >
          {markHitsLabel(hits)}
        </Button>
      )}
      {demoNote && <DemoRefusal text={demoNote} className="w-full" onDismiss={() => setDemoNote(null)} />}
      {error && (
        <span role="alert" className="w-full text-meta text-warn">
          {error}
        </span>
      )}
    </div>
  );
}
