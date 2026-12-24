// The two presses of the notifications, for the bell and the Notifications
// page: "Dismiss all N in this window" and "Mark N hits read".
//
// Dismiss is server state for each operator (lib/notifications.ts). The press
// dismisses every dismissible row of the window, the rows that the list did
// not load too, and its toast offers Undo. N is the count of a preview of the
// window on the server, and the press takes the token of that preview, so the
// label states what the press does. The label counted the rows on screen, and
// the press dismissed every row of the window (review of lane D, finding 2).
// A shadow hit is read state of its own: "Mark N hits read" marks the unread
// shadow hits read on the server, and it has no undo. Neither press opens a
// confirm.

import { useEffect, useRef, useState } from 'react';

import { ApiError, emitNeedsYouChanged, markAllShadowHitsRead } from '../lib/api';
import { DemoRefusal, actionsClosed, demoRefusal } from '../lib/demo';
import { reviewCount, type NeedsYouState } from '../lib/needsYou';
import {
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

/** "Dismiss all 40 in this window". With no count of the server, "Dismiss all
 *  in this window". */
export function dismissAllLabel(n: number | null): string {
  if (n === null) return 'Dismiss all in this window';
  return n === 1 ? 'Dismiss 1 in this window' : `Dismiss all ${n.toLocaleString('en-US')} in this window`;
}

/** "Mark 14 hits read". */
export function markHitsLabel(n: number): string {
  return n === 1 ? 'Mark 1 hit read' : `Mark ${n.toLocaleString('en-US')} hits read`;
}

export function NotificationDismissControls({
  rows,
  window: win,
  needsYou,
  onDone,
  compact = false,
  onCount,
}: {
  /** The event rows of the window on screen. */
  rows: ReadonlyArray<Notification>;
  /** The window of the list. The press dismisses the rows of this window. */
  window: PageWindow;
  needsYou: NeedsYouState;
  onDone?: () => void;
  compact?: boolean;
  /** The count of the window from the server, or null before the read. The
   *  bell states it in its header. */
  onCount?: (n: number | null) => void;
}) {
  const { toast } = useToast();
  const [busy, setBusy] = useState<'dismiss' | 'read' | null>(null);
  const [error, setError] = useState<string | null>(null);
  // The sentence of a press that the demo refused: a status, and no fault.
  const [demoNote, setDemoNote] = useState<string | null>(null);
  const shown = rows.filter((n) => n.dismissible !== false).map((n) => n.id);
  const shownKey = shown.join('\n');
  const hits = (needsYou.data ? reviewCount(needsYou.data) : null) ?? 0;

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

  const dismissWindow = async () => {
    setBusy('dismiss');
    setError(null);
    setDemoNote(null);
    try {
      const press = await dismissAllInWindow(win, shown, previewState === 'ready' ? frozen : null);
      setFrozen(null);
      onDone?.();
      if (press) {
        // The words of a press load on first use: the bell is in the entry
        // chunk, and the words of every press are not (src/lib/entryBudget.ts).
        const { bulkResultLine } = await import('../lib/bulkWords');
        toast({
          message: bulkResultLine(press),
          tone: 'success',
          duration: 0,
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
      if (e instanceof ApiError && [409, 410].includes(e.status)) setAgain((k) => k + 1);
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
      emitNeedsYouChanged();
      onDone?.();
      toast({
        message: `${answer.read} shadow hit${answer.read === 1 ? ' is' : 's are'} read.`,
        tone: 'success',
      });
    } catch (e) {
      const refused = demoRefusal(e);
      if (refused) setDemoNote(refused);
      else setError(errorText(e));
    } finally {
      setBusy(null);
    }
  };

  return (
    <div
      data-testid="notification-dismiss-controls"
      className={`flex flex-wrap items-center gap-2 ${compact ? '' : 'mt-1 justify-end'}`}
    >
      {offer && (
        <Button
          data-testid="notifications-dismiss-window"
          loading={busy === 'dismiss'}
          disabled={busy !== null || previewState === 'loading'}
          onClick={() => void dismissWindow()}
          title={`Dismiss every notification of the ${win.label} for you. The dismissal follows you to each browser. Undo takes it back.`}
        >
          {dismissAllLabel(count)}
        </Button>
      )}
      {hits > 0 && (
        <Button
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
