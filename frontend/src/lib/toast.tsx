import { AlertTriangle, CheckCircle2, Info, X } from 'lucide-react';
import { Button } from '../components/ui/Button';
import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { isDemoSentence } from './demo';
import { demoCopy } from './demoCopy';

export type ToastTone = 'success' | 'warn' | 'danger' | 'info';

export interface ToastOptions {
  message: string;
  tone?: ToastTone;
  /** Optional single action, e.g. "1 failed — view". Dismisses the toast when clicked. */
  action?: { label: string; onClick: () => void };
  /** Outbound links, e.g. the Security Onion cases an escalate opened. Each
   *  opens in a new tab and leaves the toast in place. */
  links?: Array<{ label: string; href: string }>;
  /**
   * ms before auto-dismiss; 0 = persist until dismissed. Defaults: success/info
   * 6s (glanceable), 10s with an action such as Undo, danger and warn 0 (a
   * failure or a record left should not vanish before it's read). The clock
   * waits while the pointer or the focus is on the toast.
   */
  duration?: number;
}

interface Toast {
  id: number;
  tone: ToastTone;
  message: string;
  action?: ToastOptions['action'];
  links?: ToastOptions['links'];
  /** True when the toast does not close by itself (duration 0). */
  persist: boolean;
}

/** The space of a toast that stays, above and below it: bottom-4 is 16 px
 *  under the toast, and 8 px stay above it. */
export const TOAST_RESERVE_GAP_PX = 24;

// The band that a toast which does not close by itself takes under the page,
// in px. Null while no such toast is on screen.
const ReserveCtx = createContext<number | null>(null);

interface ToastApi {
  /** Push a toast. Global, bottom right, one at a time: a new toast replaces
   *  the one on screen. A danger toast is the exception: a toast of a lower
   *  tone waits until it closes. Returns the toast's id, for a later
   *  `dismiss`. */
  toast: (opts: ToastOptions) => number;
  /** Remove one toast, e.g. a stale "did not return" notice once the write
   *  shows up in the data. Unknown ids are a no-op. */
  dismiss: (id: number) => void;
  /** The Ask soc-ai panel calls this while it is open. The toast then docks
   *  at the left of the panel, so it never covers the Send button. */
  reserveRight: (on: boolean) => void;
  /** The bulk bar at the bottom of the window calls this with its height,
   *  and with 0 when it closes. The toast then sits above the bar, so the
   *  result line and its Undo cover no control of the bar. */
  reserveBottom: (px: number) => void;
}

const Ctx = createContext<ToastApi | null>(null);

/**
 * App-wide toaster. Results and one-shot notices go here (the Alerts header used
 * to grow a stack of dismissible result strips instead); in-progress work stays
 * inline on its screen, and persistent context stays bound to what it explains.
 *
 * Design system "calm instrument" (2026-12-05, finding queue-2): the toast
 * sits at the bottom right, is at most 360 px wide, and is never stacked. A
 * new toast replaces the old one. Two stacked toasts of seven lines covered
 * the next row of Needs you. A row that keeps a receipt of the decision
 * pushes no toast: the receipt states the fact once.
 *
 * A toast that does not close by itself, such as a failed write, takes a band
 * of its height under the page (ToastReserve), so the page ends above it. The
 * red toast of a failed escalation was 150 px high and covered the row actions
 * of two Alerts rows until the analyst closed it (walk 2026-12-13, 1d). A toast
 * that closes by itself takes no band, so the end of the page does not move
 * each few seconds.
 */
export function ToastProvider({ children }: { children: ReactNode }) {
  // `shown` is the one toast on screen. `held` is a toast of a lower tone
  // that arrived while a danger toast was on screen: it waits until the
  // danger toast closes (review 2026-12-05, F2). A failed write must not
  // vanish because a later success toast arrived.
  const [queue, setQueue] = useState<{ shown: Toast | null; held: Toast | null }>({
    shown: null,
    held: null,
  });
  const [askOpen, setAskOpen] = useState(false);
  // The height of the bulk bar under the page, or 0.
  const [barHeight, setBarHeight] = useState(0);
  // The height of the toast on screen, as the Toaster measures it.
  const [toastHeight, setToastHeight] = useState(0);
  // The id of the toast under the pointer, and of the toast with the focus. A
  // toast that closes there sends no leave event, so a flag would hold the
  // clock of the next toast too.
  const [pointerOn, setPointerOn] = useState(0);
  const [focusOn, setFocusOn] = useState(0);
  const idRef = useRef(0);
  const durations = useRef(new Map<number, number>());

  const dismiss = useCallback((id: number) => {
    durations.current.delete(id);
    setQueue((q) => {
      if (q.held?.id === id) return { ...q, held: null };
      if (q.shown?.id !== id) return q;
      return { shown: q.held, held: null };
    });
  }, []);

  // A toast starts its clock when it comes on screen, so a held toast gets
  // its full time after the danger toast closes.
  const shownId = queue.shown?.id;
  const hold = shownId === pointerOn || shownId === focusOn;
  useEffect(() => {
    if (shownId === undefined || hold) return;
    const duration = durations.current.get(shownId) ?? 0;
    if (duration <= 0) return;
    const timer = setTimeout(() => dismiss(shownId), duration);
    return () => clearTimeout(timer);
  }, [shownId, hold, dismiss]);

  const toast = useCallback((opts: ToastOptions) => {
    // A refusal of the demo is no fault of the visitor. It stays until it closes,
    // as each other refusal does.
    const refused = opts.tone === 'danger' && demoCopy().mode !== 'closed' && isDemoSentence(opts.message);
    const tone = refused ? 'info' : (opts.tone ?? 'info');
    const id = (idRef.current += 1);
    durations.current.set(id, opts.duration ?? (tone === 'danger' || tone === 'warn' || refused ? 0 : opts.action ? 10_000 : 6000));
    const duration = durations.current.get(id) ?? 0;
    const next: Toast = {
      id,
      tone,
      message: opts.message,
      action: opts.action,
      links: opts.links,
      persist: duration <= 0,
    };
    setQueue((q) => {
      // One toast at a time. A new toast replaces the old one, except that
      // a lower tone never replaces an open danger toast: it waits.
      if (q.shown?.tone === 'danger' && tone !== 'danger') {
        if (q.held) durations.current.delete(q.held.id);
        return { shown: q.shown, held: next };
      }
      if (q.shown) durations.current.delete(q.shown.id);
      return { shown: next, held: q.held };
    });
    return id;
  }, []);

  const reserveRight = useCallback((on: boolean) => setAskOpen(on), []);
  const reserveBottom = useCallback((px: number) => setBarHeight(Math.max(0, Math.round(px))), []);

  const api = useMemo(
    () => ({ toast, dismiss, reserveRight, reserveBottom }),
    [toast, dismiss, reserveRight, reserveBottom],
  );
  const reserve = queue.shown?.persist ? toastHeight + TOAST_RESERVE_GAP_PX : null;

  return (
    <Ctx.Provider value={api}>
      <ReserveCtx.Provider value={reserve}>
        {children}
        <Toaster
          toast={queue.shown}
          askOpen={askOpen}
          barHeight={barHeight}
          onDismiss={dismiss}
          onPointer={setPointerOn}
          onFocus={setFocusOn}
          onHeight={setToastHeight}
        />
      </ReserveCtx.Provider>
    </Ctx.Provider>
  );
}

/**
 * The band under the page for a toast that does not close by itself. The
 * shell puts it in the column of the page, after the scrolling content, so
 * the content ends above the toast. Its height is 0 while no such toast is on
 * screen.
 */
export function ToastReserve() {
  const reserve = useContext(ReserveCtx);
  return (
    <div
      data-testid="toast-reserve"
      data-reserved={reserve !== null ? '' : undefined}
      aria-hidden="true"
      className="flex-none"
      style={{ height: `${reserve ?? 0}px` }}
    />
  );
}

/** The height of that band in px, or 0. The page is shorter by this height. */
export function useToastBandHeight(): number {
  return useContext(ReserveCtx) ?? 0;
}

/**
 * Returns the toast API. Outside a ToastProvider (e.g. a component rendered in
 * isolation by a unit test) it's a no-op so callers never crash.
 */
export function useToast(): ToastApi {
  return useContext(Ctx) ?? NOOP;
}
const NOOP: ToastApi = { toast: () => 0, dismiss: () => {}, reserveRight: () => {}, reserveBottom: () => {} };

// The tone is in the icon alone. The surface is one solid token, so the row
// under the toast never shows through (walk 2026-11-23, Q1). A failed write is
// the one red. Info is neutral: accent is for a thing to press.
const TONE: Record<ToastTone, { Icon: typeof Info; tint: string }> = {
  success: { Icon: CheckCircle2, tint: 'text-success' },
  warn: { Icon: AlertTriangle, tint: 'text-warn' },
  danger: { Icon: AlertTriangle, tint: 'text-danger' },
  info: { Icon: Info, tint: 'text-dim' },
};

function Toaster({
  toast,
  askOpen,
  barHeight,
  onDismiss,
  onPointer,
  onFocus,
  onHeight,
}: {
  toast: Toast | null;
  askOpen: boolean;
  /** The height of the bulk bar at the bottom of the window, or 0. */
  barHeight: number;
  onDismiss: (id: number) => void;
  /** The id of the toast that the pointer or the focus enters, 0 when it leaves. */
  onPointer: (id: number) => void;
  onFocus: (id: number) => void;
  /** The height of the region on screen, for the band of ToastReserve. */
  onHeight: (px: number) => void;
}) {
  const region = useRef<HTMLDivElement>(null);
  const shownId = toast?.id;
  // The band follows the height of the toast: a new toast, a wrap at another
  // width, a font that loads late.
  useLayoutEffect(() => {
    const el = region.current;
    if (!el) {
      onHeight(0);
      return;
    }
    const read = () => onHeight(el.offsetHeight);
    read();
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(read);
    observer.observe(el);
    return () => observer.disconnect();
  }, [shownId, onHeight]);
  if (!toast) return null;
  const toasts = [toast];
  return (
    <div
      ref={region}
      role="region"
      aria-label="Notifications"
      // Bottom right, at most 360 px wide, one toast (design system,
      // 2026-12-05). At the bottom right a stack of toasts covered the row
      // actions of the lowest Alerts row and the Send button of the Ask
      // soc-ai panel (dogfood 2026-10-19, V1-A8). One short toast covers less,
      // and a row with a receipt pushes none. pointer-events-none so the
      // region never blocks the content beneath, re-enabled per toast.
      // While the Ask soc-ai panel is open, the toast docks at the left of
      // the panel (review 2026-12-05, F1). The panel is 440 px wide and its
      // Send button is at its bottom right.
      // The toast sits 16 px above the bulk bar at the bottom of the window,
      // and 16 px above the edge with no bar. Over the bar it covered Clear
      // and the verbs (bulk-chat round 2, lane 4).
      data-placement="bottom-right"
      data-beside-ask={askOpen ? '' : undefined}
      // A toast with a band stands under the page, and the unsaved bar of
      // Settings stands above that band. Another toast stands above the bar.
      style={{ bottom: `calc(1rem + ${barHeight}px)`, marginBottom: toast.persist ? undefined : 'var(--page-bar, 0px)' }}
      className={`pointer-events-none fixed z-[60] flex w-[360px] flex-col ${
        askOpen ? 'right-[calc(440px+1rem)] max-w-[calc(100vw-440px-2rem)]' : 'right-4 max-w-[calc(100vw-2rem)]'
      }`}
    >
      {toasts.map((t) => {
        const meta = TONE[t.tone];
        return (
          <div
            key={t.id}
            role="status"
            data-tone={t.tone}
            onPointerEnter={() => onPointer(t.id)}
            onPointerLeave={() => onPointer(0)}
            onFocus={() => onFocus(t.id)}
            onBlur={() => onFocus(0)}
            className="pointer-events-auto flex animate-fadeUp items-start gap-2.5 rounded-panel border border-border-strong bg-surface-card px-3 py-2 shadow-dropdown"
          >
            <span className={`mt-0.5 flex-none ${meta.tint}`}>
              <meta.Icon size={14} aria-hidden />
            </span>
            {/* The action sits under the text, with the links. Beside the
                text it took the width of the text, and a failed acknowledge
                wrapped to 11 lines and covered the actions of 3 rows
                (review 2026-12-12, round 3). */}
            <div data-testid="toast-body" className="min-w-0 flex-1 break-words text-body text-text">
              {t.message}
              {(t.action || (t.links && t.links.length > 0)) && (
                <span className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-0.5">
                  {t.action && (
                    <Button
                      variant="quiet"
                      className="-ml-2.5"
                      onClick={() => {
                        t.action!.onClick();
                        onDismiss(t.id);
                      }}
                    >
                      {t.action.label}
                    </Button>
                  )}
                  {t.links?.map((l) => (
                    <a
                      key={l.href}
                      href={l.href}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="font-mono text-meta font-medium text-accent hover:underline"
                    >
                      {l.label}
                    </a>
                  ))}
                </span>
              )}
            </div>
            <Button
              variant="quiet"
              className="-my-0.5 w-7 px-0"
              onClick={() => onDismiss(t.id)}
              aria-label="Dismiss notification"
            >
              <X size={14} aria-hidden />
            </Button>
          </div>
        );
      })}
    </div>
  );
}
