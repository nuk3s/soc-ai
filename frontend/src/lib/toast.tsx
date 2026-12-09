import { AlertTriangle, CheckCircle2, Info, X } from 'lucide-react';
import { Button } from '../components/ui/Button';
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';

export type ToastTone = 'success' | 'danger' | 'info';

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
   * 6s (glanceable), danger 0 (an error should not vanish before it's read).
   */
  duration?: number;
}

interface Toast {
  id: number;
  tone: ToastTone;
  message: string;
  action?: ToastOptions['action'];
  links?: ToastOptions['links'];
}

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
  useEffect(() => {
    if (shownId === undefined) return;
    const duration = durations.current.get(shownId) ?? 0;
    if (duration <= 0) return;
    const timer = setTimeout(() => dismiss(shownId), duration);
    return () => clearTimeout(timer);
  }, [shownId, dismiss]);

  const toast = useCallback((opts: ToastOptions) => {
    const tone = opts.tone ?? 'info';
    const id = (idRef.current += 1);
    durations.current.set(id, opts.duration ?? (tone === 'danger' ? 0 : 6000));
    const next: Toast = { id, tone, message: opts.message, action: opts.action, links: opts.links };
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

  const api = useMemo(() => ({ toast, dismiss, reserveRight }), [toast, dismiss, reserveRight]);

  return (
    <Ctx.Provider value={api}>
      {children}
      <Toaster toast={queue.shown} askOpen={askOpen} onDismiss={dismiss} />
    </Ctx.Provider>
  );
}

/**
 * Returns the toast API. Outside a ToastProvider (e.g. a component rendered in
 * isolation by a unit test) it's a no-op so callers never crash.
 */
export function useToast(): ToastApi {
  return useContext(Ctx) ?? NOOP;
}
const NOOP: ToastApi = { toast: () => 0, dismiss: () => {}, reserveRight: () => {} };

// The tone is in the icon alone. The surface is one solid token, so the row
// under the toast never shows through (walk 2026-11-23, Q1). A failed write is
// the one red. Info is neutral: accent is for a thing to press.
const TONE: Record<ToastTone, { Icon: typeof Info; tint: string }> = {
  success: { Icon: CheckCircle2, tint: 'text-success' },
  danger: { Icon: AlertTriangle, tint: 'text-danger' },
  info: { Icon: Info, tint: 'text-dim' },
};

function Toaster({
  toast,
  askOpen,
  onDismiss,
}: {
  toast: Toast | null;
  askOpen: boolean;
  onDismiss: (id: number) => void;
}) {
  if (!toast) return null;
  const toasts = [toast];
  return (
    <div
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
      data-placement="bottom-right"
      data-beside-ask={askOpen ? '' : undefined}
      className={`pointer-events-none fixed bottom-4 z-[60] flex w-[360px] flex-col ${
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
            className="pointer-events-auto flex animate-fadeUp items-start gap-2.5 rounded-panel border border-border-strong bg-surface-card px-3 py-2 shadow-dropdown"
          >
            <span className={`mt-0.5 flex-none ${meta.tint}`}>
              <meta.Icon size={14} aria-hidden />
            </span>
            <div className="min-w-0 flex-1 break-words text-body text-text">
              {t.message}
              {t.links && t.links.length > 0 && (
                <span className="mt-1 flex flex-wrap gap-x-2.5 gap-y-0.5">
                  {t.links.map((l) => (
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
            {t.action && (
              <Button
                variant="quiet"
                className="-my-0.5"
                onClick={() => {
                  t.action!.onClick();
                  onDismiss(t.id);
                }}
              >
                {t.action.label}
              </Button>
            )}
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
