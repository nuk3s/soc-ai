import { AlertTriangle, ArrowLeft, RotateCw, SearchX } from 'lucide-react';
import { useEffect, useState, type ReactNode } from 'react';
import { Link, useInRouterContext, useLocation } from 'react-router-dom';
import { cn } from '../lib/cn';
import { ago, timeTitle, utcStamp } from '../lib/timeRange';
import { useHoldCrumb, useOptionalShell } from '../shell/ShellContext';
import { Brief, BriefSection } from './ui/Brief';
import { Button } from './ui/Button';
import { PageHeader } from './ui/PageHeader';
import { PAGE_FRAME, pageFrame } from './ui/PageFrame';
import { TimeText } from './TimeText';

/** Spinner — the 2px ring with a transparent top, as used throughout. */
export function Spinner({ size = 15, color = '#4b8bf5' }: { size?: number; color?: string }) {
  return (
    <span
      className="inline-block flex-none animate-spin rounded-full"
      style={{
        width: size,
        height: size,
        border: `2px solid ${color}`,
        borderTopColor: 'transparent',
      }}
      aria-label="loading"
      role="status"
    />
  );
}

// ---------------------------------------------------------------------------
// Skeletons. Nothing moves on load: the page reserves its height, and a dim
// bar of fixed width holds the place of each text that is not read yet
// (design system, rule "Nothing moves on load", review 2026-12-06, shell-w2,
// triage-w5 and decide-w13). A page showed one spinner at y=300 on an empty
// canvas, and then the whole page jumped in at once.
//
// The bars pulse with `motion-safe:` only, so a reader who asks for reduced
// motion sees still bars. No skeleton has role="status": the reduced-motion
// block of index.css exempts that role, and the bars would pulse again.
// ---------------------------------------------------------------------------

/** One dim bar of fixed width. `width` and `height` are in px. */
export function SkeletonBar({
  width,
  height = 10,
  className,
}: {
  width: number;
  height?: number;
  className?: string;
}) {
  return (
    // The bar is one step lighter than a raised surface: on surface-3 it was
    // nearly the color of the page (walk 3, 2026-12-06, shell-x15).
    <span
      aria-hidden
      data-skeleton-bar=""
      className={cn('inline-block max-w-full flex-none rounded-chip bg-border-2 align-middle motion-safe:animate-skeleton', className)}
      style={{ width, height }}
    />
  );
}

/**
 * The place of a count that soc-ai has not read yet, inside a sentence: a
 * dim bar of fixed width. The header of Investigations read "0
 * investigations in total" for the length of the load (triage-w5). The
 * accessible name says that the count is on its way.
 */
export function PendingCount({
  width = 176,
  label = 'counting',
  testId,
}: {
  width?: number;
  label?: string;
  testId?: string;
}) {
  return (
    <span
      role="img"
      aria-label={label}
      data-testid={testId}
      data-pending-count=""
      className="inline-block max-w-full rounded-chip bg-border-2 align-middle motion-safe:animate-skeleton"
      style={{ width, height: 10 }}
    />
  );
}

// Fixed widths, so the skeleton looks the same on every load.
const ROW_WIDTHS: readonly [number, number][] = [
  [320, 220],
  [260, 300],
  [380, 180],
  [300, 260],
  [240, 320],
  [340, 200],
];

/**
 * The rows of a list while its first read is in flight: six dim rows of
 * the height of a list row. `label` is the words for a screen reader and a
 * test, such as "Loading machines".
 */
export function SkeletonRows({ label, rows = 6 }: { label: string; rows?: number }) {
  return (
    <div data-testid="skeleton-rows" aria-busy="true">
      <span className="sr-only">{label}</span>
      {Array.from({ length: rows }, (_, i) => {
        const [a, b] = ROW_WIDTHS[i % ROW_WIDTHS.length];
        return (
          <div key={i} aria-hidden className="flex min-h-[52px] items-center gap-4 border-b border-border-2 px-4 py-3 last:border-b-0">
            <SkeletonBar width={72} height={16} />
            <span className="flex min-w-0 flex-1 flex-col gap-2">
              <SkeletonBar width={a} height={10} />
              <SkeletonBar width={b} height={8} />
            </span>
            <SkeletonBar width={64} height={8} />
          </div>
        );
      })}
    </div>
  );
}

/**
 * The median height of the loaded brief of each object page at 1440 px,
 * measured on the range (2026-12-06). The key is the label of the page.
 * Investigation 537 to 803 px, hunt 438 to 502 px, lead 345 to 351 px,
 * campaign 358 px, host 305 to 311 px. An entity page and a rule page keep
 * the frame of the bars.
 */
const SKELETON_HEIGHT: Record<string, string> = {
  'Loading investigation': 'min-h-[678px]',
  'Loading hunt': 'min-h-[468px]',
  'Reading the lead': 'min-h-[348px]',
  'Reading the campaign': 'min-h-[358px]',
  'Loading host': 'min-h-[308px]',
};

/**
 * The skeleton of an object page: an investigation, a hunt, a lead, a
 * campaign, a host, an entity or a rule. The place of the back link, then a
 * Brief frame with the neutral rail, and dim bars of fixed width for the
 * title, the meta line and the answer. The frame is the frame of the page,
 * so the h1 stands at the same y before and after the load.
 *
 * `label` is the words for a screen reader while the read runs: "Loading
 * investigation". The title is no heading, so the page has no h1 until it
 * has its title. `back` is false when the page draws its own back row
 * above the skeleton. The top bar shows a dim bar for the record while the
 * skeleton shows (`useHoldCrumb`).
 *
 * The frame holds the height of the loaded brief of its page, so the
 * content under the brief does not move when the read lands. The frame was
 * 184 px on every page, and the loaded brief of an investigation was near
 * 680 px (review 2026-12-06, triage-x12).
 */
export function ObjectSkeleton({ label, back = true }: { label: string; back?: boolean }) {
  useHoldCrumb();
  return (
    <div data-testid="object-skeleton" aria-busy="true">
      {back && (
        <div aria-hidden className="mb-3 flex min-h-5 items-center">
          <SkeletonBar width={88} height={10} />
        </div>
      )}
      <Brief
        tone="neutral"
        className={SKELETON_HEIGHT[label]}
        titleTag="div"
        titleTestId="object-skeleton-title"
        title={
          <>
            <span className="sr-only">{label}</span>
            <SkeletonBar width={360} height={14} />
          </>
        }
        meta={<SkeletonBar width={280} height={8} />}
      >
        <BriefSection label={<SkeletonBar width={96} height={8} />}>
          <div aria-hidden className="flex flex-col gap-2.5 pt-1">
            <SkeletonBar width={620} height={10} />
            <SkeletonBar width={560} height={10} />
            <SkeletonBar width={420} height={10} />
          </div>
        </BriefSection>
      </Brief>
    </div>
  );
}

/**
 * The skeleton of a list page: the page header with the true title of the
 * page, a dim bar in place of the count, the place of the toolbar and six
 * dim rows. The header is the `PageHeader` of the page, so the h1 stands at
 * the same y before and after the load.
 */
export function ListSkeleton({ title, label = `Loading ${title}` }: { title: string; label?: string }) {
  return (
    <div data-testid="list-skeleton" aria-busy="true" className={pageFrame('list')}>
      <PageHeader className="mb-4" title={title} sentence={<PendingCount />} />
      <div aria-hidden className="mb-3 flex h-8 items-center gap-2">
        <SkeletonBar width={240} height={32} className="rounded-control" />
        <SkeletonBar width={200} height={32} className="rounded-control" />
      </div>
      <div className="rounded-panel border border-border bg-surface-1">
        <SkeletonRows label={label} />
      </div>
    </div>
  );
}

/** The skeleton of a path: a list page, an object page, or null for a path
 *  outside the shell, such as the login page. */
export type RouteSkeleton =
  | { kind: 'list'; title: string }
  /** `wide`: the page fills the width, as the rule page does. */
  | { kind: 'object'; label: string; wide?: boolean }
  | null;

/** The title of each list page, as its `PageHeader` states it. */
const LIST_TITLES: Record<string, string> = {
  'needs-you': 'Needs you',
  alerts: 'Alerts',
  investigations: 'Investigations',
  hosts: 'Hosts',
  campaigns: 'Campaigns',
  hunts: 'Hunts',
  notifications: 'Notifications',
  operate: 'Status',
  backtest: 'Backtest',
  runbooks: 'Runbooks',
};

/** The label of each object page while it loads, as the page states it. */
const OBJECT_LABELS: Record<string, string> = {
  investigation: 'Loading investigation',
  hunts: 'Loading hunt',
  leads: 'Reading the lead',
  campaigns: 'Reading the campaign',
  hosts: 'Loading host',
  entity: 'Loading entity',
};

export function routeSkeleton(pathname: string): RouteSkeleton {
  const [, first = '', second, third] = pathname.split('/');
  if (first === 'needs-you' && second === 'rule' && third) return { kind: 'object', label: 'Reading the rule', wide: true };
  if (second && OBJECT_LABELS[first]) return { kind: 'object', label: OBJECT_LABELS[first] };
  if (!second && LIST_TITLES[first]) return { kind: 'list', title: LIST_TITLES[first] };
  return null;
}

/** The skeleton of the path of the router. */
function RoutedFallback() {
  const { pathname } = useLocation();
  const skeleton = routeSkeleton(pathname);
  if (skeleton?.kind === 'list') return <ListSkeleton title={skeleton.title} />;
  if (skeleton?.kind === 'object') {
    return (
      <div className={skeleton.wide ? PAGE_FRAME : pageFrame('object')}>
        <ObjectSkeleton label={skeleton.label} />
      </div>
    );
  }
  return <SpinnerFallback />;
}

function SpinnerFallback() {
  return (
    <div className="flex min-h-[50vh] items-center justify-center">
      <Spinner size={20} />
    </div>
  );
}

/**
 * Shared Suspense fallback for lazily-loaded route screens, and the screen
 * of the shell while /me is pending. A list page and an object page show
 * their skeleton, so the header of the page stands at its place from the
 * first paint. A path outside the shell, such as the login page, keeps the
 * spinner.
 */
export function RouteFallback() {
  return useInRouterContext() ? <RoutedFallback /> : <SpinnerFallback />;
}

/** A loading line inside running text: a spinner and the words. A line
 *  read "Reading the leads…" before, and the owner banned the ellipsis on
 *  2026-10-07. The spinner says the read goes on. */
export function LoadingInline({ children, size = 12 }: { children: ReactNode; size?: number }) {
  return (
    <span className="inline-flex items-center gap-2">
      <Spinner size={size} />
      <span>{children}</span>
    </span>
  );
}

export function LoadingState({ label = 'Loading' }: { label?: string }) {
  return (
    <div className="flex items-center gap-3 px-1 py-10 text-body text-dim">
      <Spinner />
      {label}
    </div>
  );
}

export function ErrorState({
  error,
  onRetry,
  label = 'this view',
  reason,
}: {
  error: Error;
  onRetry?: () => void;
  label?: string;
  /** One sentence that states the likely cause and the way out, when the
   *  caller knows it. The raw error stays behind Details. */
  reason?: string | null;
}) {
  return (
    // A failed read is no threat, so the frame is neutral. Red is for a
    // threat and a failed write (design system, 2026-12-05, system-8).
    <div className="flex flex-col items-center gap-2 rounded-panel border border-border-2 bg-surface-1 px-4 py-8 text-center">
      <span className="text-dim">
        <AlertTriangle size={20} aria-hidden />
      </span>
      <div className="text-body font-semibold text-text">Could not load {label}</div>
      {reason && (
        <div data-testid="error-reason" className="max-w-[80ch] text-body text-text-2">
          {reason}
        </div>
      )}
      {onRetry && (
        <Button onClick={onRetry} className="mt-1">
          Retry
        </Button>
      )}
      {/* Raw exception behind a disclosure — available, not shouted, per the
          design's failed-load spec. */}
      <details className="mt-1 max-w-[520px] text-left">
        <summary className="cursor-pointer text-micro text-faint">Details</summary>
        <div className="mt-1 break-words font-mono text-micro text-faint">{error.message}</div>
      </details>
    </div>
  );
}

/**
 * A surface the read-only demo deliberately refuses — policy, not an incident.
 *
 * Same reasoning as NotFoundState below: the demo's admin-read lock (403
 * `demo_mode`, a security fix — the public demo used to answer the full user
 * table and which secrets are set) rendered as the alarm-red "Could not load
 * this view" card, so a visitor's first look at Config read as breakage. No
 * Retry: retrying a policy answers the same policy.
 */
export function DemoDisabledState({ what }: { what: string }) {
  return (
    <div className="flex flex-col items-center gap-2 rounded-panel border border-border bg-surface-1 px-4 py-8 text-center">
      <span className="text-faint">
        <SearchX size={20} />
      </span>
      <div className="text-body font-semibold text-text-2">Read-only demo</div>
      <div className="max-w-[460px] text-body leading-[1.6] text-faint">
        {what} is off here. This hosted demo replays recorded investigations. It does not show or
        change its settings, users and secrets. Run your own soc-ai to see this screen live.
      </div>
    </div>
  );
}

/** The page title of a not-found page: "No such lead". */
export function notFoundTitle(what: string): string {
  return `No such ${what}`;
}

/**
 * The id asked for isn't there — a calm answer, not an incident.
 *
 * Deliberately NOT the ErrorState: an unknown investigation/hunt/host id used
 * to render the same alarm-red "Could not load this view" card as a real outage,
 * so the analyst could not tell "this run doesn't exist" from "the grid is
 * down" (dogfood B3, 2026-08-11). Neutral chrome, and no Retry — retrying a
 * 404 just fails again. The way out is the list it came from.
 *
 * The page title in the top bar names the absence too. The breadcrumb read the
 * raw id over a card that said the id holds nothing (dogfood 2026-10-06). The
 * shell shows `notFoundTitle(what)` in place of the id while the card is up.
 */
export function NotFoundState({
  what,
  id,
  backTo,
  backLabel,
}: {
  what: string;
  id?: string;
  backTo: string;
  backLabel: string;
}) {
  const setCrumbName = useOptionalShell()?.setCrumbName;
  useEffect(() => {
    if (!setCrumbName || !id) return;
    setCrumbName({ key: id, name: notFoundTitle(what) });
    return () => setCrumbName(null);
  }, [setCrumbName, id, what]);
  return (
    <div className="flex flex-col items-center gap-2 rounded-panel border border-border bg-surface-1 px-4 py-8 text-center">
      <span className="text-faint">
        <SearchX size={20} />
      </span>
      <div className="text-body font-semibold text-text-2">{notFoundTitle(what)}</div>
      <div className="max-w-[460px] text-body leading-[1.6] text-faint">
        {id ? (
          <>
            Nothing here has the id <span className="font-mono text-dim">{id}</span>. The {what} no
            longer exists, or the link is wrong.
          </>
        ) : (
          <>The {what} no longer exists, or the link is wrong.</>
        )}
      </div>
      <Link
        to={backTo}
        className="mt-1 flex items-center gap-1.5 rounded-control border border-border-strong bg-surface-3 px-3 py-1.5 text-meta font-semibold text-text-2 hover:border-accent hover:text-text"
      >
        <ArrowLeft size={12} /> {backLabel}
      </Link>
    </div>
  );
}

/**
 * Nothing to show — said in the shape that gets the operator somewhere.
 *
 * `title` is the headline, the children are the explainer, `action` is the one
 * thing to do next. Hosts and Hunts had built that shape by hand; Investigations
 * had a bare "No investigations yet." and no way forward, which is the same
 * screen telling a new operator nothing (dogfood B1). All three now pass the
 * parts and get one look.
 *
 * One form and one place on every list (review 2026-12-05, shell-f11): the
 * first row of the list body, at the left edge of the rows, with the row
 * padding. The sentence is dim and names the filter and the window. The
 * action is at most one quiet button that widens the filter. The lists
 * showed a centred line, a left row, a centred line with an accent button,
 * and a centred line in an empty table.
 */
export function EmptyState({
  title,
  action,
  children,
}: {
  title?: ReactNode;
  action?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div data-empty-state="" className="flex flex-col items-start gap-2 px-4 py-3 text-body text-dim">
      {title && <div className="font-semibold text-text-2">{title}</div>}
      {children && <div className="max-w-[80ch]">{children}</div>}
      {/* A quiet button has no frame, so its padding read as an indent: its
          words stood 10 px right of the sentence above. A negative margin of
          its padding aligns the words, as the undo of a receipt does
          (review 2026-12-06, shell S4). */}
      {action && (
        <div className="flex [&>[data-variant=quiet][data-size=md]]:-ml-3 [&>[data-variant=quiet][data-size=sm]]:-ml-2.5">
          {action}
        </div>
      )}
    </div>
  );
}

// Seconds under a minute, because a poll lands every few seconds and "now" for
// fifty of them hides a stalled one. From a minute on it is the shared `ago`,
// so the toolbar and the lists read one scale.
function agoLabel(at: number): string {
  const s = Math.max(0, Math.round((Date.now() - at) / 1000));
  if (s < 5) return 'now';
  if (s < 60) return `${s}s ago`;
  return ago(at);
}

/**
 * "updated Xs ago" marker for a polled surface. Re-renders on a 10s tick so the
 * label stays honest without a prop change. Renders nothing until the first
 * successful load. Answers "is what I'm looking at live?" — the gap the app had
 * across ~15 polling surfaces.
 */
export function Freshness({ at, className = '' }: { at: number | null; className?: string }) {
  const [, tick] = useState(0);
  useEffect(() => {
    // 15s cadence — enough to keep an "Xs ago" label honest, and deliberately
    // NOT a poll interval (10s/8s/5s/3s) so it never collides with a screen's
    // setInterval in tests that key on the poll period.
    const t = setInterval(() => tick((n) => n + 1), 15000);
    return () => clearInterval(t);
  }, []);
  if (!at) return null;
  return (
    <span
      // Sans: "updated 28s ago" is a sentence, not a datum (finding system-12).
      className={`text-meta text-faint ${className}`}
      title={`Last updated ${timeTitle(at)}`}
    >
      updated {agoLabel(at)}
    </span>
  );
}

/**
 * Degraded marker for a surface still showing its last-good data, in the two
 * ways that happens.
 *
 * `reason="stale"` (the default) is the background case: polls have failed
 * enough times to count (failCount >= 2) and the next one is already coming, so
 * the copy says "retrying".
 *
 * `reason="refresh-failed"` is the FOREGROUND case — the analyst asked for
 * fresh data, or a route param changed, and the request failed. The detail
 * screens keep their content through that (deliberately: an error arriving
 * after the report is on screen must not take it away), which left nothing at
 * all on screen to say the refresh had failed, so the analyst read stale data
 * believing it current.
 *
 * `retrying` is a fact about the surface, not about which of the two cases this
 * is: a screen that polls on an interval goes on polling right through a failed
 * click, and the next tick will heal the page with nobody doing anything. Copy
 * that dropped the retry promise there would send the analyst off to fix
 * something that is already fixing itself; copy that kept it on a screen with
 * no poll (a finished investigation, a host page) would promise a retry that is
 * never coming. The callers know which they are, so they say.
 *
 * One component for all of it because they are one message to the reader ("what
 * you are looking at is from earlier") and a second banner shape would just be
 * a second thing to learn.
 */
export function StaleNotice({
  since,
  onRefresh,
  className = '',
  reason = 'stale',
  retrying = false,
}: {
  since: number | null;
  onRefresh: () => void;
  className?: string;
  reason?: 'stale' | 'refresh-failed';
  /** Is something still polling underneath? Only read for `refresh-failed`;
   *  the background case is a failing poll loop, which by definition is. */
  retrying?: boolean;
}) {
  // UTC with its zone, the one absolute format (round 3, T3). A clock time
  // alone named no zone and no day.
  const t = since ? utcStamp(new Date(since).toISOString()) : '—';
  return (
    <div
      role="status"
      className={`flex items-center gap-2 rounded-control border-l-2 border-warn bg-[rgba(245,166,35,.08)] px-3 py-1.5 text-meta text-warn ${className}`}
    >
      <AlertTriangle size={13} className="flex-none" />
      <span>
        <TimeText
          text={
            reason === 'refresh-failed'
              ? `Refresh failed. This data is from ${t}.${retrying ? ' soc-ai retries automatically.' : ''}`
              : `This data is from ${t}. soc-ai retries automatically.`
          }
        />
      </span>
      <Button variant="quiet" icon={<RotateCw size={12} />} onClick={onRefresh} className="ml-auto">
        Refresh
      </Button>
    </div>
  );
}
