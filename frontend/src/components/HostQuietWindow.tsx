import { Moon } from 'lucide-react';
import { agoWords, utcStamp } from '../lib/timeRange';
import type { HostActivityRange } from '../lib/types';
import { alertsHref, windowWords } from './HostKpis';
import { Button } from './ui/Button';
import { NavArrow } from './ui/NavArrow';

const DAY_MS = 24 * 60 * 60 * 1000;

/** The alerts console for one host over the day that ends at `iso`. */
export function lastDayAlertsHref(ip: string, iso: string): string {
  const end = Date.parse(iso);
  const from = new Date(end - DAY_MS).toISOString();
  // One minute past the last event, so the last event is inside the window.
  const to = new Date(end + 60_000).toISOString();
  const base = alertsHref(ip, '24h').replace('range=24h', 'range=custom');
  return `${base}&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`;
}

/**
 * The live half of the host page when the window holds nothing: one panel,
 * one dim sentence for the window, and one sentence for the last activity of
 * the machine with a control that shows it (review 2026-12-05, system-19).
 *
 * The page opened on a 270 px empty Peers panel, two more empty panels and
 * four zero tiles. The one fact that mattered was a line above them. Each
 * count still states its window: the sentence names the window of the page.
 */
export function HostQuietWindow({
  ip,
  range,
  lastSeen,
  onShowWeek,
  beside = false,
  nothingElse = false,
}: {
  ip: string;
  range: HostActivityRange;
  /** The last grid event of the machine. Null when the sweep holds none. */
  lastSeen: string | null | undefined;
  /** Switches the page to 7 days. */
  onShowWeek: () => void;
  /** A card stands beside the line: the line takes three of four columns. */
  beside?: boolean;
  /** The investigations and the observations of the window are empty too.
   *  The line then states them, and the page shows no strip for each (walk
   *  2026-12-06, objects-w13). */
  nothingElse?: boolean;
}) {
  const at = lastSeen ? Date.parse(lastSeen) : Number.NaN;
  const known = Number.isFinite(at);
  // A last event inside the last 7 days is one press away on this page. An
  // older one opens the alerts console on its day.
  const inWeek = known && range === '24h' && Date.now() - at <= 7 * DAY_MS;
  return (
    <section
      data-testid="host-quiet-window"
      data-tour="host-activity"
      data-nothing-else={nothingElse || undefined}
      className={`flex items-center rounded-panel border border-border bg-surface-1 px-4 py-3 ${beside ? 'lg:col-span-3' : ''}`}
    >
      <div className="flex w-full flex-wrap items-baseline gap-x-3 gap-y-1">
        <Moon size={14} aria-hidden className="flex-none translate-y-0.5 text-faint" />
        <p data-testid="host-quiet-sentence" className="min-w-0 flex-1 break-words text-body text-dim">
          {nothingElse
            ? `No connection, no logon, no alert, no investigation and no observation for this host in the last ${windowWords(range)}.`
            : `No connection, no logon and no alert for this host in the last ${windowWords(range)}.`}
          {known && (
            <>
              {' '}
              <span data-testid="host-quiet-last">
                The last grid event of the machine is from{' '}
                <span data-testid="host-quiet-last-time" className="whitespace-nowrap font-mono text-text-2" title={agoWords(lastSeen!)}>
                  {utcStamp(lastSeen!)}
                </span>
                .
              </span>
            </>
          )}
        </p>
        {inWeek ? (
          <Button data-testid="host-quiet-week" onClick={onShowWeek}>
            Show 7 days
          </Button>
        ) : (
          known && (
            <NavArrow data-testid="host-quiet-alerts" to={lastDayAlertsHref(ip, lastSeen!)}>
              Show the alerts of that day
            </NavArrow>
          )
        )}
      </div>
    </section>
  );
}
