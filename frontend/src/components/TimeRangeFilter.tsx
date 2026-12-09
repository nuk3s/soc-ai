import { Calendar, ChevronDown } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { absoluteTime } from '../lib/timeRange';
import { Button } from './ui/Button';

// Must match the backend's TIME_RANGES (alerts_query.py) so every preset resolves.
const DEFAULT_PRESETS = ['15m', '1h', '4h', '24h', '3d', '7d', '30d'];

export interface CustomRange {
  from: string; // datetime-local value
  to: string;
}

const UNIT_MS: Record<string, number> = { m: 60_000, h: 3_600_000, d: 86_400_000 };

/**
 * One bound of a custom window as the chip states it: "Aug 25 00:00 UTC".
 *
 * The chip printed the stored value with its seconds, its milliseconds and a
 * bare "Z" (dogfood 2026-10-19, R2-D17). The picker writes a wall time in the
 * browser zone, and a link can write an ISO time in UTC. Both read here as
 * the same instant, stated in UTC. Every page shows UTC, and the chip read
 * "Aug 20 00:00 EDT" beside a panel in UTC (walk 2026-11-23, Q11). An
 * unreadable value reads as itself. `timeZone` is for tests.
 */
export function customBoundText(value: string, opts: { timeZone?: string } = {}): string {
  if (!value) return '';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  const parts = new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
    timeZoneName: 'short',
    timeZone: opts.timeZone ?? 'UTC',
  }).formatToParts(d);
  const get = (type: Intl.DateTimeFormatPartTypes): string =>
    parts.find((p) => p.type === type)?.value ?? '';
  return `${get('month')} ${get('day')} ${get('hour')}:${get('minute')} ${get('timeZoneName')}`.trim();
}

/**
 * A time as a datetime-local value, "2026-08-25T00:00", in the browser zone.
 *
 * The input refuses any other form and shows an empty field, so an ISO bound
 * from a link opened the picker empty (dogfood 2026-10-19, R2-I7). An
 * unreadable value reads as an empty string.
 */
export function pickerValue(value: string | number): string {
  if (value === '') return '';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return (
    `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}` +
    `T${pad(d.getHours())}:${pad(d.getMinutes())}`
  );
}

/**
 * A time as the text of a UTC field, "2026-08-25 00:00", with a 24-hour
 * clock. The console states every time in UTC, and a datetime-local field
 * took the zone of the browser and a 12-hour clock (triage-14). An
 * unreadable value reads as an empty string.
 */
export function utcFieldValue(value: string | number): string {
  if (value === '') return '';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return (
    `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}` +
    ` ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`
  );
}

/** The text of a UTC field as an ISO time, or null when it is not a time in
 *  the form "2026-08-25 00:00". */
export function parseUtcField(text: string): string | null {
  const m = text.trim().match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})$/);
  if (!m) return null;
  const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:00.000Z`;
  const d = new Date(iso);
  // A date that rolls over, such as 2026-02-30, is no time.
  return Number.isNaN(d.getTime()) || d.toISOString() !== iso ? null : iso;
}

/** The active window as picker values, or null when it has no lower edge. */
function activeWindow(
  value: string,
  custom: CustomRange | null | undefined,
  now = Date.now(),
  field: (v: string | number) => string = pickerValue,
): CustomRange | null {
  if (value === 'custom') {
    return custom?.from && custom?.to
      ? { from: field(custom.from), to: field(custom.to) }
      : null;
  }
  const m = /^(\d+)([mhd])$/.exec(value);
  if (!m) return null;
  const span = Number(m[1]) * UNIT_MS[m[2]];
  return { from: field(now - span), to: field(now) };
}

interface Props {
  value: string; // a preset string, or 'custom'
  custom?: CustomRange | null;
  onChange: (value: string, range?: CustomRange) => void;
  presets?: string[];
  /** The custom fields take UTC text with a 24-hour clock, and the window
   *  it writes is ISO in UTC (triage-14). Without it the fields take the
   *  wall time of the browser. */
  utc?: boolean;
}

/**
 * Time-range filter: preset segments + a "Custom" range picker (from/to).
 * Reusable across any page with a date/time filter.
 */
/** One segment of the time range group: 30 px inside a frame of 32 px, the
 *  height of every control of a filter row (walk 3, 2026-12-06, shell-x3).
 *  Meta, weight 500. A focused segment rises over its neighbours, so the ring
 *  shows on all four sides. */
const SEGMENT =
  'relative h-[30px] px-2.5 text-meta font-medium transition-colors duration-120 ease-out focus-visible:z-10';

export function TimeRangeFilter({ value, custom, onChange, presets = DEFAULT_PRESETS, utc = false }: Props) {
  const field = utc ? utcFieldValue : pickerValue;
  const [open, setOpen] = useState(false);
  const [from, setFrom] = useState(() => (custom?.from ? field(custom.from) : ''));
  const [to, setTo] = useState(() => (custom?.to ? field(custom.to) : ''));
  // The UTC fields as ISO times. Null while a field holds no time.
  const fromIso = utc ? parseUtcField(from) : null;
  const toIso = utc ? parseUtcField(to) : null;
  const utcReady = !!fromIso && !!toIso && fromIso < toIso;
  const isCustom = value === 'custom';
  const customButton = useRef<HTMLButtonElement>(null);

  // Escape closes the popover and puts the focus back on its button. Only
  // the backdrop and Cancel closed it (review 2026-12-06, triage-x13). The
  // listener runs in the capture phase and stops the key, so a drawer or a
  // dialog behind the popover stays open.
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      e.preventDefault();
      e.stopPropagation();
      setOpen(false);
      customButton.current?.focus();
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [open]);

  // The picker opens on the window in force: the custom window, or the span
  // of the active preset up to now. It opened empty while a custom window was
  // active, and the analyst typed the whole window again to move one edge.
  const toggle = () => {
    if (!open) {
      const active = activeWindow(value, custom, Date.now(), field);
      if (active) {
        setFrom(active.from);
        setTo(active.to);
      }
    }
    setOpen((o) => !o);
  };

  const apply = () => {
    if (utc) {
      if (!utcReady || !fromIso || !toIso) return;
      onChange('custom', { from: fromIso, to: toIso });
      setOpen(false);
      return;
    }
    if (!from || !to) return;
    onChange('custom', { from, to });
    setOpen(false);
  };

  return (
    <div data-tour="time-filter" className="relative flex items-center">
      {/* No overflow-hidden on the group: it clipped the focus ring of a
          segment to its two sides (review 2026-12-06, round 4, triage-w15).
          The end segments round their own corners, so the fill of the
          selected segment stays inside the frame. A focused segment rises
          over its neighbours, so their fill does not cover its ring. */}
      <div data-testid="time-segments" className="flex items-center rounded-control border border-border-2 bg-surface-1">
        {presets.map((t) => (
          // A segment of one control, not a Button: the group has one frame.
          // The words are no data, so they are sans (finding system-12).
          // The padding is 10 px: at 12 px with 12 px of padding the
          // Investigations toolbar wrapped at 1440 (review 2026-12-05, R4).
          <button
            key={t}
            type="button"
            aria-pressed={value === t}
            onClick={() => onChange(t)}
            className={`${SEGMENT} border-r border-border-2 first:rounded-l-control ${
              value === t ? 'bg-surface-3 text-text' : 'text-dim hover:text-text'
            }`}
          >
            {t}
          </button>
        ))}
        <button
          ref={customButton}
          onClick={toggle}
          aria-label="Custom date range"
          // A custom bound can be a datetime-local value, which is local time
          // by design, so it goes in as milliseconds and skips the UTC rule
          // of absoluteTime for a value with no zone.
          title={
            isCustom && custom
              ? `The window starts ${absoluteTime(new Date(custom.from).getTime(), { timeZone: 'UTC' })} and ends ${absoluteTime(new Date(custom.to).getTime(), { timeZone: 'UTC' })}.`
              : undefined
          }
          type="button"
          className={`${SEGMENT} flex items-center gap-1.5 rounded-r-control ${
            isCustom || open ? 'bg-surface-3 text-text' : 'text-dim hover:text-text'
          }`}
        >
          <Calendar size={12.5} />
          {isCustom && custom ? (
            <span className="font-mono text-meta">
              {customBoundText(custom.from)} <span className="text-faint">to</span>{' '}
              {customBoundText(custom.to)}
            </span>
          ) : (
            <>
              Custom <ChevronDown size={11} className="text-faint" />
            </>
          )}
        </button>
      </div>

      {open && (
        <>
          <div className="fixed inset-0 z-40" onClick={() => setOpen(false)} />
          <div className="absolute left-0 top-[calc(100%+6px)] z-50 w-[300px] animate-fadeUp rounded-panel border border-border-2 bg-surface-1 p-3.5 shadow-[0_20px_54px_rgba(0,0,0,.55)]">
            <div className="mb-2.5 text-meta text-dim">Custom range</div>
            {utc ? (
              <>
                {/* Text fields in UTC with a 24-hour clock (triage-14). A
                    datetime-local field takes the browser zone and its
                    12-hour clock, in a console that states UTC. */}
                <div data-testid="custom-range-zone" className="mb-2.5 text-meta text-dim">
                  The fields are in UTC, with a 24-hour clock.
                </div>
                <label htmlFor="trf-from" className="mb-1 block text-meta text-dim">
                  From
                </label>
                <input
                  id="trf-from"
                  type="text"
                  inputMode="numeric"
                  data-testid="custom-range-from"
                  placeholder="2026-09-01 04:00"
                  aria-invalid={from !== '' && !fromIso ? true : undefined}
                  value={from}
                  onChange={(e) => setFrom(e.target.value)}
                  className="mb-2.5 w-full rounded-control border border-border-input bg-bg px-2.5 py-2 font-mono text-body text-text outline-none focus:border-accent"
                />
                <label htmlFor="trf-to" className="mb-1 block text-meta text-dim">
                  To
                </label>
                <input
                  id="trf-to"
                  type="text"
                  inputMode="numeric"
                  data-testid="custom-range-to"
                  placeholder="2026-09-08 04:00"
                  aria-invalid={to !== '' && !toIso ? true : undefined}
                  value={to}
                  onChange={(e) => setTo(e.target.value)}
                  className="mb-2 w-full rounded-control border border-border-input bg-bg px-2.5 py-2 font-mono text-body text-text outline-none focus:border-accent"
                />
                <div data-testid="custom-range-hint" className="mb-3 min-h-5 text-meta text-faint">
                  {(from !== '' && !fromIso) || (to !== '' && !toIso)
                    ? 'Write each time as 2026-09-01 04:00.'
                    : fromIso && toIso && fromIso >= toIso
                      ? 'The window must end after it starts.'
                      : null}
                </div>
              </>
            ) : (
              <>
            {/* The fields take the wall time of the browser, the only form a
                datetime-local input takes. The chip states UTC (walk Q11). */}
            <div data-testid="custom-range-zone" className="mb-2.5 text-meta text-dim">
              The fields use the time zone of this browser. The chip states the window in UTC.
            </div>
            <label className="mb-1 block text-meta text-dim">From</label>
            <input
              type="datetime-local"
              value={from}
              onChange={(e) => setFrom(e.target.value)}
              className="mb-2.5 w-full rounded-control border border-border-input bg-bg px-2.5 py-2 font-mono text-body text-text outline-none focus:border-accent"
              style={{ colorScheme: 'dark' }}
            />
            <label className="mb-1 block text-meta text-dim">To</label>
            <input
              type="datetime-local"
              value={to}
              onChange={(e) => setTo(e.target.value)}
              className="mb-3 w-full rounded-control border border-border-input bg-bg px-2.5 py-2 font-mono text-body text-text outline-none focus:border-accent"
              style={{ colorScheme: 'dark' }}
            />
              </>
            )}
            <div className="flex items-center justify-end gap-2">
              <Button variant="quiet" onClick={() => setOpen(false)}>
                Cancel
              </Button>
              <Button variant="primary" onClick={apply} disabled={utc ? !utcReady : !from || !to}>
                Apply
              </Button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
