import { ChevronDown } from 'lucide-react';
import { useState } from 'react';
import type { InputHTMLAttributes } from 'react';
import { cn } from '../lib/cn';
import { PressError } from './PressError';

// ---- Toggle (interactive pill) ---------------------------------------------
interface ToggleProps {
  on: boolean;
  onChange: (next: boolean) => void;
  label?: string;
  disabled?: boolean;
}
export function Toggle({ on, onChange, label, disabled }: ToggleProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={on}
      aria-label={label}
      disabled={disabled}
      onClick={() => { if (!disabled) onChange(!on); }}
      // On is the accent of a selection. Green is for healthy or done, so no
      // control is green (review 2026-12-05, B2). Off is the raised surface.
      data-on={on}
      className={`relative h-[22px] w-[38px] flex-none rounded-full border transition-colors duration-120 ease-out disabled:cursor-not-allowed disabled:opacity-60 ${
        on ? 'border-accent bg-accent-deep' : 'border-border-strong bg-surface-3'
      }`}
    >
      <span
        className="absolute top-[2px] h-4 w-4 rounded-full bg-white transition-[left]"
        style={{ left: on ? 18 : 2 }}
      />
    </button>
  );
}

// ---- Number field ----------------------------------------------------------

/** "1 to 365" / "0.0 to 1.0" / "∞ to 100" (GET /config `bounds`) as numbers. */
export function parseBounds(bounds?: string | null): { min?: number; max?: number } {
  if (!bounds) return {};
  const m = /^\s*(\S+)\s+to\s+(\S+)\s*$/.exec(bounds);
  if (!m) return {};
  const num = (t: string) => {
    const n = Number(t);
    return Number.isFinite(n) ? n : undefined;
  };
  return { min: num(m[1]), max: num(m[2]) };
}

/** The pixels a number field adds to its characters: 10 px of padding on each
 *  side, a 1 px border on each side and the spinner of about 15 px. The field
 *  added 34 px, and Chromium clipped every value by 3 px: 0.15 read "0.1" and
 *  half a 5 (dogfood round 2, R5-D1). 40 px is the least that fits. */
export const NUMBER_FIELD_PAD_PX = 44;

/** The characters of the smallest step a decimal field can hold: "0.01". */
function stepChars(step: number | undefined, numbers: readonly number[], texts: readonly string[]): number {
  if (step !== undefined && Number.isFinite(step) && step > 0) return String(step).length;
  const decimals = [...numbers.map(String), ...texts]
    .map((t) => (/\.(\d+)$/.exec(t.trim())?.[1].length ?? 0))
    .reduce((most, n) => Math.max(most, n), 0);
  return decimals > 0 ? decimals + 2 : 0;
}

/** The width of a number field in characters: room for the longest of the
 *  value, the bounds and the step. A fixed 62 px cut 32000 to "320" and 0.02
 *  to "0.0" (dogfood 2026-10-19, R5-D1). The bound texts count as typed, so
 *  "1.00" counts four characters. */
export function numberFieldChars(
  value: number,
  min?: number,
  max?: number,
  { texts = [], step }: { texts?: readonly string[]; step?: number } = {},
): number {
  const numbers = [value, min, max].filter(
    (n): n is number => typeof n === 'number' && Number.isFinite(n),
  );
  const lengths = [
    ...numbers.map((n) => String(n).length),
    ...texts.map((t) => t.trim().length),
    stepChars(step, numbers, texts),
  ];
  return Math.min(16, Math.max(4, ...lengths));
}

interface NumberFieldProps {
  value: number;
  bounds?: string;
  onChange?: (v: number) => void;
  /** Accessible name: the setting label. The field had none (R5-D23). */
  label?: string;
}
export function NumberField({ value, bounds, onChange, label }: NumberFieldProps) {
  const { min, max } = parseBounds(bounds);
  const [error, setError] = useState('');
  const [lo, hi] = bounds ? bounds.split(/\s+to\s+/) : [];
  // An open bound reads "∞". It is no number a reader types.
  const texts = [lo, hi].filter((t): t is string => !!t && Number.isFinite(Number(t)));
  const least = numberFieldChars(value, min, max, { texts });
  const [chars, setChars] = useState(least);
  const name = label || 'The value';
  const check = (raw: string) => {
    // The field grows with a long typed value, up to the cap.
    setChars(Math.min(16, Math.max(least, raw.length)));
    if (raw.trim() === '') {
      setError('Enter a number.');
      return;
    }
    const n = Number(raw);
    if (!Number.isFinite(n)) {
      setError(`${name} must be a number.`);
      return;
    }
    // Checked here before Apply. The server refused 999 with the raw key
    // and no word beside the field until Apply (H1-D23, R5-I7).
    if ((min !== undefined && n < min) || (max !== undefined && n > max)) {
      const span =
        min !== undefined && max !== undefined
          ? `from ${lo} to ${hi}`
          : min !== undefined
            ? `${lo} or more`
            : `${hi} or less`;
      setError(`${name} must be ${span}.`);
      return;
    }
    setError('');
    onChange?.(n);
  };
  return (
    <div className="flex flex-col items-end gap-1">
      <div className="flex items-center gap-2">
        <input
          type="number"
          defaultValue={value}
          min={min}
          max={max}
          step="any"
          aria-label={label}
          aria-invalid={error ? true : undefined}
          onChange={(e) => check(e.target.value)}
          className="h-8 rounded-control border border-border-input bg-bg px-2.5 text-right font-mono text-body text-text outline-none focus:border-accent"
          style={{
            width: `calc(${chars}ch + ${NUMBER_FIELD_PAD_PX}px)`,
            ...(error ? { borderColor: 'rgb(var(--danger))' } : {}),
          }}
        />
        {bounds && <span className="font-mono text-micro text-faint">{bounds}</span>}
      </div>
      {error && (
        <PressError as="span" alert text={error} className="max-w-[240px] text-right text-micro text-danger" />
      )}
    </div>
  );
}

// ---- Select (styled box) ---------------------------------------------------
// Plain strings are the common case; an object option carries a display label
// distinct from its value (e.g. '' rendered as "(off)").
export type SelectOption = string | { value: string; label: string };
interface SelectProps {
  value: string;
  options?: SelectOption[];
  onChange?: (v: string) => void;
  /** Accessible name, for a select with no visible `<label>` beside it — the
   *  compact controls in a selection strip, where a caption costs more room
   *  than it earns. */
  label?: string;
  /** For a caller that gives the focus back to the select. */
  id?: string;
  /** Kept for the callers that set it. Every Select now has the 32 px
   *  height of the shared filter controls (review 2026-12-07, shell-y4). */
  filter?: boolean;
}
export function Select({ value, options, onChange, label, id }: SelectProps) {
  const opts = (options ?? []).map((o) => (typeof o === 'string' ? { value: o, label: o } : o));
  if (opts.length <= 1) {
    return (
      <div className="flex h-8 cursor-default items-center gap-2 rounded-control border border-border-input bg-bg px-3">
        <span className="text-body text-text">{value}</span>
        <span className="text-faint">
          <ChevronDown size={12} />
        </span>
      </div>
    );
  }
  return (
    // One height and one weight with the filter controls: 32 px at weight
    // 500 (walk 4, 2026-12-07, shell-y4).
    <div className="relative flex h-8 items-center rounded-control border border-border-input bg-bg pr-2">
      <select
        id={id}
        value={value}
        aria-label={label}
        onChange={(e) => onChange?.(e.target.value)}
        // Sans: a select names a choice in words. Mono is for data only
        // (design system, 2026-12-05, finding system-12).
        className="h-full cursor-pointer appearance-none bg-transparent pl-3 pr-5 text-body font-medium text-text focus-visible:-outline-offset-2"
      >
        {opts.map((o) => (
          <option key={o.value} value={o.value} className="bg-surface-1 text-text">
            {o.label}
          </option>
        ))}
      </select>
      <span className="pointer-events-none absolute right-2 text-faint">
        <ChevronDown size={12} />
      </span>
    </div>
  );
}

// ---- Text input ------------------------------------------------------------
export function TextInput({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={cn(
        'w-full rounded-control border border-border-input bg-bg px-3 py-2.5 text-body text-text outline-none focus:border-accent',
        className
      )}
      {...rest}
    />
  );
}

// ---- Checkbox (16px, accent fill when checked) -----------------------------
interface CheckboxProps {
  checked: boolean;
  onClick?: (e: React.MouseEvent) => void;
  onChange?: (checked: boolean) => void;
  title?: string;
  indeterminate?: boolean;
  /** Renders inert (dimmed, no click) — a row that bulk actions can't reach. */
  disabled?: boolean;
  'aria-label'?: string;
  testId?: string;
}
export function Checkbox({ checked, onClick, onChange, title, indeterminate, disabled, 'aria-label': ariaLabel, testId }: CheckboxProps) {
  const active = checked || !!indeterminate;
  const handleClick = (e: React.MouseEvent) => {
    if (disabled) return;
    onClick?.(e);
    if (onChange) onChange(!checked);
  };
  return (
    <button
      type="button"
      role="checkbox"
      aria-checked={indeterminate ? 'mixed' : checked}
      aria-disabled={disabled || undefined}
      disabled={disabled}
      aria-label={ariaLabel}
      data-testid={testId}
      title={title}
      onClick={handleClick}
      // On a phone a press counts up to 6 px outside the drawn box: 28 px, the
      // height of the chips of a row. The inset starts inside the 1.5 px border
      // (WK2-15 of the 1.6.2 dogfood).
      className={`relative flex h-4 w-4 flex-none items-center justify-center rounded-chip border-[1.5px] p-0 max-sm:before:absolute max-sm:before:-inset-[7.5px] max-sm:before:content-[''] ${disabled ? 'cursor-not-allowed opacity-40' : 'cursor-pointer'}`}
      style={{
        borderColor: active ? 'rgb(var(--accent))' : 'rgb(var(--border-input))',
        background: active ? 'rgb(var(--accent))' : 'transparent',
      }}
    >
      {indeterminate && !checked ? (
        <svg width={11} height={11} viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth={3} strokeLinecap="round">
          <path d="M5 12h14" />
        </svg>
      ) : checked ? (
        <svg width={11} height={11} viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth={3} strokeLinecap="round" strokeLinejoin="round">
          <path d="M20 6L9 17l-5-5" />
        </svg>
      ) : null}
    </button>
  );
}
