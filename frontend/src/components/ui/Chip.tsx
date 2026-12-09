import type { HTMLAttributes, ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { cn } from '../../lib/cn';
import type { Tone } from '../../lib/labels';

// ---------------------------------------------------------------------------
// The three chip types of the console (design system "calm instrument",
// 2026-12-05), and no more. Each other fact prints as dim text with no box,
// and a missing value prints as one dim word, not as a chip.
//
// - StateChip: a state. A verdict, a hunt outcome, a lead state, a status.
// - DataToken: a datum. An address, a host name, a document id, a field.
// - CountBadge: a count beside a label.
// ---------------------------------------------------------------------------

/** The five tones of a state. Each colour has one job:
 *  - `threat`: red, a threat only. True positive, critical, threat found.
 *  - `waits`: amber, waits on the analyst only. Needs more info, a suspicion.
 *  - `ok`: green, healthy or done only. No threat, executed, connected.
 *  - `info`: blue, a job in progress.
 *  - `neutral`: grey, every other state. */
export type StateTone = 'threat' | 'waits' | 'ok' | 'info' | 'neutral';

/** The tone of a label of lib/labels.ts. `caution` (inconclusive) asks the
 *  analyst for nothing, so it is neutral. */
export function stateTone(tone: Tone): StateTone {
  switch (tone) {
    case 'danger':
      return 'threat';
    case 'warn':
      return 'waits';
    case 'ok':
      return 'ok';
    case 'info':
      return 'info';
    default:
      return 'neutral';
  }
}

// Whole literal strings: Tailwind reads this file to build its CSS. The wash
// is 12 percent of the tone. The text of a neutral chip is text-2. The
// threat wash is 8 percent: red text on a 12 percent red wash is 4.33 to 1
// on surface-3, under the 4.5 to 1 of the spec (review 2026-12-05, F7).
// Chip.test.tsx measures every tone on every surface.
const TONE_CLASS: Record<StateTone, { chip: string; dot: string }> = {
  threat: { chip: 'bg-danger/[0.08] text-danger', dot: 'bg-danger' },
  waits: { chip: 'bg-warn/[0.12] text-warn', dot: 'bg-warn' },
  ok: { chip: 'bg-success/[0.12] text-success', dot: 'bg-success' },
  info: { chip: 'bg-accent/[0.12] text-text-2', dot: 'bg-accent' },
  neutral: { chip: 'bg-dim/[0.12] text-text-2', dot: 'bg-faint' },
};

export interface StateChipProps extends Omit<HTMLAttributes<HTMLSpanElement>, 'children' | 'title' | 'className'> {
  tone: StateTone;
  /** The label, in sentence case. */
  children: ReactNode;
  /** The hover text that names what the state means. */
  title?: string;
  /** The dot pulses: a job in progress. The only loop besides the spinner. */
  pulse?: boolean;
  testId?: string;
  className?: string;
}

/**
 * A state: a dot and a sentence-case label on a 12 percent wash of its tone,
 * 20 px tall, with no border. Use it for a verdict, a hunt outcome, a lead
 * state and a run status, so that one fact has one shape on every page.
 * The `data-tone` attribute names the tone for a test. Other attributes,
 * such as `data-state`, pass through to the chip.
 */
export function StateChip({ tone, children, title, pulse = false, testId, className, ...rest }: StateChipProps) {
  const t = TONE_CLASS[tone] ?? TONE_CLASS.neutral;
  return (
    <span
      {...rest}
      data-testid={testId ?? (rest as Record<string, unknown>)['data-testid'] as string | undefined}
      data-tone={tone}
      title={title}
      className={cn(
        'inline-flex min-h-5 max-w-full flex-none items-center gap-1.5 rounded-chip px-1.5 font-sans text-meta font-medium',
        t.chip,
        className,
      )}
    >
      <span aria-hidden className={cn('h-1.5 w-1.5 flex-none rounded-full', t.dot, pulse && 'animate-pulseDot')} />
      <span className="min-w-0 break-words">{children}</span>
    </span>
  );
}

export interface DataTokenProps {
  children: ReactNode;
  /** An icon before the datum, such as `<Server size={11} />`. */
  icon?: ReactNode;
  /** A route in the console: the token is a link. */
  to?: string;
  title?: string;
  testId?: string;
  className?: string;
  /** `micro` (11 px) for a token that tags a title, such as the origin of a
   *  setting. The default is `meta` (12 px). */
  size?: 'meta' | 'micro';
  /** The accessible name of a linked token, when the datum alone does not
   *  say where the link goes. */
  ariaLabel?: string;
  /** Where a long datum wraps. `anywhere` (the default) breaks between any two
   *  characters, for an id or a hash with no break point. `word` breaks at a
   *  hyphen or a space first, for a slug such as a rule name, so that a word
   *  is not cut in two. */
  wrap?: 'anywhere' | 'word';
}

/**
 * A datum in mono on the raised surface: an address, a host name, a document
 * id, a field and its value. Optional icon, optional link. Never a sentence
 * or a label.
 */
export function DataToken({
  children,
  icon,
  to,
  title,
  testId,
  className,
  size = 'meta',
  ariaLabel,
  wrap = 'anywhere',
}: DataTokenProps) {
  const cls = cn(
    'inline-flex max-w-full items-center gap-1 rounded-chip bg-surface-3 px-1.5 font-mono text-text-2',
    size === 'micro' ? 'text-micro' : 'text-meta',
    to && 'transition-colors duration-120 ease-out hover:text-text hover:underline',
    className,
  );
  const body = (
    <>
      {icon && (
        <span aria-hidden className="flex flex-none text-faint">
          {icon}
        </span>
      )}
      <span className={cn('min-w-0', wrap === 'word' ? 'break-words' : 'break-all')}>{children}</span>
    </>
  );
  return to ? (
    <Link to={to} title={title} aria-label={ariaLabel} data-testid={testId} className={cls}>
      {body}
    </Link>
  ) : (
    <span title={title} data-testid={testId} className={cls}>
      {body}
    </span>
  );
}

export interface CountBadgeProps {
  /** The count. Null is a count that soc-ai does not know yet: a dim bar of
   *  fixed width holds the place, so nothing moves when the count lands. */
  count: number | null;
  /** `waits` for a count of items that wait on the analyst (the sidebar and
   *  the bell). `threat` for a count of threats. Neutral for each other. */
  tone?: 'neutral' | 'waits' | 'threat';
  /** A solid fill with dark text, for a badge over an icon such as the bell. */
  solid?: boolean;
  title?: string;
  testId?: string;
  className?: string;
}

const COUNT_TONE: Record<NonNullable<CountBadgeProps['tone']>, { soft: string; solid: string }> = {
  neutral: { soft: 'bg-surface-3 text-text-2', solid: 'bg-text-2 text-bg' },
  waits: { soft: 'bg-warn/[0.12] text-warn', solid: 'bg-warn text-bg' },
  // Dark text on the solid red: white on red is 3.76 to 1 at 11 px.
  threat: { soft: 'bg-danger/[0.08] text-danger', solid: 'bg-danger text-bg' },
};

/**
 * A count in mono `text-micro` with tabular numerals. A zero shows as plain
 * dim text with no fill, so a row of zeros reads as quiet.
 */
export function CountBadge({ count, tone = 'neutral', solid = false, title, testId, className }: CountBadgeProps) {
  if (count === null) {
    return (
      <span
        data-testid={testId}
        data-state="unknown"
        title={title}
        aria-hidden
        className={cn('inline-block h-2 w-4 flex-none rounded-chip bg-surface-3', className)}
      />
    );
  }
  const zero = count === 0;
  const t = COUNT_TONE[tone] ?? COUNT_TONE.neutral;
  return (
    <span
      data-testid={testId}
      data-tone={zero ? 'zero' : tone}
      title={title}
      className={cn(
        'inline-flex flex-none items-center justify-center font-mono text-micro tabular-nums',
        zero ? 'text-faint' : cn('min-w-4 rounded-chip px-1', solid ? t.solid : t.soft),
        className,
      )}
    >
      {count}
    </span>
  );
}
