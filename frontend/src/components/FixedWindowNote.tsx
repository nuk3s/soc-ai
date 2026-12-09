// The note of a block that keeps its own window on a page with a time filter.
//
// The host page mixes the page window, the 14 days of the sweep, the 30 days
// of the profile and every active campaign. Each block with a fixed window
// states that window in this one form, and the sentence that the hover held
// is visible text (lab round 2026-11-22, WI6; study 2026-11-22, C23).

export const FIXED_WINDOW_SENTENCE = 'The 24h and 7d buttons do not change it.';

/** "Fixed window: last 14 days. The 24h and 7d buttons do not change it." */
export function fixedWindowWords(window: string): string {
  return `Fixed window: ${window}. ${FIXED_WINDOW_SENTENCE}`;
}

export function FixedWindowNote({
  window,
  testId = 'fixed-window',
  className = '',
}: {
  /** The window in words: "last 14 days", "up to 30 days of history". */
  window: string;
  testId?: string;
  className?: string;
}) {
  return (
    <span data-testid={testId} className={`text-micro font-normal normal-case tracking-normal text-faint ${className}`}>
      {fixedWindowWords(window)}
    </span>
  );
}
