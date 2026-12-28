/**
 * The name of a list row for its controls: "ET X, investigated 2026-12-05
 * 14:02:09 UTC". Each control of a row had the same name on every row, so a
 * list of controls did not say which row a press acts on (panel 1.6.2, M16).
 *
 * The name of a control is its visible words, a colon, and this name. The
 * visible words come first, so speech input still finds the control. A fact
 * that soc-ai does not hold drops out. Give a time, a host or an age where the
 * name of the row can repeat.
 */
export function rowName(...facts: readonly (string | null | undefined | false)[]): string {
  return facts.filter(Boolean).join(', ');
}
