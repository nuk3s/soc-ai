// @vitest-environment node
//
// Review round 3, T6: the link "Turn it on in Settings" kept an old look
// with a fixed underline. The investigation page and the drawer had four
// looks of a link inside a sentence. Each one now reads INLINE_LINK: accent
// text, weight 500, and an underline on hover. A dotted underline marks a
// term with a hover, which is no link, so it stays.
import { describe, expect, it } from 'vitest';
import source from './Investigation.tsx?raw';
import { INLINE_LINK } from './Investigation';

/** The class strings of the file that draw a fixed solid underline. */
function fixedUnderlines(text: string): string[] {
  const classes = Array.from(text.matchAll(/className=(?:"([^"]*)"|\{`([^`]*)`\})/g), (m) => m[1] ?? m[2]);
  return classes.filter((c) => {
    const tokens = c.split(/\s+/);
    return tokens.includes('underline') && !tokens.some((t) => t.startsWith('decoration-dotted'));
  });
}

describe('the links inside a sentence on the investigation page', () => {
  it('have one look with no fixed underline', () => {
    expect(INLINE_LINK).toBe('font-medium text-accent hover:underline');
    expect(fixedUnderlines(source)).toEqual([]);
    expect(source).toContain('data-testid="sigma-settings-link"\n        className={INLINE_LINK}');
  });

  it('NEGATIVE CONTROL: the scan finds a fixed underline and leaves a dotted one', () => {
    const sample =
      '<a className="underline hover:text-dim">x</a><span className="text-faint underline decoration-dotted">y</span>';
    expect(fixedUnderlines(sample)).toEqual(['underline hover:text-dim']);
  });
});
