// @vitest-environment node
//
// Seam X3: the hunt page kept the old link "Turn it on in Settings" with a
// fixed underline, and the link of a saved analytic had one too. The
// investigation page reads one class for a link inside a sentence
// (INLINE_LINK, review round 3, T6). The hunt page now reads the same class.
import { describe, expect, it } from 'vitest';
import source from './HuntDetail.tsx?raw';
import { INLINE_LINK } from '../components/ui/NavArrow';
import { INLINE_LINK as INVESTIGATION_LINK } from './Investigation';

/** The class strings of the file that draw a fixed solid underline. */
function fixedUnderlines(text: string): string[] {
  const classes = Array.from(text.matchAll(/className=(?:"([^"]*)"|\{`([^`]*)`\})/g), (m) => m[1] ?? m[2]);
  return classes.filter((c) => {
    const tokens = c.split(/\s+/);
    return tokens.includes('underline') && !tokens.some((t) => t.startsWith('decoration-dotted'));
  });
}

describe('the links inside a sentence on the hunt page', () => {
  it('read the one class of the investigation page and draw no fixed underline', () => {
    expect(INLINE_LINK).toBe(INVESTIGATION_LINK);
    expect(fixedUnderlines(source)).toEqual([]);
    expect(source).toMatch(/state=\{\{ highlightKey: 'sigma_authoring_enabled' \}\}\s+className=\{INLINE_LINK\}/);
  });

  it('NEGATIVE CONTROL: the scan finds a fixed underline and leaves a dotted one', () => {
    const sample =
      '<a className="underline hover:text-dim">x</a><span className="text-faint underline decoration-dotted">y</span>';
    expect(fixedUnderlines(sample)).toEqual(['underline hover:text-dim']);
  });
});
