// @vitest-environment node
//
// Walk 3 (2026-12-06, shell-x13): a fold opened with the triangle of the
// browser in 22 places and with the chevron of the panel folds in others,
// and the campaign page showed both. index.css gives each native fold the
// chevron and hides the triangle.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const css = readFileSync(resolve(process.cwd(), 'src/index.css'), 'utf8');

function rule(selector: string): string | null {
  const i = css.indexOf(`${selector} {`);
  if (i < 0) return null;
  return css.slice(i + selector.length + 2, css.indexOf('}', i)).replace(/\s+/g, ' ').trim();
}

describe('the one fold recipe', () => {
  it('hides the triangle of the browser on a native fold', () => {
    expect(rule('summary:not(.list-none)')).toContain('list-style: none');
    expect(rule('summary:not(.list-none)::-webkit-details-marker')).toContain('display: none');
  });

  it('draws the chevron, and turns it down on an open fold', () => {
    const mark = rule('summary:not(.list-none)::before') ?? '';
    expect(mark).toContain("path d='m9 18 6-6-6-6'");
    expect(rule('details[open] > summary:not(.list-none)::before')).toContain('rotate(90deg)');
  });

  // NEGATIVE CONTROL: a summary that draws its own mark keeps it.
  it('leaves a summary with list-none alone', () => {
    expect(css).not.toMatch(/summary\.list-none[^{]*\{[^}]*mask/);
  });
});
