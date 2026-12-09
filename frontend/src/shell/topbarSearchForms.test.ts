// @vitest-environment node
//
// Walk 3 (2026-12-06, shell-x8): at 1440 px on an object page the search
// field of the top bar was 204 px wide and held the icon and the Ctrl K key
// cap alone. It read as a broken field. The field has two forms: the whole
// field with its words, or the icon alone. The words and the key hide
// together, and the box with the border takes the icon width.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const css = readFileSync(resolve(process.cwd(), 'src/index.css'), 'utf8');
const topbar = readFileSync(resolve(process.cwd(), 'src/shell/Topbar.tsx'), 'utf8');

/** The body of each container rule of the search field. */
function containerRules(): string[] {
  const out: string[] = [];
  const re = /@container \(max-width: (\d+)px\) \{([\s\S]*?)\n\}/g;
  for (let m = re.exec(css); m; m = re.exec(css)) {
    if (m[2].includes('topbar-search')) out.push(m[2]);
  }
  return out;
}

describe('the two forms of the top bar search', () => {
  it('hides the words and the key in one rule, and sets the box to the icon width', () => {
    const rules = containerRules();
    expect(rules).toHaveLength(1);
    const body = rules[0];
    expect(body).toMatch(/\.topbar-search-words,\s*\.topbar-search-key\s*\{\s*display: none;/);
    expect(body).toMatch(/\.topbar-search-box\s*\{[^}]*width: 36px;/);
  });

  // NEGATIVE CONTROL: no rule hides the key alone, so the key cap never
  // stands alone in a wide box.
  it('has no rule that hides the words and keeps the key', () => {
    for (const body of containerRules()) {
      const words = body.includes('.topbar-search-words');
      const key = body.includes('.topbar-search-key');
      expect(words).toBe(key);
    }
  });

  it('draws the border on the inner box, at 32 px', () => {
    const outer = topbar.match(/className="topbar-search [^"]*"/)?.[0] ?? '';
    const inner = topbar.match(/className="topbar-search-box [^"]*"/)?.[0] ?? '';
    expect(outer).toMatch(/\bh-8\b/);
    expect(outer).not.toMatch(/\bborder\b/);
    expect(inner).toMatch(/\bh-8\b/);
    expect(inner).toMatch(/\bborder\b/);
  });
});
