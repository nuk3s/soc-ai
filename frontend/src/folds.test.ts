// One fold, one chevron (review 2026-12-06, round 5 seam, folds).
//
// The base layer of index.css draws the chevron of every native fold:
// `summary:not(.list-none)::before`. A summary that also renders an icon, or
// that opts out with `list-none` and draws its own mark, shows a second mark
// or a mark of another form. The "About this list" fold of the investigation
// page and the hunt page drew an info mark and no chevron.
//
// jsdom does not apply index.css, so this test reads the sources.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC = join(__dirname);

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...sourceFiles(p));
    else if (name.endsWith('.tsx') && !name.includes('.test.')) out.push(p);
  }
  return out;
}

/** The names a file imports from lucide-react. */
function lucideNames(src: string): Set<string> {
  const names = new Set<string>();
  for (const m of src.matchAll(/import\s*\{([^}]*)\}\s*from\s*'lucide-react'/g)) {
    for (const part of m[1].split(',')) {
      const local = part.trim().split(/\s+as\s+/).pop()?.trim();
      if (local) names.add(local);
    }
  }
  return names;
}

/** Each fold fault of one source: a summary with `list-none`, or with an icon of its own. */
function foldFaults(src: string): string[] {
  const icons = lucideNames(src);
  const faults: string[] = [];
  for (const m of src.matchAll(/<summary\b([\s\S]*?)<\/summary>/g)) {
    const body = m[1];
    const open = body.slice(0, body.indexOf('>') + 1);
    if (/\blist-none\b/.test(open)) faults.push('list-none');
    if (/<svg\b/.test(body)) faults.push('svg');
    for (const tag of body.matchAll(/<([A-Z]\w*)\b/g)) {
      if (icons.has(tag[1])) faults.push(`icon ${tag[1]}`);
    }
  }
  return faults;
}

describe('the fold recipe', () => {
  it('index.css draws one chevron before the words and turns it on open', () => {
    const css = readFileSync(join(SRC, 'index.css'), 'utf8');
    expect(css).toMatch(/summary:not\(\.list-none\)\s*\{\s*list-style:\s*none;/);
    expect(css).toMatch(/summary:not\(\.list-none\)::-webkit-details-marker\s*\{\s*display:\s*none;/);
    expect(css).toMatch(/summary:not\(\.list-none\)::before\s*\{[^}]*mask:/);
    expect(css).toMatch(/details\[open\]\s*>\s*summary:not\(\.list-none\)::before\s*\{\s*transform:\s*rotate\(90deg\)/);
  });

  it('no native summary of the console opts out of the recipe or adds a mark', () => {
    const files = sourceFiles(SRC);
    const withSummary = files.filter((f) => readFileSync(f, 'utf8').includes('<summary'));
    // The scan reads the folds. A scan that finds none proves nothing.
    expect(withSummary.length).toBeGreaterThan(15);
    const bad = withSummary
      .map((f) => [f.slice(SRC.length + 1), foldFaults(readFileSync(f, 'utf8'))] as const)
      .filter(([, faults]) => faults.length > 0);
    expect(bad).toEqual([]);
  });

  it('negative control: the scan flags the info mark that the about fold drew', () => {
    const before = `import { Info } from 'lucide-react';
      <summary className="inline-flex cursor-pointer list-none items-center gap-1">
        <Info size={12} aria-hidden />
        {label}
      </summary>`;
    expect(foldFaults(before)).toEqual(['list-none', 'icon Info']);
    expect(foldFaults('<summary className="x"><svg /></summary>')).toEqual(['svg']);
    expect(foldFaults('<summary className="cursor-pointer">Words</summary>')).toEqual([]);
  });
});
