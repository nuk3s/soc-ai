// @vitest-environment node
//
// The bell imported lib/bulkWords, so the words of each bulk press were in the
// script that every visit downloads first. The bell now loads them when a
// press ends. The build fails only when the entry chunk is over its limit, so
// an eager import of these words can fit and stay unseen. This test walks the
// static imports from main.tsx and holds the words out of the entry chunk.
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const SOURCES = import.meta.glob<string>(['../**/*.ts', '../**/*.tsx', '!../**/*.test.ts', '!../**/*.test.tsx'], {
  query: '?raw',
  import: 'default',
  eager: true,
});

/** Each source file by its path from src: "lib/bulkWords.ts". */
const FILES = new Map(
  Object.entries(SOURCES).map(([path, source]) => [
    path.startsWith('./') ? `lib/${path.slice(2)}` : path.replace(/^\.\.\//, ''),
    source,
  ]),
);

function resolve(from: string, spec: string): string | null {
  const parts = from.split('/').slice(0, -1);
  for (const p of spec.split('/')) {
    if (p === '..') parts.pop();
    else if (p !== '.') parts.push(p);
  }
  const base = parts.join('/');
  return [base, `${base}.ts`, `${base}.tsx`, `${base}/index.ts`, `${base}/index.tsx`].find((p) => FILES.has(p)) ?? null;
}

/** The files that `source` imports with a static import of a value. An import
 *  of types only and a dynamic import load nothing into the chunk. */
function staticImports(path: string, source: string): string[] {
  const kind = path.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  const out: string[] = [];
  for (const node of ts.createSourceFile(path, source, ts.ScriptTarget.Latest, false, kind).statements) {
    let spec: ts.Expression | undefined;
    if (ts.isImportDeclaration(node)) {
      const clause = node.importClause;
      const names = clause?.namedBindings;
      const typesOnly =
        clause?.isTypeOnly ||
        (clause && !clause.name && names && ts.isNamedImports(names) && names.elements.length > 0 && names.elements.every((e) => e.isTypeOnly));
      if (!typesOnly) spec = node.moduleSpecifier;
    } else if (ts.isExportDeclaration(node) && !node.isTypeOnly) {
      spec = node.moduleSpecifier;
    }
    if (spec && ts.isStringLiteral(spec) && spec.text.startsWith('.')) {
      const file = resolve(path, spec.text);
      if (file) out.push(file);
    }
  }
  return out;
}

function reachedFrom(entry: string): Set<string> {
  const seen = new Set([entry]);
  const queue = [entry];
  for (let path = queue.pop(); path !== undefined; path = queue.pop()) {
    for (const next of staticImports(path, FILES.get(path) ?? '')) {
      if (!seen.has(next)) {
        seen.add(next);
        queue.push(next);
      }
    }
  }
  return seen;
}

describe('the static imports of the entry chunk', () => {
  const entry = reachedFrom('main.tsx');

  it('reach the bell and leave out the words of the bulk presses', () => {
    expect(entry).toContain('components/NotificationDismissControls.tsx');
    expect(entry).not.toContain('lib/bulkWords.ts');
  });

  // Each page that needs one of these modules loads it with the page. The bell
  // and the shell read only small parts of them, and those parts are in modules
  // of their own (lib/campaignStage.ts, lib/machineKey.ts, lib/verdictTokens.ts,
  // components/PlainBadges.tsx, components/ShellFlowDrawer.tsx).
  it.each([
    'lib/campaignWords.ts',
    'lib/hostsList.ts',
    'lib/hostDossier.ts',
    'lib/tooltips.ts',
    'components/HowThisFlows.tsx',
  ])('leave out %s, which only some pages read', (file) => {
    expect(FILES.has(file)).toBe(true);
    expect(entry).not.toContain(file);
  });

  it('NEGATIVE CONTROL: a static import counts, and a type import and a dynamic import do not', () => {
    const at = 'components/Probe.tsx';
    expect(staticImports(at, "import { bulkResultLine } from '../lib/bulkWords';")).toEqual(['lib/bulkWords.ts']);
    expect(staticImports(at, "import type { X } from '../lib/bulkWords';")).toEqual([]);
    expect(staticImports(at, "import { type X } from '../lib/bulkWords';")).toEqual([]);
    expect(staticImports(at, "const f = async () => import('../lib/bulkWords');")).toEqual([]);
  });
});
