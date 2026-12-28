// @vitest-environment node
//
// Dogfood of 1.6.2, HHC-16 and SS-14: one pass of an analytic had the names
// "last run", "newest run" and "last swept", and a schedule wrote "a hunt row
// on every run". A pass is a sweep and a scheduled search is a hunt, as the
// glossary says. This test reads the strings of the analytics files and of the
// tooltip copy with the TypeScript parser. A comment may keep an old word.
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const SOURCES = import.meta.glob<string>(
  [
    '../lib/tooltips.ts',
    '../lib/analyticRuns.ts',
    './AnalyticsPanel.tsx',
    './AnalyticDrawer.tsx',
    './HuntCatalogPanel.tsx',
    './AnalyticHits.tsx',
    './GridGapReview.tsx',
  ],
  { query: '?raw', import: 'default', eager: true },
);

/** The retired phrases, each with the name to write. */
const RETIRED: { phrase: RegExp; use: string }[] = [
  {
    // "run" as a noun. The verb ("the sweep runs it", "has never run") passes.
    phrase:
      /\b(a|an|the|this|that|each|every|both|no|last|newest|complete|completed|failed|profile|detector|shadow|catalog)\s+runs?\b(?!\s+(them|it|the|this|every)\b)/i,
    use: 'sweep, or hunt',
  },
  // plural(n, 'run'), and `${n} runs failed`.
  { phrase: /^\s*runs?$|^ runs?\b/, use: 'sweep' },
  { phrase: /^Runs (of|the)\b/, use: 'sweep' },
  { phrase: /\bprofile sweep runs? (over|is)\b/i, use: 'profile sweep' },
  { phrase: /\blast swept\b/i, use: 'last sweep' },
  { phrase: /\bnewest (\w+ )?sweeps?\b/i, use: 'last sweep' },
  { phrase: /\bhunt rows?\b/i, use: 'hunt' },
  { phrase: /\blimit of the file\b/i, use: 'daily hit limit' },
  { phrase: /\bdaily limit\b/i, use: 'daily hit limit' },
  { phrase: /\bwaits? for you(r decision)?\b/i, use: 'waits on you' },
  { phrase: /\b207 hours\b/, use: '8.6 days' },
  { phrase: /\b(the|no) agent\b/i, use: 'soc-ai, or the model' },
  { phrase: /\bVersions\b|\bits versions\b/, use: 'status changes' },
  { phrase: /\blead with no documents\b/i, use: 'a lead with no events' },
  { phrase: /\bcites this document\b/i, use: 'cites this event' },
  { phrase: /\balert documents?\b/i, use: 'alert, or alert events' },
];

/** The strings of a source. Two literals joined with "+" read as one text, so
 *  a phrase over a line break of the source is found too. */
function texts(fileName: string, source: string): { line: number; text: string }[] {
  const kind = fileName.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  const file = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true, kind);
  const out: { line: number; text: string }[] = [];
  const joined = (node: ts.Expression): string | null => {
    if (ts.isStringLiteralLike(node)) return node.text;
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      const left = joined(node.left);
      const right = joined(node.right);
      return left !== null && right !== null ? left + right : null;
    }
    return null;
  };
  const visit = (node: ts.Node) => {
    let text: string | null = null;
    if (ts.isBinaryExpression(node)) text = joined(node);
    else if (
      ts.isStringLiteralLike(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddle(node) ||
      ts.isTemplateTail(node)
    ) {
      text = node.text;
    } else if (ts.isJsxText(node)) {
      text = node.getText(file).replace(/\s+/g, ' ');
    }
    if (text !== null) {
      out.push({ line: file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1, text });
      if (ts.isBinaryExpression(node)) return;
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return out;
}

function found(fileName: string, source: string): string[] {
  return texts(fileName, source).flatMap(({ line, text }) =>
    RETIRED.filter(({ phrase }) => phrase.test(text)).map(
      ({ use }) => `${fileName}:${line}: "${text.trim().slice(0, 110)}" (write ${use})`,
    ),
  );
}

describe('the words of the analytics files', () => {
  it('reads the seven files', () => {
    expect(Object.keys(SOURCES)).toHaveLength(7);
  });

  it('holds no retired phrase in a string', () => {
    expect(Object.entries(SOURCES).flatMap(([path, source]) => found(path, source))).toEqual([]);
  });

  it('NEGATIVE CONTROL: finds each form, and passes the verb, a comment and an identifier', () => {
    const bad = [
      "const a = 'live, blind on the last run';",
      "const b = 'A schedule starts a hunt and writes a hunt row on every run.';",
      "const c = plural(n, 'run');",
      'const d = `${n} of ${m} runs failed`;',
      "const e = <span>last swept {ago(at)}</span>;",
      "const f = 'The lowest limit is the limit of ' +\n  'the file.';",
      "const g = 'The daily limit is 3.';",
      "const h = '1 action waits for you';",
      "const i = 'The counts come from the newest profile sweep.';",
      "const j = 'The alert documents the grid holds.';",
    ];
    for (const line of bad) expect(found('probe.tsx', line).length, line).toBeGreaterThan(0);
    const good = [
      "const a = 'The profile sweep runs them.';",
      "const b = 'The analytic has never run.';",
      "const c = 'live, blind on the last sweep';",
      '// the last run in a comment',
      'const failedRuns = lastRun;',
      "const d = 'Its daily hit limit is 3.';",
      "const e = 'Run in shadow';",
      "const f = 'The dry run would have fired 2 times.';",
    ];
    for (const line of good) expect(found('probe.tsx', line), line).toEqual([]);
  });
});
