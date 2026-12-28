// @vitest-environment node
//
// One name for a new investigation, for the wait and for the starter (visual
// dogfood of 1.6.2, CI-03, CI-05 and CI-25). The test reads the string
// literals, the template text and the JSX text of the files below. A comment
// and an identifier may keep an old word.
import ts from 'typescript';
import { describe, expect, it } from 'vitest';
import { failureAction, type FailureKind } from './runFailure';
import { INVESTIGATE_AGAIN, INVESTIGATE_WITH_QUESTIONS } from './writeWords';

const SOURCES = import.meta.glob<string>(
  [
    '../screens/Investigation.tsx',
    '../screens/Investigations.tsx',
    '../screens/Hunts.tsx',
    './flowSteps.ts',
    './writeWords.ts',
    './runFailure.ts',
    './authorizedActivity.ts',
    './ruleDecision.ts',
    './leadDecisions.ts',
    './personWords.ts',
    './huntBrief.ts',
  ],
  { query: '?raw', import: 'default', eager: true },
);

/** The retired words. "Re-run the selected objectives" of the Hunts bar is a
 *  hunt, which has "Hunt again", so the hunt files have their own check. */
const RETIRED: [string, RegExp][] = [
  ['a second name for a new investigation', /\bre-?run|\bre-?investigat|focused investigation/i],
  ['a second name for the wait', /\bwaits? for you\b/i],
  ['a second name for the starter', /^(run by|ran at)$/i],
  ['a second name for the reason', /^\s*Rationale\s*$/],
];

function literals(name: string, source: string): string[] {
  const file = ts.createSourceFile(name, source, ts.ScriptTarget.Latest, true, name.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
  const out: string[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) {
      out.push(node.text);
    } else if (ts.isJsxText(node)) out.push(node.getText(file).replace(/\s+/g, ' '));
    ts.forEachChild(node, visit);
  };
  visit(file);
  return out;
}

/** A code of the API or of the page, such as "rerun" and "deep-rerun". */
const isCode = (text: string) => /^[a-z_-]+$/.test(text);

const hits = (name: string, source: string, re: RegExp) =>
  literals(name, source).filter((t) => !isCode(t) && re.test(t));

describe('one name for one thing', () => {
  it('reads each file of the check', () => {
    expect(Object.keys(SOURCES)).toHaveLength(11);
  });

  it.each(RETIRED)('finds %s in no string', (_what, re) => {
    const found = Object.entries(SOURCES)
      .filter(([path]) => !(path.endsWith('Hunts.tsx') && re.source.includes('run|')))
      .flatMap(([path, source]) => hits(path, source, re).map((t) => `${path}: ${t.trim()}`));
    expect(found).toEqual([]);
  });

  it('NEGATIVE CONTROL: each check finds its old word, and passes a comment and a code', () => {
    const old = ['Re-run investigation', '1 action waits for you', 'run by', 'Rationale'];
    RETIRED.forEach(([, re], i) => {
      expect(hits('a.ts', `const a = '${old[i]}';`, re)).toHaveLength(1);
      expect(hits('a.ts', `// ${old[i]}\nconst rerun = 'rerun';`, re)).toEqual([]);
    });
    expect(hits('a.tsx', 'const a = <b>Re-investigate it</b>;', RETIRED[0][1])).toHaveLength(1);
  });

  it('names the act one time, with and without questions', () => {
    expect(INVESTIGATE_AGAIN).toBe('Investigate again');
    expect(INVESTIGATE_WITH_QUESTIONS).toBe('Investigate again with these questions');
  });

  it('gives each failure the step in the words of the button', () => {
    const kinds: FailureKind[] = ['gateway', 'token_limit', 'time_limit', 'stopped', 'grid', 'other'];
    for (const kind of kinds) expect(failureAction(kind)).toMatch(/^Investigate again /);
    expect(failureAction('gateway')).toBe('Investigate again when the gateway answers again.');
    expect(failureAction('grid')).toBe('Investigate again when the grid answers again.');
    expect(failureAction('other')).toBe('Investigate again to get a verdict.');
  });
});
