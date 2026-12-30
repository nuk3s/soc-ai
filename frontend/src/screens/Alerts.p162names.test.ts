// @vitest-environment node
//
// One name for a row of Alerts (visual dogfood of 1.6.2, AL-15, AL-28, WK-20).
// The page said "54 detections" beside "Acknowledge 54 groups", and the key
// help said "focused detection", "focused group" and "highlighted detection".
// The glossary has the term "Alert group". The column and its sort have that
// name too (decision E-01 of the second wave). The key of the sort stays.
import ts from 'typescript';
import { describe, expect, it } from 'vitest';
import alertsSource from './Alerts.tsx?raw';
import keyHelpSource from '../components/KeyHelpOverlay.tsx?raw';
import writeSource from '../lib/groupWriteMessages.ts?raw';
import { ROW_KEY_HELP } from '../components/KeyHelpOverlay';

/** Each readable text of a source file: its literals, its template parts and
 *  its JSX text. A comment is no text. */
function texts(source: string): string[] {
  const file = ts.createSourceFile('x.tsx', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const out: string[] = [];
  const walk = (node: ts.Node) => {
    if (ts.isStringLiteralLike(node) || ts.isTemplateHead(node) || ts.isTemplateMiddleOrTemplateTail(node) || ts.isJsxText(node)) {
      out.push(node.text.replace(/\s+/g, ' ').trim());
    }
    ts.forEachChild(node, walk);
  };
  walk(file);
  return out.filter(Boolean);
}

/** "detection" as the name of a row: the plural, or the word in a sentence. The
 *  title of the column and the key of its sort are the word alone. */
const rowNamedDetection = (text: string) => /\bdetections?\b/i.test(text) && !/^detection$/i.test(text);
/** "group" with no "alert" before it, in a sentence. A button with a count, such
 *  as "Acknowledge 3 groups", builds its label from plural(n, 'group'). */
const bareGroup = (text: string) => /(?<!alert )\bgroups?\b(?=[ .,]|$)/i.test(text) && /[.]$/.test(text);

describe('the name of a row on Alerts (AL-15)', () => {
  it.each([
    ['the page', alertsSource],
    ['the key help', keyHelpSource],
    ['the messages after a write', writeSource],
  ])('no text of %s names a row "detection"', (_what, source) => {
    expect(texts(source).filter(rowNamedDetection)).toEqual([]);
  });

  it.each([
    ['the page', alertsSource],
    ['the messages after a write', writeSource],
  ])('no sentence of %s names a row "group" alone', (_what, source) => {
    expect(texts(source).filter(bareGroup)).toEqual([]);
  });

  it('finds the old names, and keeps the column title (control)', () => {
    expect(texts("const a = <p>No detection fired.</p>; const b = `${n} detections`;").filter(rowNamedDetection)).toHaveLength(2);
    expect(rowNamedDetection('Detection')).toBe(false);
    expect(bareGroup('The failed groups stay selected.')).toBe(true);
    expect(bareGroup('The failed alert groups stay selected.')).toBe(false);
  });
});

describe('the key help of Alerts', () => {
  const label = (key: string) => ROW_KEY_HELP.find((k) => k.keys.startsWith(key))?.label;

  it('names the target of each key "the highlighted alert group" (AL-15)', () => {
    expect(label('o')).toBe('Open the highlighted alert group');
    expect(label('e')).toBe('Escalate the highlighted alert group to a case');
    expect(label('i')).toBe('Investigate the highlighted alert group');
    expect(label('x')).toBe('Select or clear the highlighted alert group');
    expect(ROW_KEY_HELP.map((k) => k.label).join(' ')).not.toMatch(/focus/i);
  });

  it('says that the key a asks first on a true positive (WK-20)', () => {
    expect(label('a')).toBe('Acknowledge the highlighted alert group. A true positive asks first');
  });

  it('gives one instruction for a button that has the focus (AL-28)', () => {
    const notes = texts(keyHelpSource);
    expect(notes).toContain(
      'Row shortcuts act on the highlighted alert group. On a button outside the row, a, e and Enter do not act on the row. The keys do not fire while you type in a field.',
    );
    expect(notes.join(' ')).not.toContain('In another row, only j and k fire.');
  });
});
