// @vitest-environment node
//
// The ratchet of the design system "calm instrument" (spec rule 6,
// 2026-12-05). The review of 2026-12-05 found 23 font sizes in 2,387 places,
// 573 hand-made buttons, 19 radius values and 82 hex colours outside the
// tokens. The console now has six type roles, three radius values, a 4 px
// spacing grid, colour tokens and one Button (components/ui).
//
// This test reads every console source file outside the tests with the
// TypeScript parser. It counts, for each file:
//
//   textPx       an ad hoc size: text-[12.5px], text-[length:13px],
//                text-[13px]/5, [font-size:12.5px]
//   rounded      an ad hoc radius: rounded-[7px], rounded-t-[11px],
//                [border-radius:7px]
//   spacing      an ad hoc padding, margin, gap or space: px-[15px],
//                gap-[9px], [padding:14px]
//   tracking     an ad hoc letter spacing: tracking-[.05em],
//                [letter-spacing:.05em]
//   hex          a hex colour literal: '#4b8bf5', bg-[#1d6b3f]
//   rgba         an rgb, rgba, hsl or hsla literal with numbers:
//                'rgba(240,68,56,.1)', 'hsl(4 86% 58%)'
//   button       a raw <button> element outside components/ui
//   styleSize    a number for a size in a JSX style object: fontSize,
//                padding, margin, gap, borderRadius, letterSpacing, as
//                `fontSize: 12.5` or `padding: '14px'`
//   weight       a weight above 600: font-bold, font-extrabold,
//                font-black, font-[700], fontWeight: 700 in a style object.
//                The spec has three weights: 400, 500 and 600.
//   sectionTitle a hand-made section title outside components/ui: one
//                class string with text-lead and font-semibold. The head of
//                a section is SectionHead or PanelHeader (review 2026-12-06,
//                round 4, fC: the walk measured four recipes of one head).
//
// The classes and the colours count in string literals and template text
// only, so a comment may name a value. index.css is no source file of this
// scan. lib/tokens.ts and lib/labels.ts hold the colour maps. Their colour
// literals count like any other, so the maps cannot grow unseen either.
//
// A count may fall and may not rise. designSystem.baseline.json records the
// counts. The test fails when a count is above its baseline, and when a count
// fell and the baseline did not. Lower the baseline after a cleanup:
//
//   DESIGN_BASELINE=write npx vitest run src/designSystem.test.ts
//
// The write mode keeps the lower of the baseline and the count for each file,
// so it never raises a count (review 2026-12-05, F8). A rise needs its own
// flag, DESIGN_BASELINE=raise, and shows as a higher number in the diff of
// the baseline file, so a reviewer sees it. A new category is seeded with
// raise once.
//
// Model: tests/test_prose_style.py and tests/prose_style_baseline.json.
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const SOURCES = import.meta.glob<string>(
  ['./**/*.ts', './**/*.tsx', '!./**/*.test.ts', '!./**/*.test.tsx', '!./test/**'],
  { query: '?raw', import: 'default', eager: true },
);

// Vitest runs from the frontend folder.
const BASELINE_PATH = resolve(process.cwd(), 'src/designSystem.baseline.json');
const WRITE_COMMAND = 'DESIGN_BASELINE=write npx vitest run src/designSystem.test.ts';

export const CATEGORIES = [
  'textPx',
  'rounded',
  'spacing',
  'tracking',
  'hex',
  'rgba',
  'button',
  'styleSize',
  'weight',
  'sectionTitle',
] as const;
export type Category = (typeof CATEGORIES)[number];
export type Counts = Record<Category, Record<string, number>>;

/** The folder of the shared components: the one place of a raw <button>. */
const UI_DIR = 'src/components/ui/';

// A size class with an optional line height after a slash, and the
// arbitrary property of the same CSS property.
const TEXT_PX = /^(?:text-\[(?:length:)?\d*\.?\d+(?:px|rem|em)\](?:\/\S+)?|\[font-size:[^\]]+\])$/;
const ROUNDED = /^(?:rounded(?:-(?:t|r|b|l|s|e|tl|tr|br|bl|ss|se|es|ee))?-\[[^\]]+\]|\[border(?:-[a-z]+)*-radius:[^\]]+\])$/;
const SPACING =
  /^(?:(?:p|px|py|pt|pr|pb|pl|ps|pe|m|mx|my|mt|mr|mb|ml|ms|me|gap|gap-x|gap-y|space-x|space-y)-\[[^\]]+\]|\[(?:padding|margin|gap|row-gap|column-gap)(?:-[a-z]+)*:[^\]]+\])$/;
const TRACKING = /^(?:tracking-\[[^\]]+\]|\[letter-spacing:[^\]]+\])$/;
const WEIGHT = /^(?:font-(?:bold|extrabold|black)|font-\[(?:[7-9]\d\d|bold|bolder)\]|\[font-weight:(?:[7-9]\d\d|bold|bolder)\])$/;
const HEX = /#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})(?![0-9a-zA-Z_-])/g;
const RGBA = /(?:rgba?|hsla?)\(\s*\d/g;
/** The style properties of a size. A number, or a string with a number and a
 *  unit, is an ad hoc size. `var(--x)` and `calc()` count nothing. */
const STYLE_SIZE = /^(?:fontSize|lineHeight|padding|margin|gap|rowGap|columnGap|borderRadius|letterSpacing|(?:padding|margin)(?:Top|Right|Bottom|Left|Inline|Block|InlineStart|InlineEnd|BlockStart|BlockEnd)|border(?:Top|Bottom)(?:Left|Right)Radius)$/;
const STYLE_SIZE_TEXT = /^\s*-?\d*\.?\d+(?:px|rem|em)?(?:\s+-?\d*\.?\d+(?:px|rem|em)?)*\s*$/;

/** The utility of a class token, with its variants, its `!` and its minus
 *  removed: `md:hover:-mt-[3px]` reads `mt-[3px]`. A colon inside brackets,
 *  as in `[&_p:hover]:x`, is part of the variant. */
export function utility(token: string): string {
  let depth = 0;
  let cut = -1;
  for (let i = 0; i < token.length; i += 1) {
    const c = token[i];
    if (c === '[') depth += 1;
    else if (c === ']') depth = Math.max(0, depth - 1);
    else if (c === ':' && depth === 0) cut = i;
  }
  return token.slice(cut + 1).replace(/^!/, '').replace(/^-/, '');
}

function emptyCounts(): Record<Category, number> {
  return {
    textPx: 0,
    rounded: 0,
    spacing: 0,
    tracking: 0,
    hex: 0,
    rgba: 0,
    button: 0,
    styleSize: 0,
    weight: 0,
    sectionTitle: 0,
  };
}

/** The name of a property of an object literal, when it is a plain name. */
function propName(p: ts.ObjectLiteralElementLike): string | null {
  if (!ts.isPropertyAssignment(p)) return null;
  const n = p.name;
  return ts.isIdentifier(n) || ts.isStringLiteral(n) ? n.text : null;
}

/** Count the ad hoc sizes and weights of the object literals under a JSX
 *  style attribute: `style={{ fontSize: 12.5 }}` and
 *  `style={a ? { padding: '14px' } : undefined}`. */
function readStyle(node: ts.Node, out: Record<Category, number>) {
  if (ts.isObjectLiteralExpression(node)) {
    for (const p of node.properties) {
      const name = propName(p);
      if (!name || !ts.isPropertyAssignment(p)) continue;
      const v = p.initializer;
      const num = ts.isNumericLiteral(v) || (ts.isPrefixUnaryExpression(v) && ts.isNumericLiteral(v.operand));
      const text = ts.isStringLiteral(v) || ts.isNoSubstitutionTemplateLiteral(v) ? v.text : null;
      if (STYLE_SIZE.test(name) && (num || (text !== null && STYLE_SIZE_TEXT.test(text)))) {
        // A unitless line height is a ratio and no size.
        if (!(name === 'lineHeight' && num)) out.styleSize += 1;
      }
      if (name === 'fontWeight') {
        const w = ts.isNumericLiteral(v) ? Number(v.text) : text !== null ? text : null;
        if ((typeof w === 'number' && w > 600) || (typeof w === 'string' && /^(?:[7-9]\d\d|bold|bolder)$/.test(w))) {
          out.weight += 1;
        }
      }
    }
  }
  ts.forEachChild(node, (c) => readStyle(c, out));
}

/** The counts of one source file. `fileName` is the path from the frontend
 *  folder, such as `src/components/Badges.tsx`. */
export function designCounts(fileName: string, source: string): Record<Category, number> {
  const out = emptyCounts();
  const kind = fileName.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  const file = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true, kind);
  const buttons = !fileName.startsWith(UI_DIR);
  const readText = (text: string) => {
    let lead = false;
    let semibold = false;
    for (const token of text.split(/\s+/)) {
      if (!token) continue;
      const u = utility(token);
      if (token === 'text-lead') lead = true;
      if (token === 'font-semibold') semibold = true;
      if (TEXT_PX.test(u)) out.textPx += 1;
      else if (ROUNDED.test(u)) out.rounded += 1;
      else if (SPACING.test(u)) out.spacing += 1;
      else if (TRACKING.test(u)) out.tracking += 1;
      else if (WEIGHT.test(u)) out.weight += 1;
    }
    if (lead && semibold && buttons) out.sectionTitle += 1;
    out.hex += text.match(HEX)?.length ?? 0;
    out.rgba += text.match(RGBA)?.length ?? 0;
  };
  const visit = (node: ts.Node) => {
    if (
      ts.isStringLiteral(node) ||
      ts.isNoSubstitutionTemplateLiteral(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddle(node) ||
      ts.isTemplateTail(node)
    ) {
      readText(node.text);
    }
    if (
      buttons &&
      (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) &&
      node.tagName.getText(file) === 'button'
    ) {
      out.button += 1;
    }
    if (ts.isJsxAttribute(node) && node.name.getText(file) === 'style' && node.initializer) {
      readStyle(node.initializer, out);
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return out;
}

/** The counts of every source file, by category. A zero is not recorded. */
export function scan(sources: Record<string, string> = SOURCES): Counts {
  const counts = Object.fromEntries(CATEGORIES.map((c) => [c, {}])) as Counts;
  for (const key of Object.keys(sources).sort()) {
    const fileName = `src/${key.replace(/^\.\//, '')}`;
    const one = designCounts(fileName, sources[key]);
    for (const c of CATEGORIES) if (one[c] > 0) counts[c][fileName] = one[c];
  }
  return counts;
}

function emptyCountsByFile(): Counts {
  return Object.fromEntries(CATEGORIES.map((c) => [c, {}])) as Counts;
}

function total(byFile: Record<string, number>): number {
  return Object.values(byFile).reduce((a, b) => a + b, 0);
}

function readBaseline(): Counts {
  const raw = JSON.parse(readFileSync(BASELINE_PATH, 'utf8')) as Partial<Counts>;
  return Object.fromEntries(CATEGORIES.map((c) => [c, raw[c] ?? {}])) as Counts;
}

/** The baseline that the write mode stores: for each file the lower of the
 *  baseline and the count. A file that is not in the baseline stays out. So
 *  the write mode never raises a count. */
export function lowered(baseline: Counts, counts: Counts): Counts {
  const out = Object.fromEntries(CATEGORIES.map((c) => [c, {}])) as Counts;
  for (const c of CATEGORIES) {
    for (const [file, was] of Object.entries(baseline[c])) {
      const n = Math.min(was, counts[c][file] ?? 0);
      if (n > 0) out[c][file] = n;
    }
  }
  return out;
}

const mode = process.env.DESIGN_BASELINE;

describe('the design system ratchet', () => {
  if (mode === 'write' || mode === 'raise') {
    it(`${mode === 'write' ? 'lowers' : 'raises'} the baseline`, () => {
      const counts = scan();
      const next = mode === 'raise' ? counts : lowered(readBaseline(), counts);
      writeFileSync(BASELINE_PATH, `${JSON.stringify(next, null, 2)}\n`);
      for (const c of CATEGORIES) expect(total(next[c])).toBeGreaterThanOrEqual(0);
    });
    return;
  }

  it('no file gains an ad hoc size, radius, spacing, tracking, colour literal or raw button', () => {
    const counts = scan();
    const baseline = readBaseline();
    const rose: string[] = [];
    for (const c of CATEGORIES) {
      for (const [file, n] of Object.entries(counts[c])) {
        const was = baseline[c][file] ?? 0;
        if (n > was) rose.push(`${c}: ${file}: ${was} -> ${n}`);
      }
    }
    expect(
      rose,
      'These counts rose. Use the roles of the design system: text-micro, text-meta, text-body, ' +
        'text-lead, text-title, text-numeral; rounded-chip, rounded-control, rounded-panel; the ' +
        'spacing scale (p-3, gap-4); tracking-caps or .label-caps; a colour token or ' +
        'rgb(var(--x) / a); Button from components/ui; font-semibold at most; a style object ' +
        'with no size. The baseline only falls, and the write command never raises it. ' +
        'A rise needs DESIGN_BASELINE=raise and the consent of the reviewer.\n' +
        rose.join('\n'),
    ).toEqual([]);
  });

  it('the baseline falls with the counts', () => {
    const counts = scan();
    const baseline = readBaseline();
    const fell: string[] = [];
    for (const c of CATEGORIES) {
      for (const [file, was] of Object.entries(baseline[c])) {
        const n = counts[c][file] ?? 0;
        if (n < was) fell.push(`${c}: ${file}: ${was} -> ${n}`);
      }
    }
    expect(
      fell,
      `These counts fell. Lower the baseline so the count cannot climb back: ${WRITE_COMMAND}\n${fell.join('\n')}`,
    ).toEqual([]);
  });

  it('the baseline names no file at zero', () => {
    const baseline = readBaseline();
    const zero = CATEGORIES.flatMap((c) =>
      Object.entries(baseline[c])
        .filter(([, n]) => n <= 0)
        .map(([f]) => `${c}: ${f}`),
    );
    expect(zero, `Drop these entries: ${WRITE_COMMAND}`).toEqual([]);
  });
});

describe('the scanner', () => {
  const SAMPLE = [
    "// A comment may name text-[12.5px], rounded-[7px] and #4b8bf5.",
    "const a = 'text-[12.5px] md:hover:-mt-[3px] rounded-t-[11px] tracking-[.05em] p-[14px_15px]';",
    "const b = `px-[15px] ${x} text-[11px]`;",
    "const c = { color: '#f04438', background: 'rgba(240,68,56,.1)', border: 'rgb(var(--danger) / .3)' };",
    "const d = 'bg-[#1d6b3f] text-micro rounded-chip p-3 gap-4 max-w-[80ch] w-[96px] text-[#cfe0ff]';",
    "const e = <button type='button'>x</button>;",
    "const f = <button />;",
    "const g = <Button>y</Button>;",
  ].join('\n');

  it('counts each ad hoc value in strings and template text, and each raw button', () => {
    expect(designCounts('src/screens/Sample.tsx', SAMPLE)).toEqual({
      textPx: 2,
      rounded: 1,
      spacing: 3,
      tracking: 1,
      hex: 3,
      rgba: 1,
      button: 2,
      styleSize: 0,
      weight: 0,
      sectionTitle: 0,
    });
  });

  // Review 2026-12-05, F8: the scanner missed these forms of the same values.
  it('counts the arbitrary forms, a style object with a size, a weight above 600 and hsl', () => {
    const bypass = [
      "const a = '[font-size:12.5px] text-[length:13px] text-[13px]/5 [padding:14px] [border-radius:7px]';",
      "const b = '[letter-spacing:.05em] font-bold font-[700] hover:font-extrabold';",
      "const c = { color: 'hsl(4 86% 58%)' };",
      "const d = <div style={{ fontSize: 12.5, padding: '14px', marginTop: -3, borderRadius: 7, fontWeight: 700 }} />;",
      "const e = <div style={x ? { gap: '6px 9px', letterSpacing: '0.04em' } : undefined} />;",
    ].join('\n');
    expect(designCounts('src/screens/Bypass.tsx', bypass)).toEqual({
      textPx: 3,
      rounded: 1,
      spacing: 1,
      tracking: 1,
      hex: 0,
      rgba: 1,
      button: 0,
      styleSize: 6,
      weight: 4,
      sectionTitle: 0,
    });
  });

  it('NEGATIVE CONTROL: a style object with a token, a ratio or a width counts nothing', () => {
    const clean = [
      "const a = <div style={{ width: 96, height: '20px', lineHeight: 1.4, fontWeight: 600 }} />;",
      "const b = <div style={{ padding: 'var(--pad)', fontSize: 'calc(1em + 1px)', color: 'rgb(var(--x) / .3)' }} />;",
      "const c = { fontSize: 12, padding: 4 }; // no style attribute: a chart option",
      "const d = 'font-semibold font-medium font-mono';",
    ].join('\n');
    expect(designCounts('src/screens/Clean.tsx', clean)).toEqual(emptyCounts());
  });

  it('writes the lower of the baseline and the count, and never raises one', () => {
    const base = { ...emptyCountsByFile(), textPx: { 'src/a.tsx': 3, 'src/b.tsx': 2 } };
    const now = { ...emptyCountsByFile(), textPx: { 'src/a.tsx': 5, 'src/b.tsx': 1, 'src/c.tsx': 4 } };
    // NEGATIVE CONTROL: a.tsx rose and c.tsx is new. Neither rise is stored.
    expect(lowered(base, now).textPx).toEqual({ 'src/a.tsx': 3, 'src/b.tsx': 1 });
  });

  it('NEGATIVE CONTROL: a comment, a role, a scale class, a width and rgb(var()) count nothing', () => {
    const clean = [
      '// text-[12.5px] rounded-[7px] #4b8bf5 rgba(1,2,3,.4) <button>',
      "const a = 'text-body rounded-control px-4 py-3 gap-2 w-[96px] max-w-[80ch] tracking-caps';",
      "const b = { background: 'rgb(var(--accent) / 0.12)' };",
      "const c = <a href='#finding-1'>x</a>;",
    ].join('\n');
    expect(designCounts('src/screens/Clean.tsx', clean)).toEqual(emptyCounts());
  });

  it('NEGATIVE CONTROL: the ui folder is exempt for the raw button alone', () => {
    // The colour maps count like any other file, so they cannot grow unseen.
    expect(designCounts('src/lib/tokens.ts', "const x = { c: '#f04438', b: 'rgba(240,68,56,.1)' };").hex).toBe(1);
    expect(designCounts('src/lib/labels.ts', "const x = '#f04438';").hex).toBe(1);
    expect(designCounts('src/components/ui/Button.tsx', 'const b = <button />;').button).toBe(0);
    // The exemption is narrow: a class in the ui folder still counts.
    expect(designCounts('src/components/ui/Button.tsx', "const c = 'text-[13px]';").textPx).toBe(1);
  });

  it('counts a hand-made section title outside the ui folder', () => {
    const src = [
      "const a = <div className='text-lead font-semibold text-text'>Event timeline</div>;",
      "const b = <h2 className={`mb-3 text-lead font-semibold`}>Past runs</h2>;",
    ].join('\n');
    expect(designCounts('src/screens/Head.tsx', src).sectionTitle).toBe(2);
    // NEGATIVE CONTROL: the lead role alone, the weight alone, a variant of
    // the weight and the ui folder count nothing.
    const clean = [
      "const a = 'text-lead text-dim';",
      "const b = 'text-body font-semibold';",
      "const c = 'text-lead hover:font-semibold';",
    ].join('\n');
    expect(designCounts('src/screens/Head.tsx', clean).sectionTitle).toBe(0);
    expect(designCounts('src/components/ui/SectionHead.tsx', "const t = 'text-lead font-semibold text-text';").sectionTitle).toBe(0);
  });

  it('reads the utility under its variants', () => {
    expect(utility('md:hover:-mt-[3px]')).toBe('mt-[3px]');
    expect(utility('[&_p:hover]:max-w-[490px]')).toBe('max-w-[490px]');
    expect(utility('!px-[15px]')).toBe('px-[15px]');
  });

  it('scans the console sources', () => {
    // The glob reads the sources: the scan is not empty.
    expect(Object.keys(SOURCES).length).toBeGreaterThan(100);
    expect(Object.keys(SOURCES).some((k) => k.includes('.test.'))).toBe(false);
  });
});
