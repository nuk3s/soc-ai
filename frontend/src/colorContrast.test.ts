// The contrast of two tokens, computed from index.css (review 2, G4).
// The border of a field read 1.3 to 1 against the card, and WCAG 1.4.11 asks
// 3 to 1 for the edge of a control. The grey of "untriaged" read 4.0 to 1,
// and text needs 4.5 to 1 (WCAG 1.4.3). The ratios use the relative
// luminance of sRGB, as WCAG defines it.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { UNKNOWN_TONE } from './components/Kpi';
import { TONE } from './lib/labels';

type Rgb = [number, number, number];

const css = readFileSync(resolve(process.cwd(), 'src/index.css'), 'utf8');

function token(name: string): Rgb {
  const m = new RegExp(`--${name}:\\s*(\\d+)\\s+(\\d+)\\s+(\\d+);`).exec(css);
  if (!m) throw new Error(`no token --${name} in index.css`);
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function hex(value: string): Rgb {
  const h = value.replace('#', '');
  return [0, 2, 4].map((i) => Number.parseInt(h.slice(i, i + 2), 16)) as Rgb;
}

function luminance([r, g, b]: Rgb): number {
  const lin = (c: number) => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function contrast(a: Rgb, b: Rgb): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

// The surfaces that hold a field or a verdict word. The card is the one the
// review measured. The third surface is the lightest of them.
const SURFACES = ['bg', 'surface-1', 'surface-card', 'surface-3'];

describe('the contrast of the field border and of the untriaged grey', () => {
  it.each(SURFACES)('gives the border of a field 3 to 1 against --%s', (surface) => {
    expect(contrast(token('border-input'), token(surface))).toBeGreaterThanOrEqual(3);
  });

  it.each(SURFACES)('gives the untriaged grey 4.5 to 1 as text against --%s', (surface) => {
    expect(contrast(token('verdict-untriaged'), token(surface))).toBeGreaterThanOrEqual(4.5);
  });

  it('keeps the colour of the untriaged tone equal to its token', () => {
    expect(hex(TONE.none.color)).toEqual(token('verdict-untriaged'));
  });

  it('NEGATIVE CONTROL: the old values fail the same checks', () => {
    expect(contrast(hex('#232b37'), token('surface-card'))).toBeLessThan(1.4);
    expect(contrast(hex('#6b7484'), token('surface-card'))).toBeLessThan(4.5);
  });

  // Panel of 1.6.2, L7: two small grey texts read under 4.5 to 1.
  const TEXT = SURFACES.flatMap((s) => [['dim', s], ['faint', s]]);
  it.each(TEXT)('gives the grey text --%s 4.5 to 1 against --%s', (text, surface) => {
    expect(contrast(token(text), token(surface))).toBeGreaterThanOrEqual(4.5);
  });

  it('keeps the color of a separator off the words, and no opacity on the faintest grey', () => {
    // NEGATIVE CONTROL: the separator color fails as text on each surface.
    for (const s of SURFACES) expect(contrast(token('ghost'), token(s))).toBeLessThan(3);
    const read = (file: string) => readFileSync(resolve(process.cwd(), 'src', file), 'utf8');
    const lineOf = (file: string, words: string) => {
      const lines = read(file).split('\n');
      const at = lines.findIndex((l) => l.includes(words));
      expect(at, `${file}: ${words}`).toBeGreaterThan(0);
      return lines.slice(at - 1, at + 1).join('\n');
    };
    expect(lineOf('components/Graph.tsx', 'Drag to move. Hold')).not.toContain('text-ghost');
    expect(lineOf('components/campaign/AttackGraph.tsx', '{c.count}</span>')).not.toContain('text-ghost');
    expect(UNKNOWN_TONE).toBe('text-faint');
    expect(read('components/NewHuntDrawer.tsx')).not.toContain('opacity-70');
    expect(read('screens/Investigations.tsx')).not.toContain('opacity-70');
    // A read hit, a dismissed action card, and the cards over a searched list.
    for (const file of ['AnalyticHits', 'ActionCard', 'HostsSummary']) {
      expect(read(`components/${file}.tsx`), file).not.toContain('opacity-70');
    }
  });

  it('computes the ratios of WCAG', () => {
    expect(contrast([255, 255, 255], [0, 0, 0])).toBeCloseTo(21, 5);
    expect(contrast([118, 118, 118], [255, 255, 255])).toBeCloseTo(4.54, 2);
  });
});
