// The three chip types: StateChip, DataToken and CountBadge.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { VERDICT_LABELS, OUTCOME_LABELS } from '../../lib/labels';
import { CountBadge, DataToken, StateChip, stateTone } from './Chip';

describe('StateChip', () => {
  it('is a dot and a sentence-case label on a wash of its tone, with no border', () => {
    render(
      <StateChip tone="threat" testId="c" title="soc-ai found a threat.">
        True positive
      </StateChip>,
    );
    const chip = screen.getByTestId('c');
    expect(chip.textContent).toBe('True positive');
    expect(chip.getAttribute('data-tone')).toBe('threat');
    expect(chip.getAttribute('title')).toBe('soc-ai found a threat.');
    expect(chip.className).toContain('bg-danger/[0.08]');
    expect(chip.className).toContain('rounded-chip');
    expect(chip.className).toContain('text-meta');
    expect(chip.className).toContain('min-h-5');
    expect(chip.className).not.toMatch(/(^|\s)(border|uppercase|font-mono)(\s|$)/);
    expect(chip.querySelector('[aria-hidden]')?.className).toContain('rounded-full');
  });

  it('pulses the dot only for a job in progress', () => {
    render(
      <>
        <StateChip tone="info" testId="run" pulse>
          Running
        </StateChip>
        <StateChip tone="neutral" testId="still">
          Could not run
        </StateChip>
      </>,
    );
    expect(screen.getByTestId('run').querySelector('[aria-hidden]')?.className).toContain('animate-pulseDot');
    expect(screen.getByTestId('still').querySelector('[aria-hidden]')?.className).not.toContain('animate');
  });

  it('maps the tones of lib/labels.ts: red for a threat, amber for a wait, green for done', () => {
    expect(stateTone(VERDICT_LABELS.true_positive.tone)).toBe('threat');
    expect(stateTone(VERDICT_LABELS.needs_more_info.tone)).toBe('waits');
    expect(stateTone(VERDICT_LABELS.false_positive.tone)).toBe('neutral');
    expect(stateTone(VERDICT_LABELS.untriaged.tone)).toBe('neutral');
    expect(stateTone(OUTCOME_LABELS.no_threat.tone)).toBe('ok');
    expect(stateTone(OUTCOME_LABELS.suspicious.tone)).toBe('waits');
    expect(stateTone(OUTCOME_LABELS.running.tone)).toBe('info');
    // Inconclusive asks the analyst for nothing, so it is no amber.
    expect(stateTone(VERDICT_LABELS.inconclusive.tone)).toBe('neutral');
  });
});

describe('DataToken', () => {
  it('prints a datum in mono on the raised surface', () => {
    render(<DataToken testId="t">192.0.2.26</DataToken>);
    const t = screen.getByTestId('t');
    expect(t.tagName).toBe('SPAN');
    expect(t.className).toContain('font-mono');
    expect(t.className).toContain('bg-surface-3');
    expect(t.className).toContain('rounded-chip');
  });

  it('is a link when it has a route', () => {
    render(
      <MemoryRouter>
        <DataToken to="/hosts/192.0.2.10" icon={<svg data-testid="icon" />}>
          192.0.2.10
        </DataToken>
      </MemoryRouter>,
    );
    const a = screen.getByRole('link', { name: '192.0.2.10' });
    expect(a.getAttribute('href')).toBe('/hosts/192.0.2.10');
    expect(screen.getByTestId('icon')).toBeInTheDocument();
  });
});

describe('CountBadge', () => {
  it('prints a count in mono with tabular numerals', () => {
    render(<CountBadge count={12} tone="waits" testId="n" />);
    const n = screen.getByTestId('n');
    expect(n.textContent).toBe('12');
    expect(n.className).toContain('font-mono');
    expect(n.className).toContain('tabular-nums');
    expect(n.className).toContain('text-micro');
    expect(n.className).toContain('text-warn');
    expect(n.getAttribute('data-tone')).toBe('waits');
  });

  it('fills solid with dark text for a badge over an icon', () => {
    render(<CountBadge count={3} tone="waits" solid testId="n" />);
    expect(screen.getByTestId('n').className).toContain('bg-warn');
    expect(screen.getByTestId('n').className).toContain('text-bg');
  });

  it('NEGATIVE CONTROL: a zero is plain dim text with no fill, whatever the tone', () => {
    render(<CountBadge count={0} tone="threat" testId="n" />);
    const n = screen.getByTestId('n');
    expect(n.textContent).toBe('0');
    expect(n.getAttribute('data-tone')).toBe('zero');
    expect(n.className).toContain('text-faint');
    expect(n.className).not.toMatch(/(^|\s)bg-/);
  });

  it('holds the place of an unknown count with a dim bar of fixed width', () => {
    render(<CountBadge count={null} testId="n" />);
    const n = screen.getByTestId('n');
    expect(n.textContent).toBe('');
    expect(n.getAttribute('data-state')).toBe('unknown');
    expect(n.className).toContain('w-4');
  });
});

// Review 2026-12-05, F7: white on the solid red badge was 3.76 to 1, and red
// text on a 12 percent red wash was 4.33 to 1 on surface-3. Each pair of text
// and fill is now measured on each surface where a chip sits. The pairs come
// from the class names that the components render, so a change of a class
// is measured too.
type Rgb = [number, number, number];
const css = readFileSync(resolve(process.cwd(), 'src/index.css'), 'utf8');
function token(name: string): Rgb {
  const m = css.match(new RegExp(`--${name}:\\s*(\\d+)\\s+(\\d+)\\s+(\\d+)\\s*;`));
  if (!m) throw new Error(`no token --${name} in index.css`);
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}
function luminance([r, g, b]: Rgb): number {
  const lin = (c: number) => {
    const v = c / 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}
function contrast(a: Rgb, b: Rgb): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}
const mix = (fg: Rgb, bg: Rgb, a: number): Rgb => fg.map((c, i) => c * a + bg[i] * (1 - a)) as Rgb;
/** The Tailwind colour names of the classes and their tokens. */
const COLOUR: Record<string, string> = {
  danger: 'danger',
  warn: 'warn',
  success: 'success',
  accent: 'accent',
  dim: 'dim',
  bg: 'bg',
  'text-2': 'text-2',
  'surface-3': 'surface-3',
};
/** The text colour and the fill of a rendered element: the fill is the
 *  wash of a tone over the surface, or a solid fill. */
function pair(el: Element, surface: Rgb): { text: Rgb; fill: Rgb } {
  const cls = el.className;
  const text = cls.match(/(?:^|\s)text-(danger|warn|success|accent|dim|bg|text-2)(?:\s|$)/);
  const wash = cls.match(/(?:^|\s)bg-([a-z-]+?)\/\[(0\.\d+)\](?:\s|$)/);
  const solid = cls.match(/(?:^|\s)bg-(danger|warn|success|accent|text-2|surface-3)(?:\s|$)/);
  if (!text) throw new Error(`no text colour in "${cls}"`);
  const fill = wash
    ? mix(token(COLOUR[wash[1]]), surface, Number(wash[2]))
    : solid
      ? token(COLOUR[solid[1]])
      : surface;
  return { text: token(COLOUR[text[1]]), fill };
}
const SURFACES = ['bg', 'surface-1', 'surface-card', 'surface-3'];

describe('the contrast of every chip (review 2026-12-05, F7)', () => {
  const TONES = ['threat', 'waits', 'ok', 'info', 'neutral'] as const;

  it.each(TONES)('holds a %s StateChip at 4.5 to 1 on every surface', (tone) => {
    render(
      <StateChip tone={tone} testId="c">
        Label
      </StateChip>,
    );
    for (const s of SURFACES) {
      const { text, fill } = pair(screen.getByTestId('c'), token(s));
      expect(contrast(text, fill), `${tone} on ${s}`).toBeGreaterThanOrEqual(4.5);
    }
  });

  it.each(['neutral', 'waits', 'threat'] as const)('holds a %s CountBadge, soft and solid, at 4.5 to 1', (tone) => {
    render(
      <>
        <CountBadge count={7} tone={tone} testId="soft" />
        <CountBadge count={7} tone={tone} solid testId="solid" />
      </>,
    );
    for (const s of SURFACES) {
      for (const id of ['soft', 'solid']) {
        const { text, fill } = pair(screen.getByTestId(id), token(s));
        expect(contrast(text, fill), `${tone} ${id} on ${s}`).toBeGreaterThanOrEqual(4.5);
      }
    }
  });

  it('NEGATIVE CONTROL: the old pairs fail', () => {
    // White on the solid red, and red on a 12 percent red wash over surface-3.
    expect(contrast([255, 255, 255], token('danger'))).toBeLessThan(4.5);
    expect(contrast(token('danger'), mix(token('danger'), token('surface-3'), 0.12))).toBeLessThan(4.5);
  });
});

describe('DataToken size', () => {
  it('is 12 px by default and 11 px with size micro, never both', () => {
    render(
      <>
        <DataToken testId="meta">10.0.0.1</DataToken>
        <DataToken testId="micro" size="micro">
          hot-apply
        </DataToken>
      </>,
    );
    expect(screen.getByTestId('meta').className).toMatch(/(^|\s)text-meta(\s|$)/);
    const micro = screen.getByTestId('micro').className;
    expect(micro).toMatch(/(^|\s)text-micro(\s|$)/);
    // NEGATIVE CONTROL: two sizes on one element would leave the size to the
    // order of the CSS.
    expect(micro).not.toMatch(/(^|\s)text-meta(\s|$)/);
  });
});
