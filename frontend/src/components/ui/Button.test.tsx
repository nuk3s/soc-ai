// The one button: its variants, its sizes, the loading state and the contrast
// of the primary label. The contrast reads the colour tokens of index.css, so
// a change of the accent that drops the label under 4.5 to 1 fails here.
import { fireEvent, render, screen } from '@testing-library/react';
import { createRef } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { Button, ButtonLink, buttonClasses } from './Button';

type Rgb = [number, number, number];

// Read from the disk: an import of a CSS file reaches the test empty. Vitest
// runs from the frontend folder.
const css = readFileSync(resolve(process.cwd(), 'src/index.css'), 'utf8');

/** The rgb triplet of a custom property of index.css. */
function token(name: string): Rgb {
  const m = css.match(new RegExp(`--${name}:\\s*(\\d+)\\s+(\\d+)\\s+(\\d+)\\s*;`));
  if (!m) throw new Error(`no token --${name} in index.css`);
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

/** WCAG 2 relative luminance. */
function luminance([r, g, b]: Rgb): number {
  const lin = (c: number) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function contrast(a: Rgb, b: Rgb): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

const WHITE: Rgb = [255, 255, 255];

describe('the contrast of the primary label', () => {
  it('holds white on accent-deep at 4.5 to 1 or more', () => {
    const ratio = contrast(WHITE, token('accent-deep'));
    expect(ratio).toBeGreaterThanOrEqual(4.5);
    // Measured on 2026-12-05: 5.75 to 1.
    expect(ratio).toBeCloseTo(5.75, 1);
  });

  it('NEGATIVE CONTROL: white on accent fails, so the primary does not use it', () => {
    expect(contrast(WHITE, token('accent'))).toBeLessThan(4.5);
    expect(buttonClasses({ variant: 'primary' })).toContain('bg-accent-deep');
    expect(buttonClasses({ variant: 'primary' })).not.toMatch(/(^|\s)bg-accent(\s|$)/);
  });

});

// The states of a control (review 2026-12-06, round 4, decide-w14). The walk
// measured the fill of the primary under the pointer: it did not change.
const config = readFileSync(resolve(process.cwd(), 'tailwind.config.js'), 'utf8');

/** The rgb of a state colour of tailwind.config.js: a color-mix in srgb of
 *  two tokens, `a` at its percent and `b` at the rest. */
function stateColor(name: string): Rgb {
  const m = config.match(
    new RegExp(`'${name}': 'color-mix\\(in srgb, rgb\\(var\\(--([\\w-]+)\\)\\) (\\d+)%, rgb\\(var\\(--([\\w-]+)\\)\\)\\)'`),
  );
  if (!m) throw new Error(`no state colour ${name} in tailwind.config.js`);
  const [a, p, b] = [token(m[1]), Number(m[2]) / 100, token(m[3])];
  return a.map((c, i) => Math.round(c * p + b[i] * (1 - p))) as Rgb;
}

/** A wash of `rgb` at `alpha` over `under`. */
function over(rgb: Rgb, alpha: number, under: Rgb): Rgb {
  return rgb.map((c, i) => Math.round(c * alpha + under[i] * (1 - alpha))) as Rgb;
}

/** The largest step of one channel: a fill the eye sees as another fill. */
function step(a: Rgb, b: Rgb): number {
  return Math.max(...a.map((c, i) => Math.abs(c - b[i])));
}

describe('the hover and the press of each variant', () => {
  it('holds the label of the primary at 4.5 to 1 on the hover and the press, and the fills differ', () => {
    const rest = token('accent-deep');
    const hover = stateColor('accent-hover');
    const press = stateColor('accent-press');
    expect(contrast(WHITE, hover)).toBeGreaterThanOrEqual(4.5);
    expect(contrast(WHITE, press)).toBeGreaterThanOrEqual(4.5);
    // Hover lifts the fill and a press sinks it, each by a step that shows.
    expect(step(hover, rest)).toBeGreaterThanOrEqual(6);
    expect(luminance(hover)).toBeGreaterThan(luminance(rest));
    expect(step(press, rest)).toBeGreaterThanOrEqual(6);
    expect(luminance(press)).toBeLessThan(luminance(rest));
  });

  it('lifts the fill of a raised control on hover and keeps its label legible', () => {
    const rest = token('surface-3');
    const hover = stateColor('control-hover');
    expect(step(hover, rest)).toBeGreaterThanOrEqual(6);
    expect(contrast(token('text'), hover)).toBeGreaterThanOrEqual(4.5);
    expect(contrast(token('text-2'), hover)).toBeGreaterThanOrEqual(4.5);
  });

  it('holds the red label of the danger hover at 4.5 to 1 on each surface', () => {
    for (const surface of ['bg', 'surface-1', 'surface-3']) {
      expect(contrast(token('danger'), over(token('danger'), 0.06, token(surface)))).toBeGreaterThanOrEqual(4.5);
    }
    expect(buttonClasses({ variant: 'danger' })).toContain('hover:bg-danger/[0.06]');
  });

  it('gives each variant a fill on hover and another on a press', () => {
    for (const v of ['primary', 'secondary', 'quiet', 'danger', 'quiet-danger'] as const) {
      const cls = buttonClasses({ variant: v }).split(' ');
      const hover = cls.find((c) => /^hover:bg-/.test(c));
      const press = cls.find((c) => /^active:bg-/.test(c));
      expect(hover, `${v} has a hover fill`).toBeTruthy();
      expect(press, `${v} has a press fill`).toBeTruthy();
      expect(hover?.slice('hover:'.length)).not.toBe(press?.slice('active:'.length));
      // The fill of the state is not the fill at rest.
      const rest = cls.find((c) => /^bg-/.test(c));
      expect(hover?.slice('hover:'.length)).not.toBe(rest);
      // NEGATIVE CONTROL: a disabled button keeps its rest under the pointer.
      expect(cls.some((c) => /^disabled:hover:/.test(c))).toBe(true);
      expect(cls.some((c) => /^disabled:active:/.test(c))).toBe(true);
    }
    // The filter of the old hover is gone: it left the fill as it was.
    expect(buttonClasses({ variant: 'primary' })).not.toContain('brightness');
  });

  it('NEGATIVE CONTROL: the reader of the state colours fails on a colour that is no mix', () => {
    expect(() => stateColor('accent')).toThrow();
  });
});

describe('Button', () => {
  it('is a button of type button by default, at 28 px with text-meta', () => {
    render(<Button>Mark as handled</Button>);
    const b = screen.getByRole('button', { name: 'Mark as handled' });
    expect(b.getAttribute('type')).toBe('button');
    expect(b.className).toContain('h-7');
    expect(b.className).toContain('text-meta');
    expect(b.className).toContain('font-medium');
    expect(b.className).toContain('rounded-control');
    expect(b.getAttribute('data-variant')).toBe('secondary');
  });

  it('is 32 px with text-body at size md', () => {
    render(<Button size="md">New hunt</Button>);
    const b = screen.getByRole('button', { name: 'New hunt' });
    expect(b.className).toContain('h-8');
    expect(b.className).toContain('text-body');
  });

  it('draws each variant from its own recipe', () => {
    expect(buttonClasses({ variant: 'secondary' })).toContain('border-border-strong');
    expect(buttonClasses({ variant: 'secondary' })).toContain('bg-surface-3');
    expect(buttonClasses({ variant: 'quiet' })).toContain('border-transparent');
    expect(buttonClasses({ variant: 'quiet' })).toContain('hover:bg-surface-3');
    expect(buttonClasses({ variant: 'danger' })).toContain('text-danger');
    // The quiet danger has the red word and no border at rest.
    expect(buttonClasses({ variant: 'quiet-danger' })).toContain('text-danger');
    expect(buttonClasses({ variant: 'quiet-danger' })).toContain('border-transparent');
    // No green fill on any button.
    for (const v of ['primary', 'secondary', 'quiet', 'danger', 'quiet-danger'] as const) {
      expect(buttonClasses({ variant: v })).not.toMatch(/success/);
    }
  });

  // Round 3, O6: the close X of the campaign dialogs passed "absolute right-3
  // top-3", and the "relative" of the base won by the order of the CSS. The
  // X sat at the top left over the title.
  it('drops the relative base when the caller places the button', () => {
    const classes = (c?: string) => buttonClasses({ variant: 'quiet', className: c }).split(' ');
    expect(classes('absolute right-3 top-3')).toContain('absolute');
    expect(classes('absolute right-3 top-3')).not.toContain('relative');
    expect(classes('sticky top-0')).not.toContain('relative');
    // NEGATIVE CONTROL: a button that the caller does not place stays
    // relative, so the spinner covers its label.
    expect(classes()).toContain('relative');
    expect(classes('w-7 px-0')).toContain('relative');
    expect(classes('absolutely-not')).toContain('relative');
  });

  it('keeps a submit type when the caller asks for it', () => {
    render(<Button type="submit">Save</Button>);
    expect(screen.getByRole('button', { name: 'Save' }).getAttribute('type')).toBe('submit');
  });

  it('passes the press, the ref and the data attributes through', () => {
    const onClick = vi.fn();
    const ref = createRef<HTMLButtonElement>();
    render(
      <Button ref={ref} onClick={onClick} data-testid="b" aria-expanded={false}>
        Dismiss
      </Button>,
    );
    fireEvent.click(screen.getByTestId('b'));
    expect(onClick).toHaveBeenCalledTimes(1);
    expect(ref.current).toBe(screen.getByTestId('b'));
    expect(screen.getByTestId('b').getAttribute('aria-expanded')).toBe('false');
  });

  it('shows the spinner while loading, keeps the label in the name and refuses the press', () => {
    const onClick = vi.fn();
    render(
      <Button loading onClick={onClick}>
        Escalate to case
      </Button>,
    );
    const b = screen.getByRole('button', { name: 'Escalate to case' });
    expect(b).toBeDisabled();
    expect(b.getAttribute('aria-busy')).toBe('true');
    expect(screen.getByTestId('button-spinner')).toBeInTheDocument();
    // The label keeps its box, so the width holds.
    expect(screen.getByText('Escalate to case').className).toContain('opacity-0');
    fireEvent.click(b);
    expect(onClick).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: no spinner and no busy mark when not loading', () => {
    render(<Button>Cancel</Button>);
    expect(screen.queryByTestId('button-spinner')).toBeNull();
    expect(screen.getByRole('button', { name: 'Cancel' }).getAttribute('aria-busy')).toBeNull();
  });
});

describe('ButtonLink', () => {
  it('is a router link with the look of a button', () => {
    render(
      <MemoryRouter>
        <ButtonLink to="/cases/4" variant="primary">
          Open the case
        </ButtonLink>
      </MemoryRouter>,
    );
    const a = screen.getByRole('link', { name: 'Open the case' });
    expect(a.getAttribute('href')).toBe('/cases/4');
    expect(a.className).toContain('bg-accent-deep');
    expect(a.className).toContain('h-7');
  });
});

// shell-x3 (review 2026-12-06): the toggles of a filter row had their own
// padding and weight. A secondary Button with aria-pressed is the toggle, and
// its on state is the accent border and text.
describe('the toggle form of the secondary button', () => {
  it('wears the accent on aria-pressed, and only the secondary variant does', () => {
    expect(buttonClasses({ variant: 'secondary' })).toContain('aria-pressed:border-accent');
    expect(buttonClasses({ variant: 'secondary' })).toContain('aria-pressed:text-accent');
    // NEGATIVE CONTROL: the primary and the quiet variant have no toggle form.
    expect(buttonClasses({ variant: 'primary' })).not.toContain('aria-pressed:');
    expect(buttonClasses({ variant: 'quiet' })).not.toContain('aria-pressed:');
  });
});
