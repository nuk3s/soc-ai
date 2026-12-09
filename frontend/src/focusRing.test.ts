// @vitest-environment node
//
// One focus ring for every control (review 2026-12-06, round 4, fC). The
// walk found a text field with no ring: the field recipe set outline-none
// and turned its border accent. A button, a link, a chip, a tab and a
// segment showed the ring of index.css.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const css = readFileSync(resolve(process.cwd(), 'src/index.css'), 'utf8');

/** The declarations of the first rule whose selector is `selector`. */
function rule(selector: string): string | null {
  const i = css.indexOf(`${selector} {`);
  if (i < 0) return null;
  const body = css.slice(i + selector.length + 2, css.indexOf('}', i));
  return body.replace(/\s+/g, ' ').trim();
}

const FIELD = ':is(input, textarea, select):is(.input-base, .focus\\:border-accent):focus-visible';

const SOURCES = import.meta.glob<string>(['./**/*.tsx', '!./**/*.test.tsx'], {
  query: '?raw',
  import: 'default',
  eager: true,
});

describe('the focus ring', () => {
  it('draws the same ring on a text field as on every other control', () => {
    const ring = rule(':focus-visible');
    expect(ring).toBe('outline: 2px solid rgb(var(--focus)); outline-offset: 2px;');
    expect(rule(FIELD)).toBe(ring);
  });

  it('stands the field rule outside the Tailwind layers, where no purge drops it', () => {
    const at = css.indexOf(`${FIELD} {`);
    const before = css.slice(0, at);
    // Each @layer block before the rule is closed: the rule is at the top level.
    const open = (before.match(/{/g) ?? []).length;
    const close = (before.match(/}/g) ?? []).length;
    expect(open).toBe(close);
  });

  it('covers the field recipe of the console', () => {
    // The fields that the rule serves: outline-none with an accent border.
    const fields = Object.values(SOURCES).filter((s) => /outline-none[^'"`]*focus:border-accent/.test(s));
    expect(fields.length).toBeGreaterThan(5);
  });

  it('NEGATIVE CONTROL: the reader finds no rule that is not in the file', () => {
    expect(rule(':is(input):focus-visible')).toBeNull();
  });
});

// Seams Y10: a focused field showed the ring and an accent border, so the
// frame read double. One unlayered rule keeps the rest border of the field.
const FIELD_FOCUS = ':is(input, textarea, select):is(.input-base, .focus\\:border-accent):focus';

describe('the border of a focused field', () => {
  it('keeps the rest color of the field, outside the Tailwind layers', () => {
    expect(rule(FIELD_FOCUS)).toBe('border-color: rgb(var(--border-input));');
    const before = css.slice(0, css.indexOf(`${FIELD_FOCUS} {`));
    expect((before.match(/{/g) ?? []).length).toBe((before.match(/}/g) ?? []).length);
    // The field recipe of the components layer turns no border accent.
    expect(rule('.input-base:focus')).toBeNull();
  });

  it('serves every field with an accent focus border: each rests on border-input', () => {
    const lines = Object.values(SOURCES)
      .flatMap((s) => s.split('\n'))
      .filter((l) => l.includes('focus:border-accent'));
    expect(lines.length).toBeGreaterThan(20);
    // NEGATIVE CONTROL: a field with another rest color would change color
    // on focus. None exists.
    expect(lines.filter((l) => !l.includes('border-border-input'))).toEqual([]);
  });
});
