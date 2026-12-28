// Walk 4 (2026-12-07, shell-y4): Settings set a 34 px search, a 36 px select
// and a 38 px number field beside each other. Each form control is 32 px
// tall, and a select names its choice at weight 500, as the filter controls.
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Checkbox, NumberField, Select } from './Controls';

const classes = (el: Element) => el.className.split(/\s+/);

describe('the height of the form controls', () => {
  it('sets the select to 32 px at weight 500', () => {
    render(<Select value="a" options={['a', 'b']} label="Pick" />);
    const select = screen.getByRole('combobox', { name: 'Pick' });
    expect(classes(select.parentElement!)).toContain('h-8');
    expect(classes(select)).toContain('font-medium');
    expect(select.className).not.toMatch(/\bpy-/);
  });

  it('sets a select of one choice to 32 px', () => {
    const { container } = render(<Select value="only" options={['only']} />);
    expect(classes(container.firstElementChild!)).toContain('h-8');
  });

  it('sets the number field to 32 px', () => {
    render(<NumberField value={5} label="Limit" />);
    const field = screen.getByRole('spinbutton', { name: 'Limit' });
    expect(classes(field)).toContain('h-8');
    expect(field.className).not.toMatch(/\bpy-/);
  });
});

// Dogfood 2026-12-25, CI-52: the outline of a clear checkbox was 1.5 to 1.
// colorContrast.test.ts holds the token of the fields at 3 to 1 or more.
describe('the outline of the checkbox', () => {
  it('has the token of the form fields when it is clear', () => {
    render(<Checkbox checked={false} aria-label="Pick" />);
    expect(screen.getByRole('checkbox', { name: 'Pick' }).style.borderColor).toBe('rgb(var(--border-input))');
  });

  it('NEGATIVE CONTROL: a set checkbox keeps the accent', () => {
    render(<Checkbox checked aria-label="Pick" />);
    expect(screen.getByRole('checkbox', { name: 'Pick' }).style.borderColor).toBe('rgb(var(--accent))');
  });
});
