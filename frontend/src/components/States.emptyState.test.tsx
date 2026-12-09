// EmptyState is the list layer's shared "there is nothing here" surface. Hosts
// and Hunts already gave it an explainer and a way forward; Investigations said
// "No investigations yet." and stopped, which tells a new operator nothing about
// how a first investigation ever comes to exist (dogfood B1, 2026-08-11). The
// component now carries that shape itself so no screen has to reinvent it.
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { EmptyState } from './States';

describe('EmptyState', () => {
  it('renders a bare message, as the older callers pass it', () => {
    render(<EmptyState>No hosts match the current filters.</EmptyState>);
    expect(screen.getByText('No hosts match the current filters.')).toBeInTheDocument();
  });

  it('renders a headline, an explainer and a primary action together', () => {
    render(
      <EmptyState
        title="No investigations yet"
        action={<a href="/alerts">Start from Alerts</a>}
      >
        An investigation starts from a detection.
      </EmptyState>,
    );
    expect(screen.getByText('No investigations yet')).toBeInTheDocument();
    expect(screen.getByText('An investigation starts from a detection.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Start from Alerts' })).toBeInTheDocument();
  });

  it('omits the headline and action rows when a caller gives neither', () => {
    const { container } = render(<EmptyState>Nothing here.</EmptyState>);
    expect(container.querySelectorAll('div').length).toBeLessThanOrEqual(3);
  });
});

// One form and one place on every list (review 2026-12-05, shell-f11). The
// lists showed four forms: a centred line in a box, a left row, a centred
// line with an accent button, and a centred line in an empty table.
describe('EmptyState: one form on every list', () => {
  it('is the first row of the list body: at the left, with the row padding, in dim text', () => {
    const { container } = render(<EmptyState>No investigation matches the search in the last 7 days.</EmptyState>);
    const root = container.firstElementChild as HTMLElement;
    const cls = root.className.split(/\s+/);
    for (const c of ['px-4', 'py-3', 'text-body', 'text-dim', 'items-start']) expect(cls).toContain(c);
    // NEGATIVE CONTROL: the centred forms.
    expect(cls.some((c) => c === 'text-center' || c === 'items-center' || c.startsWith('py-10'))).toBe(false);
    expect(root.querySelector('.mx-auto')).toBeNull();
  });

  const SOURCES = import.meta.glob<string>(
    ['../screens/Campaigns.tsx', '../screens/Investigations.tsx', '../screens/Hunts.tsx', '../screens/Alerts.tsx', './LeadsStrip.tsx'],
    { query: '?raw', import: 'default', eager: true },
  );

  it.each(Object.keys(SOURCES))('%s states an empty list with the shared EmptyState', (path) => {
    const src = SOURCES[path];
    expect(src).toContain('<EmptyState');
    // NEGATIVE CONTROL: the hand-made centred empty line and the accent
    // widen button of the lists before the fix.
    expect(src).not.toContain('px-4 py-10 text-center');
    expect(src).not.toContain('border border-accent bg-accent/10 px-3.5 py-1.5');
  });
});
