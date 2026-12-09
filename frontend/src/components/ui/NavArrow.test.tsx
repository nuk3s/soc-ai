// The text link of a navigation inside the console: the label, a right
// arrow, the same tab, and no button look.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { NavArrow } from './NavArrow';

describe('NavArrow', () => {
  it('is a link in the same tab with the label as its name', () => {
    render(
      <MemoryRouter>
        <NavArrow to="/investigation/INV-1" state={{ from: '/hunts/H-1' }}>
          Open the investigation
        </NavArrow>
      </MemoryRouter>,
    );
    const a = screen.getByRole('link', { name: 'Open the investigation' });
    expect(a.getAttribute('href')).toBe('/investigation/INV-1');
    expect(a.getAttribute('target')).toBeNull();
    expect(a.className).toContain('text-accent');
    expect(a.className).toContain('text-meta');
    // The arrow is decoration: the name is the label alone.
    expect(a.querySelector('svg')?.getAttribute('aria-hidden')).toBe('true');
  });

  it('NEGATIVE CONTROL: it has no border and no fill, so it never reads as a button', () => {
    render(
      <MemoryRouter>
        <NavArrow to="/leads/3" size="body">
          Open the lead
        </NavArrow>
      </MemoryRouter>,
    );
    const a = screen.getByRole('link', { name: 'Open the lead' });
    expect(a.className).toContain('text-body');
    expect(a.className).not.toMatch(/(^|\s)(border|bg-)/);
  });

  // triage-x9 (review 2026-12-06): Tune rule was the only accent text of an
  // Alerts row. The quiet tone is dim and has no accent.
  it('has a quiet tone with no accent for a rare navigation', () => {
    render(
      <MemoryRouter>
        <NavArrow to="/rules/x" tone="quiet">
          Tune rule
        </NavArrow>
      </MemoryRouter>,
    );
    const a = screen.getByRole('link', { name: 'Tune rule' });
    expect(a.className).toContain('text-dim');
    expect(a.className).not.toContain('text-accent');
  });
});
