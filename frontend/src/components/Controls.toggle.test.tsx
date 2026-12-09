// Review 2026-12-05, B2: the switch was a green fill when on. Green states a
// healthy or done condition, and the spec has no green control. On is now the
// accent of a selection.
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { Toggle } from './Controls';

describe('Toggle', () => {
  it('shows on with the accent and off with the raised surface, and no green', () => {
    const onChange = vi.fn();
    const { rerender } = render(<Toggle on onChange={onChange} label="Continuous Auto-Investigate" />);
    const sw = screen.getByRole('switch', { name: 'Continuous Auto-Investigate' });
    expect(sw.getAttribute('aria-checked')).toBe('true');
    expect(sw.className).toContain('bg-accent-deep');
    // NEGATIVE CONTROL: no green, in a class or in an inline style.
    expect(sw.className).not.toMatch(/success/);
    expect(sw.getAttribute('style') ?? '').not.toMatch(/success/);
    fireEvent.click(sw);
    expect(onChange).toHaveBeenCalledWith(false);
    rerender(<Toggle on={false} onChange={onChange} label="Continuous Auto-Investigate" />);
    expect(screen.getByRole('switch').className).toContain('bg-surface-3');
  });
});
