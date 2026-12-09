// The whole-row control of a list that opens its record in the page
// (review 2026-12-06, shell-w15: Past runs of Backtest).
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { RowButton } from './RowButton';

describe('RowButton', () => {
  it('opens on a press anywhere on the row', () => {
    const onClick = vi.fn();
    render(<RowButton onClick={onClick}><span>2026-10-01</span><span>Open</span></RowButton>);
    const row = screen.getByRole('button');
    expect(row.getAttribute('type')).toBe('button');
    expect(row.className).toContain('w-full');
    expect(row.className).toContain('hover:bg-surface-3');
    fireEvent.click(screen.getByText('2026-10-01'));
    expect(onClick).toHaveBeenCalledTimes(1);
  });

  it('marks the current row with the selection tint and takes no press', () => {
    const onClick = vi.fn();
    render(<RowButton current onClick={onClick}>Shown</RowButton>);
    const row = screen.getByRole('button');
    expect(row).toBeDisabled();
    expect(row.getAttribute('aria-current')).toBe('true');
    expect(row.className).toContain('bg-accent/[0.08]');
    // Negative control: no hover fill on the row on screen.
    expect(row.className).not.toContain('hover:bg-surface-3');
    fireEvent.click(row);
    expect(onClick).not.toHaveBeenCalled();
  });
});
