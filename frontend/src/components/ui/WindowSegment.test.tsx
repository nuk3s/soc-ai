// Walk 4, shell-y4: the window control of a host page and an address page is
// the time segment of the list pages, at 32 px and weight 500.
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { WindowSegment } from './WindowSegment';

describe('WindowSegment', () => {
  it('marks the chosen window and reports a press', () => {
    const onChange = vi.fn();
    render(<WindowSegment range="24h" onChange={onChange} label="Window of the traffic" testId="w" />);
    expect(screen.getByRole('group', { name: 'Window of the traffic' })).toBe(screen.getByTestId('w'));
    expect(screen.getByRole('button', { name: '24h' })).toHaveAttribute('aria-pressed', 'true');
    // NEGATIVE CONTROL: the other window is not pressed.
    expect(screen.getByRole('button', { name: '7d' })).toHaveAttribute('aria-pressed', 'false');
    fireEvent.click(screen.getByRole('button', { name: '7d' }));
    expect(onChange).toHaveBeenCalledWith('7d');
    for (const b of screen.getAllByRole('button')) {
      expect(b.className).toContain('h-[30px]');
      expect(b.className).toContain('font-medium');
    }
  });
});
