// triage-14: with `utc`, the custom fields take UTC text with a 24-hour clock.
// The datetime-local fields took the zone of the browser and its 12-hour
// clock ("11/05/2026, 07:08 PM") in a console that states UTC.
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { TimeRangeFilter, parseUtcField, utcFieldValue } from './TimeRangeFilter';

describe('the UTC fields', () => {
  it('write and read a time in UTC with a 24-hour clock', () => {
    expect(utcFieldValue('2026-09-01T16:05:00.000Z')).toBe('2026-09-01 16:05');
    expect(parseUtcField('2026-09-01 16:05')).toBe('2026-09-01T16:05:00.000Z');
    expect(parseUtcField(' 2026-09-01T16:05 ')).toBe('2026-09-01T16:05:00.000Z');
  });

  it('refuse a text that is no time (negative control)', () => {
    expect(parseUtcField('09/01/2026 04:05 PM')).toBeNull();
    expect(parseUtcField('2026-02-30 10:00')).toBeNull();
    expect(parseUtcField('2026-09-01 24:30')).toBeNull();
    expect(parseUtcField('')).toBeNull();
  });

  it('apply an ISO window in UTC, and say what is wrong before that', () => {
    const onChange = vi.fn();
    render(<TimeRangeFilter utc value="24h" onChange={onChange} />);
    fireEvent.click(screen.getByLabelText('Custom date range'));
    expect(screen.getByTestId('custom-range-zone').textContent).toBe('The fields are in UTC, with a 24-hour clock.');
    expect(document.querySelector('input[type="datetime-local"]')).toBeNull();
    fireEvent.change(screen.getByTestId('custom-range-from'), { target: { value: '2026-09-08 04:00' } });
    fireEvent.change(screen.getByTestId('custom-range-to'), { target: { value: '2026-09-01 04:00' } });
    expect(screen.getByTestId('custom-range-hint').textContent).toBe('The window must end after it starts.');
    expect(screen.getByRole('button', { name: 'Apply' })).toBeDisabled();
    fireEvent.change(screen.getByTestId('custom-range-from'), { target: { value: '2026-09-01 04:00' } });
    fireEvent.change(screen.getByTestId('custom-range-to'), { target: { value: '2026-09-08 04:00' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply' }));
    expect(onChange).toHaveBeenCalledWith('custom', {
      from: '2026-09-01T04:00:00.000Z',
      to: '2026-09-08T04:00:00.000Z',
    });
  });

  it('keeps the browser fields without utc (negative control)', () => {
    render(<TimeRangeFilter value="24h" onChange={vi.fn()} />);
    fireEvent.click(screen.getByLabelText('Custom date range'));
    expect(document.querySelectorAll('input[type="datetime-local"]')).toHaveLength(2);
  });
});
