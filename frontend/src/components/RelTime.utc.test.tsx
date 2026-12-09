import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { RelTime, UtcTime, minuteOf } from './RelTime';

// Round 3, H2: a time that dates a record on an object page reads in UTC,
// with the age in the hover. The lead header read "formed 2mo ago".
describe('UtcTime', () => {
  it('states the UTC time, and the age and the local time in the hover', () => {
    const iso = new Date(Date.now() - 3 * 3_600_000).toISOString();
    render(<UtcTime iso={iso} testId="t" />);
    const t = screen.getByTestId('t');
    expect(t.textContent).toMatch(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC$/);
    expect(t.getAttribute('title')).toMatch(/^3h ago\. Local time: /);
    expect(t.textContent).not.toContain('ago');
  });

  it('NEGATIVE CONTROL: a list row keeps the age first', () => {
    render(<RelTime iso={new Date(Date.now() - 3 * 3_600_000).toISOString()} testId="r" />);
    expect(screen.getByTestId('r').textContent).toBe('3h ago');
  });

  it('renders nothing for a missing time', () => {
    const { container } = render(<UtcTime iso={null} />);
    expect(container.textContent).toBe('');
  });

  it('reads the minute of a time', () => {
    expect(minuteOf('2026-12-06T11:27:55.120Z')).toBe('2026-12-06T11:27:00.000Z');
  });
});
