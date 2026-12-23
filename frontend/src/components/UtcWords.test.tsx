// Walk 2026-12-22, 390-12: at 360 px and 390 px an absolute time broke inside
// its date ("2026-" and then "12-21 13:51 UTC") or before its zone, so "UTC"
// stood alone on a line. happy-dom has no layout, so these tests read the
// pieces that keep one line. tests/browser/test_time_forms.py reads the lines.
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { TimeText } from './TimeText';
import { UtcTime as RecordTime } from './RelTime';
import { UtcTime } from './UtcTime';

const pieces = (el: HTMLElement) =>
  [...el.querySelectorAll('span.whitespace-nowrap')].map((s) => s.textContent);

describe('the line breaks of an absolute time', () => {
  it('keeps the date whole and the zone with the clock time', () => {
    render(<UtcTime iso="2026-12-21T13:51:00Z" testId="at" seconds={false} />);
    const at = screen.getByTestId('at');
    expect(at.textContent).toBe('2026-12-21 13:51 UTC');
    expect(pieces(at)).toEqual(['2026-12-21', '13:51 UTC']);
  });

  it('does so for a window, whose words can break around "to"', () => {
    render(<UtcTime iso="2026-12-21T23:51:00Z" to="2026-12-22T01:02:00Z" testId="at" seconds={false} />);
    const at = screen.getByTestId('at');
    expect(at.textContent).toBe('2026-12-21 23:51 to 2026-12-22 01:02 UTC');
    expect(pieces(at)).toEqual(['2026-12-21', '23:51', 'to', '2026-12-22', '01:02 UTC']);
  });

  it('does so for a time in a sentence and for the time of a record', () => {
    render(
      <p data-testid="line">
        <TimeText text="It expires 2026-12-26 20:57 UTC." />
      </p>,
    );
    const line = screen.getByTestId('line');
    expect(line.textContent).toBe('It expires 2026-12-26 20:57 UTC.');
    expect(pieces(line)).toEqual(['2026-12-26', '20:57 UTC']);
    render(<RecordTime iso="2026-12-26T20:57:00Z" testId="record" />);
    expect(pieces(screen.getByTestId('record'))).toEqual(['2026-12-26', '20:57 UTC']);
  });

  it('does so for a date alone and for a clock time alone in a sentence', () => {
    render(
      <p data-testid="line">
        <TimeText text="jump01 acted against fs01 on 2026-12-22. The peak was at 09:12 UTC." />
      </p>,
    );
    const line = screen.getByTestId('line');
    expect(line.textContent).toBe('jump01 acted against fs01 on 2026-12-22. The peak was at 09:12 UTC.');
    expect(pieces(line)).toEqual(['2026-12-22', '09:12 UTC']);
    expect(line.querySelector('time')).toBeNull();
  });

  it('keeps the mark of no time as it is', () => {
    render(<UtcTime iso={null} testId="none" />);
    expect(screen.getByTestId('none').textContent).toBe('\u2014');
  });
});
