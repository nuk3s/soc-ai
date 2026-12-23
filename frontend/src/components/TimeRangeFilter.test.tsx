// The custom window chip and the custom window picker (dogfood 2026-10-19,
// R2-D17, R2-I7, STE item 23).
//
// The chip read "Aug 25 00:00:00.000Z → Oct 19 12:00:00.000Z": an arrow, the
// milliseconds and a bare "Z" for the zone. It now reads "Aug 25 00:00 UTC to
// Oct 19 12:00 UTC". Walk 2026-11-23, Q11: the chip read "Aug 20 00:00 EDT to
// Nov 23 07:00 EST" beside a panel in UTC. Every page shows UTC, so the chip
// states its bounds in UTC. The picker fields keep the browser zone.
// The picker opened empty while a custom window was active, so the analyst
// typed the window again to move one edge. It now opens on the active window.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { customBoundText, pickerValue, TimeRangeFilter } from './TimeRangeFilter';

/** The two datetime-local inputs of the open picker: From, then To. */
function pickerInputs(): [HTMLInputElement, HTMLInputElement] {
  const inputs = Array.from(
    document.querySelectorAll<HTMLInputElement>('input[type="datetime-local"]'),
  );
  expect(inputs).toHaveLength(2);
  return [inputs[0], inputs[1]];
}

/** A wall time in the browser zone, in the datetime-local form. */
function localValue(ms: number): string {
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, '0');
  return (
    `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}` +
    `T${pad(d.getHours())}:${pad(d.getMinutes())}`
  );
}

describe('the custom window chip', () => {
  it('states a bound with no milliseconds and a named zone', () => {
    const now = Date.parse('2026-12-01T00:00:00Z');
    expect(customBoundText('2026-08-25T00:00:00.000Z', { timeZone: 'UTC', now })).toBe(
      'Aug 25 00:00 UTC',
    );
    expect(customBoundText('2026-10-19T12:00:00.000Z', { timeZone: 'UTC', now })).toBe(
      'Oct 19 12:00 UTC',
    );
  });

  it('states the year of a bound out of the current year (WALK-11)', () => {
    const now = Date.parse('2026-12-01T00:00:00Z');
    expect(customBoundText('2020-01-01T00:00:00.000Z', { timeZone: 'UTC', now })).toBe(
      'Jan 1 2020 00:00 UTC',
    );
    expect(customBoundText('1970-01-01T00:00:00.000Z', { timeZone: 'UTC', now })).toBe(
      'Jan 1 1970 00:00 UTC',
    );
    // NEGATIVE CONTROL: a bound of the current year states no year.
    expect(customBoundText('2026-01-01T00:00:00.000Z', { timeZone: 'UTC', now })).toBe(
      'Jan 1 00:00 UTC',
    );
  });

  it('reads a bound with no offset as a wall time in the browser zone, and states it in UTC', () => {
    // The picker writes "2026-08-25T00:00", a wall time in the browser zone.
    // The chip states that instant in UTC.
    const iso = new Date('2026-08-25T00:00').toISOString();
    const text = customBoundText('2026-08-25T00:00');
    expect(text).toBe(`Aug ${Number(iso.slice(8, 10))} ${iso.slice(11, 16)} UTC`);
  });

  it('keeps an unreadable bound as it came', () => {
    expect(customBoundText('not-a-time')).toBe('not-a-time');
  });

  it('draws "from to to" with no arrow and no milliseconds', () => {
    render(
      <TimeRangeFilter
        value="custom"
        custom={{ from: '2026-08-25T00:00:00.000Z', to: '2026-10-19T12:00:00.000Z' }}
        onChange={() => {}}
      />,
    );
    const chip = screen.getByLabelText('Custom date range');
    const text = chip.textContent ?? '';
    expect(text).not.toContain('→');
    expect(text).not.toContain('.000');
    expect(text).not.toMatch(/\dZ/);
    expect(text).toMatch(/^[A-Z][a-z]{2} \d{1,2} \d{2}:\d{2} \S+ to [A-Z][a-z]{2} \d{1,2} \d{2}:\d{2} \S+$/);
    expect(text).toBe(
      `${customBoundText('2026-08-25T00:00:00.000Z')} to ${customBoundText('2026-10-19T12:00:00.000Z')}`,
    );
    // The title gives the year, which the chip leaves out.
    expect(chip.getAttribute('title')).toMatch(
      /^The window starts 2026-\d{2}-\d{2} \d{2}:\d{2} \S+ and ends 2026-10-\d{2} \d{2}:\d{2} \S+\.$/,
    );
  });
});

describe('the custom window picker', () => {
  it('opens on the active custom window', () => {
    render(
      <TimeRangeFilter
        value="custom"
        custom={{ from: '2026-08-25T00:00', to: '2026-10-19T12:00' }}
        onChange={() => {}}
      />,
    );
    fireEvent.click(screen.getByLabelText('Custom date range'));
    const [from, to] = pickerInputs();
    expect(from.value).toBe('2026-08-25T00:00');
    expect(to.value).toBe('2026-10-19T12:00');
  });

  it('opens on a window a link gave as UTC, in the browser zone', () => {
    // A link wrote the bounds as ISO with a "Z". A datetime-local input
    // refuses that form and showed an empty field.
    const fromIso = '2026-08-25T00:00:00.000Z';
    const toIso = '2026-10-19T12:00:00.000Z';
    render(<TimeRangeFilter value="custom" custom={{ from: fromIso, to: toIso }} onChange={() => {}} />);
    fireEvent.click(screen.getByLabelText('Custom date range'));
    const [from, to] = pickerInputs();
    expect(from.value).toBe(localValue(Date.parse(fromIso)));
    expect(to.value).toBe(localValue(Date.parse(toIso)));
  });

  it('opens on a custom window that arrived after the first render', () => {
    // A saved view or a link sets the window after the filter mounted.
    const { rerender } = render(<TimeRangeFilter value="24h" custom={null} onChange={() => {}} />);
    rerender(
      <TimeRangeFilter
        value="custom"
        custom={{ from: '2026-09-01T08:30', to: '2026-09-02T17:45' }}
        onChange={() => {}}
      />,
    );
    fireEvent.click(screen.getByLabelText('Custom date range'));
    const [from, to] = pickerInputs();
    expect(from.value).toBe('2026-09-01T08:30');
    expect(to.value).toBe('2026-09-02T17:45');
  });

  it('opens on the span of the active preset, ending now', () => {
    render(<TimeRangeFilter value="24h" custom={null} onChange={() => {}} />);
    const before = Date.now();
    fireEvent.click(screen.getByLabelText('Custom date range'));
    const [from, to] = pickerInputs();
    // The minute can turn between the click and the check. Accept either.
    expect([localValue(before - 24 * 3_600_000), localValue(Date.now() - 24 * 3_600_000)]).toContain(
      from.value,
    );
    expect([localValue(before), localValue(Date.now())]).toContain(to.value);
  });

  it('sends the edited window in the datetime-local form', () => {
    const onChange = vi.fn();
    render(
      <TimeRangeFilter
        value="custom"
        custom={{ from: '2026-08-25T00:00', to: '2026-10-19T12:00' }}
        onChange={onChange}
      />,
    );
    fireEvent.click(screen.getByLabelText('Custom date range'));
    const [, to] = pickerInputs();
    fireEvent.change(to, { target: { value: '2026-10-18T06:00' } });
    fireEvent.click(screen.getByText('Apply'));
    expect(onChange).toHaveBeenCalledWith('custom', {
      from: '2026-08-25T00:00',
      to: '2026-10-18T06:00',
    });
  });

  it('NEGATIVE CONTROL: leaves the fields alone on a window with no lower edge', () => {
    render(<TimeRangeFilter value="all" custom={null} presets={['24h', 'all']} onChange={() => {}} />);
    fireEvent.click(screen.getByLabelText('Custom date range'));
    const [from, to] = pickerInputs();
    expect(from.value).toBe('');
    expect(to.value).toBe('');
  });
});

describe('pickerValue', () => {
  it('keeps a datetime-local value and drops seconds', () => {
    expect(pickerValue('2026-08-25T00:00')).toBe('2026-08-25T00:00');
    expect(pickerValue('2026-08-25T00:00:30')).toBe('2026-08-25T00:00');
  });

  it('reads an unreadable value as empty', () => {
    expect(pickerValue('garbage')).toBe('');
    expect(pickerValue('')).toBe('');
  });
});

describe('the custom window in a browser zone other than UTC (walk Q11)', () => {
  const zone = process.env.TZ;
  beforeAll(() => {
    process.env.TZ = 'America/New_York';
  });
  afterAll(() => {
    if (zone === undefined) delete process.env.TZ;
    else process.env.TZ = zone;
  });

  it('states the bounds of the chip and its title in UTC, as the page does', () => {
    // The picker wrote the walk window as wall times in New York.
    render(
      <TimeRangeFilter value="custom" custom={{ from: '2026-08-20T00:00', to: '2026-11-23T07:00' }} onChange={() => {}} />,
    );
    const chip = screen.getByLabelText('Custom date range');
    expect(chip.textContent).toBe('Aug 20 04:00 UTC to Nov 23 12:00 UTC');
    expect(chip.getAttribute('title')).toBe('The window starts 2026-08-20 04:00 UTC and ends 2026-11-23 12:00 UTC.');
  });

  // NEGATIVE CONTROL: the picker fields keep the wall time of the browser, the
  // form the input takes, and the picker says so.
  it('keeps the picker fields in the browser zone and names that zone', () => {
    const onChange = vi.fn();
    render(
      <TimeRangeFilter value="custom" custom={{ from: '2026-08-20T00:00', to: '2026-11-23T07:00' }} onChange={onChange} />,
    );
    fireEvent.click(screen.getByLabelText('Custom date range'));
    const [from, to] = pickerInputs();
    expect(from.value).toBe('2026-08-20T00:00');
    expect(to.value).toBe('2026-11-23T07:00');
    expect(screen.getByTestId('custom-range-zone')).toHaveTextContent(
      'The fields use the time zone of this browser. The chip states the window in UTC.',
    );
    fireEvent.click(screen.getByText('Apply'));
    expect(onChange).toHaveBeenCalledWith('custom', { from: '2026-08-20T00:00', to: '2026-11-23T07:00' });
  });
});

// triage-x13 (review 2026-12-06): Escape did not close the popover. Only the
// backdrop and Cancel closed it.
describe('Escape on the custom range popover', () => {
  it('closes the popover, returns the focus to its button and stops the key', async () => {
    const behind = vi.fn();
    window.addEventListener('keydown', behind);
    render(<TimeRangeFilter value="24h" utc onChange={() => {}} />);
    const button = screen.getByLabelText('Custom date range');
    fireEvent.click(button);
    expect(screen.getByTestId('custom-range-from')).toBeInTheDocument();
    fireEvent.keyDown(screen.getByTestId('custom-range-from'), { key: 'Escape' });
    await waitFor(() => expect(screen.queryByTestId('custom-range-from')).toBeNull());
    expect(document.activeElement).toBe(button);
    // A drawer behind the popover reads no Escape.
    expect(behind).not.toHaveBeenCalled();
    // NEGATIVE CONTROL: with the popover closed, Escape reaches the page.
    fireEvent.keyDown(document.body, { key: 'Escape' });
    expect(behind).toHaveBeenCalledTimes(1);
    window.removeEventListener('keydown', behind);
  });
});
