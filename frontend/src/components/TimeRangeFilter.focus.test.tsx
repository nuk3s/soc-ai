// The focus ring of a time segment (review 2026-12-06, round 4, triage-w15
// and shell-w9). The group had overflow-hidden on its rounded frame, so the
// outer focus ring of a segment showed as two vertical bars.
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { TimeRangeFilter } from './TimeRangeFilter';

function mount() {
  render(<TimeRangeFilter value="24h" onChange={() => {}} />);
  return screen.getByTestId('time-segments');
}

describe('the time segments', () => {
  it('do not clip a segment: the group has no overflow-hidden', () => {
    expect(mount().className).not.toContain('overflow-hidden');
  });

  it('round the two end segments, so the fill of a selected end stays in the frame', () => {
    const group = mount();
    const segments = Array.from(group.querySelectorAll('button'));
    expect(segments.length).toBeGreaterThan(2);
    expect(segments[0].className).toContain('first:rounded-l-control');
    expect(segments[segments.length - 1].className).toContain('rounded-r-control');
    // NEGATIVE CONTROL: a middle segment has no rounded corner of its own.
    // Its left corner is the first: variant, which holds for the first only.
    expect(segments[1].className.split(' ')).not.toContain('rounded-l-control');
    expect(segments[1].className).not.toContain('rounded-r-control');
  });

  // The ring follows the radius of its element, so the ring of a middle
  // segment had square corners (visual dogfood 2026-12-25, WK-16).
  // tests/browser/test_p162_ret_needs_you.py measures it.
  it('round the inner corners of a segment with the keyboard focus only', () => {
    const segments = Array.from(mount().querySelectorAll('button'));
    segments.forEach((b, i) => {
      const own = b.className.split(' ');
      expect(own).not.toContain('rounded-chip');
      const last = i === segments.length - 1;
      expect(own.includes('focus-visible:rounded-r-chip')).toBe(!last);
      expect(own.some((c) => c.endsWith('focus-visible:rounded-l-chip'))).toBe(true);
    });
  });

  it('raise a focused segment over its neighbours, so the ring shows on four sides', () => {
    for (const b of Array.from(mount().querySelectorAll('button'))) {
      expect(b.className).toContain('relative');
      expect(b.className).toContain('focus-visible:z-10');
      // The one ring of the console: no segment turns it off.
      expect(b.className).not.toContain('outline-none');
    }
  });
});
