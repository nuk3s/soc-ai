// The custom range menu stays inside the window (review M2, range R2C-06).
// The menu hung from the left edge of the filter at 300 px. On Notifications
// and Status the filter sits at the right of the header, so the menu and its
// Apply ended past the right edge of the window, at 390 px and at 1280 px.
import { fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { TimeRangeFilter, menuOffset } from './TimeRangeFilter';

const realWidth = window.innerWidth;

afterEach(() => {
  vi.restoreAllMocks();
  Object.defineProperty(window, 'innerWidth', { configurable: true, value: realWidth });
});

/** Open the menu of a filter whose box starts at `left` in a window of
 *  `viewport` px, and give the left and right edges of the menu. */
function openAt(left: number, width: number, viewport: number): { from: number; to: number } {
  Object.defineProperty(window, 'innerWidth', { configurable: true, value: viewport });
  vi.spyOn(Element.prototype, 'getBoundingClientRect').mockReturnValue({
    left,
    width,
    right: left + width,
    top: 100,
    bottom: 132,
    height: 32,
    x: left,
    y: 100,
    toJSON: () => ({}),
  } as DOMRect);
  render(<TimeRangeFilter value="24h" onChange={() => {}} />);
  fireEvent.click(screen.getByRole('button', { name: 'Custom date range' }));
  const menu = screen.getByText('Custom range').parentElement as HTMLElement;
  const offset = Number.parseFloat(menu.style.left || '0');
  const menuWidth = Math.min(300, viewport - 88);
  return { from: left + offset, to: left + offset + menuWidth };
}

describe('the custom range menu', () => {
  it('ends inside the window when the filter sits at the right of Notifications at 390 px', () => {
    // The measure of the range: the filter is 219 px wide and ends at 366.
    const { from, to } = openAt(147, 219, 390);
    expect(to).toBeLessThanOrEqual(390 - 8);
    expect(from).toBeGreaterThanOrEqual(8);
  });

  it('ends inside the window on Status at 1280 px', () => {
    const { to } = openAt(1280 - 24 - 253, 253, 1280);
    expect(to).toBeLessThanOrEqual(1280 - 8);
  });

  it('keeps the left edge of a filter at the left of the page', () => {
    // NEGATIVE CONTROL: Needs you puts the filter at the left. The menu
    // keeps the left edge of the filter there.
    const { from } = openAt(88, 330, 1280);
    expect(from).toBe(88);
  });

  it('never moves the menu past the left edge of the window', () => {
    expect(menuOffset({ left: 40, width: 400 }, 320)).toBeGreaterThanOrEqual(8 - 40);
    expect(menuOffset(undefined, 390)).toBe(0);
    expect(menuOffset({ left: 0, width: 0 }, 390)).toBe(0);
  });
});
