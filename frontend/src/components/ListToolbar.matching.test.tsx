// "Select all that match the filter" in the selection strip (the bulk plan).
// The offer shows when every visible row is selected and more records match.
// After the press the strip states the whole count.
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { SelectionStrip } from './ListToolbar';

describe('SelectionStrip, all that match the filter', () => {
  it('offers the whole filter when the page is selected', () => {
    const onSelectAll = vi.fn();
    render(
      <SelectionStrip
        selection={{
          count: 50,
          onClear: vi.fn(),
          matching: { total: 106, active: false, allVisibleSelected: true, onSelectAll },
        }}
      />,
    );
    fireEvent.click(screen.getByText('Select all 106 that match the filter'));
    expect(onSelectAll).toHaveBeenCalledTimes(1);
  });

  it('offers nothing while the page is not all selected, or when nothing more matches', () => {
    const { rerender } = render(
      <SelectionStrip
        selection={{
          count: 3,
          onClear: vi.fn(),
          matching: { total: 106, active: false, allVisibleSelected: false, onSelectAll: vi.fn() },
        }}
      />,
    );
    expect(screen.queryByTestId('select-all-matching')).toBeNull();
    rerender(
      <SelectionStrip
        selection={{
          count: 50,
          onClear: vi.fn(),
          matching: { total: 50, active: false, allVisibleSelected: true, onSelectAll: vi.fn() },
        }}
      />,
    );
    expect(screen.queryByTestId('select-all-matching')).toBeNull();
  });

  it('states the whole count after the press', () => {
    render(
      <SelectionStrip
        selection={{
          count: 50,
          onClear: vi.fn(),
          matching: {
            total: 1207,
            active: true,
            allVisibleSelected: true,
            onSelectAll: vi.fn(),
            noun: 'investigations',
          },
        }}
      />,
    );
    expect(screen.getByTestId('list-toolbar-selection')).toHaveTextContent(
      'All 1,207 investigations that match the filter are selected.',
    );
    expect(screen.queryByTestId('select-all-matching')).toBeNull();
  });
});
