// "Select all that match the filter": the fourth state of a selection. The
// bulk bar then sends the filter of the page, and the server resolves every
// record that matches. A change of one row, Clear and a new filter end it.
import { act, renderHook } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { useListSelection } from './useListSelection';

describe('useListSelection, all that match the filter', () => {
  it('selects the visible rows and sets matching', () => {
    const { result } = renderHook(() => useListSelection(['a', 'b']));
    act(() => result.current.selectMatching());
    expect(result.current.matching).toBe(true);
    expect(result.current.ids).toEqual(['a', 'b']);
    expect(result.current.allVisibleSelected).toBe(true);
  });

  it('ends on a change of one row, on Clear and on a new filter', () => {
    const { result, rerender } = renderHook(({ key }) => useListSelection(['a', 'b'], key), {
      initialProps: { key: 'f1' },
    });
    act(() => result.current.selectMatching());
    act(() => result.current.toggle('a'));
    expect(result.current.matching).toBe(false);

    act(() => result.current.selectMatching());
    act(() => result.current.clear());
    expect(result.current.matching).toBe(false);
    expect(result.current.count).toBe(0);

    act(() => result.current.selectMatching());
    rerender({ key: 'f2' });
    expect(result.current.matching).toBe(false);
    // The rows stay selected: a filter change does not un-select a row.
    expect(result.current.count).toBe(2);
  });
});
