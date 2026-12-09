// Review N6: the receipt of an override showed for a second over the old
// verdict. A write now waits for the read that shows its result.
import { act, renderHook } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { useAwaitableReload } from './useAwaitableReload';

afterEach(() => vi.useRealTimers());

describe('useAwaitableReload', () => {
  it('settles when the read of the new key lands, and not before', async () => {
    const { result } = renderHook(() => useAwaitableReload());
    let done = false;
    let p!: Promise<void>;
    act(() => {
      p = result.current.reload().then(() => {
        done = true;
      });
    });
    expect(result.current.key).toBe(1);
    // A read of the old key is no answer (negative control).
    act(() => result.current.landed(0));
    await Promise.resolve();
    expect(done).toBe(false);
    act(() => result.current.landed(1));
    await p;
    expect(done).toBe(true);
  });

  it('settles after the time limit when no read lands', async () => {
    vi.useFakeTimers();
    const { result } = renderHook(() => useAwaitableReload(1000));
    let done = false;
    act(() => {
      void result.current.reload().then(() => {
        done = true;
      });
    });
    await act(async () => {
      vi.advanceTimersByTime(999);
    });
    expect(done).toBe(false);
    await act(async () => {
      vi.advanceTimersByTime(1);
    });
    expect(done).toBe(true);
  });
});
