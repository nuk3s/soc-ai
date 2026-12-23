// Lane F, edit 8 (integration 2026-12-15): a press, an undo or a discard of
// a chat card makes each list page read its list again, and Needs you reads
// its count again.
import { act, renderHook } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { onNeedsYouChanged } from './api';
import { CHAT_ACTION_EVENT, emitChatActionDone, useChatActionRefresh } from './chatActions';

describe('the refresh of a page after a chat card', () => {
  it('calls the newest read of the page on each event', () => {
    const first = vi.fn();
    const second = vi.fn();
    const { rerender } = renderHook(({ read }) => useChatActionRefresh(read), { initialProps: { read: first } });
    act(() => {
      window.dispatchEvent(new CustomEvent(CHAT_ACTION_EVENT));
    });
    expect(first).toHaveBeenCalledTimes(1);
    rerender({ read: second });
    act(() => emitChatActionDone());
    expect(second).toHaveBeenCalledTimes(1);
    expect(first).toHaveBeenCalledTimes(1);
  });

  // NEGATIVE CONTROL: a page that left listens no more.
  it('stops listening when the page leaves', () => {
    const read = vi.fn();
    const { unmount } = renderHook(() => useChatActionRefresh(read));
    unmount();
    act(() => emitChatActionDone());
    expect(read).not.toHaveBeenCalled();
  });

  it('announces a change of Needs you with each card event', () => {
    const heard = vi.fn();
    const stop = onNeedsYouChanged(heard);
    try {
      emitChatActionDone();
      expect(heard).toHaveBeenCalledTimes(1);
    } finally {
      stop();
    }
  });
});
