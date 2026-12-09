// A mark keeps the epoch of its call. The mark updater read the epoch when
// React ran it. A Dismiss marked -1 after the read of its change landed, and
// React ran that update after the change of the Undo. The -1 took the epoch
// of the Undo and cancelled the +1 of the Undo: the header and the type
// filters of Needs you read 1 while the list held 2 (loaded run 2026-12-06).
import { act, renderHook, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('./api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./api')>()),
  getNeedsYouCount: vi.fn(),
}));

import { emitNeedsYouChanged, getNeedsYouCount, type NeedsYouCount } from './api';
import { useNeedsYouCount } from './needsYou';

const ONE: NeedsYouCount = {
  leads_needing_decision: 0,
  unread_shadow_hits: 0,
  untriaged_groups: 0,
  needs_more_info: 0,
  pending_actions: 1,
  investigations_waiting: 1,
  decisions: 1,
  threat_decisions: 1,
  housekeeping_decisions: 0,
  review: 0,
  total: 1,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
};

afterEach(() => vi.mocked(getNeedsYouCount).mockReset());

describe('a mark of the needs-you count', () => {
  it('keeps the epoch of its call when React runs the update after a later change', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue(ONE);
    const { result } = renderHook(() => useNeedsYouCount());
    await waitFor(() => expect(result.current.data?.investigations_waiting).toBe(1));
    // The read of the next change never lands.
    vi.mocked(getNeedsYouCount).mockReturnValue(new Promise(() => {}));
    // The landed read holds the decision already: its mark moves nothing.
    // The change after it comes in the same batch, before React runs the
    // update of the mark.
    act(() => {
      result.current.mark?.('investigations_waiting', -1);
      emitNeedsYouChanged();
    });
    expect(result.current.data?.investigations_waiting).toBe(1);
    // NEGATIVE CONTROL: a mark after the change moves the count.
    act(() => result.current.mark?.('investigations_waiting', -1));
    expect(result.current.data?.investigations_waiting).toBe(0);
  });
});
