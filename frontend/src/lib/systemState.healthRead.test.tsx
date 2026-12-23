// Walk 2026-12-13, state 4b: the situation strip and the Operator mark read
// the shared system state. After a refused write they kept the old answer of
// GET /health for up to its poll interval. A write answer asks for a new read.
import { act, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('./api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./api')>()),
  getHealth: vi.fn(),
  getPreflight: vi.fn(),
}));

import { emitHealthChanged, getHealth, getPreflight } from './api';
import { SystemStateProvider, systemStateSentence, useSystemState } from './systemState';

function Sentence() {
  return <p data-testid="sentence">{systemStateSentence(useSystemState())}</p>;
}

const UP = { es: { ok: true, detail: 'ok' }, llm: { ok: true, detail: 'ok' }, so: { ok: true, detail: 'ok' }, pcap: null };

beforeEach(() => {
  vi.useFakeTimers();
  vi.mocked(getHealth).mockResolvedValue(UP as never);
  vi.mocked(getPreflight).mockResolvedValue({ failing: 0, warned: 0 } as never);
});

afterEach(() => {
  vi.useRealTimers();
  vi.clearAllMocks();
});

describe('the shared system state after a write', () => {
  it('reads health again when a write answers', async () => {
    render(
      <SystemStateProvider enabled>
        <Sentence />
      </SystemStateProvider>,
    );
    await act(async () => { await vi.advanceTimersByTimeAsync(0); });
    expect(getHealth).toHaveBeenCalledTimes(1);
    vi.mocked(getHealth).mockResolvedValue({
      ...UP,
      so: { ok: false, state: 'degraded', kind: 'writes_refused', detail: 'x' },
    } as never);
    act(() => emitHealthChanged());
    await act(async () => { await vi.advanceTimersByTimeAsync(0); });
    expect(getHealth).toHaveBeenCalledTimes(2);
    expect(screen.getByTestId('sentence').textContent).toContain('A write to the Security Onion API failed.');
  });
});
