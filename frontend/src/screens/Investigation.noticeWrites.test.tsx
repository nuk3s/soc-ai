// Panel review of 1.6.2, F12, review round 1. The investigation of an ATTACK notice
// has the name of its note, so the settled bar writes to the notices with that note.
// The name was "zeek.notice", and the same press matched no alert.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
}));

import { Investigation } from './Investigation';

const NOTE = 'ATTACK::Discovery';

const NOTICE = {
  id: 'INV-1',
  groupId: 'ev-1',
  name: NOTE,
  kind: 'notice',
  host: '192.0.2.10',
  ip: '198.51.100.7',
  verdict: 'false_positive',
  conf: 0.8,
  rationale: 'r',
  summary: [{ t: 'text', v: 'evidence' }],
  status: 'complete',
  elapsedLabel: '1m',
  actions: [],
  timeline: [],
  nodes: [],
  edges: [],
  seedChat: [],
  fallback: null,
} as unknown as Inv;

/** The body of each group write that the console sent. */
const sent = () =>
  vi
    .mocked(fetch)
    .mock.calls.filter(([url]) => /\/alerts\/(ack|escalate)-group$/.test(String(url)))
    .map(([url, init]) => ({ path: String(url).replace(/^.*\/alerts\//, ''), body: JSON.parse(String(init?.body)) }));

beforeEach(() => {
  vi.stubGlobal(
    'fetch',
    vi.fn(() =>
      Promise.resolve(
        new Response(JSON.stringify({ acked: 1, escalated: 1, failed: 0, total: 1, capped: false }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
      ),
    ),
  );
  render(
    <MemoryRouter>
      <Investigation inv={NOTICE} layout="drawer" />
    </MemoryRouter>,
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('the settled bar of a notice investigation', () => {
  it('writes nothing before a press', () => {
    expect(sent()).toEqual([]);
  });

  it('acknowledges the notices with its note', async () => {
    // The count read takes the note and the type too.
    await waitFor(() => expect(screen.getByTestId('settled-ack')).toBeEnabled());
    const read = vi.mocked(fetch).mock.calls.map(([url]) => String(url)).find((url) => url.includes('/alerts/ack-group/scope'));
    expect(new URL(read!, 'http://x').searchParams.get('rule_name')).toBe(NOTE);
    expect(new URL(read!, 'http://x').searchParams.get('kind')).toBe('notice');
    fireEvent.click(screen.getByTestId('settled-ack'));
    await waitFor(() => expect(sent()).toHaveLength(1));
    expect(sent()[0]).toMatchObject({ path: 'ack-group', body: { rule_name: NOTE, kind: 'notice' } });
  });

  it('opens cases for the notices with its note', async () => {
    fireEvent.click(screen.getByRole('button', { name: /escalate to case/i }));
    fireEvent.click(screen.getByRole('button', { name: /confirm escalate/i }));
    await waitFor(() => expect(sent()).toHaveLength(1));
    expect(sent()[0]).toMatchObject({ path: 'escalate-group', body: { rule_name: NOTE, kind: 'notice' } });
  });
});
