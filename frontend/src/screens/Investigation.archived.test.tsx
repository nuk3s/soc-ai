// The archive state on the page of an investigation (bulk plan, lane C).
// The read by id carries `archived`: who archived the investigation, when
// and why. The page states it and offers Restore, which goes through the
// bulk path: the preview of the one record and a press of `restore`. The
// control: a live investigation shows no archive line.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';
import { onNeedsYouChanged } from '../lib/api';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
}));
const bulk = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
}));
vi.mock('../lib/bulkApi', () => bulk);

import { Investigation } from './Investigation';

const inv = (over: Record<string, unknown> = {}): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'ET POLICY Old Rule',
    kind: 'suricata',
    host: '10.50.0.26',
    ip: '10.40.0.164',
    verdict: 'false_positive',
    conf: 0.85,
    rationale: 'The scan is the backup job.',
    summary: [{ t: 'text', v: 'The scan is the backup job.' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as unknown as Inv;

const ARCHIVED = { at: '2026-12-15T10:00:00Z', by: 'casey', reason: 'old_no_action' };

beforeEach(() => {
  for (const fn of Object.values(bulk)) fn.mockReset();
});
afterEach(cleanup);

describe('the archive state of an investigation', () => {
  it('states who archived it, when and why, and restores it through the bulk path', async () => {
    const reread = vi.fn();
    bulk.previewBulk.mockResolvedValue({
      token: 'tok-r',
      count: 1,
      total: 1,
      by_type: { investigation: 1 },
      plans: [{ verb: 'restore', applies: 1, alerts: null, alerts_known: true, writes_so: false, can_undo: false, skips: [], options: {} }],
    });
    bulk.executeBulk.mockResolvedValue({ press_id: 3, state: 'done', done: 1 });
    render(
      <MemoryRouter>
        <Investigation inv={inv({ archived: ARCHIVED })} layout="page" onVerdictApplied={reread} />
      </MemoryRouter>,
    );
    const banner = screen.getByTestId('archived-banner');
    expect(banner.textContent).toContain(
      'casey archived this investigation on 2026-12-15 10:00 UTC. Reason: Old, no action.',
    );
    fireEvent.click(screen.getByTestId('archived-restore'));
    await waitFor(() => expect(bulk.executeBulk).toHaveBeenCalledTimes(1));
    expect(bulk.previewBulk).toHaveBeenCalledWith({
      scope: 'investigations',
      ids: [{ type: 'investigation', id: 'INV-1' }],
    });
    expect(bulk.executeBulk).toHaveBeenCalledWith({ token: 'tok-r', verb: 'restore', expected: 1 });
    await waitFor(() => expect(reread).toHaveBeenCalled());
  });

  it('announces a change of Needs you after a Restore', async () => {
    const heard = vi.fn();
    const off = onNeedsYouChanged(heard);
    try {
      bulk.previewBulk.mockResolvedValue({
        token: 'tok-r',
        count: 1,
        total: 1,
        by_type: { investigation: 1 },
        plans: [{ verb: 'restore', applies: 1, alerts: null, alerts_known: true, writes_so: false, can_undo: false, skips: [], options: {} }],
      });
      bulk.executeBulk.mockResolvedValue({ press_id: 3, state: 'done', done: 1 });
      render(
        <MemoryRouter>
          <Investigation inv={inv({ archived: ARCHIVED })} layout="page" onVerdictApplied={vi.fn()} />
        </MemoryRouter>,
      );
      fireEvent.click(screen.getByTestId('archived-restore'));
      await waitFor(() => expect(bulk.executeBulk).toHaveBeenCalledTimes(1));
      await waitFor(() => expect(heard).toHaveBeenCalled());
    } finally {
      off();
    }
  });

  it('NEGATIVE CONTROL: a live investigation shows no archive line', () => {
    render(
      <MemoryRouter>
        <Investigation inv={inv({ archived: null })} layout="page" />
      </MemoryRouter>,
    );
    expect(screen.queryByTestId('archived-banner')).toBeNull();
  });
});
