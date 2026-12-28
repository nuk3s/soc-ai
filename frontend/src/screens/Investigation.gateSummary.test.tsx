// Review 1, D5: one summary line for the evidence checks. The page stated a
// check only when it changed the verdict, so a true positive at 0.91 on one
// tool call showed no word about the checks it passed.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
}));

import { Investigation } from './Investigation';

const SUMMARY =
  'The verdict passed the evidence check: 1 tool call returned data. It passed the citation check: 2 of 2 citations resolved. No check changed the verdict or the confidence.';

const fixture = (over: Partial<Inv>): Inv =>
  ({
    id: 'INV-1',
    groupId: 'doc-1',
    name: 'Webshell command',
    kind: 'alert',
    host: '10.20.0.20',
    ip: '10.20.0.50',
    verdict: 'true_positive',
    conf: 0.91,
    rationale: 'A request ran a command.',
    summary: [{ t: 'text', v: 'A request ran a command.' }],
    citations: [],
    status: 'complete',
    elapsedLabel: '7m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as unknown as Inv;

const mount = (over: Partial<Inv>) =>
  render(
    <MemoryRouter>
      <Investigation inv={fixture(over)} layout="page" />
    </MemoryRouter>,
  );

describe('the summary of the evidence checks', () => {
  it('shows the summary under the confidence', () => {
    mount({ gateSummary: SUMMARY });
    const line = screen.getByTestId('gate-summary');
    expect(line.textContent).toBe(`Checks: ${SUMMARY}`);
  });

  it('NEGATIVE CONTROL: an older server with no summary shows no line', () => {
    mount({});
    expect(screen.queryByTestId('gate-summary')).toBeNull();
  });

  it('NEGATIVE CONTROL: an analyst verdict shows no confidence and no summary', () => {
    mount({
      gateSummary: SUMMARY,
      resolution: { resolved_via: 'manual', resolved_by: 'ana', resolved_at: '2026-12-21T10:00:00Z' },
    } as Partial<Inv>);
    expect(screen.queryByTestId('gate-summary')).toBeNull();
  });

  // Panel 1.6.2, F4: the summary named the four calls with data and left out
  // the twelve that failed. A Needs more info verdict can have no summary.
  const NOTE = '12 reads of the grid failed. The verdict rests on an incomplete read.';

  it.each([SUMMARY, null])('states the failed reads of the grid, with the summary %s', (gateSummary) => {
    mount({ verdict: 'needs_more_info', gateSummary, gridNote: NOTE });
    expect(screen.getByTestId('grid-note')).toHaveTextContent(NOTE);
    expect(screen.getByTestId('grid-note').className).toContain('text-warn');
  });

  it('NEGATIVE CONTROL: a healthy grid adds no line', () => {
    mount({ gateSummary: SUMMARY, gridNote: null });
    expect(screen.queryByTestId('grid-note')).toBeNull();
  });
});
