// The actor and the time of the Dismiss of a failed investigation (owner,
// 2026-11-24). The Dismiss and its Undo stored no actor, and the dismissed
// line read "Dismissed." with no name and no time. The line now states the
// actor and the time that the server holds. A row dismissed before the store
// held an actor states the time alone. After a press, the line states the
// actor and the time of the answer of the press.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

const dismissInvestigationError = vi.hoisted(() => vi.fn());
const undoInvestigationErrorDismissal = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  dismissInvestigationError,
  undoInvestigationErrorDismissal,
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
}));

import { Investigation } from './Investigation';

const AT = '2026-11-24T10:02:41.120000+00:00';
const LATER = '2026-11-24T11:15:03+00:00';
const BY_CASEY = 'Dismissed by casey at 2026-11-24 10:02 UTC. Status does not count this investigation.';
const BY_CI = 'Dismissed by token:ci at 2026-11-24 11:15 UTC. Status does not count this investigation.';
const NO_ACTOR = 'Dismissed at 2026-11-24 10:02 UTC. Status does not count this investigation.';
const NO_TIME = 'Dismissed. Status does not count this investigation.';

const baseInv = (over: Partial<Inv>): Inv =>
  ({
    id: 'INV-DEAD',
    groupId: 'ev-dead',
    name: 'ET USER_AGENTS Example HTTP Client User-Agent',
    kind: 'suricata',
    host: '192.0.2.10',
    ip: '198.51.100.7',
    verdict: 'untriaged',
    conf: 0,
    rationale: '',
    summary: [{ t: 'text', v: '' }],
    status: 'error',
    elapsedLabel: '10m 0s',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

const view = (over: Partial<Inv> = {}, layout: 'page' | 'drawer' = 'page') => (
  <MemoryRouter>
    <Investigation inv={baseInv(over)} layout={layout} />
  </MemoryRouter>
);
const mount = (over: Partial<Inv> = {}, layout: 'page' | 'drawer' = 'page') => render(view(over, layout));

const line = () => screen.getByTestId('error-dismissed');
const undoButton = () => screen.queryByRole('button', { name: 'Undo the dismissal' });
const dismissButton = () => screen.queryByRole('button', { name: /^Dismiss/ });

beforeEach(() => {
  dismissInvestigationError.mockReset();
  undoInvestigationErrorDismissal.mockReset();
  undoInvestigationErrorDismissal.mockResolvedValue({
    ok: true,
    errorDismissed: false,
    errorDismissedAt: null,
    errorDismissedBy: null,
  });
});

describe('the dismissed line of a read', () => {
  it.each(['page', 'drawer'] as const)('names the actor and the time in UTC on the %s', (layout) => {
    mount({ errorDismissed: true, errorDismissedAt: AT, errorDismissedBy: 'casey' }, layout);
    expect(line()).toHaveTextContent(BY_CASEY);
    expect(undoButton()).toBeEnabled();
  });

  it('states the time alone for a row dismissed before the store held an actor', () => {
    mount({ errorDismissed: true, errorDismissedAt: AT, errorDismissedBy: null });
    expect(line()).toHaveTextContent(NO_ACTOR);
    expect(line()).not.toHaveTextContent('Dismissed by');
    expect(undoButton()).toBeEnabled();
  });

  it('NEGATIVE CONTROL: a page with no time keeps the line of before', () => {
    const { unmount } = mount({ errorDismissed: true });
    expect(line()).toHaveTextContent(NO_TIME);
    unmount();
    // An actor with no time states no actor: the line states no half fact.
    mount({ errorDismissed: true, errorDismissedBy: 'casey' });
    expect(line()).toHaveTextContent(NO_TIME);
    expect(line()).not.toHaveTextContent('casey');
  });

  it('states the actor in the Failed panel of a fallback', () => {
    mount({
      status: 'complete',
      verdict: 'needs_more_info',
      fallback: { hint: 'x' },
      errorDismissed: true,
      errorDismissedAt: AT,
      errorDismissedBy: 'casey',
    } as Partial<Inv>);
    const panel = screen.getByTestId('pipeline-error-panel');
    expect(within(panel).getByTestId('error-dismissed')).toHaveTextContent(BY_CASEY);
  });
});

describe('the dismissed line after a press', () => {
  it('states the actor and the time of the answer of the Dismiss', async () => {
    dismissInvestigationError.mockResolvedValue({
      ok: true,
      errorDismissed: true,
      errorDismissedAt: LATER,
      errorDismissedBy: 'token:ci',
    });
    mount();
    fireEvent.click(dismissButton()!);
    await waitFor(() => expect(line()).toHaveTextContent(BY_CI));
  });

  it('states the first actor when the server kept an earlier Dismiss', async () => {
    dismissInvestigationError.mockResolvedValue({
      ok: true,
      errorDismissed: true,
      errorDismissedAt: AT,
      errorDismissedBy: 'casey',
    });
    mount();
    fireEvent.click(dismissButton()!);
    await waitFor(() => expect(line()).toHaveTextContent(BY_CASEY));
  });

  it('NEGATIVE CONTROL: a Dismiss after an Undo states the new actor, not the actor of the read', async () => {
    dismissInvestigationError.mockResolvedValue({
      ok: true,
      errorDismissed: true,
      errorDismissedAt: LATER,
      errorDismissedBy: 'token:ci',
    });
    mount({ errorDismissed: true, errorDismissedAt: AT, errorDismissedBy: 'casey' });
    fireEvent.click(undoButton()!);
    await waitFor(() => expect(dismissButton()).toBeEnabled());
    expect(screen.queryByTestId('error-dismissed')).toBeNull();
    fireEvent.click(dismissButton()!);
    await waitFor(() => expect(line()).toHaveTextContent(BY_CI));
    expect(line()).not.toHaveTextContent('casey');
  });

  it('keeps the line of before when the answer holds no time', async () => {
    dismissInvestigationError.mockResolvedValue({ ok: true });
    mount();
    fireEvent.click(dismissButton()!);
    await waitFor(() => expect(line()).toHaveTextContent(NO_TIME));
  });

  it('keeps the actor and the time of the read when the Undo fails', async () => {
    undoInvestigationErrorDismissal.mockRejectedValue(new Error('The grid is down.'));
    mount({ errorDismissed: true, errorDismissedAt: AT, errorDismissedBy: 'casey' });
    fireEvent.click(undoButton()!);
    expect(await screen.findByText('The grid is down.')).toBeTruthy();
    expect(line()).toHaveTextContent(BY_CASEY);
  });
});
