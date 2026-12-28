// The Dismiss confirm of the investigation page is right at the press (lab
// round 2026-11-22, X3 and X7). A true positive had two waiting actions. The
// analyst dismissed one, and the confirm of the other Dismiss read a flag of
// the loaded page: it stated nothing, and the press took the investigation
// out of Needs you. The confirm now asks the server when it opens.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { DismissTarget } from '../lib/api';
import type { Investigation as Inv, RecommendedAction } from '../lib/types';

// The store of the server: the actions that wait. The scope route reads it
// at each call, like the rule of the queue.
const waiting = new Set<number>();
const getDismissScope = vi.fn((actions: readonly DismissTarget[]) => {
  const left = [...waiting].filter((i) => !actions.some((a) => a.index === i));
  return Promise.resolve({ leaves: waiting.size > 0 && left.length === 0 ? ['INV-1'] : [] });
});

vi.mock('../lib/api', async (importOriginal) => {
  const real = await importOriginal<typeof import('../lib/api')>();
  return {
    ...real,
    getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
    getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
    getAbout: vi.fn().mockResolvedValue({}),
    getActionScope: vi.fn().mockResolvedValue(null),
    getDismissScope: (actions: readonly DismissTarget[]) => getDismissScope(actions),
    dismissAction: vi.fn((_id: string, index: number) => {
      waiting.delete(index);
      real.emitNeedsYouChanged();
      return Promise.resolve({ dismissed: true, by: 'analyst', at: '2026-11-22T10:00:00+00:00' });
    }),
    restoreAction: vi.fn((_id: string, index: number) => {
      waiting.add(index);
      real.emitNeedsYouChanged();
      return Promise.resolve({ dismissed: false, by: 'analyst', at: '2026-11-22T10:01:00+00:00' });
    }),
  };
});

import { Investigation } from './Investigation';
import { DISMISS_LEAVES_TEXT } from '../lib/dismissScope';

const escalate = (id: string, over: Partial<RecommendedAction> = {}): RecommendedAction => ({
  id,
  title: 'Escalate to case',
  tag: 'escalate',
  rationale: `Open a case (${id}).`,
  waits: true,
  ...over,
});

const inv = (actions: RecommendedAction[]): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'Rule',
    kind: 'suricata',
    host: '192.0.2.1',
    ip: '192.0.2.1',
    verdict: 'true_positive',
    conf: 0.9,
    rationale: 'Bad.',
    summary: [{ t: 'text', v: 'bad' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions,
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
  }) as Inv;

// The investigation page mounts the layout "page", and the Alerts drawer the
// layout "drawer". Both show the same action cards.
const mount = (actions: RecommendedAction[], layout: 'page' | 'drawer' = 'page') =>
  render(
    <MemoryRouter>
      <Investigation inv={inv(actions)} layout={layout} />
    </MemoryRouter>,
  );

const card = (index: number) => within(screen.getByTestId(`action-card-${index}`));

/** Open the Dismiss confirm of one card and wait for the read of the scope. */
async function openDismiss(index: number): Promise<HTMLElement> {
  fireEvent.click(card(index).getByRole('button', { name: 'Dismiss this action' }));
  const confirm = card(index).getByTestId('dismiss-confirm');
  await waitFor(() =>
    expect((card(index).getByRole('button', { name: /Confirm dismiss/ }) as HTMLButtonElement).disabled).toBe(false),
  );
  return confirm;
}

beforeEach(() => {
  waiting.clear();
  getDismissScope.mockClear();
});

describe('the Dismiss confirm of the investigation page', () => {
  it.each(['page', 'drawer'] as const)(
    'states the leave on the last Dismiss after an earlier Dismiss, layout %s',
    async (layout) => {
      waiting.add(0).add(1);
      mount([escalate('a0'), escalate('a1')], layout);
      // NEGATIVE CONTROL: the other action waits, so the first confirm states no leave.
      expect((await openDismiss(1)).textContent).not.toContain(DISMISS_LEAVES_TEXT);
      fireEvent.click(card(1).getByRole('button', { name: /Confirm dismiss/ }));
      await waitFor(() => expect(card(1).getByTestId('action-dismissed')).toBeTruthy());
      // No new read of the page arrives. The confirm of the last Dismiss is right.
      expect((await openDismiss(0)).textContent).toContain(DISMISS_LEAVES_TEXT);
    },
  );

  it('names the true positive that the question asks about (WK-19)', async () => {
    waiting.add(0);
    mount([escalate('a0')]);
    expect(await openDismiss(0)).toHaveTextContent('This investigation is a true positive.');
  });

  it('asks the server once for each open of a confirm, and never at the load of the page', async () => {
    waiting.add(0).add(1);
    mount([escalate('a0'), escalate('a1')]);
    await screen.findByTestId('action-card-1');
    expect(getDismissScope).not.toHaveBeenCalled();
    await openDismiss(1);
    expect(getDismissScope).toHaveBeenCalledTimes(1);
    expect(getDismissScope).toHaveBeenCalledWith([{ id: 'INV-1', index: 1 }]);
  });

  it('states no leave after an Undo makes the other action wait again', async () => {
    waiting.add(1);
    mount([
      escalate('a0', { dismissed: true, dismissedBy: 'analyst', waits: false }),
      escalate('a1'),
    ]);
    expect((await openDismiss(1)).textContent).toContain(DISMISS_LEAVES_TEXT);
    fireEvent.click(card(1).getByRole('button', { name: 'Cancel' }));
    fireEvent.click(card(0).getByRole('button', { name: /Undo/ }));
    await waitFor(() => expect(card(0).queryByTestId('action-dismissed')).toBeNull());
    expect((await openDismiss(1)).textContent).not.toContain(DISMISS_LEAVES_TEXT);
  });

  it('reads again when the queue changes while the confirm is open', async () => {
    waiting.add(0).add(1);
    mount([escalate('a0'), escalate('a1')]);
    const confirm = await openDismiss(0);
    expect(confirm.textContent).not.toContain(DISMISS_LEAVES_TEXT);
    // The other action leaves while this confirm is open.
    fireEvent.click(card(1).getByRole('button', { name: 'Dismiss this action' }));
    await waitFor(() =>
      expect((card(1).getByRole('button', { name: /Confirm dismiss/ }) as HTMLButtonElement).disabled).toBe(false),
    );
    fireEvent.click(card(1).getByRole('button', { name: /Confirm dismiss/ }));
    await waitFor(() => expect(confirm.textContent).toContain(DISMISS_LEAVES_TEXT));
  });
});
