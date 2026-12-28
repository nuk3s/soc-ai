// Panel 1.6.2, M4: the focus of the confirms of the investigation page. The
// confirm of the settled bar took the place of its button and left the focus
// on the body. The confirm of a new investigation had no Tab order of its
// own, and its Escape also closed the drawer under it.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getAckGroupScope: vi.fn().mockResolvedValue({ scope: 'group', count: 2, sentence: 'S.' }),
  ackGroup: vi.fn().mockResolvedValue({ acked: 2, failed: 0, total: 2, capped: false }),
  escalateGroup: vi.fn().mockResolvedValue({ escalated: 1, failed: 0, total: 1, capped: false }),
}));

import { Investigation } from './Investigation';

const inv = (over: Partial<Inv> = {}): Inv =>
  ({
    id: 'INV-1', groupId: 'ev-1', name: 'ET SCAN Example', kind: 'suricata', host: '192.0.2.10', ip: '198.51.100.7',
    verdict: 'true_positive', conf: 0.8, rationale: 'r', summary: [{ t: 'text', v: 'evidence' }], status: 'complete',
    elapsedLabel: '1m', actions: [], timeline: [], nodes: [], edges: [], seedChat: [], fallback: null, ...over,
  }) as unknown as Inv;

const analyst = (): Inv =>
  inv({
    conf: 1,
    resolution: {
      original_verdict: 'false_positive', original_confidence: 0.8, resolved_at: '2026-10-19T03:10:00Z',
      resolved_by: 'alice', resolved_via: 'manual', user_note: null, evidence_message_ids: [],
    } as never,
  });

const mount = (i: Inv) =>
  render(
    <MemoryRouter>
      <Investigation inv={i} layout="drawer" onReHunt={vi.fn()} />
    </MemoryRouter>,
  );
const button = (name: string | RegExp) => screen.getByRole('button', { name });
const press = (el: HTMLElement) => {
  el.focus();
  fireEvent.click(el);
};
const key = (k: string, more = {}) => fireEvent.keyDown(document.activeElement!, { key: k, ...more });

const drawer = vi.fn();
beforeEach(() => {
  drawer.mockReset();
  window.addEventListener('keydown', drawer);
});
afterEach(() => {
  window.removeEventListener('keydown', drawer);
  cleanup();
});

describe('the confirm of the settled bar', () => {
  it('takes the focus on Cancel, and gives it back', () => {
    mount(inv());
    press(button('Escalate to case'));
    expect(button('Cancel')).toHaveFocus();
    fireEvent.click(button('Cancel'));
    expect(button('Escalate to case')).toHaveFocus();
  });

  it('keeps the count of the Acknowledge while the confirm opens and closes', async () => {
    mount(inv());
    await screen.findByRole('button', { name: 'Acknowledge rule · 2 alerts' });
    press(button('Escalate to case'));
    key('Escape');
    expect(button('Acknowledge rule · 2 alerts')).toBeEnabled();
  });

  it('Escape closes the confirm and not the drawer', () => {
    mount(inv());
    press(button('Escalate to case'));
    key('Escape');
    expect(screen.queryByTestId('settled-confirm')).toBeNull();
    expect(button('Escalate to case')).toHaveFocus();
    expect(drawer).not.toHaveBeenCalled();
  });

  it.each([
    ['an escalate', async () => { press(button('Escalate to case')); press(button('Confirm escalate')); }],
    ['an acknowledge', async () => { press(await screen.findByRole('button', { name: 'Acknowledge rule · 2 alerts' })); }],
  ])('keeps the focus on the bar after %s', async (_name, write) => {
    mount(inv());
    await write();
    await waitFor(() => expect(screen.getByTestId('settled-msg')).toBeTruthy());
    expect(screen.getByTestId('settled-bar')).toHaveFocus();
  });
});

describe('the confirm of a new investigation', () => {
  it('takes the focus, keeps Tab inside and gives the focus back', () => {
    mount(analyst());
    const opener = button('Investigate again');
    press(opener);
    const cancel = button('Keep the analyst verdict');
    const start = button('Replace the analyst verdict');
    expect(cancel).toHaveFocus();
    start.focus();
    key('Tab');
    expect(cancel).toHaveFocus();
    key('Tab', { shiftKey: true });
    expect(start).toHaveFocus();
    // The drawer moves a Tab outside its own order back into itself.
    expect(drawer).not.toHaveBeenCalled();
    fireEvent.click(cancel);
    expect(opener).toHaveFocus();
  });

  it('Escape closes the confirm and not the drawer', () => {
    mount(analyst());
    press(button('Investigate again'));
    key('Escape');
    expect(screen.queryByRole('button', { name: 'Keep the analyst verdict' })).toBeNull();
    expect(drawer).not.toHaveBeenCalled();
    // CONTROL: the next Escape reaches the drawer.
    key('Escape');
    expect(drawer).toHaveBeenCalledTimes(1);
  });
});
