// Panel 1.6.2, M4: a confirm that took the place of its button left the focus
// on the body. The next Tab landed on the first control of the drawer, and
// after "Acknowledge this alert" on "Next".
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { useState } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { RecommendedAction } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getActionScope: vi.fn().mockResolvedValue({
    tool: 'ack_alert', scope: 'group', count: 2, hosts: 1, held: 0, rangeLabel: 'the last 7 days', sentence: 'S.',
  }),
}));

import { ActionCard, type ActionDecision } from './ActionCard';

const ESCALATE = { id: 'a0', tag: 'escalate', title: 'Escalate to case', rationale: 'A case.' } as RecommendedAction;
const ACK = { id: 'a0', tag: 'ack', title: 'Acknowledge alert', rationale: 'Benign.' } as RecommendedAction;

function Host({ action, end }: { action: RecommendedAction; end: ActionDecision }) {
  const [decision, setDecision] = useState<ActionDecision | undefined>();
  const [ask, setAsk] = useState<number | undefined>();
  return (
    <MemoryRouter>
      <button onClick={() => setAsk(1)}>From the chat</button>
      <ActionCard
        action={action}
        index={0}
        invId="INV-1"
        decision={decision}
        message={end === 'failed' ? 'It failed.' : undefined}
        confirmRequest={ask}
        onExecute={() => {
          setDecision('executing');
          setTimeout(() => setDecision(end), 0);
        }}
        onDismiss={() => {}}
        onUndoDismiss={() => {}}
      />
    </MemoryRouter>
  );
}

const button = (name: string) => screen.getByRole('button', { name });
const press = (name: string) => {
  const el = button(name);
  el.focus();
  fireEvent.click(el);
};
const card = () => screen.getByTestId('action-card-0');

afterEach(cleanup);

describe('the focus of the action card', () => {
  it.each([
    ['Escalate to case', 'action-confirm'],
    ['Dismiss this action', 'dismiss-confirm'],
  ])('%s: the focus goes to Cancel, and back to the button', (name, confirm) => {
    render(<Host action={ESCALATE} end="approved" />);
    press(name);
    expect(screen.getByTestId(confirm)).toBeTruthy();
    expect(button('Cancel')).toHaveFocus();
    fireEvent.click(button('Cancel'));
    expect(button(name)).toHaveFocus();
  });

  it('Escape closes the confirm only', () => {
    const drawer = vi.fn();
    window.addEventListener('keydown', drawer);
    render(<Host action={ESCALATE} end="approved" />);
    press('Escalate to case');
    fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    expect(screen.queryByTestId('action-confirm')).toBeNull();
    expect(button('Escalate to case')).toHaveFocus();
    expect(drawer).not.toHaveBeenCalled();
    // CONTROL: with no confirm open, the drawer gets the key.
    fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    expect(drawer).toHaveBeenCalledTimes(1);
    window.removeEventListener('keydown', drawer);
  });

  it('CONTROL: Escape in a control outside the card stays with that control', () => {
    render(<Host action={ESCALATE} end="approved" />);
    press('Escalate to case');
    button('From the chat').focus();
    fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    expect(screen.getByTestId('action-confirm')).toBeTruthy();
  });

  it.each<ActionDecision>(['approved', 'failed'])('a write that ends %s keeps the focus on the card', async (end) => {
    render(<Host action={ESCALATE} end={end} />);
    press('Escalate to case');
    press('Open the case');
    expect(card()).toHaveFocus();
    await waitFor(() => expect(screen.getByTestId(end === 'failed' ? 'action-error' : 'action-record')).toBeTruthy());
    expect(card()).toHaveFocus();
  });

  it('"Acknowledge this alert" leaves the focus on the card, and on no write button', async () => {
    render(<Host action={ACK} end="approved" />);
    await act(async () => {});
    press('Acknowledge this alert');
    expect(card()).toHaveFocus();
    await waitFor(() => expect(screen.getByTestId('action-record')).toBeTruthy());
    expect(card()).toHaveFocus();
    expect(card()).toHaveAccessibleName('Acknowledge alert');
  });

  it('a confirm that the chat opened gives the focus back to the chat', () => {
    const focus = vi.spyOn(HTMLElement.prototype, 'focus');
    render(<Host action={ESCALATE} end="approved" />);
    press('From the chat');
    expect(button('Cancel')).toHaveFocus();
    // The page scrolls the card into view. The focus must not jump there.
    expect(focus).toHaveBeenLastCalledWith({ preventScroll: true });
    fireEvent.click(button('Cancel'));
    expect(button('From the chat')).toHaveFocus();
    focus.mockRestore();
  });

  it('CONTROL: a card takes no focus when it shows', () => {
    render(<Host action={ESCALATE} end="approved" />);
    expect(document.body).toHaveFocus();
  });
});
