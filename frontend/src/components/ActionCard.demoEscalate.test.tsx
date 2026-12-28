// Final review F12, walker D7: the Needs you row of the demo accepts Escalate
// to case and shows the recorded result. The investigation page showed the
// same action off, with "The read-only demo blocks this action." The card now
// gives the same recorded press, and it sends no write.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { RecommendedAction } from '../lib/types';

const getActionScope = vi.fn();
const getDismissScope = vi.fn();
vi.mock('../lib/api', () => ({
  getActionScope: (...a: unknown[]) => getActionScope(...a),
  getDismissScope: (...a: unknown[]) => getDismissScope(...a),
  onNeedsYouChanged: () => () => undefined,
}));

import { DEMO_ACTION_NOTE, DEMO_DISMISS_NOTE, DEMO_ESCALATE_RESULT, DemoProvider } from '../lib/demo';
import { ActionCard } from './ActionCard';

const onDismiss = vi.fn();

const esc: RecommendedAction = {
  id: 'a0',
  title: 'Escalate to case',
  tag: 'escalate',
  rationale: 'Bad.',
  blockedReason: DEMO_ACTION_NOTE,
  blockedCode: 'demo_mode',
  waits: true,
};

function mount(action: RecommendedAction, demo: boolean) {
  const onExecute = vi.fn();
  onDismiss.mockReset();
  render(
    <DemoProvider demo={demo}>
      <ActionCard
        action={action}
        index={0}
        invId="INV-1"
        onExecute={onExecute}
        onDismiss={onDismiss}
        onUndoDismiss={vi.fn()}
        waitsBlocked
        primary
      />
    </DemoProvider>,
  );
  return onExecute;
}

beforeEach(() => {
  getActionScope.mockReset();
  getDismissScope.mockReset();
  getDismissScope.mockResolvedValue({ leaves: [] });
});

describe('the Escalate of the demo on the investigation page', () => {
  it('takes the press and shows the recorded result with no write', () => {
    const onExecute = mount(esc, true);
    expect(screen.queryByTestId('action-blocked')).toBeNull();
    const press = screen.getByRole('button', { name: 'Escalate to case' });
    expect(press).toBeEnabled();
    fireEvent.click(press);
    const confirm = screen.getByTestId('action-confirm');
    fireEvent.click(confirm.querySelector('button') as HTMLButtonElement);
    expect(onExecute).not.toHaveBeenCalled();
    expect(screen.getByTestId('action-demo-result').textContent).toBe(DEMO_ESCALATE_RESULT);
  });

  it('NEGATIVE CONTROL: another block keeps the write off', () => {
    mount({ ...esc, blockedReason: 'A case already holds this alert.', blockedCode: 'other' }, true);
    expect(screen.getByTestId('action-blocked')).toBeInTheDocument();
    expect(screen.queryByTestId('action-demo-result')).toBeNull();
  });
});

// The demo note of a Dismiss stood in red in the card "Escalate to case",
// above the Escalate that works, and it named no action.
describe('the Dismiss of the demo on the investigation page', () => {
  async function dismiss(demo: boolean) {
    mount(esc, demo);
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss this action' }));
    const press = screen.getByRole('button', { name: 'Confirm dismiss' });
    await waitFor(() => expect(press).toBeEnabled());
    fireEvent.click(press);
  }

  it('names the Dismiss in the neutral tone and sends no write', async () => {
    await dismiss(true);
    expect(onDismiss).not.toHaveBeenCalled();
    const note = screen.getByTestId('action-demo-result');
    expect(note.textContent).toBe(DEMO_DISMISS_NOTE);
    expect(note.className).toContain('text-dim');
    expect(screen.queryByRole('alert')).toBeNull();
    // The Escalate still takes its press.
    expect(screen.getByRole('button', { name: 'Escalate to case' })).toBeEnabled();
  });

  it('NEGATIVE CONTROL: a live deployment sends the Dismiss', async () => {
    await dismiss(false);
    expect(onDismiss).toHaveBeenCalledTimes(1);
    expect(screen.queryByTestId('action-demo-result')).toBeNull();
  });
});
