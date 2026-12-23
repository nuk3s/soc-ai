// Walk 2026-12-12, state C: "Acknowledge this alert only" aborted, and the
// card printed the message of the server in red monospace. A message is a
// sentence for the analyst, so it renders in the error form of the card: sans,
// in the fault colour, as an alert. The words are the words of the server.
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { RecommendedAction } from '../lib/types';

vi.mock('../lib/api', () => ({
  getActionScope: vi.fn(() => new Promise(() => {})),
  getDismissScope: vi.fn(() => new Promise(() => {})),
  onNeedsYouChanged: () => () => {},
}));

import { ActionCard } from './ActionCard';

const ack: RecommendedAction = { id: 'a0', title: 'Acknowledge alert', tag: 'ack', rationale: 'Benign.' };
const MESSAGE = 'soc-ai did not acknowledge the alert. The audit trail refused the record of the write.';

function mount(decision: 'failed' | 'approved') {
  render(
    <ActionCard
      action={ack}
      index={0}
      invId="INV-1"
      decision={decision}
      message={MESSAGE}
      onExecute={vi.fn()}
      onDismiss={vi.fn()}
      onUndoDismiss={vi.fn()}
    />,
  );
}

describe('the message of a failed write on the action card', () => {
  it('renders in the error form of the card: sans, the fault colour, an alert', () => {
    mount('failed');
    const line = screen.getByRole('alert');
    expect(line.textContent).toBe(MESSAGE);
    expect(line.className).toContain('text-danger');
    expect(line.className).not.toContain('font-mono');
  });

  it('NEGATIVE CONTROL: a done write shows no error line', () => {
    mount('approved');
    expect(screen.queryByRole('alert')).toBeNull();
  });
});
