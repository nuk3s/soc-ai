// Audit 2026-12-22, walk-held-flows-6. The case of an escalate with no answer
// left the card after a reload, and "Retry" led the card as the primary
// button. The server states the case in `pendingNote`.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { RecommendedAction } from '../lib/types';

vi.mock('../lib/api', () => ({ getActionScope: vi.fn() }));

import { ActionCard } from './ActionCard';

const NOTE = 'An earlier escalate created case case-1, and the attach of the alert got no answer.';
const waiting: RecommendedAction = {
  id: 'a0',
  title: 'Escalate to case',
  tag: 'escalate',
  rationale: 'Bad.',
};

function mount(action: RecommendedAction, over: Partial<Parameters<typeof ActionCard>[0]> = {}) {
  render(
    <MemoryRouter>
      <ActionCard action={action} index={0} invId="INV-1" onExecute={vi.fn()} onDismiss={vi.fn()} onUndoDismiss={vi.fn()} {...over} />
    </MemoryRouter>,
  );
}
const classOf = (name: string) => screen.getByRole('button', { name }).className;

describe('ActionCard of an escalate with no answer', () => {
  it('names the case before a press, and the write is no primary button', () => {
    mount({ ...waiting, pendingNote: NOTE });
    expect(screen.getByTestId('action-pending-note')).toHaveTextContent(NOTE);
    expect(classOf('Escalate to case')).toBe(classOf('Dismiss this action'));
  });

  it('states the fact once beside the error of a press', () => {
    mount({ ...waiting, pendingNote: NOTE }, { decision: 'failed', message: 'Security Onion created case case-1.' });
    expect(screen.getByTestId('action-error')).toHaveTextContent('Security Onion created case case-1.');
    expect(screen.queryByTestId('action-pending-note')).toBeNull();
    expect(classOf('Retry')).toBe(classOf('Dismiss this action'));
  });

  it('NEGATIVE CONTROL: an escalate with no earlier press keeps its primary button', () => {
    mount(waiting);
    expect(screen.queryByTestId('action-pending-note')).toBeNull();
    expect(classOf('Escalate to case')).not.toBe(classOf('Dismiss this action'));
  });
});
