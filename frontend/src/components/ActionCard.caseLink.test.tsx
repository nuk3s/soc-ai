// The result of a done escalate names its case as a link (range walk
// 2026-11-22, w5). The card read "soc-ai created case <id>" as plain text.
// The negative controls: a result with no case of the server stays plain
// text, and a case with no page reads as its id.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { RecommendedAction } from '../lib/types';

vi.mock('../lib/api', () => ({
  getActionScope: vi.fn(),
}));

import { ActionCard } from './ActionCard';

const URL = 'https://so.example.test/#/case/AbCdEfGhIjKlMnOpQrSt';
const DETAIL = 'soc-ai created case AbCdEfGhIjKlMnOpQrSt. The alert is attached to it and marked escalated.';
const done: RecommendedAction = {
  id: 'a0',
  title: 'Escalate to case',
  tag: 'escalate',
  rationale: 'Bad.',
  applied: true,
  appliedBy: 'analyst-1',
  appliedAt: '2026-11-22T20:50:00Z',
  appliedDetail: DETAIL,
};

function mount(action: RecommendedAction, over: Partial<Parameters<typeof ActionCard>[0]> = {}) {
  render(
    <MemoryRouter>
      <ActionCard
        action={action}
        index={0}
        invId="INV-1"
        onExecute={vi.fn()}
        onDismiss={vi.fn()}
        onUndoDismiss={vi.fn()}
        {...over}
      />
    </MemoryRouter>,
  );
}

describe('ActionCard result and its case', () => {
  it('links the case id of a done escalate to the case in Security Onion', () => {
    mount({ ...done, case: { id: 'AbCdEfGhIjKlMnOpQrSt', url: URL } });
    expect(screen.getByTestId('action-record')).toHaveTextContent('analyst-1 executed this action.2026-11-22 20:50 UTC');
    const result = screen.getByTestId('action-result');
    // The sentence stays whole around the link.
    expect(result.textContent).toBe(DETAIL);
    const link = within(result).getByRole('link', { name: 'AbCdEfGhIjKlMnOpQrSt' });
    expect(link).toHaveAttribute('href', URL);
    expect(link).toHaveAttribute('target', '_blank');
    expect(link.getAttribute('rel')).toContain('noopener');
  });

  it('links the case of the answer of a write that this tab made', () => {
    mount(
      { ...done, applied: false, appliedBy: null, appliedAt: null, appliedDetail: null, case: { id: 'AbCdEfGhIjKlMnOpQrSt', url: URL } },
      { decision: 'approved', message: DETAIL },
    );
    expect(within(screen.getByTestId('action-result')).getByRole('link', { name: 'AbCdEfGhIjKlMnOpQrSt' })).toHaveAttribute('href', URL);
  });

  it('offers Open the case when the result names no case id', () => {
    mount(
      { ...done, case: { id: 'AbCdEfGhIjKlMnOpQrSt', url: URL } },
      { decision: 'approved', message: 'Already executed. soc-ai did not repeat it.' },
    );
    const result = screen.getByTestId('action-result');
    expect(result).toHaveTextContent('Already executed. soc-ai did not repeat it.');
    expect(within(result).getByRole('link', { name: /Open the case/ })).toHaveAttribute('href', URL);
  });

  it('NEGATIVE CONTROL: no case of the server, no link', () => {
    mount(done);
    const result = screen.getByTestId('action-result');
    expect(result.textContent).toBe(DETAIL);
    expect(within(result).queryByRole('link')).toBeNull();
  });

  it('NEGATIVE CONTROL: a case with no page reads as its id', () => {
    mount({ ...done, case: { id: 'AbCdEfGhIjKlMnOpQrSt', url: null } });
    const result = screen.getByTestId('action-result');
    expect(result.textContent).toBe(DETAIL);
    expect(within(result).queryByRole('link')).toBeNull();
  });
});
