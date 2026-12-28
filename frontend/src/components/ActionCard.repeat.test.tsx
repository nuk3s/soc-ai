// triage-16: the card body repeated the verdict headline word for word, and a
// tag word ("escalate") repeated the title. The card hides a rationale that
// repeats the headline and shows no tag word. A rationale that says more stays,
// because the owner values it as the most concise line (2026-05-08).
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { RecommendedAction } from '../lib/types';

vi.mock('../lib/api', () => ({
  getActionScope: vi.fn().mockResolvedValue(null),
  getDismissScope: vi.fn().mockResolvedValue({ leaves: [] }),
  onNeedsYouChanged: () => () => undefined,
}));

import { ActionCard, rationaleWithoutScope } from './ActionCard';

const HEADLINE = 'The cited payload is a confirmed exploit, so the request reached the server.';

function mount(action: RecommendedAction, headline?: string | string[]) {
  render(
    <MemoryRouter>
      <ActionCard
        action={action}
        index={0}
        invId="INV-1"
        onExecute={vi.fn()}
        onDismiss={vi.fn()}
        onUndoDismiss={vi.fn()}
        headline={headline}
      />
    </MemoryRouter>,
  );
}

describe('the action card body (triage-16)', () => {
  it('hides a rationale that repeats the headline, and keeps the effect sentence', () => {
    mount({ id: 'a0', title: 'Escalate to case', tag: 'escalate', rationale: `${HEADLINE.toUpperCase()} ` }, [
      'other text',
      HEADLINE,
    ]);
    expect(screen.queryByTestId('action-rationale')).toBeNull();
    expect(screen.getByTestId('action-scope').textContent).toBe('Open one Security Onion case. soc-ai attaches the alerts of this rule on the same machines from the last 7 days. The next step states the count.');
  });

  it('keeps a rationale that says more than the headline (negative control)', () => {
    mount({ id: 'a0', title: 'Escalate to case', tag: 'escalate', rationale: 'Open a case for the exploit requests.' }, HEADLINE);
    expect(screen.getByTestId('action-rationale').textContent).toBe('Open a case for the exploit requests.');
  });

  it('keeps the rationale when the page gives no headline', () => {
    mount({ id: 'a0', title: 'Acknowledge alert', tag: 'ack', rationale: HEADLINE });
    expect(screen.getByTestId('action-rationale').textContent).toBe(HEADLINE);
  });

  // The review after the build: an override wrote the effect into the
  // rationale, and the scope line under it stated it again.
  it('drops a rationale sentence that restates the scope line', () => {
    mount({
      id: 'a0',
      title: 'Escalate to case',
      tag: 'escalate',
      rationale: 'anonymous set the verdict to true positive. Open a Security Onion case for this alert.',
    });
    expect(screen.getByTestId('action-rationale').textContent).toBe('anonymous set the verdict to true positive.');
    expect(screen.getByTestId('action-scope').textContent).toBe('Open one Security Onion case. soc-ai attaches the alerts of this rule on the same machines from the last 7 days. The next step states the count.');
  });

  it('keeps a sentence that names more than the scope (negative control)', () => {
    expect(rationaleWithoutScope('Open a case for the exploit requests.', 'Open one Security Onion case for this alert.')).toBe(
      'Open a case for the exploit requests.',
    );
    expect(rationaleWithoutScope('Acknowledge the alert.', 'Acknowledge this alert in Security Onion.')).toBe('');
    expect(rationaleWithoutScope('Case the alert later.', 'Open one Security Onion case for this alert.')).toBe(
      'Case the alert later.',
    );
  });

  it('shows no tag word beside the title', () => {
    mount({ id: 'a0', title: 'Escalate to case', tag: 'escalate', rationale: 'r' }, HEADLINE);
    expect(screen.queryByText('escalate')).toBeNull();
    expect(screen.getAllByText('Escalate to case').length).toBeGreaterThan(0);
  });
});
