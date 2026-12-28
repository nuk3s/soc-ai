// The card of a write on a run with no Security Onion alert (browser walk
// 2026-11-23, Q2). The card of a promoted lead read "Open one Security Onion
// case for this alert." and then "A promoted lead has no Security Onion
// alert to act on." The card now states no scope for a write whose rule says
// that no alert exists. The reason of the server stands alone.
import { render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { RecommendedAction } from '../lib/types';

const getActionScope = vi.fn();
const getDismissScope = vi.fn();
vi.mock('../lib/api', () => ({
  getActionScope: (...a: unknown[]) => getActionScope(...a),
  getDismissScope: (...a: unknown[]) => getDismissScope(...a),
  onNeedsYouChanged: () => () => undefined,
}));

import { ActionCard } from './ActionCard';

const PROMOTED_LEAD = 'A promoted lead has no Security Onion alert to act on.';
const NO_ALERT = 'The investigation names no Security Onion alert.';

const esc: RecommendedAction = { id: 'a1', title: 'Escalate to case', tag: 'escalate', rationale: 'Bad.' };
const ack: RecommendedAction = { id: 'a0', title: 'Acknowledge alert', tag: 'ack', rationale: 'Benign.' };

function mount(action: RecommendedAction, findingCase = false) {
  render(
    <ActionCard
      action={action}
      index={0}
      invId="INV-1"
      onExecute={vi.fn()}
      onDismiss={vi.fn()}
      onUndoDismiss={vi.fn()}
      findingCase={findingCase}
    />,
  );
}

beforeEach(() => {
  getActionScope.mockReset();
  getDismissScope.mockReset();
  getDismissScope.mockResolvedValue({ leaves: [] });
});

describe('the card of a write with no Security Onion alert', () => {
  it('states no scope "for this alert" on the escalate of a promoted lead', () => {
    mount({ ...esc, blockedReason: PROMOTED_LEAD, blockedCode: 'hunt_kind_no_so_target' });
    expect(screen.queryByTestId('action-scope')).toBeNull();
    expect(screen.queryByText(/for this alert/)).toBeNull();
    expect(screen.getByTestId('action-blocked').textContent).toBe(PROMOTED_LEAD);
    // The blocked write is no button: the reason states it (shell-f1).
    expect(screen.queryByRole('button', { name: /^Escalate to case$/ })).toBeNull();
    // NEGATIVE CONTROL: Dismiss stays on, so the analyst can decide.
    expect(screen.getByRole('button', { name: /Dismiss/ })).toBeEnabled();
  });

  it('states no scope "for this alert" on an acknowledge with no alert id', () => {
    mount({ ...ack, blockedReason: NO_ALERT, blockedCode: 'missing_alert_id' });
    expect(screen.queryByTestId('action-scope')).toBeNull();
    expect(screen.queryByText(/this alert/)).toBeNull();
    expect(screen.getByTestId('action-blocked').textContent).toBe(NO_ALERT);
    expect(getActionScope).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: a write blocked for another reason keeps its scope', () => {
    const reason = 'An analyst set the verdict to false positive.';
    mount({ ...esc, blockedReason: reason, blockedCode: 'analyst_verdict' });
    expect(screen.getByTestId('action-scope').textContent).toBe('Open one Security Onion case. soc-ai attaches the alerts of this rule on the same machines from the last 7 days.');
    expect(screen.getByTestId('action-blocked').textContent).toBe(reason);
  });

  it('NEGATIVE CONTROL: the open escalate of an alert keeps its scope', () => {
    mount(esc);
    expect(screen.getByTestId('action-scope').textContent).toBe('Open one Security Onion case. soc-ai attaches the alerts of this rule on the same machines from the last 7 days. The next step states the count.');
  });
});
