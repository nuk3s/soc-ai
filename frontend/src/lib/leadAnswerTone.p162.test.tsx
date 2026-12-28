// HHC-01, decision D-39: the lead pill and the Hunts row read one rule with
// the hunt page (answerSetsTone). Verdicts that found no threat set the tone.
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { LeadStatePill } from '../components/LeadStatePill';
import type { Lead } from './api';

const lead = (over: Record<string, unknown> = {}) =>
  ({
    id: 4,
    status: 'open',
    hunt_id: 'H-1',
    hunt_status: 'complete',
    hunt_outcome: 'no_threat_confirmed',
    hunt_answer: 'Malicious: the activity answers the question.',
    entities: [['host', '192.0.2.10']],
    kinds: ['alert'],
    observations: [],
    ...over,
  }) as unknown as Lead;

describe('the pill of a lead whose verdicts found no threat', () => {
  it('reads the words and the tone of the verdicts', () => {
    render(<LeadStatePill lead={lead()} />);
    const pill = screen.getByTestId('lead-status');
    expect(pill).toHaveAttribute('data-label', 'Hunted · No threat confirmed');
    expect(pill).toHaveAttribute('data-tone', 'ok');
  });
});
