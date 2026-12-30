// The pill of a lead after the second visual dogfood (lane
// hunts-and-leads). Every address is a documentation address.
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { Lead } from '../lib/api';
import { LeadStatePill } from './LeadStatePill';
import { waitsOnDecision } from './LeadsStrip';

const pill = (over: Record<string, unknown>, compact = false) => {
  const lead = { status: 'hunting', hunt_id: 'H-1', hunt_status: 'complete', hunt_outcome: 'clean', ...over };
  const { unmount } = render(<LeadStatePill lead={lead as never} compact={compact} />);
  const chip = screen.getByTestId('lead-status');
  const found = { words: chip.textContent, tone: chip.dataset.tone, label: chip.dataset.label };
  unmount();
  return found;
};
const CLOSED = { status: 'dismissed', dismissed_reason: 'hunt_clean' };

describe('HHC2-02, E-18: the pill of a lead with a true positive alert', () => {
  const VERDICTS = { hunt_outcome: 'no_threat_confirmed', hunt_outcome_label: 'No threat confirmed' };
  const ON_VERDICTS = { ...VERDICTS, status: 'promoted', closed_by_hunt_verdicts: true };
  it('names the hunt in the neutral tone', () => {
    const lead = { true_positive_alerts: 1 };
    expect(pill(lead)).toEqual({ words: 'Hunt found no threat', tone: 'neutral', label: 'Hunt found no threat' });
    expect(pill(lead, true)).toMatchObject({ words: 'Hunt found no threat', tone: 'neutral' });
  });
  it('names the hunt in the neutral tone on a closed lead', () => {
    expect(pill({ ...CLOSED, true_positive_alerts: 2 })).toMatchObject({ words: 'Closed · Hunt found no threat', tone: 'neutral' });
  });
  // The hunt stated a threat, and an investigation gave the finding the
  // verdict false positive. "Hunt found no threat" was false (review 2).
  it('states the verdicts of a hunt that stated a threat, in the neutral tone', () => {
    const lead = { ...VERDICTS, true_positive_alerts: 1 };
    const label = 'Hunted · No threat confirmed';
    expect(pill(lead)).toEqual({ words: label, tone: 'neutral', label });
    expect(pill(lead, true)).toEqual({ words: 'No threat confirmed', tone: 'neutral', label });
    expect(pill({ ...ON_VERDICTS, true_positive_alerts: 1 })).toEqual({
      words: 'Closed · No threat confirmed',
      tone: 'neutral',
      label: 'Closed. The lead hunt confirmed no threat.',
    });
  });
  it('NEGATIVE CONTROL: the verdicts keep the green chip on a lead with no such alert', () => {
    expect(pill(VERDICTS)).toMatchObject({ words: 'Hunted · No threat', tone: 'ok' });
    expect(pill(VERDICTS, true)).toMatchObject({ words: 'No threat', tone: 'ok' });
    expect(pill(ON_VERDICTS)).toMatchObject({ words: 'Closed · No threat', tone: 'ok' });
  });
  it.each([0, undefined])('NEGATIVE CONTROL: a lead with no such alert keeps the green chip (%s)', (true_positive_alerts) => {
    expect(pill({ true_positive_alerts })).toMatchObject({ words: 'Hunted · No threat', tone: 'ok' });
    expect(pill({ true_positive_alerts }, true)).toMatchObject({ words: 'No threat', tone: 'ok' });
    expect(pill({ ...CLOSED, true_positive_alerts })).toMatchObject({ words: 'Closed · No threat', tone: 'ok' });
  });
  it('NEGATIVE CONTROL: another outcome keeps its words and its tone', () => {
    expect(pill({ hunt_outcome: 'threats', true_positive_alerts: 1 }, true)).toMatchObject({ words: 'Threat found', tone: 'threat' });
    expect(pill({ hunt_outcome: 'no_answer', true_positive_alerts: 1 }, true).words).toBe('No answer');
    expect(pill({ hunt_threat_count: 1, true_positive_alerts: 1 }, true).words).toBe('Earlier threat');
  });
});

describe('P-09: the pill of a lead whose hunt investigates its findings', () => {
  it.each(['running', 'investigating'])('reads In progress, as the tab that lists the lead (%s)', (hunt_status) => {
    const lead = { hunt_status, hunt_outcome: hunt_status === 'running' ? null : 'investigating', hunt_threat_count: 1 };
    expect(pill(lead, true)).toEqual({ words: 'In progress', tone: 'info', label: 'In progress' });
    expect(pill(lead)).toMatchObject({ words: 'In progress', tone: 'info' });
    const row = { status: 'hunting', hunt_id: 'H-1', observations: [], ...lead } as unknown as Lead;
    expect(waitsOnDecision(row)).toBe(false);
  });
  it('NEGATIVE CONTROL: a hunt that ended is not in progress', () => {
    expect(pill({ hunt_status: 'interrupted', hunt_outcome: 'failed' }, true).words).toBe('Hunt stopped');
  });
});
