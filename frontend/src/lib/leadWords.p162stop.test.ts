// The words of a lead whose hunt stopped (visual dogfood of 1.6.2, HHC-18).
import { describe, expect, it } from 'vitest';
import { huntOnRecordWords, leadHuntResult, leadHuntSentence, leadRowSentence } from './leadWords';

type RowLead = Parameters<typeof leadRowSentence>[0] & Parameters<typeof leadHuntResult>[0];

const lead = (over: Partial<RowLead> = {}): RowLead => ({
  hunt_id: 'H-1',
  hunt_status: 'complete',
  hunt_outcome: 'not_confirmed',
  hunt_outcome_label: 'Did not confirm a threat · 1 finding needs more info',
  hunt_answer: 'Malicious: the traffic of 192.0.2.10 to 192.0.2.20 answers the question of the hunt.',
  entities: [['host', '192.0.2.10']],
  kinds: ['alert'],
  observations: [],
  ...over,
});

describe('a hunt that stopped before it finished (HHC-18, D-22)', () => {
  const stopped = (status: string, steps: number, cause: string, over: Partial<RowLead> = {}) => {
    const l = lead({
      hunt_status: status,
      hunt_outcome: 'failed',
      hunt_outcome_label: 'Could not run',
      hunt_answer: '',
      newest_hunt: { id: 'H-1', status, outcome: 'failed', started_at: null, steps, cause },
      ...over,
    });
    return leadRowSentence(l, leadHuntResult(l));
  };

  it('states how and why it stopped', () => {
    expect(stopped('error', 5, 'The hunt could not read the grid.')).toBe(
      'Stopped with an error after 5 steps. The hunt could not read the grid.',
    );
    expect(stopped('error', 0, 'The model gateway refused the connection.')).toBe(
      'Could not run. The model gateway refused the connection.',
    );
  });

  it('states one stop one time', () => {
    expect(stopped('cancelled', 3, 'A cancel request stopped this hunt before it finished.')).toBe('Cancelled after 3 steps.');
    expect(stopped('interrupted', 1, 'A service restart stopped this hunt before it finished.')).toBe('Interrupted after 1 step.');
    expect(stopped('error', 2, 'The hunt ended in an error.')).toBe('Stopped with an error after 2 steps.');
    // With no step the label names no stop, so the cause stays.
    expect(stopped('cancelled', 0, 'A cancel request stopped this hunt before it finished.')).toBe(
      'Could not run. A cancel request stopped this hunt before it finished.',
    );
  });

  it('keeps an earlier threat', () => {
    expect(stopped('error', 5, 'The hunt could not read the grid.', { hunt_threat_count: 1 })).toBe(
      'Stopped with an error after 5 steps. The hunt could not read the grid. An earlier hunt found a threat.',
    );
  });

  it('claims no steps for a server that sends no newest hunt', () => {
    expect(stopped('error', 0, '', { newest_hunt: undefined })).toBe('The hunt stopped before it finished.');
  });

  it('gives the cause on the lead page too', () => {
    expect(
      leadHuntSentence({
        hunts: [{ status: 'error', outcome: 'failed', started_at: null, steps: 5, cause: 'The hunt could not read the grid.' }],
      }),
    ).toBe('The newest lead hunt stopped with an error after 5 steps. The hunt could not read the grid.');
  });

  it('says "could not run" on the record of a hunt with no step only', () => {
    const h = { status: 'error', outcome: 'failed', started_at: null };
    expect(huntOnRecordWords({ ...h, steps: 5 }, 'earlier')).toBe('The earlier lead hunt stopped before it finished');
    expect(huntOnRecordWords({ ...h, steps: 0 }, 'earlier')).toBe('The earlier lead hunt could not run');
  });
});
