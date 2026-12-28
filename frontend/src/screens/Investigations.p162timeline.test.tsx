// L-08: the server starts one investigation of an alert at a time, so a press
// can skip an alert that another press took first.
import { describe, expect, it } from 'vitest';
import { rehuntSkipReason } from './Investigations';

describe('the reason of a skipped start', () => {
  it('states that an investigation of the alert is in progress', () => {
    expect(rehuntSkipReason('hunt_in_progress')).toBe('an investigation of the alert is in progress');
  });
});
