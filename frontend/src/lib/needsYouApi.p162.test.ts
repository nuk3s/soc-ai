import { describe, expect, it } from 'vitest';
import { DISMISS_LEAVES_TEXT } from './dismissScope';
import { CLOSE_RULE_CLAUSE } from './leadDecisions';
import { HUNT_AGAIN_CLOSE } from './leadWords';

// Two sentences of the action cards of Needs you (dogfood of 1.6.3, NY-28).
describe('the words of two action cards', () => {
  it('states the leave of the investigation with no order of events', () => {
    // "You can undo it. The investigation then leaves Needs you." read as a
    // result of the undo.
    expect(DISMISS_LEAVES_TEXT).toBe('The investigation leaves Needs you.');
  });

  it('names what a threat finding is about', () => {
    expect(CLOSE_RULE_CLAUSE).toBe(
      'every threat finding of the hunt that names a machine, an address, a user or a domain has a verdict',
    );
    expect(HUNT_AGAIN_CLOSE).not.toMatch(/entity/i);
  });
});
