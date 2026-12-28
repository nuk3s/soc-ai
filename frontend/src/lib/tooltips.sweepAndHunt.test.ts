// Dogfood of 1.6.2: the tooltip copy of HHC-16, HHC-14, HHC-15, HHC-33, CI-16,
// CI-25 and needs-you:obs-13. One thing has one name in each text.
import { describe, expect, it } from 'vitest';
import * as TIP from './tooltips';

describe('the tooltip copy', () => {
  it('names a hunt of a schedule, and compares a hunt with a hunt', () => {
    expect(TIP.DEFINE_SCHEDULE).toBe(
      'A schedule starts a hunt on its interval. Each hunt shows in the list above.',
    );
    expect(TIP.DIFF_STRIP).toBe('This hunt against the last complete hunt of the same objective.');
    expect(TIP.DIFF_NEW).toBe('Findings that this hunt reported and the last hunt did not.');
    expect(TIP.DIFF_PERSISTING).toBe('Findings that both hunts reported.');
    expect(TIP.DIFF_NOT_REPORTED).toBe(
      'Findings that the last hunt reported and this hunt did not. The activity can continue.',
    );
  });

  it('counts events on a timeline and in a lead', () => {
    expect(TIP.EVENT_CITED).toBe('The verdict cites this event.');
    expect(TIP.eventFindingTitle(2)).toBe('Finding 2 cites this event.');
    expect(TIP.LEADS_NOTE_AUTO_HUNT).toContain('a lead with no events.');
    expect(TIP.CHIP_LEFT_TO_YOU).toContain('a lead with no events.');
  });

  it('says that an item waits on you', () => {
    expect(TIP.DEFINE_VERDICT).toMatch(/malware alert waits on you\.$/);
    expect(TIP.THREAT_ACTIONS_WAIT).toBe(
      'Recommended actions wait on you. The link opens the newest investigation of this host.',
    );
  });

  it('names the automatic acknowledge as the Settings page does', () => {
    expect(TIP.DEFINE_VERDICT).toContain(
      'When the operator turns on the automatic acknowledge, soc-ai acknowledges a confident false positive.',
    );
    expect(TIP.DEFINE_VERDICT).not.toMatch(/auto-acknowledge/i);
  });

  it('counts the time for repeats in days', () => {
    expect(TIP.REPEATS_AFTER_CLOSE).toBe(
      'A true positive alert of a rule this lead held joins the closed lead for 8.6 days. It starts no hunt.',
    );
  });

  it('names soc-ai as the actor of a step', () => {
    expect(TIP.COUNT_STEPS).toBe('The steps soc-ai took, and the time the hunt spent.');
    expect(TIP.STEP_DETAIL).toBe('Open the step to read what soc-ai did.');
  });
});
