// The flow chart said that the top bar, the sidebar and the page state one
// number. The bell has no number since decision D-30, and the sidebar counts
// the threat decisions only (visual dogfood 2, NY2-11).
import { describe, expect, it } from 'vitest';
import chart from '../assets/hunting-flow.svg?raw';
import { FLOW_SENTENCES } from '../components/HowThisFlows';
import { DEFINE_NEEDS_YOU } from './tooltips';

const COUNTS = 'The sidebar counts the threat decisions. The page counts the housekeeping decisions too.';

/** The lines of the chart, one string for each text element. */
const chartLines = [...chart.matchAll(/<text[^>]*>([^<]*)<\/text>/g)].map((m) => m[1]);

describe('the count of Needs you (NY2-11)', () => {
  it('says which decisions the sidebar and the page count', () => {
    expect(chartLines).toContain('Needs you: one list of decisions');
    expect(chartLines).toContain(COUNTS);
    expect(DEFINE_NEEDS_YOU.endsWith(COUNTS)).toBe(true);
  });

  it('claims no number that the bell, the sidebar and the page share', () => {
    for (const text of [...chartLines, ...FLOW_SENTENCES]) {
      expect(text).not.toMatch(/same number|one number|top bar/i);
    }
  });
});
