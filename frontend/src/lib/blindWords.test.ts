// Panel of 1.6.2, U4: "blind" was explained twice, with two meanings. Each text
// states the one shared sentence first, and then its own reason.
import { describe, expect, it } from 'vitest';
import { COVERAGE_TITLE } from '../components/AnalyticDrawer';
import { PROFILE_LEGEND } from '../components/BehaviouralProfile';
import { BLIND_NO_DATA, BLIND_RUN_TITLE } from './analyticRuns';
import { GLOSSARY } from './glossary';

describe('the word blind', () => {
  it('has one sentence in each text', () => {
    expect(BLIND_NO_DATA).toBe('soc-ai had no data to measure with.');
    expect(BLIND_RUN_TITLE).toMatch(/^Blind: soc-ai had no data to measure with\. The grid holds no event/);
    expect(COVERAGE_TITLE).toContain(`blind: ${BLIND_NO_DATA} The host has no baseline`);
    expect(PROFILE_LEGEND).toContain(`blind: ${BLIND_NO_DATA} No log source`);
    expect(GLOSSARY.find((e) => e.term === 'Blind')?.definition).toMatch(/^Blind means that soc-ai had no data to measure with\./);
  });
});
