// The subject of a hit and of a lead is "a machine, an address, a user or a
// domain" in a definition (visual dogfood 2, NY2-12, decision E-12). A line of
// a chart box has 240 px, so the chart has a short form.
import { describe, expect, it } from 'vitest';
import chart from '../assets/hunting-flow.svg?raw';
import { FLOW_ALT } from '../components/HowThisFlows';
import { GLOSSARY } from './glossary';
import { DEFINE_HIT, DEFINE_HUNT, DEFINE_LEAD } from './tooltips';

const SUBJECT = 'a machine, an address, a user or a domain';

/** The lines of the chart, one string for each text element. */
const chartLines = [...chart.matchAll(/<text[^>]*>([^<]*)<\/text>/g)].map((m) => m[1]);
const glossary = (term: string) => GLOSSARY.find((e) => e.term === term)?.definition ?? '';

describe('the subject of a hit and of a lead (NY2-12)', () => {
  it.each([
    ['DEFINE_HIT', DEFINE_HIT],
    ['DEFINE_LEAD', DEFINE_LEAD],
    ['DEFINE_HUNT', DEFINE_HUNT],
    ['FLOW_ALT', FLOW_ALT],
    ['the glossary entry Lead', glossary('Lead')],
    ['the glossary entry Observation', glossary('Observation')],
  ])('%s names the four subjects', (_, text) => {
    expect(text).toContain(SUBJECT);
    expect(text).not.toMatch(/\bentit(y|ies)\b/i);
  });

  it('has the short form on the lines of the chart', () => {
    const joined = chartLines.join('\n');
    expect(joined).toContain('One match of one analytic\non one machine, address,\nuser or domain.');
    expect(joined).toContain('Observations on one machine,\naddress, user or domain.');
    expect(joined).toContain(
      'soc-ai investigates each threat finding that names a machine,\n' +
        'an address, a user or a domain, unless a campaign holds it',
    );
    expect(joined).not.toMatch(/\bentit(y|ies)\b/i);
  });

  it('keeps each sentence of the changed definitions at 25 words or fewer', () => {
    for (const text of [DEFINE_HIT, DEFINE_LEAD, DEFINE_HUNT]) {
      for (const sentence of text.split(/(?<=\.)\s+/)) {
        expect(sentence.split(/\s+/).length, sentence).toBeLessThanOrEqual(25);
      }
    }
  });
});
