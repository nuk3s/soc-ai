// The tone of a lead in Related objects (lane hunts-and-leads, P-09). The
// server sends the short words of the pill for a lead whose hunt ended.
import { describe, expect, it } from 'vitest';
import { relatedOutcomeTone } from './RelatedVerdicts';

describe('P-09: the tone of the short words of a lead', () => {
  it.each([
    ['Threat found', 'threat'],
    ['Threat confirmed', 'threat'],
    ['Earlier threat', 'threat'],
    ['No answer', 'waits'],
    ['Not confirmed', 'waits'],
    ['No threat', 'ok'],
    ['Hunt found no threat', 'neutral'],
    ['Hunt stopped', 'neutral'],
    ['Hunting', 'neutral'],
    ['Closed. The lead hunt found no threat.', 'neutral'],
  ])('%s reads %s, as the pill of the lead does', (words, tone) => {
    expect(relatedOutcomeTone(words, 'lead')).toBe(tone);
  });
  // The server sends these words for a lead with a true positive alert only.
  // A lead with no such alert reads "No threat".
  it('"No threat confirmed" is neutral on a lead and green on a hunt', () => {
    expect(relatedOutcomeTone('No threat confirmed', 'lead')).toBe('neutral');
    expect(relatedOutcomeTone('No threat confirmed', 'hunt')).toBe('ok');
  });
});
