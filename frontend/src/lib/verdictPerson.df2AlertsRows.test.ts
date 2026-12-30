// The words in front of the reason of a person (AL-02 of the second visual
// dogfood of 1.6.2). The row said "analyst1 set the verdict: analyst1 set the
// verdict and gave no reason."
import { describe, expect, it } from 'vitest';
import { setByLead } from './verdictPerson';

describe('setByLead', () => {
  it.each([
    'analyst1 set the verdict and gave no reason.',
    'analyst1 set the verdict.',
    'Before analyst1 set the verdict, soc-ai wrote: The host asked for one file.',
  ])('adds no name to a sentence of the server that names the person: %s', (reason) => {
    expect(setByLead('analyst1', reason)).toBe('');
  });

  it('NEGATIVE CONTROL: names the person before a reason, and nobody for a verdict of soc-ai', () => {
    expect(setByLead('analyst1', 'The host runs this job each night and gave no reason.')).toBe('analyst1 set the verdict: ');
    expect(setByLead(null, 'The host asked for one file.')).toBe('');
  });
});
