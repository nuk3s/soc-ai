import { describe, expect, it } from 'vitest';
import { impactWords } from './impactWords';
import { CHIP_IMPACT } from './tooltips';

describe('impactWords', () => {
  it('states the answer of the target below the stage Access, with no threat tone', () => {
    expect(impactWords('succeeded', 'reconnaissance')).toEqual({
      label: 'The scan got answers',
      title: 'The evidence shows that the target answered the scan. It shows no access.',
      tone: 'neutral',
    });
    expect(impactWords('succeeded', 'attempt')).toEqual({
      label: 'The target answered',
      title: 'The evidence shows that the target answered the attack. It shows no access.',
      tone: 'neutral',
    });
  });

  it.each(['access', 'action', 'movement', null, undefined] as const)(
    'NEGATIVE CONTROL: at the stage %s it keeps "Attack succeeded" and the threat tone',
    (stage) => {
      expect(impactWords('succeeded', stage)).toEqual({ ...CHIP_IMPACT.succeeded, tone: 'threat' });
    },
  );

  it.each(['attempted', 'unknown', 'none'] as const)('NEGATIVE CONTROL: %s keeps its words at each stage', (impact) => {
    for (const stage of ['reconnaissance', 'attempt', 'access', null] as const) {
      expect(impactWords(impact, stage)).toEqual({ ...CHIP_IMPACT[impact], tone: 'neutral' });
    }
  });

  it('gives null for an impact off the map', () => {
    expect(impactWords('other', 'attempt')).toBeNull();
  });
});
