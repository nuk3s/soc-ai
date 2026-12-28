// One name for each hand that starts an investigation or a hunt (visual
// dogfood of 1.6.2, HHC-17, AL-11 and WK-09). The pages printed the stored
// actor: "by system:hunt", "by auto-triage:scheduler", "by auto-hunt".
import { describe, expect, it } from 'vitest';
import { starterWords } from './huntBrief';
import { actorOf, isSystemActor } from './leadDecisions';
import { actorWords } from './personWords';

const MACHINES: [string, string][] = [
  ['auto-triage:scheduler', 'the automatic sweep'],
  // The sample data of the demo stores the actor with no part after it.
  ['auto-triage', 'the automatic sweep'],
  ['auto-triage:oracle-retry', 'the Oracle retry'],
  ['system:hunt', 'soc-ai'],
  ['system:campaign', 'soc-ai'],
  ['system:self-heal', 'soc-ai'],
  ['auto-hunt', 'soc-ai'],
  ['campaign-hunt', 'soc-ai'],
  ['hunt-catalog', 'soc-ai'],
  ['scheduler', 'soc-ai'],
];

describe('the words of the actor', () => {
  it.each(MACHINES)('%s reads "%s", and it is no person', (stored, words) => {
    expect(actorWords(stored)).toBe(words);
    expect(isSystemActor(stored)).toBe(true);
  });

  it('names the person of a sweep and of a backtest', () => {
    expect(actorWords('auto-triage:avery')).toBe('a sweep of avery');
    expect(actorWords('auto-triage:token:nightly')).toBe('a sweep of API token nightly');
    expect(actorWords('backtest:avery')).toBe('avery');
    for (const by of ['auto-triage:avery', 'backtest:avery']) expect(isSystemActor(by)).toBe(false);
  });

  it('NEGATIVE CONTROL: a person keeps the name', () => {
    for (const by of ['avery', 'hunter', 'scheduler2', 'systemone']) {
      expect(actorWords(by)).toBe(by);
      expect(isSystemActor(by)).toBe(false);
      expect(actorOf(by, 'soc-ai')).toBe(by);
    }
    expect(actorWords('token:nightly')).toBe('API token nightly');
    expect(isSystemActor('')).toBe(false);
    expect(isSystemActor(null)).toBe(false);
  });

  it('gives the header of a hunt the same words', () => {
    for (const by of ['auto-hunt', 'hunt-catalog', 'scheduler', 'campaign-hunt', 'system:hunt']) {
      expect(starterWords(by)).toBe('soc-ai');
    }
    expect(starterWords('avery')).toBe('avery');
  });
});
