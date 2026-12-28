import { isSystemActor } from './leadDecisions';

/** The name of a caller as the server stores it, in words. A bearer token is
 *  stored as "token:<name>" (soc_ai/api/security.py identify_caller). */
export function personWords(name: string): string {
  return name.startsWith('token:') ? `API token ${name.slice(6)}` : name;
}

const SWEEP = 'auto-triage:';
const BACKTEST = 'backtest:';

/** Who started an investigation or a hunt, in words. The pages printed the
 *  stored actor: "by system:hunt", "by auto-triage:scheduler" (HHC-17, AL-11,
 *  WK-09). Display only: the server reads the prefix of the stored actor. */
export function actorWords(actor: string): string {
  if (actor === 'auto-triage' || actor === 'auto-triage:scheduler') return 'the automatic sweep';
  if (actor === 'auto-triage:oracle-retry') return 'the Oracle retry';
  if (isSystemActor(actor)) return 'soc-ai';
  if (actor.startsWith(SWEEP)) return `a sweep of ${personWords(actor.slice(SWEEP.length))}`;
  if (actor.startsWith(BACKTEST)) return personWords(actor.slice(BACKTEST.length));
  return personWords(actor);
}
