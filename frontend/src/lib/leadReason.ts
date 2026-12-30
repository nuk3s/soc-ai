import { firstSentence } from './text';
import type { HuntRow } from './types';

// The line that names the activity a lead hunt started on. The Hunts list
// reads the observations from the stored objective, and the Leads list reads
// them from the lead. Both use the text rules of this file (HHC-19).

/** The most observations that the server writes into the objective of a lead
 *  hunt (soc_ai/store/leads.py, objective_for). */
const OBJECTIVE_OBSERVATIONS_MAX = 12;

/** The verdict at the end of an alert observation: "<rule>: true positive at
 *  0.92" (soc_ai/hunting/sources.py). It is the verdict at the start of the
 *  hunt, and a later override does not change it. */
const FROZEN_VERDICT = /: (?:true positive|needs more info)(?: at \d\.\d+)?$/;

/** The fields that an analytic quotes after its count: "(1 document). threat:
 *  X; action: Y." They name the activity, so the line keeps them. */
const QUOTED_FIELDS = /\(\d+ (?:document|event)s?\)\. \S/;

/** A new value, up to the sentence after it. A name such as "Example Inc.
 *  Updater.exe" holds a stop (soc_ai/hunting/wording.py). */
const NEW_VALUE =
  /^new .+? for this host: .+?\.(?= (?:\d+ (?:document|event)s? in the last |None of the \d|\d+ of (?:the )?\d|The sweep saw it |The baseline holds ))/i;

/** A value that hosts gained in one sweep. The name can hold a stop too
 *  (soc_ai/hunting/wording.py, scope_sentence). */
const GAINED_VALUE = /^\d+ hosts? gained the .+? in one sweep\./;

/** A logon chain, up to the attempt. The second sentence names the new host
 *  (soc_ai/hunting/detectors/logon_chain.py). */
const LOGON_CHAIN = /^.+? received a session from .+? UTC\. .+?, and the attempt was (?:accepted|failed)\./;

/** A network outlier: the group, the score, then the features. The first
 *  feature tells two outliers of one host apart
 *  (soc_ai/hunting/estate_model/job.py). */
const OUTLIER =
  /^(.+? departs from learned group .+? hosts\.) Its network outlier score is .+?\. The group median is \S+\. (.+?\.) The peer median is /;

/** One observation in one line. The name of a rule stays whole, with no old
 *  verdict: a stop inside a name ends no sentence. A text with no stop at its
 *  end is a name too. A departure holds five sentences, and the line shows the
 *  first one (HHC-29). The forms above keep the words that tell two
 *  observations apart. The hour keeps the zone of the grid, because the
 *  baseline counts in local hours. */
export function observationLine(summary: string): string {
  const text = summary.trim();
  if (FROZEN_VERDICT.test(text)) return text.replace(FROZEN_VERDICT, '');
  if (QUOTED_FIELDS.test(text) || !/[.!?]$/.test(text)) return text;
  const outlier = OUTLIER.exec(text);
  if (outlier) return `${outlier[1]} ${outlier[2]}`;
  return (NEW_VALUE.exec(text) ?? GAINED_VALUE.exec(text) ?? LOGON_CHAIN.exec(text))?.[0] ?? firstSentence(text);
}

/** The line for the observations of a hunted lead: the first one, and how many
 *  there are. It claims no order. `whole` is false when the list can hold only
 *  a part of the observations, and the line then states no count. The count
 *  names its limit, because Needs you counts each observation of the lead and
 *  the two numbers read as a fault (dogfood 2026-12-27, P-11). Empty for no
 *  observation. */
export function observationsReason(summaries: readonly string[], whole = true): string {
  if (summaries.length === 0) return '';
  const first = observationLine(summaries[0]);
  if (summaries.length === 1) return `Hunted on: ${first}`;
  return whole ? `One of the ${summaries.length} observations that the hunt read: ${first}` : `One of the observations: ${first}`;
}

/** The observation that a lead hunt started on: the first one of the stored
 *  objective. Two lead hunts on one host read the same title and the same
 *  outcome, and only the hover of the link held the difference (panel, O9).
 *  The objective holds no times and a demo objective lists the oldest
 *  observation first, so the line claims no order. Empty for any other
 *  hunt. */
export function leadReason(h: Pick<HuntRow, 'objective'>): string {
  if (!/^\[lead \d+\] /.test(h.objective)) return '';
  const lines = h.objective.split('\n');
  const start = lines.indexOf('Observations:') + 1;
  if (start === 0) return '';
  const after = lines.slice(start);
  const end = after.findIndex((l) => !l.startsWith('- '));
  const observations = (end < 0 ? after : after.slice(0, end)).map((l) => l.slice(2));
  return observationsReason(observations, observations.length < OBJECTIVE_OBSERVATIONS_MAX);
}
