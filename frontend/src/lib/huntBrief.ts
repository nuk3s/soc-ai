// ---------------------------------------------------------------------------
// The words of the brief at the top of the hunt page.
//
// The owner read a lead hunt on production and could not tell what the hunt
// asked, what it found or what waited on him (2026-11-24). The page printed
// the threat count sentence three times in its first screen, and the alert
// that formed the lead sat 5,000 px down. The brief answers three questions in
// one framed block: why soc-ai hunted, what the hunt found, and what waits on
// the analyst. Every sentence of it comes from this file, so a test reads the
// words without a render.
// ---------------------------------------------------------------------------

import {
  OPEN_AN_INVESTIGATION,
  findingInvestigation,
  huntVerdictCounts,
  type FlowFinding,
  type FlowHunt,
  type FlowStep,
} from './flowSteps';
import { findingCardId } from './huntGraph';
import {
  type HuntOutcomeKey,
  OUTCOME_LABELS,
  huntOutcome,
  huntStopLabel,
  outcomeLabel,
  threatCountSentence,
  verdictLabel,
} from './labels';
import {
  ASSESSMENT_LABEL,
  LEAD_OUTCOME_WORDS,
  assessmentOfText,
  eventWindow,
  leadSeenSentence,
  opposesVerdicts,
  type DatedObservation,
} from './leadWords';
import { actorWords } from './personWords';
import { plural } from './plural';
import { firstSentence, objectiveHeadline } from './text';
import { utcStamp, utcWindow } from './timeRange';
import type { HuntAssessment, HuntDetailData, HuntFinding, HuntStatus } from './types';

// The id of the card of a finding. The map and "What waits on you" link to it.
export { findingCardId };
export { ASSESSMENT_LABEL };

// ── The actors ──────────────────────────────────────────────────────────────

// The actor the catalog sweep loop stamps on every hunt it records
// (`SWEEP_ACTOR` in soc_ai/hunting/sweep.py). The page reads it for the
// rendering that is specific to a spec-authored hunt: no model call, no steps,
// and a finding detail split at the seam the composer writes.
export const CATALOG_ACTOR = 'hunt-catalog';
/** The actor of a hunt that soc-ai started on a change of a campaign. */
export const CAMPAIGN_ACTOR = 'campaign-hunt';

/** The hand that started a hunt, in screen words. The type of the hunt names
 *  the schedule and the catalog, so each machine actor reads as soc-ai. */
export function starterWords(startedBy: string): string {
  return actorWords(startedBy);
}

// ── The type of a hunt ──────────────────────────────────────────────────────

export type HuntType = 'lead' | 'campaign' | 'scheduled' | 'catalog' | 'manual';

/** The type of a hunt in words. The meta line of the brief states it. */
export const HUNT_TYPE_WORDS: Record<HuntType, string> = {
  lead: 'Lead hunt',
  campaign: 'Campaign hunt',
  scheduled: 'Scheduled hunt',
  catalog: 'Catalog hunt',
  manual: 'Manual hunt',
};

type TypeFacts = {
  kind: string;
  starter?: string | null;
  startedBy?: string | null;
  leadId?: number | null;
};

/** The type of a hunt. The server sends `starter`, the class that started the
 *  hunt, and it decides. A server that sends none leaves the stored kind. A
 *  catalog run is stored as `triggered`, and a campaign hunt as `campaign`,
 *  which the TypeScript kind does not name. */
export function huntType(h: TypeFacts): HuntType {
  switch (h.starter) {
    case 'campaign':
      return 'campaign';
    case 'lead':
      return 'lead';
    case 'catalog':
      return 'catalog';
    case 'schedule':
      return 'scheduled';
    case 'analyst':
      // A catalog sweep records its hunt with the default starter. The actor
      // and the kind still name it.
      if (h.startedBy === CATALOG_ACTOR || h.kind === 'triggered') return 'catalog';
      if (h.kind === 'lead' || h.leadId != null) return 'lead';
      return h.kind === 'scheduled' ? 'scheduled' : 'manual';
    default:
      break;
  }
  if (h.kind === 'campaign' || h.startedBy === CAMPAIGN_ACTOR) return 'campaign';
  if (h.kind === 'lead' || h.leadId != null) return 'lead';
  if (h.startedBy === CATALOG_ACTOR || h.kind === 'triggered') return 'catalog';
  if (h.kind === 'scheduled') return 'scheduled';
  return 'manual';
}

// ── The meta line ───────────────────────────────────────────────────────────

/** The actor the server sends for a hunt with no recorded starter. */
const NO_ACTOR = '\u2014';

/** One part of the meta line. A `mono` part is a time and reads in the mono face. */
export interface MetaPart {
  /** The word before the value: "started", "by". */
  label?: string;
  value: string;
  mono?: boolean;
}

/** The parts of the meta line under the title: the type, the start time in
 *  UTC, the elapsed time and the starter. "Lead hunt · started 2026-11-24
 *  20:40 UTC · 3m 50s · by auto-hunt". A manual hunt names its starter in
 *  "Why soc-ai hunted", so the line leaves the starter out there. */
export function huntMetaParts(
  h: TypeFacts & Pick<HuntDetailData, 'ts' | 'elapsedLabel' | 'startedBy'>,
): MetaPart[] {
  const type = huntType(h);
  const parts: MetaPart[] = [{ value: HUNT_TYPE_WORDS[type] }];
  const at = h.ts ? new Date(h.ts) : null;
  if (at && !Number.isNaN(at.getTime())) parts.push({ label: 'started', value: utcStamp(h.ts), mono: true });
  if (h.elapsedLabel) parts.push({ value: h.elapsedLabel, mono: true });
  const by = (h.startedBy ?? '').trim();
  if (type !== 'manual' && by && by !== NO_ACTOR) parts.push({ label: 'by', value: starterWords(by) });
  return parts;
}

/** The short name of a hunt whose title is too long for the top bar: its
 *  type and its start, "Manual hunt 2026-10-01 11:26 UTC". The bar showed the
 *  raw id (review 2026-12-07, hunt-y9). No label is cut. */
export function huntShortName(h: TypeFacts & Pick<HuntDetailData, 'ts'>): string {
  const type = HUNT_TYPE_WORDS[huntType(h)];
  const at = h.ts ? new Date(h.ts) : null;
  return at && !Number.isNaN(at.getTime()) ? `${type} ${utcStamp(h.ts)}` : type;
}

/** The meta line as one string, the way a reader reads it. */
export function huntMetaLine(h: Parameters<typeof huntMetaParts>[0]): string {
  return huntMetaParts(h)
    .map((p) => (p.label ? `${p.label} ${p.value}` : p.value))
    .join(' · ');
}

// ── The outcome ─────────────────────────────────────────────────────────────

/** The finding that records a failed query and nothing else. The catalog
 *  composer titles it "<analytic>: could not run". It has no severity to act
 *  on, no evidence to promote and no behaviour to draft from. */
export function isRunFailure(f: Pick<HuntFinding, 'title' | 'category'>): boolean {
  return f.category === 'visibility_gap' && /: could not run$/.test(f.title);
}

/** The outcome the server sent (lib/labels.ts huntOutcome), or the same rule
 *  over the report when an older server sent none. */
export function pageOutcome(
  data: Pick<HuntDetailData, 'status' | 'findings' | 'outcome'>,
): HuntOutcomeKey {
  const sent = huntOutcome(data);
  if (sent) return sent;
  const findings = data.findings;
  if (findings.some((f) => (f.category ?? 'threat') === 'threat')) return 'threat_found';
  if (findings.length > 0 && findings.every(isRunFailure)) return 'could_not_run';
  if (findings.length > 0 && findings.every((f) => f.category === 'visibility_gap')) {
    return 'no_answer';
  }
  return 'no_threat';
}

/** The outcomes whose chip reads the short label. The server label of these
 *  carries the threat count sentence, and the support line states it once. */
const SHORT_LABEL: ReadonlySet<HuntOutcomeKey> = new Set<HuntOutcomeKey>([
  'threats_confirmed',
  'no_threat_confirmed',
  'not_confirmed',
  'investigating',
]);

/** The label of the outcome chip. A hunt that stopped reads the words of the
 *  list, the lead page and the campaign fold: "Stopped with an error after 14
 *  steps". An outcome from the verdicts reads a short label. Any other
 *  outcome reads the server label.
 *
 *  A true positive confirms a finding, and the chip says so: "1 threat
 *  finding confirmed". The chip read "Threats confirmed" in red over a bottom
 *  line that said "suspicious but not confirmed malicious", for a hunt whose
 *  one finding was a probe that got no reply (owner, 2026-11-24). */
export function outcomeChipLabel(
  outcome: HuntOutcomeKey,
  serverLabel?: string | null,
  stopped?: { status?: string | null; steps?: number | null } | null,
  confirmed?: number | null,
): string {
  const stop = stopped ? huntStopLabel(stopped) : null;
  if (stop) return stop;
  if (outcome === 'threats_confirmed' && confirmed && confirmed > 0) {
    return `${confirmed} threat finding${confirmed === 1 ? '' : 's'} confirmed`;
  }
  if (SHORT_LABEL.has(outcome)) return OUTCOME_LABELS[outcome].label;
  return serverLabel || outcomeLabel(outcome);
}

/** The outcomes whose support line counts the threat findings. */
export const COUNTED: ReadonlySet<HuntOutcomeKey> = new Set<HuntOutcomeKey>([
  'threat_found',
  'threats_confirmed',
  'no_threat_confirmed',
  'not_confirmed',
]);

/** The outcomes where the hunt tested its objective. Only these carry a
 *  confidence. A hunt that did not test it has nothing to be confident in. A
 *  hunt that states a suspicion tested it. */
export const TESTED: ReadonlySet<HuntOutcomeKey> = new Set<HuntOutcomeKey>([
  'threat_found',
  'no_threat',
  'suspicious',
  'threats_confirmed',
  'no_threat_confirmed',
  'not_confirmed',
]);

/** The words beside the confidence ring. The number belongs to the conclusion
 *  of the hunt, and the chip states the verdicts (HHC-09). */
export const HUNT_CONFIDENCE_LABEL = 'confidence of the hunt';
/** The hover text of the confidence beside the outcome chip. */
export const HUNT_CONFIDENCE_TITLE = 'The confidence of the model in the conclusion of this hunt, from 0 to 1.';

type CountFacts = Pick<
  HuntDetailData,
  | 'status'
  | 'findings'
  | 'outcome'
  | 'outcome_label'
  | 'findingsTotal'
  | 'findingsConfirmed'
  | 'findingsFalsePositive'
  | 'threatFindingCount'
  | 'steps'
>;

/** The threat count sentence of a hunt, "3 confirmed · 1 needs more info · of
 *  4 threat findings", or null when the outcome counts no threat finding. */
export function threatCounts(data: CountFacts): string | null {
  const outcome = pageOutcome(data);
  const threats =
    data.threatFindingCount ??
    data.findings.filter((f) => (f.category ?? 'threat') === 'threat' && !isRunFailure(f)).length;
  // The counts of the flow strip and of the finding cards: a hunt that the
  // server did not plan counts the verdicts on its cards (hunt-f1). The
  // total is the count of threat findings of the strip. The plan count of the
  // server can hold observation findings, and the line read "of 2 threat
  // findings" on a hunt with none (review 2026-12-06, hunt-w1).
  const counts = huntVerdictCounts(data as FlowHunt);
  const total = Math.max(threats, counts.threatFindings);
  if (total <= 0 || !COUNTED.has(outcome)) return null;
  return threatCountSentence({ ...counts, threatFindings: total });
}

/** The findings by type, in words: "4 findings: 1 threat finding, 1
 *  visibility gap, 2 observations." A list of one type names the type alone:
 *  "2 threat findings." The count is the count of the finding cards. */
export function findingsByType(findings: readonly Pick<HuntFinding, 'title' | 'category'>[]): string {
  if (findings.length === 0) return 'The hunt reported no findings.';
  let threat = 0;
  let gap = 0;
  let observation = 0;
  let failed = 0;
  for (const f of findings) {
    if (isRunFailure(f)) failed += 1;
    else if (f.category === 'visibility_gap') gap += 1;
    else if (f.category === 'observation') observation += 1;
    else threat += 1;
  }
  const parts = [
    threat > 0 ? plural(threat, 'threat finding') : null,
    gap > 0 ? plural(gap, 'visibility gap') : null,
    observation > 0 ? plural(observation, 'observation') : null,
    failed > 0 ? plural(failed, 'query that could not run', 'queries that could not run') : null,
  ].filter((p): p is string => p !== null);
  if (parts.length === 1) return `${parts[0]}.`;
  return `${plural(findings.length, 'finding')}: ${parts.join(', ')}.`;
}

/** The support line under the answer: the findings by type, then the threat
 *  count sentence of a counted outcome. A hunt whose every finding is a threat
 *  finding states the count sentence alone, because "2 threat findings."
 *  before "of 2 threat findings" states one count twice. */
export function supportLine(data: CountFacts): string {
  const counts = threatCounts(data);
  // The chip states "Could not run", and the findings of the hunt are the
  // queries that could not run. "1 query that could not run." said it a
  // third time on one screen (review 2026-12-06, hunt-w9).
  if (
    !counts &&
    pageOutcome(data) === 'could_not_run' &&
    data.findings.length > 0 &&
    data.findings.every((f) => isRunFailure(f))
  ) {
    return '';
  }
  const byType = findingsByType(data.findings);
  if (!counts) return byType;
  const allThreats =
    data.findings.length > 0 &&
    data.findings.every((f) => (f.category ?? 'threat') === 'threat' && !isRunFailure(f));
  // "Verdicts" is the word of the flow strip for the same sentence.
  return allThreats ? `Verdicts: ${counts}.` : `${byType} Verdicts: ${counts}.`;
}

// ── The answer of the hunt and the verdicts ─────────────────────────────────
//
// The server lets the verdicts of the investigations of the threat findings
// decide the outcome of a complete hunt (soc_ai/hunting/outcome.py
// public_outcome). So a hunt that answers "No malicious indication" gets the
// outcome threats_confirmed when one finding of it is a true positive. The
// brief read "1 threat finding confirmed" in red over the answer "No
// malicious indication" (review 2026-12-05, finding hunt-1). The brief then
// stated the answer on a grey chip, and the Hunts row showed a confirmed
// threat as no threat (round 3, H8). Now the verdicts keep the chip in both
// directions (decision D-39), and the brief names the answer of the hunt as
// its source: "Hunt answer: No malicious indication: ...". The outcome code
// does not change.

/** The assessment that the hunt states: the field of the report, else the
 *  opening words of its narrative, else null. */
export function statedAssessment(data: Pick<HuntDetailData, 'assessment' | 'narrative'>): HuntAssessment | null {
  return data.assessment ?? assessmentOfText(narrativePlain(data.narrative));
}

/** The answer of a hunt whose verdicts claim the opposite assessment. */
export interface AnswerSplit {
  /** The assessment that the hunt states. */
  assessment: HuntAssessment;
  /** The confirmed verdict that the brief states in the answer size, above
   *  the hunt answer (seam X2). Null when the verdicts found no threat. */
  confirmed: StatedVerdict | null;
}

/** The verdicts of the investigations as the large sentence of the brief. */
export interface StatedVerdict {
  /** "The investigation of finding F1 confirmed a threat.", or "The verdict
   *  of finding F1 is true positive." for a verdict of a person. */
  sentence: string;
  /** The investigation to link, when one investigation holds the verdict. */
  investigationId: string | null;
  /** "The threat has severity low.", or "" when no finding states one. */
  severity: string;
}

const SEVERITY_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

/** The confirmed verdict of a hunt whose answer denies a threat: one
 *  sentence for the answer size, the investigation to link, and the severity
 *  for the support line. The Lead 22 hunt showed a red chip over "Hunt
 *  answer: No malicious indication", and only the dim support line said that
 *  an investigation confirmed a threat (seam X2). A verdict that a person set
 *  is no result of the investigation, so the sentence then states the verdict
 *  alone (HHC-09). */
export function confirmedVerdict(findings: readonly FlowFinding[], confirmed?: number | null): StatedVerdict {
  const tp = findings
    .map((f, i) => ({ f, i, inv: findingInvestigation(f) }))
    .filter(({ f, inv }) => isSubject(f) && inv?.verdict === 'true_positive');
  if (tp.length === 0) {
    const n = Math.max(1, confirmed ?? 1);
    return { sentence: `An investigation confirmed ${plural(n, 'threat finding')}.`, investigationId: null, severity: '' };
  }
  const ids = [...new Set(tp.map(({ inv }) => inv?.id).filter((id): id is string => Boolean(id)))];
  const one = tp.length === 1;
  const names = findingsPhrase(tp.map(({ i }) => i));
  const sentence = tp.some(({ f }) => f.verdictBy)
    ? `The ${one ? 'verdict' : 'verdicts'} of ${names} ${one ? 'is' : 'are'} true positive.`
    : ids.length > 1
      ? `The investigations of ${names} confirmed threats.`
      : `The investigation of ${names} confirmed a threat.`;
  const top = tp
    .map(({ f }) => (f.severity ?? '').toLowerCase())
    .filter((s) => s in SEVERITY_RANK)
    .sort((a, b) => SEVERITY_RANK[b] - SEVERITY_RANK[a])[0];
  const severity = top ? (one ? `The threat has severity ${top}.` : `The highest severity is ${top}.`) : '';
  return {
    sentence,
    investigationId: ids.length === 1 ? ids[0] : null,
    severity,
  };
}

/** The verdicts of a hunt that did not confirm a threat, as one statement:
 *  "The investigation of finding F1 needs more info." The brief printed the
 *  replaced text of the hunt, "Malicious: ...", in its largest size under the
 *  chip "Did not confirm a threat" (dogfood 2026-12-25, HHC-03). */
export function notConfirmedVerdict(findings: readonly FlowFinding[]): StatedVerdict {
  const open = findings
    .map((f, i) => ({ f, i, inv: findingInvestigation(f) }))
    .filter(({ f, inv }) => isSubject(f) && !(inv?.status === 'complete' && inv.verdict && SETTLED.has(inv.verdict)));
  const judged = open.filter(({ inv }) => inv?.status === 'complete' && inv.verdict);
  const rest = open.filter((o) => !judged.includes(o));
  const ids = [...new Set(judged.map(({ inv }) => inv?.id).filter((id): id is string => Boolean(id)))];
  const parts: string[] = [];
  if (judged.length > 0) {
    const names = findingsPhrase(judged.map(({ i }) => i));
    parts.push(
      ids.length > 1 ? `The investigations of ${names} need more info.` : `The investigation of ${names} needs more info.`,
    );
  }
  if (rest.length > 0) {
    const names = findingsPhrase(rest.map(({ i }) => i));
    parts.push(`${sentenceCase(names)} ${rest.length === 1 ? 'has' : 'have'} no verdict yet.`);
  }
  return {
    sentence: parts.join(' ') || 'The investigations of the threat findings did not confirm a threat.',
    investigationId: ids.length === 1 ? ids[0] : null,
    severity: '',
  };
}

/** The dim line of a hunt that stated a threat and whose verdicts are all
 *  false positives: "The hunt stated malicious. The investigation found a
 *  false positive." A person can replace the verdict of an investigation that
 *  found something else. The line then states the verdict and names no
 *  investigation: "The verdict of the finding is false positive." (HHC-09). */
export function clearedSentence(stated: 'malicious' | 'suspicious', findings: readonly FlowFinding[]): string {
  const subjects = findings.filter(isSubject);
  if (subjects.some((f) => f.verdictBy)) {
    const verdicts = subjects.length > 1 ? 'verdicts of the findings are' : 'verdict of the finding is';
    return `The hunt stated ${stated}. The ${verdicts} false positive.`;
  }
  const ids = new Set(subjects.map((f) => findingInvestigation(f)?.id).filter(Boolean));
  const found = subjects.length > 1 ? 'found false positives' : 'found a false positive';
  return `The hunt stated ${stated}. The ${ids.size > 1 ? 'investigations' : 'investigation'} ${found}.`;
}

/** clearedSentence of a hunt, or null when its verdicts replaced no threat. */
export function clearedLine(
  data: Pick<HuntDetailData, 'assessment' | 'narrative' | 'findings'>,
  outcome: HuntOutcomeKey | null,
): string | null {
  if (outcome !== 'no_threat_confirmed') return null;
  const stated = statedAssessment(data);
  return stated === 'malicious' || stated === 'suspicious'
    ? clearedSentence(stated, data.findings as FlowFinding[])
    : null;
}

/** One line for each verdict that a person set by hand: "avery set the
 *  verdict of finding F1 to true positive at 2026-12-25 21:40 UTC." Findings
 *  that share one investigation share its line (HHC-09). */
export function personVerdictLines(findings: readonly HuntFinding[]): string[] {
  const acts = new Map<string, { by: string; verdict: string; at: string | null; ordinals: number[] }>();
  findings.forEach((f, i) => {
    const inv = findingInvestigation(f as FlowFinding);
    if (!inv?.verdict || !f.verdictBy) return;
    const act = acts.get(inv.id) ?? { by: f.verdictBy, verdict: inv.verdict, at: f.verdictAt ?? null, ordinals: [] };
    act.ordinals.push(i);
    acts.set(inv.id, act);
  });
  return [...acts.values()].map(
    ({ by, verdict, at, ordinals }) =>
      `${askerWords(by)} set the verdict of ${findingsPhrase(ordinals)} to ${verdictLabel(verdict).toLowerCase()}` +
      `${at ? ` at ${utcStamp(at)}` : ''}.`,
  );
}

/** True when a person set the verdict of a threat finding. The confidence of
 *  the hunt then says nothing about the result, so its ring does not show. */
export function personDecided(findings: readonly HuntFinding[]): boolean {
  return personVerdictLines(findings.filter((f) => isSubject(f as FlowFinding))).length > 0;
}

/** The answer split of a hunt: the verdicts decide its outcome, and the hunt
 *  states the opposite assessment. Null when the two do not contradict, when
 *  the outcome is no verdict outcome, or when the hunt states no assessment. */
export function answerSplit(
  data: Pick<HuntDetailData, 'assessment' | 'narrative' | 'findings' | 'findingsConfirmed'>,
  outcome: HuntOutcomeKey | null,
): AnswerSplit | null {
  if (!outcome) return null;
  const stated = statedAssessment(data);
  if (!stated || !opposesVerdicts(outcome, stated)) return null;
  return {
    assessment: stated,
    confirmed:
      outcome === 'threats_confirmed'
        ? confirmedVerdict(data.findings as FlowFinding[], data.findingsConfirmed)
        : null,
  };
}

/** The support line of a hunt whose brief states the verdicts above it: the
 *  findings by type, then the severity. The verdicts show once (seam X2). A
 *  hunt whose every finding is a threat finding needs no count by type. */
export function splitSupportLine(
  data: Pick<HuntDetailData, 'findings'>,
  split: { confirmed: Pick<StatedVerdict, 'severity'> | null },
): string {
  const allThreats =
    data.findings.length > 0 &&
    data.findings.every((f) => (f.category ?? 'threat') === 'threat' && !isRunFailure(f));
  const severity = split.confirmed?.severity ?? '';
  return (allThreats ? severity : `${findingsByType(data.findings)} ${severity}`).trim();
}

// ── The narrative ───────────────────────────────────────────────────────────

/** The label that the gate writes at the start of its window line
 *  (_WINDOW_LINE_MARK of soc_ai/hunting/outcome.py). */
const WINDOW_LINE_MARK = '**Confirmed activity in the window.**';
const WINDOW_LINE =
  /^soc-ai holds (\d+ true positive verdicts?) from the window of this hunt that this report does not name: ([\s\S]+)\. Read the report below against them\.$/;

/** The paragraph of the window line as it is stored. Empty with no line. */
export function windowParagraph(narrative: string | null | undefined): string {
  return (narrative ?? '').split('\n\n').find((p) => p.startsWith(WINDOW_LINE_MARK)) ?? '';
}

/** The window line of the gate and the answer of the model. The gate puts one
 *  paragraph before the text of a model that names no true positive of the
 *  window (soc_ai/hunting/earlier.py all_clear_line). The brief took that
 *  paragraph as the answer of the hunt, and the answer was not in the block
 *  (dogfood 2026-12-25, HHC-02). A hunt that read nothing has its banner before
 *  the line, and the banner stays in the answer. The stored narrative does not
 *  change. */
export function splitWindowLine(narrative: string | null | undefined): { window: string | null; answer: string } {
  const text = narrative ?? '';
  const paragraph = windowParagraph(text);
  if (!paragraph) return { window: null, answer: text };
  const line = paragraph.slice(WINDOW_LINE_MARK.length).trim();
  const m = line.match(WINDOW_LINE);
  const words = m ? `${m[1]}. ${m[2]}.` : line.replace(/\s*Read the report below against them\.$/, '');
  return {
    window: words ? `Also in this time range: ${words}` : null,
    answer: text
      .split('\n\n')
      .filter((p) => p !== paragraph)
      .join('\n\n'),
  };
}

/** The answer of the model as plain text, with no window line. The narrative
 *  of a model hunt is Markdown, and a mark such as "**" or "#" is no word. */
function narrativePlain(narrative: string | null | undefined): string {
  return splitWindowLine(narrative)
    .answer.replace(/^\s*#{1,6}\s+.*$/gm, '')
    .replace(/^\s*(?:[-*+]|\d+\.|>)\s+/gm, '')
    .replace(/\*\*|__|`/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

/** The first sentence of the narrative, as plain text. */
export function narrativeLead(narrative: string | null | undefined): string {
  return firstSentence(narrativePlain(narrative));
}

/** The first two sentences of the narrative, as plain text: the opening
 *  that the bottom line states. A narrative of one sentence gives that one. */
export function narrativeOpening(narrative: string | null | undefined): string {
  const plain = narrativePlain(narrative);
  const first = firstSentence(plain);
  const rest = plain.slice(first.length).trim();
  if (!rest) return first;
  return `${first} ${firstSentence(rest)}`;
}

/** Whether the narrative holds more than its opening. The section "Narrative"
 *  shows only then: one text twice on one page reads as two facts. */
export function narrativeHasMore(narrative: string | null | undefined): boolean {
  return narrativePlain(narrative).length > narrativeOpening(narrative).length;
}

// The one sentence a stopped hunt shows. An error carries the stored reason.
// A cancel and a restart are their own reason, so the stored text is not
// needed to say them.
export function stopSentence(status: HuntStatus | undefined, narrative?: string | null): string {
  if (status === 'cancelled') return 'A cancel request stopped this hunt before it finished.';
  if (status === 'interrupted') return 'A service restart stopped this hunt before it finished.';
  return splitWindowLine(narrative).answer.trim() || 'The hunt ended in an error. The server recorded no reason.';
}

// ── Why soc-ai hunted ───────────────────────────────────────────────────────

/** The first paragraph of an objective: the text up to the first line break.
 *  A lead and a campaign objective start with "[lead 6] " or "[campaign 3] ",
 *  and the mark goes. */
export function objectiveParagraph(objective: string): string {
  return objectiveHeadline(objective).replace(/^\[(?:lead|campaign) \d+\]\s+/, '');
}

const CATALOG_HEAD =
  /^\[catalog\]\s+(?<spec>[^\s:]+):\s+(?<title>.+?)(?:\s+\((?<since>[^()]+?)\s*(?:→|->|\bto\b)\s*(?<until>[^()]+?)\))?\s*$/;
const RELATIVE = /^now-(\d+)([mhd])$/;

/** The window of a catalog objective in words, the server rule
 *  (soc_ai/hunting/hunt_words.py window_phrase): "now-1440m" to "now" reads
 *  "the last 24 h". Any other window reads its dates. */
function catalogWindow(since: string, until: string): string {
  const m = since.trim().match(RELATIVE);
  if (m && until.trim() === 'now') {
    const minutes = Number(m[1]) * { m: 1, h: 60, d: 1440 }[m[2] as 'm' | 'h' | 'd'];
    // One unit reads with no count: "the last hour" (HHC-52).
    if (minutes === 60) return 'the last hour';
    if (minutes === 1) return 'the last minute';
    if (minutes % 1440 === 0 && minutes > 1440) return `the last ${minutes / 1440} days`;
    if (minutes % 60 === 0) return `the last ${minutes / 60} h`;
    return `the last ${minutes} min`;
  }
  return `the window ${since.trim().slice(0, 10)} to ${until.trim().slice(0, 10)}`;
}

/** The analytic and the window of a catalog objective, the head the server
 *  builds: "[catalog] <spec_id>: <title> (since → until)". Null for another
 *  objective. The server splits it the same way (hunt_words.catalog_parts). */
export function catalogHead(objective: string): { specId: string; title: string; window: string | null } | null {
  const m = objectiveHeadline(objective).match(CATALOG_HEAD);
  if (!m?.groups) return null;
  const { spec, title, since, until } = m.groups;
  return { specId: spec, title: title.trim(), window: since && until ? catalogWindow(since, until) : null };
}

/** 'The catalog analytic "Kerberoasting" ran for the last 24 h.' The title of
 *  an analytic is often a sentence, so the quotes mark where it ends. */
export function catalogSentence(objective: string, title?: string | null): string {
  const head = catalogHead(objective);
  const name = head?.title || (title ?? '').replace(/, last \d+ (?:h|min|days)$/, '').trim();
  if (!name) return 'A catalog analytic ran.';
  return head?.window
    ? `The catalog analytic "${name}" ran for ${head.window}.`
    : `The catalog analytic "${name}" ran.`;
}

/** The person who asked a manual hunt, for "{starter} asked:". */
export function askerWords(startedBy: string | null | undefined): string {
  const by = (startedBy ?? '').trim();
  if (!by || by === NO_ACTOR || by === 'anonymous') return 'An analyst';
  return starterWords(by);
}

/** "a, b and c". */
function andList(parts: readonly string[]): string {
  if (parts.length <= 1) return parts.join('');
  return `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`;
}

/** The facts of a lead that the brief reads. */
export interface BriefLead {
  id: number;
  entities: readonly (readonly string[])[];
  kinds: readonly string[];
  observations: readonly (DatedObservation & {
    kind: string;
    kind_label?: string | null;
    summary: string | null;
  })[];
  /** The hunts on the lead, with the start of each. */
  hunts?: readonly { id: string; started_at: string | null }[];
}

/** "Lead 6 on 192.0.2.10.", the head of the lead part and the text of its link. */
export function leadHead(lead: Pick<BriefLead, 'id' | 'entities'>): string {
  const keys = lead.entities.map((e) => e[1]).filter((k): k is string => !!k);
  return keys.length ? `Lead ${lead.id} on ${andList(keys)}.` : `Lead ${lead.id}.`;
}

/** One observation that formed the lead, as one line of the brief. */
export interface ObservationLine {
  /** The type label: "Triaged alert", "New outbound port". */
  type: string;
  /** The summary the server wrote. An alert summary holds the rule name and the verdict. */
  summary: string;
  /** The event time in UTC. */
  at: string;
}

/** The sort time of an observation: the end of its event window, else the
 *  event time, else the record time (lib/leadWords.ts observationSortTime). */
function sortTime(o: DatedObservation): number {
  const at = eventWindow(o)?.end ?? o.observed_at ?? o.born_at;
  const t = at ? Date.parse(at) : Number.NaN;
  return Number.isFinite(t) ? t : 0;
}

/** The type label of an observation in sentence case: the server writes
 *  "alert" and "off hours". */
function typeWords(o: { kind: string; kind_label?: string | null }): string {
  const words = (o.kind_label ?? '').trim() || o.kind.replace(/_/g, ' ');
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function eventAt(o: DatedObservation): string {
  const w = eventWindow(o);
  if (w) return utcWindow(w.start, w.end);
  if (o.observed_at) return utcStamp(o.observed_at);
  return `recorded ${utcStamp(o.born_at)}`;
}

/** The lines of the observations that formed the lead, newest first, at most
 *  `max`. `more` states the rest in words, or is null. */
export function leadObservationLines(
  lead: Pick<BriefLead, 'observations'>,
  max = 3,
): { lines: ObservationLine[]; more: string | null } {
  const sorted = [...lead.observations].sort((a, b) => sortTime(b) - sortTime(a));
  const lines = sorted.slice(0, max).map((o) => ({
    type: typeWords(o),
    summary: (o.summary ?? '').trim(),
    at: eventAt(o),
  }));
  const rest = sorted.length - lines.length;
  const more =
    rest <= 0
      ? null
      : rest === 1
        ? '1 more observation is on the lead page.'
        : `${rest} more observations are on the lead page.`;
  return { lines, more };
}

/** The sentence of the server that states the answer of a hunt: _STATES of
 *  soc_ai/hunting/outcome.py. */
const STATED: Readonly<Record<HuntAssessment, string>> = {
  no_malicious_indication: 'The hunt states no malicious indication.',
  suspicious: 'The hunt states that the activity is suspicious.',
  malicious: 'The hunt states that the activity is malicious.',
  cannot_determine: 'The hunt states that it cannot determine an answer.',
};

/** The headline without its first sentence, when the text of the hunt below it
 *  starts with the same answer: "The hunt states that the activity is
 *  malicious." over "Hunt answer: Malicious:" stated one answer two times
 *  (dogfood 2026-12-27, HHC2-19). The second sentence gives the reason of the
 *  chip, so it stays. */
export function headlineOverOpening(headline: string, opening: string): string {
  const answer = assessmentOfText(opening);
  const stated = answer ? STATED[answer] : null;
  return stated && headline.startsWith(stated) ? headline.slice(stated.length).trim() : headline;
}

/** The words of the closed control of the observations fold. The control
 *  states both counts when the fold holds fewer lines than the lead has
 *  observations. */
export function showObservationsLabel(shown: number, total: number): string {
  if (shown < total) return `Show ${shown} of ${plural(total, 'observation')}`;
  return shown === 1 ? 'Show the observation' : `Show the ${plural(shown, 'observation')}`;
}

/** The content of "Why soc-ai hunted", by the type of the hunt. */
export type WhyContent =
  | {
      type: 'lead';
      leadId: number;
      head: string;
      seen: string;
      /** The count of the observations that the hunt could not read, or null. */
      newer: string | null;
      observations: ObservationLine[];
      more: string | null;
      /** The count of the observations up to the start of the hunt. The fold
       *  shows at most three of them and states the rest in `more`. */
      total: number;
    }
  /** A lead hunt whose lead read is in work or failed: the objective answers. */
  | { type: 'lead-objective'; leadId: number | null; paragraph: string }
  | { type: 'campaign'; campaignId: number | null; head: string; sentence: string }
  /** `quote` is the first paragraph of the objective, or null when the title
   *  states it. `paragraph` is that paragraph in both cases. */
  | { type: 'scheduled'; sentence: string; quote: string | null; paragraph: string }
  | { type: 'catalog'; sentence: string }
  | { type: 'manual'; sentence: string; quote: string | null; paragraph: string };

/** The sentence of a campaign hunt under its head. */
export const CAMPAIGN_HUNT_SENTENCE = 'soc-ai started this hunt on a change of the campaign.';
/** The sentence of a scheduled hunt. */
export const SCHEDULED_HUNT_SENTENCE = 'A schedule started this hunt.';

const CAMPAIGN_HEAD = /^\[campaign (\d+)\]\s/;

const plainWords = (s: string) => s.toLowerCase().replace(/[\s.!?]+$/, '').replace(/\s+/g, ' ').trim();

/** True when the title of the page states the paragraph: the title is the
 *  paragraph with its leading verb gone ("Hunt for beacons" reads "Beacons").
 *  The brief then quotes nothing, because one text twice in 100 px reads as
 *  two facts. */
export function titleStates(paragraph: string, title: string | null | undefined): boolean {
  const p = plainWords(paragraph);
  const t = plainWords(title ?? '');
  return t.length > 0 && (p === t || p.endsWith(` ${t}`));
}

/** The observations of the lead that soc-ai recorded up to the start of this
 *  hunt, and the count of the later ones. The reason of a hunt named
 *  observations that the hunt did not have (dogfood 2026-12-27, HHC2-21). The
 *  rule is the one of staleHuntSentence in lib/leadWords.ts. */
function observationsOfHunt(
  data: Pick<HuntDetailData, 'id' | 'ts'>,
  lead: BriefLead,
): { read: BriefLead['observations']; newer: number } {
  const listed = lead.hunts?.find((h) => h.id === data.id)?.started_at;
  const start = Date.parse(listed ?? data.ts);
  const read = lead.observations.filter((o) => !(o.born_at && Date.parse(o.born_at) > start));
  return { read, newer: lead.observations.length - read.length };
}

/** What "Why soc-ai hunted" holds for a hunt. `lead` is the lead read: null
 *  while the read is in work or when it failed. `shownTitle` is the title the
 *  page shows over the brief. */
export function whyContent(
  data: Pick<HuntDetailData, 'id' | 'ts' | 'kind' | 'starter' | 'startedBy' | 'leadId' | 'objective' | 'title' | 'campaign'>,
  leadId: number | null,
  lead: BriefLead | null,
  shownTitle?: string | null,
): WhyContent {
  const type = huntType({ ...data, leadId: leadId ?? data.leadId });
  const paragraph = objectiveParagraph(data.objective);
  if (type === 'lead') {
    if (!lead) return { type: 'lead-objective', leadId, paragraph };
    const { read, newer } = observationsOfHunt(data, lead);
    if (read.length === 0 && newer > 0) return { type: 'lead-objective', leadId: lead.id, paragraph };
    const { lines, more } = leadObservationLines({ observations: read });
    return {
      type: 'lead',
      leadId: lead.id,
      head: leadHead(lead),
      seen: leadSeenSentence({ ...lead, observations: read }),
      newer:
        newer === 0
          ? null
          : newer === 1
            ? '1 observation is newer than this hunt.'
            : `${newer} observations are newer than this hunt.`,
      observations: lines,
      more,
      total: read.length,
    };
  }
  if (type === 'campaign') {
    const fromObjective = objectiveHeadline(data.objective).match(CAMPAIGN_HEAD);
    const id = data.campaign?.id ?? (fromObjective ? Number(fromObjective[1]) : null);
    const name = data.campaign?.title.trim();
    const head = id == null ? 'A campaign.' : name ? `Campaign ${id}: ${name}.` : `Campaign ${id}.`;
    return { type: 'campaign', campaignId: id, head, sentence: CAMPAIGN_HUNT_SENTENCE };
  }
  const quote = titleStates(paragraph, shownTitle) ? null : paragraph;
  if (type === 'scheduled') return { type: 'scheduled', sentence: SCHEDULED_HUNT_SENTENCE, quote, paragraph };
  if (type === 'catalog') return { type: 'catalog', sentence: catalogSentence(data.objective, data.title) };
  const asker = askerWords(data.startedBy);
  return { type: 'manual', sentence: quote ? `${asker} asked:` : `${asker} asked for this hunt.`, quote, paragraph };
}

/** True when the objective holds more than the brief shows. The control
 *  "Show the objective" shows only then. A manual hunt whose objective is one
 *  paragraph states the whole objective above it. */
export function objectiveHasMore(why: WhyContent, objective: string): boolean {
  if (why.type === 'manual' || why.type === 'scheduled' || why.type === 'lead-objective') {
    return objective.trim() !== why.paragraph.trim();
  }
  return objective.trim().length > 0;
}

// ── What waits on you ───────────────────────────────────────────────────────

/** One line of "What waits on you". */
export type NextLine =
  /** The LeadDecisionBar of the page. */
  | { key: 'lead-decision' }
  /** Actions of one investigation wait. */
  | { key: 'actions'; text: string; hint: string; investigationId: string }
  /** A threat finding has no verdict, and the analyst opens an investigation. */
  | {
      key: 'open-investigation';
      text: string;
      ordinal: number;
      /** The lead of the hunt is closed, so the line waits on nothing and
       *  reads dim (review 2026-12-07, hunt-y3). */
      quiet?: boolean;
    }
  /** A threat finding needs more info, and the analyst sets the verdict. */
  | { key: 'set-verdict'; text: string; hint: string; investigationId: string | null }
  /** The analyst reads each investigation to act on its verdict. */
  | { key: 'read-investigations'; text: string; investigationId: string | null }
  /** soc-ai does the work now. */
  | { key: 'soc-ai'; text: string }
  /** The hunt has no answer, and the analyst hunts again. */
  | { key: 'hunt-again'; text: string }
  /** The lead has a newer hunt, and the analyst reads it. */
  | { key: 'newer-hunt'; text: string; huntId: string }
  /** The state of the lead when nothing waits on it. */
  | { key: 'lead-state'; text: string }
  | { key: 'nothing'; text: string };

export const NOTHING_WAITS = 'Nothing waits on you for this hunt.';
export const RUNNING_NEXT = 'Nothing yet. soc-ai investigates each threat finding when the hunt ends.';
export const INVESTIGATING_NEXT =
  'Nothing yet. soc-ai investigates the threat findings now. The page updates when each investigation ends.';
export const HUNT_AGAIN_NEXT = 'The hunt has no answer. Hunt again to test the objective.';
/** The title of the finding that soc-ai writes on a hunt that read nothing of
 *  the grid. It is _GRID_OUTAGE_TITLE of soc_ai/api/hunt_runner.py, and
 *  tests/test_hunts_and_leads.py pins the two equal. */
export const GRID_OUTAGE_TITLE = 'Grid unavailable. The hunt read nothing';
/** The same line for a hunt that the grid stopped. "Hunt again" alone gave a
 *  second hunt that stopped the same way (dogfood 2026-12-27, HHC2-16). */
export const HUNT_GRID_NEXT = 'The hunt could not read the grid. Hunt again when the grid is reachable.';
/** The line of a hunt that states a suspicion (design 2026-11-24). No finding
 *  claims a threat, so soc-ai starts no investigation, and the analyst
 *  decides. "Nothing waits on you" read under the amber chip. */
export const SUSPICION_NEXT =
  'The hunt states a suspicion. No finding claims a threat, so soc-ai starts no investigation.';
export const SUSPICION_HUNT_AGAIN = `${SUSPICION_NEXT} Read the narrative, then hunt again.`;

/** The line of a hunt that is not the newest hunt of its lead: "A newer hunt
 *  of Lead 2 started 2026-11-25 04:17 UTC and gave no answer." The older hunt
 *  read a green "No threat found" beside the lead row and the lead page that
 *  stated the answer of the newer hunt (review 2026-12-05, hunt-f4). Null
 *  on the newest hunt, and when the lead lists no hunts. */
export function newerHuntLine(
  huntId: string,
  lead: { id: number; hunts?: readonly { id: string; status: string; outcome: string; started_at: string | null }[] } | null,
): { id: string; text: string } | null {
  const hunts = lead?.hunts ?? [];
  const newest = hunts[0];
  if (!lead || !newest || newest.id === huntId || !hunts.some((h) => h.id === huntId)) return null;
  const key = huntOutcome(newest);
  const head = `A newer hunt of Lead ${lead.id} started ${utcStamp(newest.started_at)}`;
  let tail: string;
  if (key === 'running') tail = '. It runs now.';
  else if (key === 'investigating') tail = '. It investigates its findings now.';
  else if (key === 'could_not_run') tail = ' and could not run.';
  else if (key === 'no_threat_gap') tail = ' and found no threat. It reported a visibility gap.';
  else if (key && LEAD_OUTCOME_WORDS[key]) tail = ` and ${LEAD_OUTCOME_WORDS[key]}.`;
  else tail = '. Its result is not on record.';
  return { id: newest.id, text: `${head}${tail}` };
}

/** The sentence of the lead decision on a hunt that is not the newest hunt of
 *  its lead: "The newest hunt of Lead 8 found no threat." The bar advised
 *  "The hunt found no threat. Dismiss the lead if it is noise." under the red
 *  chip of an older hunt that found a threat, so the page stated two opposite
 *  answers (review 2026-12-07, hunt-y1). Null on the newest hunt. */
export function newestHuntBarLine(
  huntId: string,
  lead: { id: number; hunts?: readonly { id: string; status: string; outcome: string; started_at: string | null }[] } | null,
): { id: string; text: string } | null {
  const hunts = lead?.hunts ?? [];
  const newest = hunts[0];
  if (!lead || !newest || newest.id === huntId || !hunts.some((h) => h.id === huntId)) return null;
  const key = huntOutcome(newest);
  const head = `The newest hunt of Lead ${lead.id}`;
  let text: string;
  if (key === 'running') text = `${head} is in progress.`;
  else if (key === 'investigating') text = `${head} investigates its findings now.`;
  else if (key === 'could_not_run') text = `${head} could not run.`;
  else if (key === 'no_threat_gap') text = `${head} found no threat. It reported a visibility gap.`;
  else if (key && LEAD_OUTCOME_WORDS[key]) text = `${head} ${LEAD_OUTCOME_WORDS[key]}.`;
  else text = `The result of the newest hunt of Lead ${lead.id} is not on record.`;
  return { id: newest.id, text };
}

/** The sentence of the lead decision on a hunt page, from the outcome of the
 *  hunt. One fixed sentence asked the analyst to read the verdict of each
 *  investigation on a hunt with no threat finding and no investigation
 *  (review 2026-12-05, hunt-f3). */
export const LEAD_BAR_THREAT = 'Read each finding and the verdict of its investigation. Dismiss the lead if it is noise.';
export const LEAD_BAR_NO_ANSWER = 'The hunt has no answer. Hunt again, or dismiss the lead.';
export const LEAD_BAR_GAP =
  'The hunt found no threat. It could not see all of the data. Hunt again, or dismiss the lead.';
export const LEAD_BAR_NO_THREAT = 'The hunt found no threat. Dismiss the lead if it is noise.';
export const LEAD_BAR_SUSPICIOUS =
  'The hunt states a suspicion. No finding claims a threat. Read the narrative, then hunt again or dismiss the lead.';
export const LEAD_BAR_COULD_NOT_RUN = 'The hunt could not run. Hunt again, or dismiss the lead.';

/** `gaps` holds the 0-based ordinals of the findings that name a visibility
 *  gap. The outcome "no_answer" says only that the hunt did not decide, so the
 *  line names a gap only when a finding of the hunt holds one (panel, M9). */
export function leadBarSentence(outcome: HuntOutcomeKey | null, gaps: readonly number[] = []): string {
  switch (outcome) {
    case 'no_answer':
      if (gaps.length === 0) return LEAD_BAR_NO_ANSWER;
      return gaps.length === 1
        ? `The hunt has no answer. Finding ${findingNames(gaps)} names the gap. Hunt again after the gap closes, or dismiss the lead.`
        : `The hunt has no answer. Findings ${findingNames(gaps)} name the gaps. Hunt again after the gaps close, or dismiss the lead.`;
    case 'no_threat_gap':
      return LEAD_BAR_GAP;
    case 'no_threat':
      return LEAD_BAR_NO_THREAT;
    case 'suspicious':
      return LEAD_BAR_SUSPICIOUS;
    case 'could_not_run':
      return LEAD_BAR_COULD_NOT_RUN;
    default:
      return LEAD_BAR_THREAT;
  }
}

/** "F2", "F2 and F3", "F2, F3 and F5" from 0-based ordinals. */
function findingNames(ordinals: readonly number[]): string {
  return andList(ordinals.map((o) => `F${o + 1}`));
}

/** "finding F2" or "findings F2 and F3". */
function findingsPhrase(ordinals: readonly number[]): string {
  return `${ordinals.length === 1 ? 'finding' : 'findings'} ${findingNames(ordinals)}`;
}

function sentenceCase(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function isSubject(f: FlowFinding): boolean {
  return (f.category ?? 'threat') === 'threat';
}

const SETTLED = new Set(['true_positive', 'false_positive']);
/** Whether a verdict answers for its finding, so that nothing waits on it. */
export const verdictSettles = (verdict: string): boolean => SETTLED.has(verdict);

/** The lines of "What waits on you", in order, each only when true. The
 *  lines read the flow strip (lib/flowSteps.ts huntFlow), so the brief and
 *  the strip cannot differ. `leadDecision` is true when the page shows the
 *  lead decision. `leadState` is the sentence of the lead state, or null. */
export function nextLines(facts: {
  status: HuntStatus;
  findings: readonly FlowFinding[];
  flow: readonly FlowStep[];
  leadDecision: boolean;
  leadState: string | null;
  /** The outcome of the hunt. A suspicious hunt names the decision. */
  outcome?: HuntOutcomeKey | null;
  /** The lead of the hunt is closed or dismissed. The aside states the close
   *  first, and a finding with no verdict waits on nothing (hunt-y3). A
   *  verdict to set and an action do wait, and read before the close. */
  leadClosed?: boolean;
  /** The newest hunt of the lead, when this hunt is an older one. */
  newerHunt?: { id: string; leadId: number } | null;
}): NextLine[] {
  const { status, findings, flow } = facts;
  if (status === 'running') return [{ key: 'soc-ai', text: RUNNING_NEXT }];
  const lines: NextLine[] = [];
  const quiet = facts.leadClosed === true;
  if (quiet && facts.leadState && !facts.leadDecision) lines.push({ key: 'lead-state', text: facts.leadState });
  if (facts.leadDecision) lines.push({ key: 'lead-decision' });
  // huntFlow keeps the control of the step that a closed lead took the next
  // mark from, so the dim line can still name the findings.
  const next =
    flow.find((s) => s.state === 'next') ??
    (quiet ? flow.find((s) => s.key === 'investigations' && s.control === OPEN_AN_INVESTIGATION) : undefined);
  const indexed = findings.map((f, i) => ({ f, i, inv: findingInvestigation(f) })).filter(({ f }) => isSubject(f));
  // A hunt that stopped or could not run waits on Hunt again. The Hunt step
  // of the strip names the stop, and no later step names a control (review
  // 2026-12-06, hunt-x11).
  const huntStopped = flow.some((s) => s.key === 'hunt' && (s.note === 'stopped' || s.note === 'could not run'));
  if (huntStopped || (next?.key === 'investigations' && next.control === 'Hunt again')) {
    const gridStopped = findings.some((f) => f.title === GRID_OUTAGE_TITLE);
    lines.push({ key: 'hunt-again', text: gridStopped ? HUNT_GRID_NEXT : HUNT_AGAIN_NEXT });
  } else if (next?.key === 'investigations' && next.control === 'Open an investigation') {
    const open = indexed
      .filter(({ f, inv }) => !(inv?.status === 'complete' && inv.verdict) && (f.citations ?? []).length > 0)
      .map(({ i }) => i);
    if (open.length > 0) {
      const verb = open.length === 1 ? 'has' : 'have';
      const phrase = findingsPhrase(open);
      lines.push({
        key: 'open-investigation',
        // The words of the support line: "no verdict yet" (round 3, H1).
        text: `${phrase.charAt(0).toUpperCase()}${phrase.slice(1)} ${verb} no verdict yet.`,
        ordinal: open[0],
        ...(quiet ? { quiet } : {}),
      });
    }
  } else if (next?.key === 'investigations') {
    // The hunt investigates its findings, and soc-ai does the work.
    lines.push({ key: 'soc-ai', text: INVESTIGATING_NEXT });
  } else if (next?.key === 'verdicts') {
    const open = indexed.filter(({ inv }) => !(inv?.status === 'complete' && inv.verdict && SETTLED.has(inv.verdict)));
    const ordinals = open.map(({ i }) => i);
    const verb = ordinals.length === 1 ? 'needs' : 'need';
    const phrase = findingsPhrase(ordinals);
    lines.push({
      key: 'set-verdict',
      text: ordinals.length
        ? `${phrase.charAt(0).toUpperCase()}${phrase.slice(1)} ${verb} more info.`
        : 'A threat finding needs more info.',
      hint: 'Open its investigation and set the verdict.',
      investigationId: open.find(({ inv }) => inv)?.inv?.id ?? null,
    });
  } else if (next?.key === 'actions' && next.note) {
    // One line for each investigation with actions that wait. Two findings
    // can share one investigation, and its actions wait once.
    const runs = new Map<string, { pending: number; ordinals: number[] }>();
    for (const { i, inv } of indexed) {
      if (!inv || inv.status !== 'complete' || !(inv.pendingActions && inv.pendingActions > 0)) continue;
      const run = runs.get(inv.id) ?? { pending: inv.pendingActions, ordinals: [] };
      run.ordinals.push(i);
      runs.set(inv.id, run);
    }
    for (const [id, run] of runs) {
      const count = run.pending === 1 ? '1 action waits' : `${run.pending} actions wait`;
      lines.push({
        key: 'actions',
        text: `${count} on you for ${findingsPhrase(run.ordinals)}.`,
        // The page of a finding investigation holds no Acknowledge, because a
        // hunt finding has no alert. The hint names no control (HHC-08).
        hint: 'Open the investigation and decide.',
        investigationId: id,
      });
    }
  } else if (next?.key === 'actions') {
    lines.push({
      key: 'read-investigations',
      text: 'Open each investigation to act on its verdict.',
      investigationId: next.to ? decodeURIComponent(next.to.replace(/^\/investigation\//, '')) : null,
    });
  }
  if (facts.outcome === 'suspicious' && !facts.leadDecision) {
    // The first finding that can start an investigation: it cites an event
    // and has none yet. The card of the finding holds the control.
    const open = findings.findIndex(
      (f) => !findingInvestigation(f) && (f.citations ?? []).length > 0 && !isRunFailure(f),
    );
    lines.push(
      open >= 0
        ? { key: 'open-investigation', text: SUSPICION_NEXT, ordinal: open, ...(quiet ? { quiet } : {}) }
        : { key: 'hunt-again', text: SUSPICION_HUNT_AGAIN },
    );
  }
  // A finished hunt with no answer waits on a second hunt. The flow marks the
  // hunt step stopped only on a stop, so a complete hunt with visibility gaps
  // read "Nothing waits on you" (review 2026-12-05, hunt-21).
  if (
    facts.outcome === 'no_answer' &&
    status === 'complete' &&
    !facts.leadDecision &&
    !lines.some((l) => l.key === 'hunt-again')
  ) {
    lines.push({ key: 'hunt-again', text: HUNT_AGAIN_NEXT });
  }
  // An older hunt of a lead does not ask for a hunt that exists. The next
  // step read "Hunt again" beside the link to the newer hunt (HHC-06). The
  // lead decision links the newest hunt itself.
  const again = lines.findIndex((l) => l.key === 'hunt-again');
  if (facts.newerHunt && again >= 0) {
    const { id, leadId } = facts.newerHunt;
    if (facts.leadDecision) lines.splice(again, 1);
    else lines[again] = { key: 'newer-hunt', text: `Lead ${leadId} has a newer hunt.`, huntId: id };
  }
  if (!quiet && facts.leadState && !facts.leadDecision) lines.push({ key: 'lead-state', text: facts.leadState });
  // A verdict to set or an action of the hunt waits after the close of the
  // lead. It reads first, and the close makes no claim about waits: the box
  // read "It waits on nothing" over work that waits (HHC-05).
  if (lines[0]?.key === 'lead-state' && lines.some((l) => l.key === 'set-verdict' || l.key === 'actions')) {
    const text = lines[0].text.replace(/ It waits on nothing\.$/, '');
    lines.push({ key: 'lead-state', text });
    lines.shift();
  }
  if (lines.length === 0) lines.push({ key: 'nothing', text: NOTHING_WAITS });
  return lines;
}

/** The running line of a hunt: "Step 8 · hunts on this grid take 5 to 8
 *  minutes · now: the model reads the results". A part the server did not
 *  send is left out. */
export function runningLine(data: Pick<HuntDetailData, 'timeline' | 'currentStep' | 'typicalRun'>): string {
  const steps = data.timeline.filter((s) => s.group === 'Tool calls').length;
  const parts = [`Step ${Math.max(1, steps)}`];
  const t = data.typicalRun;
  if (t) {
    parts.push(
      t.lowMin === t.highMin
        ? `hunts on this grid take about ${t.lowMin} minute${t.lowMin === 1 ? '' : 's'}`
        : `hunts on this grid take ${t.lowMin} to ${t.highMin} minutes`,
    );
  }
  if (data.currentStep) parts.push(`now: ${data.currentStep}`);
  return parts.join(' · ');
}

// ── The name of a hunt ──────────────────────────────────────────────────────

const HUNT_TITLE_STRIP =
  /^(please\s+)?(look\s+for|look\s+into|hunt\s+for|hunt|search\s+for|search|find|check\s+for|check|investigate|show\s+me|scan\s+for|scan)\s+/i;

/** A hunt title with no leading imperative: "Hunt for internal hosts that
 *  beacon" reads "Internal hosts that beacon". The list and the hunt page
 *  use this one rule, so the two names agree (review 2026-12-05, hunt-12). */
export function stripHuntVerb(raw: string): string {
  if (!HUNT_TITLE_STRIP.test(raw)) return raw;
  const s = raw.replace(HUNT_TITLE_STRIP, '').replace(/^(for|into|at|the)\s+/i, '').trim() || raw;
  return s.charAt(0).toUpperCase() + s.slice(1);
}

// The name of the hunt page on the top bar, the breadcrumb and the tab. The
// three read the id, "Hunt detail" and the objective cut by the browser
// (browser walk 2026-11-23, O13). The name is the first sentence of the
// title, whole: the owner forbids a cut label with dots anywhere in the
// console (2026-10-07). A dot inside an address ends no sentence, because the
// next sentence starts after a space with a capital letter.
// The longest name that the top bar shows whole on two lines at 1100 px
// (measured on the range, 2026-11-23: 68 characters use two lines).
export const TOPBAR_NAME_CHARS = 100;
export function huntPageName(title: string): string {
  const text = title.trim();
  const end = text.search(/[.!?]\s+(?=[A-Z])/);
  return (end === -1 ? text : text.slice(0, end)).replace(/[.!?]+$/, '').trim();
}

/** The heading of the hunt page: the first sentence of the title, whole. A
 *  title of one sentence stays as it is. A heading of three sentences in bold
 *  read as the objective, not as a name (review 2026-12-05, hunt-12). */
export function briefTitle(title: string): string {
  const first = huntPageName(title);
  return first.length < title.trim().replace(/[.!?]+$/, '').trim().length ? first : title;
}

/** Model prose with a raw result flag of a tool in words: "reports
 *  found:false" reads "reports no record" (review 2026-12-06, hunt-20). */
export function flagWords(text: string): string {
  return text
    .replace(/\bfound\s*[:=]\s*false\b/gi, 'no record')
    .replace(/\bfound\s*[:=]\s*true\b/gi, 'a record');
}
