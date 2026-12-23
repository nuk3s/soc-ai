import type { CampaignDetail, CampaignStage } from './api';
import { partyName, STAGE_ORDER, stageLabel } from './campaignWords';
import { utcStamp } from './timeRange';

/** One step of the story of a campaign: a stage that the campaign reached. */
export interface StoryStep {
  stage: CampaignStage;
  /** The first proof of the stage, ISO UTC. */
  at: string;
  /** "2026-12-21 08:47 UTC: Action on the target, from jump01 to fs01." The
   *  first step states its time. A later step states the gap to the step
   *  before it. A stage under a stage of an earlier step reads "first proof
   *  of" before its name. For Access, the Timeline infers the earlier time
   *  from the later stage. It infers no time for another stage. */
  text: string;
  /** The investigation that proves the stage, or null. */
  runId: string | null;
  /** The headline of the investigation that proves the stage, as the model
   *  wrote it, or null. The page marks it as the words of the investigation. */
  headline: string | null;
}

/** The gap between two steps in words: "6 minutes later". A gap of a day and
 *  more states the time of the step. */
export function gapWords(fromIso: string, toIso: string): string {
  const ms = Date.parse(toIso) - Date.parse(fromIso);
  if (!Number.isFinite(ms) || ms < 0) return utcStamp(toIso);
  const minutes = Math.round(ms / 60_000);
  if (minutes < 1) return 'In the same minute';
  if (minutes < 60) return `${minutes} ${minutes === 1 ? 'minute' : 'minutes'} later`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours} ${hours === 1 ? 'hour' : 'hours'} later`;
  return utcStamp(toIso);
}

/** What happened, in the order of time (review 2, E2): each stage that the
 *  campaign reached, at its first proof, with the two machines of the
 *  investigation that proves it. Code writes each step from the structure
 *  of the campaign. `headline` carries the words of the proof investigation
 *  apart, so the page can mark them. */
export function campaignStory(c: Pick<CampaignDetail, 'ladder' | 'members' | 'parties'>): StoryStep[] {
  const names = new Map(c.parties.map((p) => [p.machineKey, partyName(p)]));
  const reached = c.ladder
    .filter((s): s is typeof s & { firstAt: string } => s.reached && !!s.firstAt && Number.isFinite(Date.parse(s.firstAt)))
    .sort((a, b) => Date.parse(a.firstAt) - Date.parse(b.firstAt));
  return reached.map((s, i) => {
    const proof = s.proofRunId ? c.members.find((m) => m.runId === s.proofRunId) : undefined;
    const from = proof ? (proof.sourceKey && names.get(proof.sourceKey)) || proof.sourceAddress : null;
    const to = proof ? (proof.targetKey && names.get(proof.targetKey)) || proof.targetAddress : null;
    const when = i === 0 ? utcStamp(s.firstAt) : gapWords(reached[i - 1].firstAt, s.firstAt);
    const ends = from && to ? `, from ${from} to ${to}` : from ? `, from ${from}` : to ? `, on ${to}` : '';
    const rank = STAGE_ORDER.indexOf(s.stage);
    const late = reached.slice(0, i).some((e) => STAGE_ORDER.indexOf(e.stage) > rank);
    const headline = s.headline?.trim() || null;
    return { stage: s.stage, at: s.firstAt, text: `${when}: ${late ? 'first proof of ' : ''}${stageLabel(s.stage)}${ends}.`, runId: s.proofRunId, headline };
  });
}
