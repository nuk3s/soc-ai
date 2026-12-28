// The words of an impact chip at a stage of a campaign (dogfood 2026-12-24, CI-06).
//
// "Attack succeeded" stood beside the stage Reconnaissance, and a stage ladder
// on the same page said that access is not proven. A scan that got answers is
// no access to the target. Below the stage Access the words state the answer
// of the target. At Access and higher, and with no known stage, the words are
// those of CHIP_IMPACT.

import type { CampaignStage } from './api';
import { CHIP_IMPACT } from './tooltips';

export interface ImpactWords {
  label: string;
  title: string;
  /** `threat` only for an attack that worked on the target. */
  tone: 'threat' | 'neutral';
}

/** A succeeded impact at a stage below Access. */
const ANSWERED: Partial<Record<CampaignStage, Omit<ImpactWords, 'tone'>>> = {
  reconnaissance: {
    label: 'The scan got answers',
    title: 'The evidence shows that the target answered the scan. It shows no access.',
  },
  attempt: {
    label: 'The target answered',
    title: 'The evidence shows that the target answered the attack. It shows no access.',
  },
};

/** The words, the title and the tone of an impact. `stage` is the stage that
 *  the caller knows for the investigation. Null for an impact off the map. */
export function impactWords(impact: string, stage?: CampaignStage | null): ImpactWords | null {
  const answered = impact === 'succeeded' && stage ? ANSWERED[stage] : undefined;
  if (answered) return { ...answered, tone: 'neutral' };
  const meta = (CHIP_IMPACT as Record<string, { label: string; title: string } | undefined>)[impact];
  return meta ? { ...meta, tone: impact === 'succeeded' ? 'threat' : 'neutral' } : null;
}
