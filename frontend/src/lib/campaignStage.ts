import type { CampaignStage } from './api';

// The name of a stage of a campaign. The bell states it on a notice of a
// campaign, so it is in the entry chunk. It is apart from lib/campaignWords.ts,
// which only some pages load and which exports it again (lib/entryBudget.ts).

export const STAGE_LABEL: Record<CampaignStage, string> = {
  reconnaissance: 'Reconnaissance',
  attempt: 'Attempt',
  access: 'Access',
  action: 'Action on the target',
  movement: 'Movement beyond the target',
};

/** The name of a stage. A stage off the map reads as its own word. */
export const stageLabel = (s: CampaignStage): string => STAGE_LABEL[s] ?? String(s);
