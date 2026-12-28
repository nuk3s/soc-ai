import type { CampaignMember } from '../../lib/api';
import { impactWords } from '../../lib/impactWords';
import { StateChip } from '../ui/Chip';

/** The impact of an investigation of a campaign, in the folds Investigations
 *  and Findings. A succeeded attack is a threat and wears the threat tone. Any
 *  other impact is dim words: the amber chip "Attack attempted" marked no wait
 *  (review 2026-12-06, objects-r3). Below the stage Access the words state the answer of the
 *  target, as on the investigation page (dogfood 1.6.3, CI-06). */
export function MemberImpact({ impact, stage }: { impact: NonNullable<CampaignMember['impact']>; stage: CampaignMember['stage'] }) {
  const meta = impactWords(impact, stage) ?? { label: String(impact), title: '', tone: 'neutral' };
  if (meta.tone === 'threat') {
    return (
      <StateChip tone="threat" testId="impact-chip" data-impact={impact} title={meta.title || undefined} className="whitespace-nowrap">
        {meta.label}
      </StateChip>
    );
  }
  return (
    <span data-testid="impact-chip" data-impact={impact} title={meta.title || undefined} className="whitespace-nowrap text-meta text-dim">
      {meta.label}
    </span>
  );
}
