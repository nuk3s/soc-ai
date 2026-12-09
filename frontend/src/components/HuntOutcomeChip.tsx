import { outcomeMeta } from '../lib/labels';
import { huntOutcomeChip } from '../lib/notifications';
import { StateChip, stateTone } from './ui/Chip';

/**
 * How a hunt ended, on a bell row and a Notifications row.
 *
 * The chip reads the row's `outcome` field and never its title. The bell said
 * "Hunt finished: no threat observed" for analytic runs that could not reach
 * their data source, and a reader cannot tell those two apart from the words.
 *
 * The chip is a StateChip, so an outcome has the one shape of a state on every
 * page (design system, 2026-12-05, finding system-3). An outcome this build
 * does not know waits on the analyst, as `huntOutcomeChip` states.
 */
export function HuntOutcomeChip({ outcome }: { outcome: string | null | undefined }) {
  const chip = huntOutcomeChip(outcome);
  if (!chip) return null;
  const known = chip.color === outcomeMeta(outcome).color;
  return (
    <StateChip
      tone={known ? stateTone(outcomeMeta(outcome).tone) : 'waits'}
      testId="hunt-outcome"
      className="whitespace-nowrap"
    >
      {chip.label}
    </StateChip>
  );
}
