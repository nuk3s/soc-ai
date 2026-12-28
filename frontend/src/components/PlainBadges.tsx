import { FlaskConical } from 'lucide-react';

import { DataToken, StateChip } from './ui/Chip';

// The badges that the shell draws, so they are in the entry chunk. The other
// badges are in ./Badges, which reads the tooltip sentences (lib/entryBudget.ts).

// ---- "In development" badge — marks features that aren't wired up yet -------
// A state of the feature, so it is a neutral StateChip in sentence case.
export function DevBadge({ label = 'In development' }: { label?: string }) {
  return <StateChip tone="neutral">{label}</StateChip>;
}

// ---- Account role chip -----------------------------------------------------
// One definition for "what this account may do", shared by the admin Users
// table and the sidebar account menu — the two places a role is stated. The
// role is a datum of the account, so it is a DataToken. Colour states a
// condition only, and a role is no condition (design system, 2026-12-05).
export function RoleChip({ role }: { role: string }) {
  return <DataToken className="flex-none">{role}</DataToken>;
}

// ---- synthetic-evaluation badge ---------------------------------------------
// Marks a hunt/investigation that ran against PLANTED synthetic attack
// scenarios (is_synth_eval, migration 0032). The marker exists so a planted
// attack can never be read back as real activity, which only works if the flag
// is visible on every surface the row appears on — so the label is plain
// English an analyst parses at a glance, never internal vocabulary ("synth",
// "is_synth_eval"). Amber caution tone, same family as DevBadge: "true story,
// staged network".
//
// The mark is a state of the data, so it is a StateChip. It is neutral: the
// amber of a wait asked the analyst for a decision that the mark does not ask
// for (design system, 2026-12-05).
//
// The label wraps in its cell. At 12 px with the dot and the icon the chip is
// about 179 px wide, and the tags column is 160 px (review 2026-12-05, F4).
export function SyntheticEvalBadge() {
  return (
    <StateChip
      tone="neutral"
      title="This investigation used planted synthetic attack scenarios that measure verdict quality. Nothing in it describes real activity on your network."
    >
      <span className="inline-flex items-center gap-1">
        <FlaskConical size={11} strokeWidth={2.25} aria-hidden />
        Synthetic evaluation data
      </span>
    </StateChip>
  );
}
