import { VERDICT_LABELS } from './labels';
import type { Verdict } from './types';

// The notifications of the bell read this record, so it is in the entry chunk.
// It is apart from lib/tokens.ts, which reads the tooltip sentences
// (lib/entryBudget.ts).

export interface VerdictMeta {
  label: string;
  color: string;
  bg: string;
  border: string;
  wash: string;
}
// The words and colours come from lib/labels.ts, the one map every screen
// reads. This record keeps the older shape for the screens that index it.
// needs_more_info read "Needs info" here and "Needs more info" on the override
// select; a false positive wore sage green, the colour of a clean hunt.
function verdictToken(v: Verdict): VerdictMeta {
  const m = VERDICT_LABELS[v];
  return { label: m.label, color: m.color, bg: m.bg, border: m.border, wash: m.bg.replace(/,\.\d+\)$/, ',.07)') };
}
export const VERDICT: Record<Verdict, VerdictMeta> = {
  true_positive: verdictToken('true_positive'),
  false_positive: verdictToken('false_positive'),
  needs_more_info: verdictToken('needs_more_info'),
  inconclusive: verdictToken('inconclusive'),
  untriaged: verdictToken('untriaged'),
};
