import { Disc, FlaskConical, Wrench } from 'lucide-react';

import { confidenceText, verdictMeta } from '../lib/labels';
import { HUNT_KIND, SEVERITY } from '../lib/tokens';
import { CHIP_RUN_CLASS, CHIP_RUN_CLASS_NONE, CHIP_RUN_CLASS_PENDING, detectionKindTitle, severityTitle } from '../lib/tooltips';
import type { DetectionKind, HuntKind, Severity, Verdict } from '../lib/types';
import { DataToken, StateChip, stateTone } from './ui/Chip';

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

// ---- Detection kind -----------------------------------------------------------
// The detector of a row is a fact, not a state: a DataToken in mono, in the
// neutral text of the console. Each detector wore its own colour in a caps
// pill, so a type read as loud as a verdict (design system, 2026-12-05,
// finding system-3). An off-union kind prints its own word.
export function KindBadge({ kind }: { kind: DetectionKind }) {
  return (
    <DataToken title={detectionKindTitle(kind)} className="flex-none">
      {kind}
    </DataToken>
  );
}

// ---- Severity dot + label --------------------------------------------------
// The one severity chip. Alerts, the investigation header and the entity page
// draw it, and a hunt finding draws it with `source="finding"`. The console
// had three severity styles and none said whose level it showed. The tooltip
// names it: rule severity, finding severity, or the level of an analytic.
export function SeverityTag({
  sev,
  source = 'rule',
}: {
  sev: Severity;
  source?: 'rule' | 'finding' | 'analytic';
}) {
  // A value off the union renders as "unknown" rather than crashing the row it
  // sits in. `SEVERITY[sev]` was an unguarded index, so one unrecognized
  // severity from the API took out every alert row on the screen with it.
  const s = SEVERITY[sev] ?? SEVERITY.unknown;
  // Hollow dot for "no severity on the document": a filled dot on the same
  // ramp as the four rungs reads as a level, and this is the absence of one.
  const hollow = s === SEVERITY.unknown;
  return (
    <span
      data-testid="severity-tag"
      title={severityTitle(s.label, source)}
      data-severity={sev}
      className="inline-flex items-center gap-1.5 text-meta font-medium text-text-2"
    >
      {/* The ramp lives in the 6 px square. The word is neutral, so a
          severity never borrows the amber of a wait or the red of a threat
          (design system, 2026-12-05, finding system-8). */}
      <span
        aria-hidden
        className="h-1.5 w-1.5 flex-none rounded-none"
        style={hollow ? { border: `1px solid ${s.color}` } : { background: s.color }}
      />
      {s.label}
    </span>
  );
}

// ---- soc-ai verdict pill ---------------------------------------------------
interface VerdictPillProps {
  verdict: Verdict;
  conf?: number | null;
  inherited?: boolean;
  /** The verdict card hero. Kept for the callers: the chip is one shape on
   *  every page, in sentence case (finding triage-10). */
  large?: boolean;
  /** set false to hide the inline confidence number (grid rows show conf in its own column) */
  showConf?: boolean;
  /** set false to hide the inline " · inherited" text (compact list rows — the tooltip already conveys it) */
  showInherited?: boolean;
}

/** The verdict as a StateChip, and the confidence after it as plain faint
 *  text: "True positive · 0.75". One fact has one shape on every page: Needs
 *  you, Alerts, the drawer, the investigation page and the lists (design
 *  system, 2026-12-05, findings system-3 and triage-10). */
export function VerdictPill({ verdict, conf, inherited, showConf = true, showInherited = true }: VerdictPillProps) {
  // The words and the tone come from lib/labels.ts. A verdict off the union
  // reads as its own words in grey and does not take the row down with it.
  const v = verdictMeta(verdict);
  const conf_ = showConf && conf != null;
  const inh = inherited && showInherited;
  const chip = (
    <StateChip
      tone={stateTone(v.tone)}
      data-verdict={verdict}
      data-inherited={inherited || undefined}
      title={inherited ? 'soc-ai inherited this verdict from an earlier investigation of the same activity.' : undefined}
      className="whitespace-nowrap"
    >
      {v.label}
    </StateChip>
  );
  if (!conf_ && !inh) return chip;
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      {chip}
      {inh && <span className="text-meta text-faint">· inherited</span>}
      {conf_ && <span className="font-mono text-meta tabular-nums text-faint">{confidenceText(conf)}</span>}
    </span>
  );
}

// ---- pipeline-error chip (E1.2) --------------------------------------------
// A needs_more_info run that FAILED before reaching a verdict (model truncation,
// gateway 5xx) — NOT a genuine "needs more info". Rendered in slate/red with a
// wrench so an analyst reads it as "infra broke, retry", not "dig deeper". Used
// in place of the amber Needs-info VerdictPill on the Alerts + Investigations
// rows, and as a filterable status.
// A failure of soc-ai is no threat, so the chip is neutral: red is for a
// threat only (design system, 2026-12-05). The wrench stays in the chip so
// the row reads "infra broke" at a glance.
export function PipelineErrorChip({ hint }: { hint?: string | null; large?: boolean }) {
  return (
    <StateChip
      tone="neutral"
      data-testid="pipeline-error-chip"
      className="whitespace-nowrap"
      title={hint ?? 'This investigation failed before it reached a verdict. Run it again.'}
    >
      <span className="inline-flex items-center gap-1">
        <Wrench size={11} strokeWidth={2.25} aria-hidden />
        {/* One term for one state: the Failed view of the Investigations list
            and the status read "Failed" (dogfood 2026-11-17, AB5). */}
        Failed
      </span>
    </StateChip>
  );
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

// ---- run class chip ---------------------------------------------------------
// The depth a run ran at: "Depth: quick / standard / deep", or "rule history"
// when no model ran. The row, the drawer and the page show it so an analyst
// can tell a one-request verdict from a loop. A run stored before the depths
// existed carries none and renders nothing by default: an absent chip never
// guesses. A class this build does not know renders nothing rather than
// throwing.
//
// A list shows the chip on every row or on none. `placeholder` asks for the
// "Depth: not recorded" chip on a row with no depth, or "Depth: pending" on a
// run in progress, so a list where some rows have a depth draws one on each.
export function RunClassChip({
  runClass,
  testId,
  placeholder = false,
  running = false,
}: {
  runClass?: string | null;
  testId?: string;
  placeholder?: boolean;
  running?: boolean;
}) {
  // Standard is the depth of almost every run. Its chip on every row and on
  // every page said nothing (review 2026-11-12, console finding 15), so a
  // chip marks a depth that is not the default.
  if (runClass === 'standard') return null;
  const known = runClass ? CHIP_RUN_CLASS[runClass] : undefined;
  if (!known) {
    if (!placeholder) return null;
    const p = running ? CHIP_RUN_CLASS_PENDING : CHIP_RUN_CLASS_NONE;
    return (
      <span data-testid={testId ?? 'run-class-chip'} title={p.title} className="flex-none text-meta text-faint">
        {p.label}
      </span>
    );
  }
  // The depth is a fact of the run: plain dim text with no box (design
  // system, 2026-12-05, finding system-3).
  return (
    <span data-testid={testId ?? 'run-class-chip'} title={known.title} className="flex-none text-meta text-dim">
      {known.label}
    </span>
  );
}

// ---- hunt kind badge --------------------------------------------------------
// Marks how a hunt came to exist: a recurring schedule, or (since 1.5.0) the
// declarative hunt catalog, which records a hunt with no model call. Without
// it a spec-authored row is indistinguishable from one an analyst typed except
// by its objective string. A manual hunt is the default and gets NO badge — a
// chip on every row is noise, and the two automated kinds are the ones worth a
// glance. HUNT_KIND still spells 'manual' because the hunt list's header line
// and the detail page's kind field name the unbadged rows with it; the badge
// is not the only place a kind is said. Same pill as KindBadge so the eye
// reads it as the same sort of fact.
// A kind this build does not know (a newer backend, an older fixture) renders
// nothing rather than throwing — one unknown row must not blank the list.
//
// The kind is a fact, so it prints as plain dim text with no box (design
// system, 2026-12-05, finding hunt-16 and system-3).
export function HuntKindBadge({ kind }: { kind: HuntKind }) {
  const k = HUNT_KIND[kind];
  if (!k || kind === 'chat') return null;
  return (
    <span data-hunt-kind={kind} className="flex-none text-meta text-dim" title={k.title}>
      {k.label}
    </span>
  );
}

// ---- recorded-run chip (demo mode) ------------------------------------------
// Labels a page as a recording that the demo replays. `type` names the object
// of the page: a hunt page read "recorded investigation". Purely presentational
// — callers gate on useDemo() so it can never leak into a real deployment.
export function RecordedRunChip({ type }: { type: 'investigation' | 'hunt' }) {
  return (
    <StateChip
      tone="neutral"
      className="whitespace-nowrap"
      title={`soc-ai ran this ${type} earlier and recorded it. You are replaying the recording.`}
    >
      <span className="inline-flex items-center gap-1">
        <Disc size={11} strokeWidth={2.25} aria-hidden />
        {`recorded ${type}`}
      </span>
    </StateChip>
  );
}

// ---- source / apply badges (config) ---------------------------------------
// The origin of a setting value. ENV read for a code default too, so a value
// set in .env and a default looked the same (dogfood 2026-10-19, R5-D7). The
// origin is a datum, so it is a DataToken in the neutral text: colour states a
// condition only (design system, 2026-12-05). The origin and the apply
// tokens are 11 px: at 12 px the apply token wrapped alone onto a second line
// after a long title (review 2026-12-05, R7).
const SOURCE_TITLE: Record<'db' | 'env' | 'default', string> = {
  db: 'You saved this value in the console. It wins over .env and the default.',
  env: 'This value comes from the environment or the .env file.',
  default: 'soc-ai uses its code default for this value.',
};

export function SourceBadge({ source }: { source: 'db' | 'env' | 'default' }) {
  return (
    <DataToken testId="source-badge" title={SOURCE_TITLE[source] ?? SOURCE_TITLE.env} size="micro" className="flex-none">
      {source}
    </DataToken>
  );
}

// How a saved value applies. Both words are neutral. The badge shows on each
// restart setting, with or without a saved change, so it states no wait. The
// chip "Waits for restart" states the wait of a saved change in amber
// (review 2026-12-06, shell S2).
export function ApplyBadge({ apply }: { apply: 'hot-apply' | 'restart' }) {
  return (
    <DataToken size="micro" className="flex-none">
      {apply}
    </DataToken>
  );
}

// ---- status dot (investigations / hunts) ----------------------------------
interface StatusTagProps {
  color: string;
  label: string;
  pulse?: boolean;
}
export function StatusTag({ color, label, pulse }: StatusTagProps) {
  return (
    <span className="inline-flex items-center gap-1.5 text-meta" style={{ color }}>
      <span
        className={'h-1.5 w-1.5 rounded-full ' + (pulse ? 'animate-pulseDot' : '')}
        style={{ background: color }}
      />
      {label}
    </span>
  );
}
