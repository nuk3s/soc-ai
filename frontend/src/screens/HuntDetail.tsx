import { usePageScroll } from '../lib/pageScroll';
import { useBackLinkClick } from '../lib/backLink';
import {
  ChevronDown,
  ChevronLeft,
  Crosshair,
  FileCode2,
  GitBranch,
  MoreHorizontal,
  RotateCw,
  ShieldAlert,
  Sparkles,
  Trash2,
  Wrench,
  X,
} from 'lucide-react';
import { type ReactNode, type RefObject, Suspense, useEffect, useRef, useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';
import { SyntheticEvalBadge } from '../components/Badges';
import { DemoOriginChip } from '../components/DemoOriginChip';
import { CampaignChip } from '../components/campaign/CampaignChip';
import { Definition } from '../components/Definition';
import { DocumentChip } from '../components/DocumentDrawer';
import { DraftDetectionPane } from '../components/DraftDetectionPane';
import { EventTimelinePanel, eventTimelineMeta } from '../components/EventTimeline';
import { HuntDegradedChip } from '../components/HuntDegradedChip';
import { HuntBrief, briefAsksHuntAgain, leadIsClosed } from '../components/hunt/HuntBrief';
import { LeadTimeline } from '../components/LeadTimeline';
import { Markdown } from '../components/Markdown';
import { Panel, PanelHeader } from '../components/Panel';
import {
  ErrorState,
  Freshness,
  NotFoundState,
  ObjectSkeleton,
  StaleNotice,
} from '../components/States';
import { AnalyticPins, entityLine } from '../components/AnalyticPins';
import {
  ApiError,
  type AnalyticDraftResult,
  type AnalyticDraftReview,
  type InvestigationCampaign,
  type LeadDetail,
  cancelHuntConsole,
  deleteHunt,
  draftAnalytic,
  draftFindingDetection,
  getAbout,
  getHunt,
  getHunts,
  getLead,
  isNotFound,
  huntLead,
  promoteFinding,
  startHuntConsole,
} from '../lib/api';
import { DISMISS_REASONS, DismissLeadForm, heldByCampaign, huntQueued, openThreatTitles } from '../components/LeadsStrip';
import { seesAdminControls } from '../lib/adminRead';
import { useSession } from '../shell/Session';
import { useSettingsLinks } from '../shell/settingsLinks';
import { campaignLeadSentence, huntAgainClose, huntAgainWords, leadPrimary, verdictToDecide } from '../lib/leadWords';
import { LeadVerdictAsk } from '../components/LeadVerdictAsk';
import type { LeadDecisionFields } from '../lib/leadDecisions';
import { HELD_FINDING_OPEN_TITLE, heldFindingSentence } from '../lib/campaignWords';
import { useTabTitle } from '../lib/useTabTitle';
import { useOptionalShell } from '../shell/ShellContext';
import { type FlowFinding, type FlowHunt, findingInvestigation, huntFlow } from '../lib/flowSteps';
import { DEMO_SAMPLE_HUNT_NOTE, DemoRefusal, STARTED_HUNT, isStartedHunt, useDemo } from '../lib/demo';
import { useDemoCopy } from '../lib/demoCopy';
import { DEMO_QUESTION_HUNT_NOTE } from '../lib/demoWords';
import { entityPath } from '../lib/entityPath';
import { extraTitleAddresses, huntHosts } from '../lib/huntGraph';
import { HUNT_STATUS } from '../lib/statusMeta';
import {
  type HuntOutcomeKey,
  confidenceText,
  confidenceWord,
  huntOutcome,
  outcomeMeta,
  verdictLabel,
  verdictMeta,
} from '../lib/labels';
import {
  CATALOG_ACTOR,
  answerSplit,
  briefTitle,
  flagWords,
  findingCardId,
  huntPageName,
  isRunFailure,
  leadBarSentence,
  narrativeHasMore,
  pageOutcome,
  stopSentence,
  verdictSettles,
  windowParagraph,
  TOPBAR_NAME_CHARS,
} from '../lib/huntBrief';
import { objectiveHeadline } from '../lib/text';
import { SEVERITY, TIMELINE_GROUP_COLOR, tint } from '../lib/tokens';
import {
  ACTION_OPEN_INVESTIGATION,
  CHIP_MITRE,
  CHIP_SEVERITY,
  COUNT_AFFECTED_HOSTS,
  COUNT_FINDINGS,
  COUNT_MITRE,
  COUNT_STEPS,
  DIFF_NEW,
  DIFF_PERSISTING,
  DIFF_NOT_REPORTED,
  DIFF_STRIP,
  STEP_DETAIL,
  huntStatusTitle,
} from '../lib/tooltips';
import { useAsync } from '../lib/useAsync';
import { useChatActionRefresh } from '../lib/chatActions';
import { lazyWithReload } from '../lib/lazyWithReload';
import { useChatScope } from '../lib/chatScope';
import { stepTimeUtc, utcTimesInText } from '../lib/timeRange';
import { plainText } from '../lib/headline';
import { ToolText } from '../components/ToolText';
import { huntShortName, newestHuntBarLine, stripHuntVerb } from '../lib/huntBrief';
import { Button, ButtonLink } from '../components/ui/Button';
import { CountBadge, DataToken, StateChip, stateTone } from '../components/ui/Chip';
import { INLINE_LINK, NavArrow } from '../components/ui/NavArrow';
import { pageFrame } from '../components/ui/PageFrame';
import { SectionHead } from '../components/ui/SectionHead';
import type {
  FindingInvestigationStatus,
  HuntDetailData,
  HuntDiff,
  HuntFinding,
  HuntStatus,
  Severity,
  TimelineStep,
} from '../lib/types';
import { TimeText } from '../components/TimeText';
import { PressError } from '../components/PressError';
import { hasFocus, useFormInPlace } from '../lib/useInlineConfirmFocus';

// Derived from the single app-wide severity ramp (lib/tokens) — no second palette.
const SEV_COLOR: Record<string, string> = Object.fromEntries(
  (Object.keys(SEVERITY) as Severity[]).map((k) => [k, SEVERITY[k].color]),
);

// HuntVisuals statically imports recharts (~370 KB of the old 417 KB HuntDetail
// route chunk). It renders only when a hunt is complete AND has findings — a
// notification click on a finished-but-empty hunt fetched all of recharts to
// render nothing. Lazy-import it so the recharts chunk loads only when the
// "Visual summary" section actually mounts; the route chunk drops to ~40 KB.
// lazyWithReload (not bare lazy) so a first mount after a deploy self-heals the
// dead-hash chunk 404 with one reload instead of throwing to the error boundary.
const HuntVisuals = lazyWithReload(() =>
  import('../components/HuntVisuals').then((m) => ({ default: m.HuntVisuals })),
);

// Placeholder while the recharts chunk loads — one Panel-shaped shimmer, so the
// section reserves its space instead of jumping when the charts arrive.
function VisualsSkeleton() {
  return (
    <Panel className="animate-pulse">
      <div className="h-[220px] p-4">
        <div className="mb-3 h-3 w-40 rounded-chip bg-surface-3" />
        <div className="h-[168px] rounded-chip bg-surface-2" />
      </div>
    </Panel>
  );
}

function StatusPill({ status }: { status: HuntStatus }) {
  const m = HUNT_STATUS[status] ?? HUNT_STATUS.error;
  return (
    <span
      title={huntStatusTitle(status)}
      className="flex items-center gap-1.5 rounded-chip border px-2 py-0.5 text-meta font-semibold"
      style={{ color: m.color, borderColor: `${m.color}55`, background: `${m.color}14` }}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full${m.pulse ? ' animate-pulse' : ''}`}
        style={{ background: m.color }}
      />
      {m.label}
    </span>
  );
}

// Strip the leading imperative from a free-text objective so the hero shows a
// scannable TITLE (like an investigation's rule name) instead of the raw
// prompt. The full objective is still shown beneath + in the tooltip.
//
// The title is the objective's head line, whole. It was cut at 80 characters
// with an ellipsis, and the owner could not read the hunt's own name on its
// own page. The header has room, so the text wraps. A lead objective is a head
// sentence over a list of observations, and the list opens on a click.
function huntTitle(objective: string): string {
  const raw = objectiveHeadline(objective);
  if (!raw) return 'Hunt';
  const s = stripHuntVerb(raw);
  return s.charAt(0).toUpperCase() + s.slice(1);
}

// The words of the brief live in lib/huntBrief.ts. The page re-exports the
// helpers its tests and callers read from here.
export {
  briefTitle,
  huntPageName,
  isRunFailure,
  narrativeHasMore,
  narrativeLead,
  narrativeOpening,
  pageOutcome,
  runningLine,
  starterWords,
} from '../lib/huntBrief';

// A catalog finding's detail arrives as ONE string: the spec's own prose,
// written and reviewed when the detection was authored, and then this run's
// result. Read as one paragraph the author's measurements ("the range
// currently holds only 14 documents") pass for fresh measurement and go
// quietly false as the grid grows, so the card sets the two apart.
//
// The seam is now DATA. soc_ai/hunting/findings.py appended the second half,
// so it knows where the first one ends, and it sends that half as
// `specRationale` with the document count as `matchedDocs`. The previous
// version matched the sentence a CANDIDATE finding ends with ("Matched N
// documents for …"), which no visibility-gap finding contains, so it never
// fired on one — and on a quiet grid every catalog finding is a gap. That is
// also the case where the spec's prose misleads most: the run saw nothing, so
// every number on screen was measured by the author, once, on a grid that has
// moved since.
//
// The prefix is CHECKED, not trusted: two fields of one stored record can
// disagree, and cutting on a prefix the detail does not start with would drop
// text. A mismatch renders whole, like a model's detail.
//
// The tail match survives for hunts recorded before the fields existed, and
// only for them: those rows still carry the composed string and nothing else.
// It stays greedy, so a description that itself contains "Matched N documents
// for" splits at the LAST occurrence, which is always the composed tail.
const CATALOG_RUN_TAIL = /^([\s\S]*\S)\s+(Matched (\d+) documents? for [\s\S]+)$/;

interface CatalogDetail {
  /** The spec's own prose. Authoring-time, not measured on this run. */
  rationale: string;
  /** What this run produced, and only that. */
  run: string;
  /** Documents this candidate matched, or null when the finding counted none
   *  (a visibility gap) or the row predates the field. */
  matched: number | null;
}

function splitCatalogDetail(f: HuntFinding): CatalogDetail | null {
  const detail = f.detail.trim();
  const rationale = (f.specRationale ?? '').trim();
  if (rationale && detail.startsWith(rationale) && detail !== rationale) {
    return {
      rationale,
      run: detail.slice(rationale.length).trim(),
      matched: typeof f.matchedDocs === 'number' ? f.matchedDocs : null,
    };
  }
  if (rationale) return null; // carried and mismatched: render whole, cut nothing.
  const m = detail.match(CATALOG_RUN_TAIL);
  if (m == null) return null;
  return { rationale: m[1], run: m[2], matched: Number(m[3]) };
}

// Per-group timeline icon — matches the investigation timeline's icon-per-group
// treatment (was a single GitBranch for every hunt step).
const STEP_ICON: Record<string, ReactNode> = {
  Objective: <Crosshair size={14} />,
  'Tool calls': <Wrench size={14} />,
  Findings: <ShieldAlert size={14} />,
};

// "vs last run" diff strip — a compact summary above the findings that answers
// "what changed" since the previous COMPLETE run of the SAME objective:
// N new · M persisting · K not reported this run, with the baseline run's age.
// Expandable to list the new and the not-reported finding titles (persisting is
// the boring bucket — it's the count that matters, so it stays collapsed). Only
// rendered when a previous run exists (data.diff present).
//
// The third count read "resolved" in green. The comparison knows that this run
// did not report the finding. It does not know that the activity stopped, and
// prod showed an exploit that still ran as "5 resolved" (2026-11-12). The count
// wears the neutral gray of "persisting".
const DIFF_NEUTRAL = '#8b949e';
function DiffCount({
  n,
  label,
  color,
  title,
}: {
  n: number;
  label: string;
  color: string;
  title: string;
}) {
  return (
    <span className="inline-flex items-baseline gap-1" title={title}>
      <span className="font-mono text-body font-semibold" style={{ color }}>
        {n}
      </span>
      <span className="text-meta text-dim">{label}</span>
    </span>
  );
}

function DiffList({ title, entries, color }: { title: string; entries: HuntDiff['new']; color: string }) {
  if (entries.length === 0) return null;
  return (
    <div>
      <div className="mb-1 text-meta font-medium text-text-2">{title}</div>
      <ul className="flex flex-col gap-1">
        {entries.map((e, i) => (
          <li key={i} className="flex items-center gap-2 text-meta text-text-2">
            <span className="h-1.5 w-1.5 flex-none rounded-full" style={{ background: color }} />
            {/* Machine-generated finding titles run long — give them two lines
                before the ellipsis; the tooltip carries the full text. */}
            <span className="break-words min-w-0" style={{ textWrap: 'pretty' }} title={e.title}>
              {e.title}
            </span>
            <span className="ml-auto flex-none text-meta text-faint">{e.severity}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function HuntDiffStrip({ diff }: { diff: HuntDiff }) {
  const [open, setOpen] = useState(false);
  const expandable = diff.new.length > 0 || diff.notReported.length > 0;
  return (
    <div data-testid="hunt-diff-strip" className="rounded-panel border border-border-2 bg-surface-2">
      <button
        onClick={() => expandable && setOpen((o) => !o)}
        className="flex w-full items-center gap-2.5 px-4 py-2.5 text-left"
        aria-expanded={open}
      >
        <GitBranch size={14} className="flex-none text-dim" />
        <span className="text-meta font-medium text-text-2" title={DIFF_STRIP}>
          Compared with the last hunt
        </span>
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <DiffCount n={diff.new.length} label="new" color="rgb(var(--text))" title={DIFF_NEW} />
          <span className="text-ghost">·</span>
          <DiffCount
            n={diff.persisting.length}
            label="persisting"
            color={DIFF_NEUTRAL}
            title={DIFF_PERSISTING}
          />
          <span className="text-ghost">·</span>
          <DiffCount
            n={diff.notReported.length}
            label="not reported by this hunt"
            color={DIFF_NEUTRAL}
            title={DIFF_NOT_REPORTED}
          />
        </div>
        <div className="flex-1" />
        {diff.previousWhen && (
          <span className="flex-none font-mono text-micro text-faint">{diff.previousWhen}</span>
        )}
        {expandable && (
          <span
            className="flex flex-none text-ghost transition-transform"
            style={{ transform: open ? 'rotate(180deg)' : 'rotate(0deg)' }}
          >
            <ChevronDown size={14} />
          </span>
        )}
      </button>
      {open && expandable && (
        <div className="grid grid-cols-1 gap-4 border-t border-border-faint px-4 py-3 sm:grid-cols-2">
          <DiffList title="New in this hunt" entries={diff.new} color="rgb(var(--text))" />
          <DiffList title="Not reported by this hunt" entries={diff.notReported} color={DIFF_NEUTRAL} />
        </div>
      )}
    </div>
  );
}

// The draft in words: its title, its logic in one sentence, the YAML on a
// click, the false positives the drafter named, and two checks the server ran
// (dogfood 2026-10-06 W8).
function DraftReviewBlock({ review, yaml }: { review: AnalyticDraftReview; yaml: string }) {
  const [yamlOpen, setYamlOpen] = useState(false);
  return (
    <div data-testid="draft-analytic-review" className="mt-2 flex flex-col gap-1.5">
      <div className="text-text">{review.title}</div>
      <div className="text-dim" data-testid="draft-analytic-logic">
        {review.logic}
      </div>
      {review.repeats_alerts && (
        <div data-testid="draft-analytic-repeats" className="text-warn">
          {review.repeats_alerts}
        </div>
      )}
      {review.source && (
        <div data-testid="draft-analytic-source" className="text-warn">
          {review.source}
        </div>
      )}
      {review.false_positives.length > 0 && (
        <div className="text-dim">
          <span className="font-semibold text-text-2">False positives: </span>
          {review.false_positives.join(' ')}
        </div>
      )}
      <div>
        <Button variant="quiet" onClick={() => setYamlOpen((v) => !v)} aria-expanded={yamlOpen} className="-ml-2">
          {yamlOpen ? 'Hide the YAML' : 'Show the YAML'}
        </Button>
        {yamlOpen && (
          <pre
            data-testid="draft-analytic-yaml"
            className="mt-1 max-h-[240px] overflow-auto rounded-control border border-border bg-bg p-2 font-mono text-micro leading-[1.5] text-text-2"
          >
            {yaml}
          </pre>
        )}
      </div>
    </div>
  );
}

// ── The investigation of each finding ─────────────────────────────────────
// A hunt investigates its subject findings as part of the hunt (2026-10-07).
// Each finding card states where its investigation is, in one line.

const LEGACY_RUN_STATUS: Record<string, FindingInvestigationStatus> = {
  running: 'running',
  complete: 'complete',
  error: 'failed',
  interrupted: 'failed',
  cancelled: 'cancelled',
};

/** Where the investigation of one finding is. An older server sends only the
 *  `investigation` card, and its run status answers. */
export function findingInvestigationStatus(f: HuntFinding): FindingInvestigationStatus | null {
  if (f.investigationStatus) return f.investigationStatus;
  const status = f.investigation?.status;
  return status ? (LEGACY_RUN_STATUS[status] ?? 'failed') : null;
}

/** "No action waits", "1 action waits", "2 actions wait". */
export function pendingActionsText(n: number): string {
  if (n <= 0) return 'No action waits';
  return n === 1 ? '1 action waits' : `${n} actions wait`;
}

/** What waits on the card of a finding with a verdict. A threat finding whose
 *  verdict settles nothing waits on the analyst, as "What waits on you" says
 *  above the cards. */
export function findingWaitsText(f: Pick<HuntFinding, 'category'>, verdict: string, pending: number): string {
  const open = (f.category ?? 'threat') === 'threat' && !verdictSettles(verdict);
  return pending <= 0 && open ? 'The verdict waits on you' : pendingActionsText(pending);
}

/** "F2", "F2 and F3", "F2, F3 and F5": finding numbers from 0-based ordinals. */
function findingNumbers(ordinals: number[]): string {
  const names = ordinals.map((o) => `F${o + 1}`);
  if (names.length <= 1) return names.join('');
  return `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
}

/** The note on a card whose investigation another finding reads too.
 *
 *  The range hunt of lead 18 (2026-10-19) linked one investigation to F1 and
 *  F2, and no card said so: each card read the verdict as its own. Null when
 *  the investigation is the finding's own. */
export function sharedInvestigationText(f: HuntFinding, ordinal: number): string | null {
  // A finding that restates an earlier finding says so in its own note.
  if (f.restates) return null;
  const others = (f.sharedWith ?? []).filter((o) => o !== ordinal);
  const subject = f.investigationSubject ?? null;
  if (subject != null && subject !== ordinal) {
    return `Shares the investigation of ${findingNumbers([subject])}.`;
  }
  if (others.length > 0) {
    const verb = others.length === 1 ? 'shares' : 'share';
    return `${findingNumbers(others)} ${verb} this investigation.`;
  }
  if (f.investigationOrigin === 'reused' && subject == null) {
    return 'Shares the investigation of an earlier hunt on the same subject.';
  }
  return null;
}

/** The note on a finding that restates an earlier finding.
 *
 *  Prod, 2026-11-08 to 2026-11-12: one exploit became 12 threat findings and
 *  12 investigations in 5 hunts. A finding that names no new entity and cites
 *  nothing new now reads the investigation of the earlier finding, and the
 *  card says whose verdict it shows. Null on a finding with its own run. */
export function restatesText(f: HuntFinding): string | null {
  if (!f.restates) return null;
  const title = f.restates.title || 'an earlier finding';
  // The verdict of the latest run of the earlier finding. The server reads it
  // live, after each Re-run and each override. An older server sends none.
  const verdict = f.restates.verdict ?? f.verdict ?? f.investigation?.verdict ?? null;
  if (!verdict) return `Restates "${title}".`;
  return `Restates "${title}", verdict ${verdictLabel(verdict).toLowerCase()}.`;
}

/** True when the earlier finding no longer answers for this finding. Only a
 *  true positive answers. The finding then has no investigation, and the card
 *  offers "Open an investigation" for this finding. */
export function restatesIsStale(f: HuntFinding): boolean {
  return f.restates != null && f.restates.answers === false;
}

function RestatesNote({ f }: { f: HuntFinding }) {
  const text = restatesText(f);
  if (!text || !f.restates) return null;
  return (
    <Link
      to={`/hunts/${f.restates.huntId}`}
      data-testid="finding-restates"
      className="font-semibold text-text-2 hover:underline"
      title="This finding names no new host and cites no new evidence. The investigation of the earlier finding answers for it. The link opens the hunt of the earlier finding."
    >
      {text}
    </Link>
  );
}

/** The sentence of an investigation that did not complete and holds a verdict.
 *  Its own page shows the verdict, so the card states it too (CI-36). Null for
 *  any other status. */
function stoppedVerdictLine(status: FindingInvestigationStatus, verdict: string | null): string | null {
  if (!verdict || (status !== 'failed' && status !== 'cancelled')) return null;
  const stop = status === 'failed' ? 'The investigation failed.' : 'The investigation was cancelled.';
  return `${stop} Its verdict is ${verdictLabel(verdict).toLowerCase()}.`;
}

// The sentence for a finding with no verdict. The manual control on the card
// opens an investigation by hand.
const NO_VERDICT_LINE: Partial<Record<FindingInvestigationStatus, string>> = {
  running: 'Investigation in progress.',
  queued: 'The investigation waits for a free slot.',
  failed: 'The investigation failed. Open an investigation to investigate again.',
  cancelled: 'The investigation was cancelled. Open an investigation to investigate again.',
  over_cap: 'Over the cap, open by hand.',
};

function SharedInvestigationNote({ f, ordinal }: { f: HuntFinding; ordinal: number }) {
  const text = sharedInvestigationText(f, ordinal);
  if (!text) return null;
  return (
    <span
      data-testid="finding-shared-investigation"
      className="font-semibold"
      title="One investigation answers these findings. The findings name the same hosts and cite the same evidence."
    >
      {text}
    </span>
  );
}

/** The campaign that holds a finding, or null. The link state `campaign`
 *  says so, and the finding names the campaign. A server that names the
 *  campaign and states no link state holds the finding when no investigation
 *  is on it. The campaign of an investigation of the finding is no hold. */
export function findingHeldByCampaign(f: HuntFinding): InvestigationCampaign | null {
  if (!f.campaign) return null;
  if (f.investigationStatus === 'campaign') return f.campaign;
  const hasInvestigation = Boolean(f.investigationId ?? f.investigation?.id);
  return !f.investigationStatus && !hasInvestigation ? f.campaign : null;
}

function FindingInvestigationLine({
  f,
  huntId,
  ordinal,
}: {
  f: HuntFinding;
  huntId: string;
  ordinal: number;
}) {
  // A campaign holds the finding: the campaign already states the activity,
  // so soc-ai opened no investigation. The line is calm, and the chip is the
  // one link to the campaign.
  const held = findingHeldByCampaign(f);
  if (held) {
    return (
      <div
        data-testid="finding-held"
        data-status="campaign"
        className="mb-1.5 flex flex-wrap items-center gap-2 font-sans text-meta text-dim"
      >
        <CampaignChip campaign={held} testId="finding-campaign" />
        <span className="min-w-0 break-words text-text-2">{heldFindingSentence(held.title)}</span>
      </div>
    );
  }
  const status = findingInvestigationStatus(f);
  if (restatesIsStale(f)) {
    // The earlier finding held a true positive when the hunt ran. Its latest
    // run does not, after a Re-run or an override. The verdict of another
    // claim must not stand for this one, so the card says it and the control
    // above starts an investigation of this finding.
    return (
      <div
        data-testid="finding-restates-stale"
        className="mb-1.5 flex flex-wrap items-center gap-2 font-sans text-meta text-dim"
      >
        <RestatesNote f={f} />
        <span className="font-semibold text-warn">
          That verdict does not answer for this finding. Open an investigation on this finding.
        </span>
      </div>
    );
  }
  if (!status) return null;
  const invId = f.investigationId ?? f.investigation?.id ?? null;
  const verdict = f.verdict ?? f.investigation?.verdict ?? null;
  const conf = f.confidence ?? f.investigation?.conf ?? null;
  const link = invId ? (
    <NavArrow
      to={`/investigation/${invId}`}
      state={{ from: `/hunts/${huntId}` }}
      data-testid="finding-investigation-link"
    >
      Open the investigation
    </NavArrow>
  ) : null;
  // The campaign of the investigation leads the line of a finding with a
  // verdict: the campaign is the unit of work, and the finding is one part.
  const campaign = <CampaignChip campaign={f.investigation?.campaign} testId="finding-campaign" />;
  if (status === 'complete' && verdict) {
    const waits = findingWaitsText(f, verdict, f.pendingActions ?? 0);
    return (
      <div
        data-testid="finding-investigation"
        data-status={status}
        className="mb-1.5 flex flex-wrap items-center gap-2 font-sans text-meta text-dim"
      >
        {campaign}
        {/* The state chip of the console. The bordered chip was a third
            style for a verdict (review 2026-12-06, hunt-x10). */}
        <StateChip
          testId="finding-verdict"
          tone={stateTone(verdictMeta(verdict).tone)}
          title="The verdict of the investigation."
        >
          {verdictLabel(verdict)}
          {conf != null && <span className="ml-1 font-mono">{confidenceText(conf)}</span>}
        </StateChip>
        {conf != null && (
          <span data-testid="finding-confidence">{`${confidenceWord(conf)} confidence`}</span>
        )}
        <span
          data-testid="finding-pending-actions"
          className={waits === pendingActionsText(0) ? undefined : 'font-semibold text-warn'}
        >
          {waits}
        </span>
        <RestatesNote f={f} />
        <SharedInvestigationNote f={f} ordinal={ordinal} />
        {link}
        {f.failedInvestigationId && (
          // A Re-run that failed replaces no verdict (HHC-20). The card says
          // that it ended, or the press reads as lost.
          <>
            <span data-testid="finding-newer-failed" className="font-semibold text-warn">
              A newer investigation ended with no verdict. The earlier verdict stands.
            </span>
            <NavArrow
              to={`/investigation/${f.failedInvestigationId}`}
              state={{ from: `/hunts/${huntId}` }}
            >
              Open the newer investigation
            </NavArrow>
          </>
        )}
      </div>
    );
  }
  const stoppedVerdict = stoppedVerdictLine(status, verdict);
  const line = stoppedVerdict ?? NO_VERDICT_LINE[status] ?? 'The investigation reached no verdict.';
  const failed = status === 'failed' || status === 'cancelled';
  return (
    <div
      data-testid="finding-investigation"
      data-status={status}
      className="mb-1.5 flex flex-wrap items-center gap-2 font-sans text-meta text-dim"
    >
      {status === 'running' && campaign}
      <span className={failed ? 'font-semibold text-warn' : undefined}>{line}</span>
      {status === 'running' && <RestatesNote f={f} />}
      {status === 'running' && <SharedInvestigationNote f={f} ordinal={ordinal} />}
      {(status === 'running' || stoppedVerdict) && link}
    </div>
  );
}

// Rich finding card — mirrors the investigation timeline rows: a severity dot,
// the title, prose detail, and mono host/citation chips.
/** A list of words with the serial comma: "F2, F3, and F4". */
function listWords(items: string[]): string {
  if (items.length <= 1) return items.join('');
  if (items.length === 2) return `${items[0]} and ${items[1]}`;
  return `${items.slice(0, -1).join(', ')}, and ${items[items.length - 1]}`;
}

/** Where the validator note of card `i` shows. The first card with a note
 *  states it and lists the later cards with the same words. A later card
 *  states nothing (null). Card F2 to F5 of one hunt each repeated "The
 *  citations name no gathered evidence" (review 2026-12-06, hunt-11). */
export function sharedNotes(findings: readonly { validatorNote?: string | null }[], i: number): number[] | null {
  const note = findings[i]?.validatorNote;
  if (!note) return [];
  const same = findings.flatMap((f, k) => (f.validatorNote === note ? [k] : []));
  if (same[0] !== i) return null;
  return same.slice(1);
}

/** A visibility gap that cites no event. The hunt could not see the data, so
 *  an investigation has nothing to read. */
function isUncitedGap(f: HuntFinding): boolean {
  return f.category === 'visibility_gap' && f.citations.length === 0;
}

function FindingCard({
  f,
  huntId,
  ordinal,
  catalog,
  sigmaOn,
  sigmaOff,
  targeted = false,
  onChanged,
  noteAlso = [],
  huntAt,
}: {
  f: HuntFinding;
  huntId: string;
  /** The start of the hunt. A citation read searches a window around it. */
  huntAt?: string;
  ordinal: number;
  /** The validator note of this card holds for these other cards too, by
   *  0-based ordinal. Null hides the note: an earlier card states it. */
  noteAlso?: number[] | null;
  /** Read the hunt again. A draft that finds an analytic already on the
   *  finding asks for it, so the card links the analytic the server names. */
  onChanged?: () => void;
  /** This finding came from a declarative spec, not a model (CATALOG_ACTOR).
   *  Its detail is a composed string whose halves have different provenance. */
  catalog: boolean;
  /** `sigma_authoring_enabled` (detection-bridge kill switch) — off by
   *  default, so the Draft-detection badge stays hidden until an operator
   *  opts in (see `HuntDetail`'s `about` fetch). */
  sigmaOn: boolean;
  /** The probe answered and the flag is EXPLICITLY off — distinct from
   *  `!sigmaOn`, which is also true while the probe is unsettled. Drives the
   *  quiet "authoring is off" pointer on a confirmed-TP card; an unsettled
   *  probe shows neither the button nor the pointer. */
  sigmaOff: boolean;
  /** The map or the brief linked to this card. */
  targeted?: boolean;
}) {
  // A failed query is the record that the run did not run. It has no severity
  // to act on and no evidence to promote, so the card shows neither: the
  // "medium" chip and the Investigate button on one read as a finding.
  const runFailure = isRunFailure(f);
  const color = runFailure ? '#8b949e' : (SEV_COLOR[f.severity] ?? SEV_COLOR.info);
  const settingsLinks = useSettingsLinks();
  // Only a catalog finding's detail is a composed string with a known seam.
  const spec = catalog ? splitCatalogDetail(f) : null;
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const [promoteErr, setPromoteErr] = useState<string | null>(null);
  // Draft an analytic (merge 5): the finding becomes one catalog analytic in
  // the local tier, as a candidate. A candidate does not run. The analyst
  // moves it to shadow from the Analytics tab, which is why the result line
  // links there.
  //
  // Two steps. The click drafts and dry-runs the analytic and stores nothing.
  // The confirm names the id and stores it. The one-click write aborted at the
  // client's 20 s budget while the server committed, and the live button then
  // wrote a duplicate.
  const [analyticBusy, setAnalyticBusy] = useState(false);
  const [analyticPreview, setAnalyticPreview] = useState<
    (AnalyticDraftResult & { notes?: string[] }) | null
  >(null);
  const [analyticDraft, setAnalyticDraft] = useState<AnalyticDraftResult | null>(null);
  const [analyticErr, setAnalyticErr] = useState<string | null>(null);
  const savedAnalytic = analyticDraft?.analytic_id ?? f.analyticId ?? null;
  const analyticFailed = (err: unknown) => {
    setAnalyticErr(err instanceof Error ? err.message : 'The analytic was not drafted.');
    // The finding already has an analytic. Read the hunt again, and the card
    // links the one the server names.
    if (err instanceof ApiError && err.reason === 'analytic_exists_for_finding') {
      setAnalyticPreview(null);
      onChanged?.();
    }
  };
  // Only a threat finding can become an analytic. A visibility gap reports
  // telemetry this grid does not have, and an observation is benign context.
  const isThreat = (f.category ?? 'threat') === 'threat';
  // Draft detection (1.3 slice 3): one-way open, like Investigate — once the
  // analyst has drafted a rule for this finding, the pane stays put rather
  // than unmounting on a toggle (which would silently re-draft on reopen).
  const [draftOpen, setDraftOpen] = useState(false);
  // Promotion state (E1.3 slice 1 dogfood fix): a finding already promoted
  // shows Investigating…/Open instead of a re-clickable Investigate that just
  // lands on the same investigation (idempotent server-side, but dishonest —
  // the analyst got no signal that a verdict may already exist). An
  // errored/cancelled/interrupted promotion frees the slot server-side
  // (mirrors inv_svc.blocks_rehunt), so it keeps the button. A queued finding
  // has its start already, so its card shows no button (HHC-07).
  // The hunt investigates its findings (owner, 2026-10-07), and the server
  // names the investigation on the finding. An older server sends the
  // `investigation` block, and the helper reads either.
  const inv = findingInvestigation(f as FlowFinding);
  const invRunning = inv != null && inv.status === 'running';
  const invComplete = inv != null && inv.status === 'complete';
  // Confirm-first doctrine: a detection may be drafted ONLY from a finding
  // whose promoted investigation completed AND confirmed true_positive. An
  // unpromoted, running, or non-TP finding gets no draft affordance — the
  // Investigate/Open flow is how the analyst confirms first.
  // The draft route reads the newest investigation and asks for a complete one.
  // A failed one can hold a verdict (HHC-20), and the route refuses it.
  const newestComplete = (f.investigation?.status ?? 'complete') === 'complete' && !f.failedInvestigationId;
  const confirmedTP = invComplete && newestComplete && inv?.verdict === 'true_positive';
  const heldBy = findingHeldByCampaign(f);
  // The verdict line holds the one link to the investigation when it shows
  // one. The header link then stays out: the card read "View investigation"
  // and "Open the investigation" to one page (review 2026-12-05, hunt-11).
  const lineStatus = runFailure || restatesIsStale(f) ? null : findingInvestigationStatus(f);
  const lineLink =
    Boolean(f.investigationId ?? f.investigation?.id) &&
    ((lineStatus === 'complete' && Boolean(f.verdict ?? f.investigation?.verdict)) || lineStatus === 'running');
  // The hunt starts the investigation of a queued finding itself. A visibility
  // gap with no evidence has nothing to investigate (HHC-34).
  const noStart = lineStatus === 'queued' || isUncitedGap(f);

  return (
    <div
      // The map and "What waits on you" link to the card, and the focus moves here.
      id={findingCardId(ordinal)}
      tabIndex={-1}
      data-targeted={targeted ? 'true' : undefined}
      // One border depth: a neutral card, with the severity as a square
      // beside its word (design system, 2026-12-05).
      className={`relative scroll-mt-4 rounded-panel border border-border-2 bg-surface-2 p-4 outline-none focus-visible:ring-2 focus-visible:ring-focus ${
        targeted ? 'ring-2 ring-accent/50' : ''
      }`}
    >
      <div className="mb-1.5 flex flex-wrap items-center gap-x-2 gap-y-1">
        {/* The finding's number, the one the analytic's version note and the
            promoted investigation print. The note read "finding 1" for the
            second card. */}
        <span
          data-testid="finding-number"
          className="flex-none font-mono text-micro font-semibold text-faint"
          title="The number of this finding in the hunt report."
        >
          F{ordinal + 1}
        </span>
        <span className="text-body font-semibold text-text" style={{ textWrap: 'pretty' }}>
          {f.title}
        </span>
        {runFailure ? (
          // The title of a run failure ends in "could not run". The label
          // beside it said it again on one line, so it is for a screen
          // reader only then (review 2026-12-06, hunt-w9, extra).
          <span
            data-testid="finding-could-not-run"
            className={
              /could not run\.?$/i.test(f.title.trim()) ? 'sr-only' : 'flex-none whitespace-nowrap text-meta text-dim'
            }
            title="A query of this hunt failed. The result is unknown. Hunt again when the grid is healthy."
          >
            Could not run
          </span>
        ) : (
          f.category === 'visibility_gap' && (
            <span
              className="flex-none whitespace-nowrap text-meta text-dim"
              title="A visibility gap names a type of telemetry that this grid or this host does not ship. The finding title names the type. The hunt observed no malicious activity here."
            >
              Visibility gap
            </span>
          )
        )}
        {f.category === 'observation' && (
          <span
            className="flex-none whitespace-nowrap text-meta text-dim"
            title="An observation records benign context. The hunt does not report it as a threat."
          >
            Observation
          </span>
        )}
        {runFailure || lineLink ? null : (invRunning || invComplete) && inv ? (
          // Already promoted. The investigation is a page, so this is a link:
          // it never re-promotes, and the address can be read before the click.
          <Link
            to={`/investigation/${inv.id}`}
            state={{ from: `/hunts/${huntId}` }}
            title={
              invRunning
                ? 'The investigation of this finding is in progress. View it to follow the progress.'
                : 'This finding has an investigation. View it to read the verdict.'
            }
            className="ml-auto inline-flex items-center gap-1.5 text-meta font-medium text-accent hover:underline"
          >
            {invRunning ? 'Investigation in progress' : 'View investigation'}
          </Link>
        ) : noStart ? null : (
          // Open an investigation: the manual control on a finding with no
          // investigation (owner, 2026-10-07). The hunt investigates what it
          // finds, so this is for a finding it left. It starts a full
          // investigation of the finding's cited evidence (E1.3 authoring
          // bridge). Idempotent server-side: a re-click lands on the same
          // investigation rather than minting a duplicate. Disabled when the
          // finding has no citations left to investigate (the post-hunt
          // citation gate can strip every one), since that request can only
          // ever 422. The route keeps its name, /findings/{n}/investigate.
          <Button
            variant={heldBy ? 'quiet' : 'secondary'}
            icon={<Sparkles size={12} />}
            onClick={(e) => {
              e.stopPropagation();
              if (busy) return;
              setBusy(true);
              setPromoteErr(null);
              promoteFinding(huntId, ordinal)
                .then((r) => navigate(`/investigation/${r.investigation_id}`, { state: { from: `/hunts/${huntId}` } }))
                .catch((err) => setPromoteErr(err instanceof Error ? err.message : 'The investigation did not start.'))
                .finally(() => setBusy(false));
            }}
            disabled={f.citations.length === 0}
            title={
              f.citations.length === 0
                ? 'This finding has no linked evidence events. An investigation needs at least one event.'
                : heldBy
                  ? HELD_FINDING_OPEN_TITLE
                  : ACTION_OPEN_INVESTIGATION
            }
            // A finding that a campaign holds asks for no act. The control
            // stays for a check by hand, in the neutral tone.
            data-quiet={heldBy ? 'true' : undefined}
            className="ml-auto whitespace-nowrap"
          >
            {busy ? 'Starting the investigation' : 'Open an investigation'}
          </Button>
        )}
        {sigmaOn && confirmedTP && !draftOpen && (
          // Draft detection (1.3 slice 3): export-only, flag-gated — see
          // DraftDetectionPane. Confirm-first: offered ONLY once this finding's
          // promoted investigation completed with a true_positive verdict —
          // the same gate the Investigation pane and both backend routes
          // enforce. One-way open (no collapse) so a re-click never re-fires
          // the draft call.
          <Button
            variant="quiet"
            icon={<FileCode2 size={12} />}
            onClick={(e) => {
              e.stopPropagation();
              setDraftOpen(true);
            }}
            title="Draft a Sigma detection rule from the evidence of this confirmed finding. Review the rule, edit it, and export it."
            className="whitespace-nowrap"
          >
            Draft detection
          </Button>
        )}
        {isThreat && savedAnalytic == null && analyticPreview == null && (
          // Draft an analytic (merge 5). The confirm-first rule of Draft
          // detection does not apply: the server drafts from any threat
          // finding, and a candidate never runs until an analyst moves it to
          // shadow. The click stores nothing. The confirm below stores it.
          <Button
            variant="quiet"
            icon={<Crosshair size={12} />}
            data-testid="draft-analytic"
            onClick={(e) => {
              e.stopPropagation();
              if (analyticBusy) return;
              setAnalyticBusy(true);
              setAnalyticErr(null);
              draftAnalytic(huntId, ordinal, { preview: true })
                .then((r) => setAnalyticPreview(r))
                .catch(analyticFailed)
                .finally(() => setAnalyticBusy(false));
            }}
            disabled={analyticBusy}
            title="Draft a catalog analytic from this threat finding. You read the draft and confirm before soc-ai stores it. A draft does not run."
            className="whitespace-nowrap"
          >
            {analyticBusy ? 'Drafting' : 'Draft an analytic'}
          </Button>
        )}
        {!runFailure && (
          <span
            data-testid="finding-severity"
            title={CHIP_SEVERITY}
            className="inline-flex flex-none items-center gap-1.5 text-meta text-text-2"
          >
            <span aria-hidden className="h-1.5 w-1.5 flex-none" style={{ background: color }} />
            {f.severity.charAt(0).toUpperCase() + f.severity.slice(1)}
          </span>
        )}
      </div>
      {/* The investigation the hunt opened for this finding: its verdict, the
          confidence word, the actions that wait and the link. */}
      {!runFailure && <FindingInvestigationLine f={f} huntId={huntId} ordinal={ordinal} />}
      {promoteErr && (
        <PressError text={promoteErr} className="mb-1.5 text-meta text-danger" />
      )}
      {analyticErr && (
        <PressError text={analyticErr} className="mb-1.5 text-meta text-danger" />
      )}
      {analyticPreview && (
        // The confirm. It names the id, states that a candidate does not
        // run, and shows the dry run an analyst reads before the move to
        // shadow. A dry run that could not run says so; it never reads as zero.
        <div
          role="dialog"
          aria-label={`Save the analytic ${analyticPreview.analytic_id}`}
          data-testid="draft-analytic-confirm"
          className="mb-2 rounded-panel border border-border-2 bg-surface-3 px-3 py-2.5 font-sans text-meta text-text-2"
        >
          <div className="font-semibold">
            Save the analytic <span className="font-mono">{analyticPreview.analytic_id}</span> as a
            draft?
          </div>
          <div className="mt-1 text-dim">
            A draft does not run. Move it to shadow in the Analytics tab to run it.
          </div>
          {/* The draft itself, before the save (W8). The box showed the id
              and one dry-run line, and the definition was readable only
              after the save. */}
          {analyticPreview.review && <DraftReviewBlock review={analyticPreview.review} yaml={analyticPreview.spec_yaml} />}
          {/* The pins sit above the dry run: a dry run of a pinned clause
              counts the one case again, and reads as proof. */}
          <AnalyticPins
            pins={analyticPreview.generalization?.pinned}
            label="This analytic is specific to one case."
            testId="draft-analytic-pins"
          />
          <div className="mt-1 text-dim">
            {analyticPreview.dry_run.ran
              ? `Dry run over ${analyticPreview.dry_run.window_days} days: ${analyticPreview.dry_run.hit_count} matches. ${entityLine(analyticPreview.dry_run)}`.trim()
              : 'The dry run did not run. The result is unknown.'}
          </div>
          {!analyticPreview.dry_run.ran && analyticPreview.dry_run.error && (
            <div className="mt-1 font-mono text-micro text-faint">
              {analyticPreview.dry_run.error}
            </div>
          )}
          {(analyticPreview.notes ?? []).map((n) => (
            <div key={n} className="mt-1 text-warn">
              {n}
            </div>
          ))}
          <div className="mt-2 flex items-center gap-2">
            <Button
              variant="primary"
              data-testid="draft-analytic-save"
              disabled={analyticBusy}
              onClick={() => {
                if (analyticBusy) return;
                setAnalyticBusy(true);
                setAnalyticErr(null);
                draftAnalytic(huntId, ordinal, {
                  specYaml: analyticPreview.spec_yaml,
                  ...(analyticPreview.generalization?.retried ? { retried: true } : {}),
                })
                  .then((r) => {
                    setAnalyticDraft({ ...r, dry_run: analyticPreview.dry_run });
                    setAnalyticPreview(null);
                  })
                  .catch(analyticFailed)
                  .finally(() => setAnalyticBusy(false));
              }}
            >
              {analyticBusy
                ? 'Saving'
                : analyticPreview.generalization?.pinned.length
                  ? 'Save anyway'
                  : 'Save draft'}
            </Button>
            <Button disabled={analyticBusy} onClick={() => setAnalyticPreview(null)}>
              Discard
            </Button>
          </div>
        </div>
      )}
      {savedAnalytic && (
        // One line, and the link to the candidate itself.
        <div data-testid="draft-analytic-saved" className="mb-1.5 font-sans text-meta text-dim">
          {analyticDraft ? 'Draft ' : 'Analytic '}
          <Link
            to={`/hunts?tab=analytics&open=${encodeURIComponent(savedAnalytic)}`}
            className={`font-mono ${INLINE_LINK}`}
          >
            {savedAnalytic}
          </Link>
          {analyticDraft
            ? analyticDraft.dry_run.ran
              ? ` saved. Dry run over ${analyticDraft.dry_run.window_days} days: ${analyticDraft.dry_run.hit_count} matches.`
              : ' saved. The dry run did not run. The result is unknown.'
            : ' was drafted from this finding.'}
        </div>
      )}
      {spec ? (
        <>
          {/* What this run actually matched. */}
          <div className="text-body leading-[1.6] text-text-2" style={{ textWrap: 'pretty' }}>
            {spec.run}
          </div>
          {/* Why the analytic exists, in the author's words. Set apart and
              dated to its authoring, so its measurements are never read as this
              run's. The noun is the taxonomy's: "spec" is the older word. */}
          <div className="mt-2 border-l-2 border-border-2 pl-3">
            <div className="text-meta font-medium text-dim">
              Why this analytic exists. The author wrote this text before this hunt.
            </div>
            <div
              className="mt-1 text-meta leading-[1.55] text-dim"
              style={{ textWrap: 'pretty' }}
            >
              {spec.rationale}
            </div>
          </div>
        </>
      ) : (
        <div className="max-w-[80ch] text-body leading-[1.6] text-text-2" style={{ textWrap: 'pretty' }}>
          <ToolText text={flagWords(utcTimesInText(plainText(f.detail, { tools: false })))} />
        </div>
      )}
      {f.validatorNote && noteAlso !== null && (
        // One dim line, with no box (review 2026-12-05, hunt-11). The words
        // are the server's (soc_ai/hunting/hunt_words.py). A note that holds
        // for several cards shows once, on the first, and names the others
        // (review 2026-12-06, hunt-11).
        <p data-testid="finding-validator-note" className="mt-2 max-w-[80ch] text-meta text-dim">
          {f.validatorNote}
          {noteAlso.length > 0 && ` The same note holds for ${listWords(noteAlso.map((o) => `F${o + 1}`))}.`}
        </p>
      )}
      {(f.hosts.length > 0 || f.citations.length > 0) && (
        <div
          data-tour="hunt-evidence"
          className="mt-2 flex flex-wrap gap-1.5 font-mono text-micro"
        >
          {f.hosts.map((h) => (
            // Host chip → the page that holds what this grid knows about the
            // entity. `entityPath` picks it: an address has a host page, a name
            // has the entity page. The chip linked every host to /entity/, so
            // one address had two pages and neither knew about the other.
            <Link
              key={h}
              to={entityPath('host', h)}
              title={`Pivot to ${h}`}
              // A host is data, not a wait: neutral text on the data token
              // surface (design system, color roles).
              className="rounded-chip bg-surface-3 px-1.5 py-px text-text-2 hover:text-text hover:underline"
            >
              {h}
            </Link>
          ))}
          {/* Document ids. They were dashed muted chips that did nothing,
              because the app had no document viewer to open an Elasticsearch
              _id in. A citation is the proof the finding is real, so each one
              opens its document in the drawer. */}
          {f.citations.map((c) => {
            // A model can cite a tool call, "t_origin_chain(10.99.0.40)". It
            // is no document, so it reads in words and opens nothing (K4).
            // The chip shows it in words and keeps the tool name in its
            // tooltip (DocumentChip, AB5).
            // The hunt id lets the server read the span of the hunt. The
            // chip passed the start time alone (review 2026-12-12, round 3).
            return <DocumentChip key={c} id={c} at={huntAt} huntId={huntId} />;
          })}
          {/* Three ids beside a narrative saying four documents matched, with
              nothing accounting for the fourth. execute.py caps top_hits at
              MAX_SAMPLE_IDS = 3 per bucket, so a candidate over three
              documents always cites a sample. Say which. */}
          {spec?.matched != null && spec.matched > f.citations.length && (
            <span
              className="px-0.5 py-px font-sans text-micro text-faint"
              title="A spec cites 3 sample documents for each match at most. These ids are a sample of the matching documents."
            >
              {`${f.citations.length} of ${spec.matched} matching documents`}
            </span>
          )}
        </div>
      )}
      {draftOpen && (
        <div className="mt-2.5">
          <DraftDetectionPane autoRun onDraft={() => draftFindingDetection(huntId, ordinal)} />
        </div>
      )}
      {sigmaOff && confirmedTP && (
        // The one card that COULD draft a detection, with the flag off:
        // point at the switch, because the flag is hot-editable. The hint
        // stood in the header of the card and wrapped it to four lines at
        // 1100 px. It is a dim line at the end of the card body now (review
        // 2026-12-06, hunt-x10).
        <div data-testid="finding-sigma-off" className="mt-2 text-meta text-faint">
          Sigma export is off.{' '}
          {settingsLinks ? (
            <Link
              to="/config#triage-automation"
              state={{ highlightKey: 'sigma_authoring_enabled' }}
              className={INLINE_LINK}
            >
              Turn it on in Settings
            </Link>
          ) : (
            'An admin can turn it on in Settings.'
          )}
        </div>
      )}
    </div>
  );
}

// A tool citation in words: the one label map of lib/toolLabels (AB5). The
// page re-exports it for its tests and callers.
export { citationWords } from '../lib/toolLabels';

/** The help line over the finding cards. Each sentence names a control the
 *  page shows: the detection sentence only while detection authoring is on. */
export function findingsHelp(detectionAuthoring: boolean): string {
  return [
    'Open an investigation on a finding that has none.',
    detectionAuthoring ? 'Draft a detection from a confirmed true positive.' : null,
    'Draft an analytic from any threat finding.',
  ]
    .filter(Boolean)
    .join(' ');
}

// The decision a lead hunt exists for. The hunt page offered Re-hunt and
// Delete, and the analyst went back to the lead to dismiss it (dogfood
// 2026-10-06 W4). The bar calls the lead route the lead page calls. It shows
// while the lead is open and the hunt has ended: a running hunt has nothing
// for the analyst to decide yet.
//
// The bar offers no "Open an investigation" (owner, 2026-10-07). The hunt
// investigates its findings, and the manual control sits on a finding with no
// investigation.
export function LeadDecisionBar({
  lead,
  onChanged,
  threatTitles = [],
  outcome = null,
  huntAgain = null,
  read = null,
  huntId,
  newest = null,
  gaps,
}: {
  lead: Pick<LeadDetail, 'id' | 'status' | 'dismiss_reasons' | 'campaign'> &
    Partial<Pick<LeadDetail, 'promoted_findings' | 'verdict_to_decide'>> &
    LeadDecisionFields;
  onChanged: () => void;
  /** The open threat findings of this hunt. The Dismiss form names them. */
  threatTitles?: string[];
  /** The outcome of the hunt. The sentence of the bar follows it (hunt-f3). */
  outcome?: HuntOutcomeKey | null;
  /** The Hunt again button, when the sentence asks for it. */
  huntAgain?: ReactNode;
  /** The primary that opens the part of this page that the sentence asks
   *  the analyst to read, when the primary of the lead is Read hunt
   *  (review 2026-12-06, hunt-w14). */
  read?: ReactNode;
  /** The hunt of the page, for the way back from the investigation. */
  huntId?: string;
  /** The newest hunt of the lead, when this hunt is an older one. The bar
   *  names it and links it, and gives no advice from an answer that is not
   *  the answer of the page (review 2026-12-07, hunt-y1). */
  newest?: { id: string; text: string } | null;
  /** The 0-based ordinals of the findings of this hunt that name a
   *  visibility gap, when the outcome is the outcome of this hunt. */
  gaps?: readonly number[];
}) {
  const [dismissing, setDismissing] = useState(false);
  // Cancel and Escape give the focus back to the button of the form.
  const dismissForm = useFormInPlace(dismissing, () => setDismissing(false));
  if (lead.status !== 'open' && lead.status !== 'hunting') return null;
  // A campaign holds the lead: the analyst decides on the campaign, so the bar
  // is calm and names the campaign. It does not say that the lead waits.
  const campaign = heldByCampaign(lead) ? (lead.campaign ?? null) : null;
  // The verdict of an investigation that the lead waits on. The lead page asks
  // it with Close the lead as the primary, and the bar asks the same question
  // in the same block (review 2026-12-05, hunt-f2).
  const ask = campaign ? null : verdictToDecide(lead);
  // The bar is the first line of "What waits on you" in the brief, so it
  // wears no frame of its own: a card in a card read as two decisions.
  return (
    <div
      data-testid="hunt-lead-decision"
      data-tour="hunt-lead-decision"
      role="region"
      aria-label={`Lead ${lead.id} decision`}
      data-held={campaign ? 'true' : undefined}
      className="flex flex-col gap-1.5"
    >
      {campaign ? (
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-body font-semibold text-text">Lead {lead.id}</span>
          <CampaignChip campaign={campaign} testId="hunt-lead-campaign" />
          <span className="min-w-0 break-words text-meta text-text-2">{campaignLeadSentence(campaign)}</span>
        </div>
      ) : (
        <>
          <span className="text-body font-semibold text-text">Lead {lead.id} waits on you.</span>
          {newest ? (
            <span data-testid="hunt-lead-sentence" data-newest="true" className="text-meta leading-[1.5] text-dim">
              {newest.text}
            </span>
          ) : (
            !ask && (
              <span data-testid="hunt-lead-sentence" className="text-meta leading-[1.5] text-dim">
                {leadBarSentence(outcome, gaps)}
              </span>
            )
          )}
        </>
      )}
      {ask && !dismissing ? (
        <LeadVerdictAsk
          leadId={lead.id}
          ask={ask}
          onChanged={onChanged}
          from={huntId ? `/hunts/${huntId}` : undefined}
          testId="hunt-lead-verdict"
          effectsTestId="hunt-lead-verdict-effects"
        >
          <Button
            ref={dismissForm.openerRef}
            data-testid="hunt-lead-dismiss"
            variant="quiet"
            size="sm"
            onClick={() => setDismissing(true)}
            aria-expanded={dismissing}
          >
            Dismiss lead
          </Button>
        </LeadVerdictAsk>
      ) : (
        !ask && (
          <div className="mt-0.5 flex flex-wrap items-center gap-2">
            {!campaign &&
              (newest ? (
                <ButtonLink data-testid="hunt-lead-read-newest" variant="primary" to={`/hunts/${newest.id}`}>
                  Read the newest hunt
                </ButtonLink>
              ) : (
                (huntAgain ?? read)
              ))}
            {/* Dismiss lead is quiet on every hunt page. It was bordered
                here and quiet beside the verdict question (review
                2026-12-06, hunt-w14). */}
            <Button
              ref={dismissForm.openerRef}
              data-testid="hunt-lead-dismiss"
              variant="quiet"
              onClick={() => setDismissing((v) => !v)}
              aria-expanded={dismissing}
            >
              Dismiss lead
            </Button>
          </div>
        )
      )}
      {dismissing && (
        <DismissLeadForm
          leadId={lead.id}
          reasons={lead.dismiss_reasons?.length ? lead.dismiss_reasons : DISMISS_REASONS}
          // The page is the hunt, so the form links no hunt.
          threat={threatTitles.length ? { huntId: null, titles: threatTitles } : null}
          onCancel={dismissForm.cancel}
          onDone={() => {
            setDismissing(false);
            onChanged();
          }}
        />
      )}
    </div>
  );
}

// The hunt that Hunt again started, until its page takes the focus. The shell
// mounts the page again for each address, so no state of the page holds it.
let startedAgain: string | null = null;

/** The focus of Hunt again (obs-10). The press removes its own button, so the
 *  focus fell to the body. It goes to the heading of the new hunt, and only
 *  when it is on no other control. */
function useHuntAgainFocus(shownId: string | undefined): void {
  useEffect(() => {
    if (!shownId || shownId !== startedAgain) return;
    startedAgain = null;
    const heading = document.querySelector<HTMLElement>('[data-testid="hunt-title"]');
    if (!heading || !hasFocus(null)) return;
    heading.setAttribute('tabindex', '-1');
    heading.focus({ preventScroll: true });
  }, [shownId]);
}

/** The button of a start that did not open another page, for example a start
 *  that failed. The browser drops the focus of a button that turns off, so
 *  the button takes it back when it turns on again (obs-10). */
function useFocusAfterStart(busy: boolean): RefObject<HTMLButtonElement> {
  const button = useRef<HTMLButtonElement>(null);
  const was = useRef(false);
  useEffect(() => {
    if (was.current && !busy && hasFocus(null)) button.current?.focus({ preventScroll: true });
    was.current = busy;
  }, [busy]);
  return button;
}

/** Hunt again for the lead of the page. The hunt page started a console hunt
 *  of the objective, with no link to the lead, so the lead kept its old
 *  outcome and stayed in Needs you (review hunt-r2). This control starts the
 *  hunt of the lead, as the lead page and the lead row do, after the confirm
 *  that the lead page shows. */
export function LeadHuntAgain({
  lead,
  variant,
  floating = false,
}: {
  lead: Pick<LeadDetail, 'id' | 'hunt_id' | 'hunts' | 'analyst_decides'>;
  variant: 'primary' | 'secondary';
  /** The confirm opens as a popover under the button, so the brief does
   *  not move. The toolbar of the brief uses it (review 2026-12-06,
   *  hunt-x12: the inline confirm moved the brief 26 px). */
  floating?: boolean;
}) {
  const navigate = useNavigate();
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Cancel and Escape put the focus back on Hunt again, as the lead page
  // does. The focus fell to the body (skeptic round 4).
  const trigger = useRef<HTMLButtonElement>(null);
  const refocus = useRef(false);
  useEffect(() => {
    if (confirm || !refocus.current) return;
    refocus.current = false;
    trigger.current?.focus();
  }, [confirm]);
  const closeConfirm = () => {
    refocus.current = true;
    setConfirm(false);
  };
  // A press outside the popover closes it, as every popover of the console.
  const boxRef = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    if (!floating || !confirm) return;
    const onPointer = (e: MouseEvent | PointerEvent) => {
      if (boxRef.current && !boxRef.current.contains(e.target as Node)) setConfirm(false);
    };
    document.addEventListener('mousedown', onPointer, true);
    return () => document.removeEventListener('mousedown', onPointer, true);
  }, [floating, confirm]);
  const startRef = useFocusAfterStart(busy);
  const onRecord = lead.hunts?.find((h) => h.id === lead.hunt_id) ?? lead.hunts?.[0] ?? null;
  const words = huntAgainWords(onRecord);
  const start = () => {
    if (busy) return;
    const leadId = lead.id;
    setBusy(true);
    setError(null);
    huntLead(leadId)
      .then((r) => {
        startedAgain = r.hunt_id;
        navigate(`/hunts/${r.hunt_id}`);
      })
      .catch((e: unknown) => {
        setError(e instanceof ApiError && e.reason ? e.message : 'The new hunt did not start. Try again.');
        setBusy(false);
      });
  };
  const triggerButton = (
    <Button
      ref={trigger}
      data-tour="hunt-rehunt"
      data-testid="hunt-lead-hunt-again"
      variant={variant}
      onClick={() => setConfirm(true)}
      aria-expanded={floating ? confirm : undefined}
      disabled={floating && confirm}
      icon={<RotateCw size={13} />}
      title={`Hunt again: start a new hunt of lead ${lead.id}.`}
    >
      Hunt again
    </Button>
  );
  if (!confirm) return triggerButton;
  const panel = (
    <div
      data-testid="hunt-lead-again-confirm"
      data-floating={floating || undefined}
      className={
        floating
          ? 'absolute right-0 top-full z-30 mt-2 flex w-[360px] max-w-[80vw] animate-fadeUp flex-col gap-2 rounded-panel border border-border-strong bg-surface-3 p-3 text-left shadow-dropdown'
          : 'flex flex-col gap-2'
      }
      onKeyDown={(e) => {
        if (e.key !== 'Escape') return;
        e.stopPropagation();
        closeConfirm();
      }}
    >
      <p className="max-w-[80ch] text-body text-text">
        {words.head}
        {words.run ? ` ${words.run}` : ''} {huntAgainClose(lead)}
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <Button ref={startRef} variant="primary" size="sm" loading={busy} onClick={start}>
          Start another hunt
        </Button>
        {/* The keyboard lands on Cancel, so Enter starts nothing. */}
        <Button variant="quiet" size="sm" autoFocus onClick={closeConfirm}>
          Cancel
        </Button>
      </div>
      {error && <PressError as="p" text={error} className="text-meta text-danger" />}
    </div>
  );
  if (!floating) return panel;
  return (
    <span ref={boxRef} className="relative inline-flex">
      {triggerButton}
      {panel}
    </span>
  );
}

function ActionRow({ title, rationale }: { title: string; rationale: string }) {
  return (
    <div className="border-l-2 border-border-2 pl-3">
      <div className="text-body font-semibold text-text">{title}</div>
      <div className="mt-0.5 text-meta leading-[1.5] text-dim" style={{ textWrap: 'pretty' }}>
        {/* A tool id that the model named reads in words, as on a finding
            card: "t_enrich_ip reported" stood raw (review 2026-12-05,
            hunt-f11). */}
        <ToolText text={rationale} />
      </div>
    </div>
  );
}

// The steps the console cannot take: a wider window, a replayed corpus, a
// sensor to turn on. The page listed them as recommended actions (C5).
function OperatorSteps({ steps }: { steps: { title: string; rationale: string }[] }) {
  const [open, setOpen] = useState(false);
  const n = steps.length;
  return (
    <div data-testid="hunt-operator-steps">
      <Button variant="quiet" onClick={() => setOpen((v) => !v)} aria-expanded={open} className="-ml-2">
        {n === 1 ? '1 step needs the operator' : `${n} steps need the operator`}
      </Button>
      {open && (
        <div className="mt-2 flex flex-col gap-3">
          <div className="text-meta text-dim">
            The console cannot take these steps. They need the grid, the sensors or the data
            pipeline.
          </div>
          {steps.map((a, i) => (
            <ActionRow key={i} title={a.title} rationale={a.rationale} />
          ))}
        </div>
      )}
    </div>
  );
}

// The actions an analyst seldom takes, behind one control. Delete sat beside
// Re-hunt at the same weight on every hunt page (dogfood 2026-10-06 W4).
function OverflowMenu({ onDelete, triggerRef }: { onDelete: () => void; triggerRef: RefObject<HTMLButtonElement> }) {
  const [open, setOpen] = useState(false);
  const boxRef = useRef<HTMLDivElement>(null);
  // Escape and a press outside close the menu, as every other popover of the
  // console. The menu stayed open until a second press of its button (review
  // 2026-12-06, hunt-x8). Escape stops there, so a drawer under the page
  // stays open, and the focus goes back to the button.
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      e.stopPropagation();
      setOpen(false);
      triggerRef.current?.focus();
    };
    const onPointer = (e: PointerEvent | MouseEvent) => {
      if (boxRef.current && !boxRef.current.contains(e.target as Node)) setOpen(false);
    };
    window.addEventListener('keydown', onKey, true);
    document.addEventListener('pointerdown', onPointer, true);
    document.addEventListener('mousedown', onPointer, true);
    return () => {
      window.removeEventListener('keydown', onKey, true);
      document.removeEventListener('pointerdown', onPointer, true);
      document.removeEventListener('mousedown', onPointer, true);
    };
  }, [open]);
  return (
    <div className="relative" ref={boxRef}>
      <Button
        ref={triggerRef}
        data-testid="hunt-more"
        aria-label="More actions"
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        icon={<MoreHorizontal size={14} />}
      />
      {open && (
        <div
          role="menu"
          className="absolute right-0 top-full z-10 mt-1 min-w-[150px] rounded-control border border-border-strong bg-surface-2 py-1 shadow-lg"
        >
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              setOpen(false);
              onDelete();
            }}
            className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-meta text-dim hover:bg-surface-hover hover:text-danger"
          >
            <Trash2 size={13} />
            Delete hunt
          </button>
        </div>
      )}
    </div>
  );
}

// Execution-timeline row — styled to match the investigation timeline (icon
// puck in the group color, connector line, mono timestamp, expandable detail).
function TimelineRow({ step, last, showGroup = true }: { step: TimelineStep; last: boolean; showGroup?: boolean }) {
  const [open, setOpen] = useState(false);
  const color = TIMELINE_GROUP_COLOR[step.group] ?? '#4b8bf5';
  return (
    <button
      onClick={() => step.detail && setOpen((o) => !o)}
      aria-expanded={step.detail ? open : undefined}
      title={step.detail ? STEP_DETAIL : undefined}
      className="flex w-full gap-3 border-b border-border-faint px-4 py-3 text-left transition-colors last:border-0 hover:bg-surface-hover focus-visible:-outline-offset-2"
    >
      <div className="flex flex-none flex-col items-center">
        <span
          className="flex h-[26px] w-[26px] items-center justify-center rounded-control border"
          style={{ color, background: tint(color), borderColor: tint(color, 0.3) }}
        >
          {STEP_ICON[step.group] ?? <GitBranch size={14} />}
        </span>
        {!last && <div className="mt-1 min-h-[8px] w-[1.5px] flex-1 bg-border-2" />}
      </div>
      <div className="min-w-0 flex-1 pt-1">
        <div className="flex items-center gap-2">
          {/* The group label once for each run of rows of one group, in the
              faint caps recipe. Each of 23 to 34 rows repeated it in the
              colour of its group (review 2026-12-06, hunt-x13). The icon
              keeps the colour of the group. */}
          {showGroup ? (
            <span data-testid="hunt-step-group" className="label-caps">
              {step.group}
            </span>
          ) : (
            <span className="sr-only">{step.group}</span>
          )}
          <div className="flex-1" />
          <span className="font-mono text-micro text-faint">{stepTimeUtc(step.time)}</span>
        </div>
        <div className="mt-1 text-body font-medium" style={{ textWrap: 'pretty' }}>
          {step.title}
        </div>
        {open && step.detail && (
          <pre className="mt-2 animate-fadeUp-slow whitespace-pre-wrap break-words rounded-control border border-border bg-bg px-3 py-2.5 font-mono text-meta leading-[1.6] text-dim">
            {step.detail}
          </pre>
        )}
      </div>
      {step.detail && (
        <span
          className="flex self-center text-ghost transition-transform"
          style={{ transform: open ? 'rotate(180deg)' : 'rotate(0deg)' }}
        >
          <ChevronDown size={14} />
        </span>
      )}
    </button>
  );
}

// A section under the brief with a collapse toggle: the SectionHead with a
// fold, as on the investigation page (review 2026-12-06, round 4, fC).
function CollapsibleSection({
  title,
  meta,
  defaultOpen = true,
  tour,
  testId,
  openKey = 0,
  children,
}: {
  title: string;
  /** The window or the scope of the section, a short phrase in sans. */
  meta?: ReactNode;
  defaultOpen?: boolean;
  /** The `data-tour` anchor of the section, for the page tour. */
  tour?: string;
  testId?: string;
  /** A control of the page opens the section and scrolls to it: each new
   *  value above 0 opens it once (review 2026-12-06, hunt-w14). */
  openKey?: number;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const rootRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (openKey <= 0) return;
    setOpen(true);
    const root = rootRef.current;
    if (root && typeof root.scrollIntoView === 'function') root.scrollIntoView({ block: 'start' });
  }, [openKey]);
  return (
    <div ref={rootRef} data-tour={tour} data-testid={testId} data-open={open}>
      <SectionHead title={title} note={meta} open={open} onToggle={() => setOpen((o) => !o)} />
      {open && children}
    </div>
  );
}

export function HuntDetail() {
  const { id = '' } = useParams();
  const navigate = useNavigate();
  const demo = useDemo(); // the demo cancels no hunt
  const { mode: demoMode } = useDemoCopy();
  const [reloadKey, setReloadKey] = useState(0);
  const [cancelling, setCancelling] = useState(false);
  const { me } = useSession();
  const canDelete = !me || seesAdminControls(me.role);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  // The confirm takes the place of the menu, so Cancel gives the focus back to it.
  const deleteForm = useFormInPlace(
    confirmDelete,
    () => {
      setConfirmDelete(false);
      setDeleteError(null);
    },
    deleting,
  );
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [rehunting, setRehunting] = useState(false);
  const rehuntRef = useFocusAfterStart(rehunting);
  const [rehuntError, setRehuntError] = useState<string | null>(null);
  // The raw error of a failed hunt opens on a click.
  const [errorDetailOpen, setErrorDetailOpen] = useState(false);
  // The read primary of the lead decision opens a fold of the page.
  const [narrativeKey, setNarrativeKey] = useState(0);
  const [findingsKey, setFindingsKey] = useState(0);

  // Draft-detection's kill switch — same one-mount-GET pattern the
  // Investigation screen reads it with (Investigation.tsx `about`). Defaults
  // off: an unsettled or failed probe fails CLOSED (hides every finding's
  // Draft-detection badge), not open.
  const about = useAsync(getAbout, []);
  const sigmaOn = about.data?.sigma_authoring_enabled === true;
  // Explicitly off (probe answered, flag false) — NOT the same as `!sigmaOn`,
  // which is also true mid-probe. Only the settled "off" answer earns the
  // quiet enable-it pointer on a confirmed-TP finding card.
  const sigmaOff = about.data?.sigma_authoring_enabled === false;

  // useAsync captures pauseWhen at setup and can't see `data` there, so track
  // the current status in a ref and let pauseWhen consult it: stop polling once
  // the hunt reaches a terminal state.
  const statusRef = useRef<HuntStatus | undefined>(undefined);
  // A 404 is an answer. The page for a bogus id polled it every 3 s for as
  // long as the tab stayed open.
  const notFoundRef = useRef(false);
  const { data, loading, error, lastUpdated, failCount } = useAsync<HuntDetailData>(() => getHunt(id), [id, reloadKey], {
    refetchInterval: 3000,
    pauseWhen: () => {
      if (notFoundRef.current) return true;
      // Pause once the hunt reaches ANY terminal state. Only 'running' is live;
      // enumerating the terminal set missed 'interrupted', which then polled
      // every 3s forever. Gate on a known status that is not 'running' so a new
      // terminal status can never reintroduce the leak.
      // An investigating hunt is live too: the investigations of its findings
      // run, and the findings section counts them.
      const s = statusRef.current;
      return s !== undefined && s !== 'running' && s !== 'investigating';
    },
  });
  statusRef.current = data?.status;
  useHuntAgainFocus(data?.id);
  notFoundRef.current = !data && isNotFound(error);

  const doCancel = () => {
    if (cancelling) return;
    setCancelling(true);
    cancelHuntConsole(id)
      .then(() => setReloadKey((k) => k + 1))
      .catch(() => undefined)
      .finally(() => setCancelling(false));
  };

  const doDelete = () => {
    if (deleting) return;
    setDeleting(true);
    setDeleteError(null);
    deleteHunt(id)
      .then(() => navigate('/hunts?tab=hunts'))
      .catch((e: unknown) => {
        setDeleteError(e instanceof Error ? e.message : 'The delete request failed. Try again.');
        setDeleting(false);
      });
  };

  // Re-hunt = a CLEAN re-run of THIS objective as a fresh hunt (no prior-narrative
  // seeding — that would poison a re-run of a failed hunt). The objective_hash
  // matches, so the new run automatically gets the "vs last run" diff. Navigate
  // to the fresh hunt so its live view takes over.
  const doRehunt = () => {
    if (rehunting || !data) return;
    setRehunting(true);
    setRehuntError(null);
    startHuntConsole(data.objective)
      .then((r) => {
        if (r.hunt_id !== id) startedAgain = r.hunt_id;
        navigate(`/hunts/${r.hunt_id}`, STARTED_HUNT);
        // The demo can answer with the hunt of this page. The page then stays,
        // and the button kept its spinner with no end.
        setRehunting(false);
      })
      .catch((e: unknown) => {
        setRehuntError(e instanceof Error ? e.message : 'The new hunt did not start. Try again.');
        setRehunting(false);
      });
  };

  // The lead a lead hunt came from. The detail route may name it. A route
  // that does not is answered by the lead-hunt list, which carries the lead id
  // on every row. The page named no lead at all before this, so the hunt and
  // the lead that asked for it were two pages with nothing between them.
  const leadHunt = data?.kind === 'lead' || data?.starter === 'lead';
  const leadRows = useAsync(
    () => (leadHunt && data?.leadId == null ? getHunts({ kind: 'lead' }) : Promise.resolve(null)),
    [leadHunt, data?.leadId, id],
  );
  const leadId =
    data?.leadId ?? leadRows.data?.find((h) => h.id === id)?.leadId ?? null;
  const lead = useAsync(
    () => (leadId != null ? getLead(leadId) : Promise.resolve(null)),
    [leadId],
  );
  // A press, an undo or a discard of a chat card changes this record and
  // its lead. The page reads both again, as the lists do (dogfood
  // 2026-12-15, F11).
  useChatActionRefresh(() => {
    setReloadKey((k) => k + 1);
    lead.refetch();
  });

  const status = data?.status;
  const running = status === 'running';
  const failed = status === 'error' || status === 'cancelled' || status === 'interrupted';
  const complete = status === 'complete';
  // Terminal hunts (complete or errored/cancelled/interrupted) can be deleted
  // and support the read-only follow-up chat.
  const terminal = complete || failed;
  const outcome: HuntOutcomeKey | null = data ? pageOutcome(data) : null;
  // The hero wears the outcome's colour once the hunt ended. A run that could
  // not reach the grid wore the green of "Complete".
  const statusColor =
    outcome && outcome !== 'running'
      ? outcomeMeta(outcome).color
      : status
        ? (HUNT_STATUS[status]?.color ?? '#8b949e')
        : '#8b949e';
  // The sentence under the outcome: why the hunt could not run, or the gap it
  // could not answer. The server writes it. A stopped hunt from an older
  // server falls back to its stop sentence.
  const outcomeHeadline =
    data?.outcome_headline || (failed ? stopSentence(data?.status, data?.narrative) : '');
  // The server's plain title: a catalog run reads "<analytic>, last 24 h" and
  // a lead hunt "Lead 6 hunt: domainadmin on SR-DC01". The bell and the list
  // read the same words. An older server sends none.
  const title = data ? huntTitle(data.title || data.objective) : '';
  // The findings the charts may count. A failed query is no finding of the
  // hunt: the breakdown counted one as "medium 1" on a run that never ran.
  const charted = data ? data.findings.filter((f) => !isRunFailure(f)) : [];
  // The one host list of the page: the host panel and the map read it.
  const hostList = data ? huntHosts(charted, data.affectedHosts) : [];
  // The pictures show once the report is complete with findings, and only with
  // something to draw: a host or an address for the map, or a chart (panel,
  // O9). The report is complete while its findings are investigated (HHC-31).
  const visualsShown =
    (complete || status === 'investigating') &&
    charted.length > 0 &&
    (hostList.length > 0 ||
      charted.some((f) => extraTitleAddresses(f).length > 0) ||
      (data?.charts ?? []).some((c) => c.series?.length > 0));
  // Every finding is a failed query of a hunt that could not run. The brief
  // states the stop and its reason.
  const onlyRunFailures =
    !!data && data.findings.length > 0 && charted.length === 0 && huntOutcome(data) === 'could_not_run';
  // A hunt that could not run stated it three times: the chip, the Hunt
  // step of the flow strip and the opening of the narrative, "the run
  // failed. The result is unknown." (review 2026-12-06, hunt-w9). The chip
  // states it, and the sentence of the server under the chip states the
  // cause. So the brief drops the opening when the cause sentence shows. The
  // flow step keeps its note: the next step of the brief reads it. The
  // window line of the gate stays, because the cause does not state it
  // (HHC-02). The server text does not change.
  const noRunPage = !!data && huntOutcome(data) === 'could_not_run';
  const briefData =
    data && noRunPage && outcomeHeadline ? { ...data, narrative: windowParagraph(data.narrative) } : data;
  // The note on the gap of such a hunt states the cause that the brief
  // states, so the card leaves it out (HHC-34). A note on another finding
  // stays, for example "Corroborate it before you act."
  const notedFindings = (data?.findings ?? []).map((f) =>
    noRunPage && isUncitedGap(f) ? { ...f, validatorNote: null } : f,
  );
  // The card number of each charted finding, so the map reads the F number
  // of the card. The map numbered the charted list, and a failed query
  // before a finding shifted every number after it.
  const chartedOrdinals = data
    ? data.findings.flatMap((f, i) => (isRunFailure(f) ? [] : [i]))
    : [];
  // A host is affected only beside a threat: a threat finding names it, or
  // the report of a hunt that found a threat marks it (C5).
  const threatHunt =
    !!data &&
    (charted.some((f) => (f.category ?? 'threat') === 'threat') ||
      ['threat_found', 'threats_confirmed'].includes(pageOutcome(data)));
  // A hunt whose answer the verdicts oppose marks no host affected: the
  // brief states "No malicious indication", and three red hosts under it,
  // one of them the grid node that logged the attempt, said the opposite
  // (review 2026-12-06, N4). The brief names the confirmed finding.
  const hostsSplit = !!data && data.status === 'complete' && answerSplit(data, pageOutcome(data)) !== null;
  const affected = new Set(
    hostsSplit
      ? []
      : [
          ...hostList.filter((h) => h.threats > 0).map((h) => h.host),
          ...(threatHunt && data ? data.affectedHosts : []),
        ],
  );
  // Declarative-spec run: no model touched this hunt at any point.
  const catalog = data?.startedBy === CATALOG_ACTOR;
  // The Ask soc-ai panel's hunt scope. The hunt chat answers from the report,
  // so a running hunt has no scope yet, and the panel offers the general
  // thread until the hunt ends.
  useChatScope(
    data && terminal ? { scope: { kind: 'hunt', id: data.id, name: title || data.objective } } : null,
  );
  // The tab names the hunt. Every tab read the one title of index.html. The
  // top bar, the breadcrumb and the tab read one name (O13).
  // The hover text of the top bar and the breadcrumb holds the whole objective.
  const pageName = data ? huntPageName(title || data.objective) : null;
  const wholeName = data?.objective;
  useTabTitle(pageName ?? 'Hunt');
  const shell = useOptionalShell();
  const setCrumbName = shell?.setCrumbName;
  const prev = shell?.previousPage ?? null;
  // A previous page that is this hunt (a change of the hash) is no way back.
  const back =
    prev && !prev.path.split(/[?#]/, 1)[0].endsWith(`/hunts/${id}`) ? prev : { path: '/hunts?tab=hunts', label: 'Hunts' };
  // The link goes one step back in the history when it names the page the
  // analyst came from, so the list opens at its place (hunt-x12).
  const onBack = useBackLinkClick(back === prev);
  // The top bar holds two lines beside the search field. A longer name
  // would leave the bar, so the bar names the type and the start of that
  // hunt. It showed the raw id (review 2026-12-07, hunt-y9).
  const crumbName =
    pageName && data ? (pageName.length > TOPBAR_NAME_CHARS ? huntShortName(data) : pageName) : null;
  useEffect(() => {
    if (!setCrumbName || !crumbName) return;
    setCrumbName({ key: id, name: crumbName, title: wholeName });
    return () => setCrumbName(null);
  }, [setCrumbName, id, crumbName, wholeName]);

  // A link to a finding card: a finding node of the map, or the next step
  // of the brief. The page scrolls to the card and moves the focus there.
  // The key changes on each press, so a second press on the same finding
  // scrolls again.
  const location = useLocation();
  const loaded = data != null;
  // The card the address names wears a ring, so the eye finds it.
  const [targetCard, setTargetCard] = useState<string | null>(null);
  useEffect(() => {
    if (!loaded || !/^#hunt-finding-\d+$/.test(location.hash)) return;
    const card = document.getElementById(location.hash.slice(1));
    if (!card) return;
    setTargetCard(card.id);
    if (typeof card.scrollIntoView === 'function') card.scrollIntoView({ block: 'start' });
    card.focus({ preventScroll: true });
  }, [location.key, location.hash, loaded]);

  // The toolbar of the brief: Hunt again on an ended hunt, Cancel hunt on a
  // running one, and the menu with Delete. Hunt again is prominent on a hunt
  // that stopped and a quiet secondary action on a complete one.
  // The lead decision of the brief, when the lead waits on one here.
  const leadOpen = !!data && terminal && !!lead.data && (lead.data.status === 'open' || lead.data.status === 'hunting');
  // A lead that opened again can wait on the auto-hunt of soc-ai. It then
  // waits on no analyst, and the brief states the sentence of the lead page
  // (verify 2026-12-22: the bar of Lead 8 said that the lead waits on you).
  const leadAsks = leadOpen && !!lead.data && !huntQueued(lead.data);
  // When "What waits on you" asks for Hunt again, the aside holds the one
  // Hunt again button as its primary, and the toolbar holds none (review
  // 2026-12-06, N10: the aside asked for it and held no control).
  const huntAgainInAside =
    !!data &&
    terminal &&
    briefAsksHuntAgain({
      data,
      flow: huntFlow(data as FlowHunt, leadId, { leadClosed: leadIsClosed(lead.data) }),
      lead: lead.data ?? null,
      outcome,
      hasLeadDecision: leadAsks,
    });
  const huntAgainButton = (variant: 'primary' | 'secondary') => (
    <Button
      ref={rehuntRef}
      data-tour="hunt-rehunt"
      variant={variant}
      onClick={doRehunt}
      loading={rehunting}
      icon={<RotateCw size={13} />}
      title="Hunt again: start a new hunt with this objective."
    >
      {rehunting ? 'Starting' : 'Hunt again'}
    </Button>
  );
  // Hunt again for an open lead starts the hunt of the lead, so the new
  // answer reaches the lead (review hunt-r2). A hunt with no open lead keeps
  // the console hunt of its objective.
  // While the read of the lead is pending, or after it failed, the page
  // knows the lead and not its state. The console button then started an
  // unlinked hunt (skeptic round 4, hunt-r2). The hunt of the lead starts
  // instead, and the server refuses a closed lead with lead_is_closed. A
  // lead hunt whose lead id still waits on the list read holds a disabled
  // button.
  // The lead is unread until the page holds the read of this lead id. In the
  // render that first knows the lead id, the read has not started: the state
  // still held the empty answer of "no lead", with no loading flag. A click
  // in that render started the console hunt (the loaded runner, gate run 5).
  const leadUnread = leadId != null && lead.data?.id !== leadId;
  const leadIdPending = leadHunt && leadId == null && leadRows.loading;
  const leadHuntAgainButton = (variant: 'primary' | 'secondary', floating = false) =>
    leadOpen && lead.data ? (
      <LeadHuntAgain lead={lead.data} variant={variant} floating={floating} />
    ) : leadUnread && leadId != null ? (
      <LeadHuntAgain
        lead={{ id: leadId, hunt_id: null, hunts: [], analyst_decides: undefined }}
        variant={variant}
        floating={floating}
      />
    ) : leadIdPending ? (
      <Button variant={variant} disabled icon={<RotateCw size={13} />} title="soc-ai reads the lead of this hunt.">
        Hunt again
      </Button>
    ) : (
      huntAgainButton(variant)
    );
  // The lead decision of a hunt with no answer asks for Hunt again, so the bar
  // holds the button and the toolbar holds none (hunt-f3). The primary of the
  // lead comes from the one function that the Leads row and the lead page
  // call, on the newest hunt of the lead (round 3, H5).
  const leadNewest = lead.data ? huntOutcome({ status: lead.data.hunt_status, outcome: lead.data.hunt_outcome }) : null;
  // This hunt is an older hunt of its lead: the bar links the newest hunt and
  // holds no Hunt again, so the toolbar keeps it (hunt-y1).
  const newestInBar = data && lead.data ? newestHuntBarLine(data.id, lead.data) : null;
  const huntAgainInBar =
    leadAsks &&
    !newestInBar &&
    !huntAgainInAside &&
    !!lead.data &&
    leadPrimary({
      // The bar shows on an open lead whose hunt ended: a hunted lead. A
      // lead record can lag the hunt by one poll.
      state: 'hunted',
      held: heldByCampaign(lead.data),
      verdictToDecide: Boolean(verdictToDecide(lead.data)),
      huntOutcome: leadNewest ?? outcome,
    }) === 'hunt-again';
  // The primary of the lead is Read hunt, and the analyst is on the hunt.
  // The bar asks to read a part of this page, so its primary opens that
  // part and scrolls to it: the narrative of a suspicion, or else the
  // findings. The bar held only Dismiss lead (review 2026-12-06, hunt-w14,
  // round 3 H5).
  const narrativeFold = !!data && !!data.narrative && !failed && narrativeHasMore(data.narrative);
  const readTarget: 'narrative' | 'findings' | null =
    leadAsks &&
    !huntAgainInBar &&
    !huntAgainInAside &&
    !!lead.data &&
    !heldByCampaign(lead.data) &&
    !verdictToDecide(lead.data) &&
    leadPrimary({
      state: 'hunted',
      held: false,
      verdictToDecide: false,
      huntOutcome: leadNewest ?? outcome,
    }) === 'read-hunt'
      ? (leadNewest ?? outcome) === 'suspicious' && narrativeFold
        ? 'narrative'
        : (data?.findings.length ?? 0) > 0
          ? 'findings'
          : null
      : null;
  const readControl = readTarget ? (
    <Button
      variant="primary"
      data-testid="hunt-lead-read"
      onClick={() => (readTarget === 'narrative' ? setNarrativeKey((k) => k + 1) : setFindingsKey((k) => k + 1))}
    >
      {readTarget === 'narrative' ? 'Read the narrative' : 'Read the findings'}
    </Button>
  ) : null;
  // The findings that name a visibility gap, for the sentence of the bar. The
  // sentence can state the outcome of another hunt of the lead, and that hunt
  // has its own findings. A lead that opened again holds no hunt, and the
  // sentence then states the outcome of this page (panel, M9).
  const gapOrdinals =
    data && lead.data && (leadNewest === null || lead.data.hunt_id === data.id)
      ? chartedOrdinals.filter((i) => data.findings[i].category === 'visibility_gap')
      : [];
  // The lead decision of the brief, when the lead waits on one here.
  const leadDecision =
    leadAsks && data && lead.data ? (
      <LeadDecisionBar
        lead={lead.data}
        onChanged={lead.refetch}
        threatTitles={openThreatTitles(data.findings)}
        // The sentence follows the newest hunt of the lead. An older hunt
        // advised from its own result (recheck 2026-12-06, hunt-f4).
        outcome={leadNewest ?? outcome}
        huntAgain={huntAgainInBar ? leadHuntAgainButton('primary') : null}
        read={readControl}
        huntId={data.id}
        newest={newestInBar}
        gaps={gapOrdinals}
      />
    ) : null;
  const toolbar = (
    <>
      {/* A newer hunt of the lead is the next step of a stopped hunt, so Hunt
          again is not the primary beside it (HHC-06). */}
      {terminal &&
        !huntAgainInAside &&
        !huntAgainInBar &&
        leadHuntAgainButton(failed && !newestInBar ? 'primary' : 'secondary', true)}
      {rehuntError && <PressError as="span" text={rehuntError} className="text-meta text-danger" />}
      {/* Demo: the server refuses the cancel POST (403), so the page offers
          no button whose only outcome is a refusal. */}
      {running && !demo && (
        <Button onClick={doCancel} loading={cancelling} icon={<X size={13} />}>
          {cancelling ? 'Cancelling' : 'Cancel hunt'}
        </Button>
      )}
      {/* The menu holds Delete alone, and only an admin can delete. */}
      {terminal &&
        canDelete &&
        (confirmDelete ? (
          <div ref={deleteForm.formRef} onKeyDown={deleteForm.onKeyDown} className="flex flex-wrap items-center gap-2.5">
            {deleteError && <PressError as="span" text={deleteError} className="text-meta text-danger" />}
            <span className="text-meta text-dim">Delete this hunt?</span>
            <Button variant="danger" onClick={doDelete} loading={deleting} icon={<Trash2 size={13} />}>
              {deleting ? 'Deleting' : 'Confirm delete'}
            </Button>
            <Button
              onClick={deleteForm.cancel}
              data-form-cancel
              disabled={deleting}
            >
              Cancel
            </Button>
          </div>
        ) : (
          <OverflowMenu triggerRef={deleteForm.openerRef} onDelete={() => setConfirmDelete(true)} />
        ))}
    </>
  );

  // The place of the page on Back (lib/pageScroll.ts).
  const pageScrollRef = usePageScroll(!!data);
  return (
    <div ref={pageScrollRef} className={pageFrame('object', 'font-sans text-text')}>
      {/* breadcrumb row. One line of text tall, 12 px above the brief, as
          on every object page and on the skeleton of the page: the h1
          stands at one y before and after the load (review 2026-12-06,
          shell-w2). */}
      <div className="mb-3 flex min-h-5 flex-wrap items-center gap-3">
        {/* The way back is the page the analyst came from: Needs you, a
            lead, a campaign. The top bar crumb is no link (review
            2026-12-05, hunt-18). */}
        <Link
          to={back.path}
          onClick={onBack}
          // The link means Back: the list opens at the place that the
          // analyst left (lib/pageScroll.ts, triage-x4).
          state={{ back: true }}
          data-testid="hunt-back"
          className="flex items-center gap-1.5 text-body text-dim hover:text-text"
        >
          <ChevronLeft size={13} /> {back.label}
        </Link>
        {/* The name of the page, quiet: the brief below holds the one
            heading of the page. When the top bar holds the same name, the
            row names it for a screen reader only: two breadcrumbs read one
            name twice (review 2026-12-06, hunt-18). A name too long for the
            top bar shows here. */}
        {/* The h1 of the brief states the name, so the row names it for a
            screen reader only. A name too long for the top bar read twice,
            in this row and in the h1 below it (review 2026-12-06, hunt-w5). */}
        <div data-testid="hunt-page-name" title={wholeName} className="sr-only">
          {pageName ?? 'Hunt'}
        </div>
      </div>

      {demo && demoMode !== 'unknown' && isStartedHunt(location.state) && <DemoRefusal text={demoMode === 'open' ? DEMO_QUESTION_HUNT_NOTE : DEMO_SAMPLE_HUNT_NOTE} className="mb-3" />}

      {loading && !data ? (
        <ObjectSkeleton label="Loading hunt" back={false} />
      ) : /* A 404 is an answer, not an incident — and retrying one just fails
             again. Only a real failure keeps the alarm card and its Retry.

             Both branches are gated on `!data`, the same way HostDetail is: an
             error that arrives once the report is already on screen must not
             take it away. A hunt deleted in another tab while the analyst is
             reading it would otherwise replace the report they are mid-sentence
             in with a not-found card. These states answer "the first load
             failed", and only that. */
      error && !data && isNotFound(error) ? (
        <NotFoundState what="hunt" id={id} backTo="/hunts" backLabel="Back to Hunts" />
      ) : error && !data ? (
        <ErrorState error={error} onRetry={() => setReloadKey((k) => k + 1)} />
      ) : !data ? (
        <NotFoundState what="hunt" id={id} backTo="/hunts" backLabel="Back to Hunts" />
      ) : (
        <div className="mx-auto max-w-workstation">
          {/* The brief: the question, the answer and what waits on the
              analyst, in one framed block, with the flow strip at its foot
              (design of 2026-11-24). It replaces the bottom line paragraph,
              the definition and the hero card. */}
          <HuntBrief
            data={briefData ?? data}
            // The heading is the first sentence of the title, whole. The
            // whole objective is in the Why section and in the hover
            // (review 2026-12-05, hunt-12).
            title={briefTitle(title)}
            outcome={outcome}
            statusColor={statusColor}
            flow={huntFlow(data as FlowHunt, leadId, { leadClosed: leadIsClosed(lead.data) })}
            leadId={leadId}
            lead={lead.data ?? null}
            catalog={catalog}
            outcomeHeadline={outcomeHeadline}
            chips={
              <>
                {/* The status chip states a state of this page: a hunt that
                    runs or stopped. "Complete" beside an outcome adds
                    nothing, and an investigating hunt states it on the
                    outcome chip. */}
                {/* A stopped hunt states its stop in the chip of the brief,
                    "Cancelled after 1 step". The pill beside the title said
                    it a second time (review 2026-12-06, hunt-w5, extra). */}
                {running && <StatusPill status={data.status} />}
                {/* A hunt run against planted synthetic scenarios must never
                    read as a real one. */}
                {data.isSynthEval && <SyntheticEvalBadge />}
                {/* A hunt that completed in a degraded state. The run of
                    2026-11-03 returned no reasoning trace and wrote three
                    false threat findings under a plain "Complete". */}
                {data.degraded && <HuntDegradedChip note={data.degradedNote} />}
                <DemoOriginChip type="hunt" id={data.id} />
                {/* The page polls a live hunt, and the mark says when it read it last. */}
                {(running || data.status === 'investigating') && <Freshness at={lastUpdated} />}
              </>
            }
            toolbar={toolbar}
            leadDecision={leadDecision}
            // Hunt again is the primary only when an open lead waits on the
            // hunt. On a hunt that waits on no person it is a secondary
            // (review 2026-12-06, hunt-x11).
            huntAgain={huntAgainInAside ? leadHuntAgainButton(leadOpen ? 'primary' : 'secondary') : null}
          />

          {/* Two ways this report can be older than it looks, and until now
              only one of them said so. StaleNotice counted BACKGROUND poll
              failures; a FOREGROUND refresh that failed left `error` set and
              the content untouched — correct, but completely silent, so the
              analyst went on reading stale findings with nothing on screen
              disagreeing. The foreground case is the louder of the two (they
              asked) so it wins the slot — but only the CLICK stopped: a hunt
              that is still running is still being polled every 3s underneath,
              and the next tick heals the page on its own. `retrying` says which
              of those the analyst is looking at, rather than the strip quietly
              flipping back later with no explanation. */}
          {error ? (
            <StaleNotice
              since={lastUpdated}
              onRefresh={() => setReloadKey((k) => k + 1)}
              reason="refresh-failed"
              retrying={running}
              className="mt-3"
            />
          ) : failCount >= 2 ? (
            <StaleNotice
              since={lastUpdated}
              onRefresh={() => setReloadKey((k) => k + 1)}
              className="mt-3"
            />
          ) : null}

          {/* What a stopped hunt left behind. The reason sits under the
              status pill, once. This line names only what the page holds.
              The line is plain and dim for each stopped hunt, with no frame
              and no icon. Red is for a threat and a failed write, and the
              sentence holds no error (review 2026-12-06, hunt-w5, hunt-x11). */}
          {failed && (
            <div
              data-testid="hunt-stopped-banner"
              data-tone="neutral"
              className="mt-4 flex items-start"
            >
              <div className="min-w-0 text-body leading-[1.55] text-dim" style={{ textWrap: 'pretty' }}>
                {data.findings.length > 0
                  ? 'The findings and the timeline below are partial.'
                  : 'The timeline below shows how far the hunt got.'}
                {/* The plain cause sits under the status pill. The raw error
                    of the server is for the operator, so it opens on a click.
                    The page of a lost hunt read "UsageLimitExceeded ...
                    tool_calls_limit of 0" in its first line (2026-10-31). */}
                {data.errorDetail && (
                  <div className="mt-1.5">
                    <Button
                      variant="quiet"
                      data-testid="hunt-error-detail-toggle"
                      aria-expanded={errorDetailOpen}
                      onClick={() => setErrorDetailOpen((v) => !v)}
                      className="-ml-2"
                    >
                      {errorDetailOpen ? 'Hide the technical detail' : 'Show the technical detail'}
                    </Button>
                    {errorDetailOpen && (
                      <pre
                        data-testid="hunt-error-detail"
                        className="mt-1.5 whitespace-pre-wrap break-words rounded-chip border border-border-faint bg-surface-2 p-2 font-mono text-meta leading-[1.5] text-text-2"
                      >
                        {data.errorDetail}
                      </pre>
                    )}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* One column at every width (review 2026-12-07, hunt-y5). At 1280
              px and wider the rail ended 1,140 px down, and the findings ran
              2,300 px more in a column of 796 px beside an empty column of
              384 px. The pictures lead, then the rail as one band (three
              cards side by side from the xl width), then the findings and
              the timelines at the full width with prose held to 80ch. */}
          {/* Two columns from the xl width. Under it the map held 460 px at
              1100 px and its labels fell to 8 px, and the main column ran
              2,000 px beside an empty rail (review 2026-12-06, hunt-x10,
              hunt-x14). Under xl the page is one column: the pictures, then
              the rail as one band, then the findings. The pictures still
              lead the page. The gap between panels is 24 px (shell-x10). */}
          <div
            data-testid="hunt-columns"
            className="mt-6 grid grid-cols-1 items-start gap-6"
          >
            {/* main column, part one: the pictures */}
            {visualsShown && (
            <div data-testid="hunt-visuals-band" className="order-1 flex min-w-0 flex-col gap-6">
              {/* The pictures lead: the map and the charts come before the
                  narrative and the findings (dogfood 2026-11-17, AB3). They
                  show only once the report is complete WITH findings. A hunt
                  whose findings are investigated has its report (HHC-31). A
                  running or empty hunt has nothing to plot, and a chart must
                  never render from nothing. */}
              {visualsShown && (
                <CollapsibleSection title="Visual summary">
                  <Suspense fallback={<VisualsSkeleton />}>
                    <HuntVisuals
                      findings={charted}
                      ordinals={chartedOrdinals}
                      affectedHosts={data.affectedHosts}
                      charts={data.charts}
                    />
                  </Suspense>
                </CollapsibleSection>
              )}
            </div>
            )}

            {/* main column, part two: findings, narrative, timelines */}
            <div
              data-testid="hunt-main-band"
              className="order-3 flex min-w-0 flex-col gap-6"
            >
              {/* A hunt that could not run holds one finding: the failed query.
                  The brief states the stop and its reason, so the card said
                  it a fourth time (review 2026-12-06, hunt-w9, hunt-x11). */}
              {/* A stopped hunt with no finding shows no Findings section.
                  The brief states that the hunt reported no findings, and
                  the head "0 findings" and a card said it a second and a
                  third time (review 2026-12-07, hunt-y8). */}
              {!onlyRunFailures && !(failed && data.findings.length === 0) && (
              <CollapsibleSection
                title="Findings"
                tour="hunt-findings"
                testId="hunt-findings-section"
                openKey={findingsKey}
                meta={
                  <span title={COUNT_FINDINGS}>
                    {`${data.findings.length} finding${data.findings.length === 1 ? '' : 's'}`}
                  </span>
                }
              >
                {data.findings.length === 0 ? (
                  <Panel className="px-4 py-3.5 text-body text-dim">
                    {complete
                      ? 'No findings. The hunt found nothing notable for this objective.'
                      : failed
                        ? 'The hunt stopped before it recorded a finding.'
                        : 'No findings yet.'}
                  </Panel>
                ) : (
                  <div className="flex flex-col gap-2.5">
                    {/* Journey wayfinding: what these cards are FOR. One quiet
                        line, only once the hunt has concluded with findings. */}
                    {/* The detection sentence names a button that shows only
                        while detection authoring is on (C1). */}
                    {/* The help names the controls of a threat finding. A
                        hunt with no threat finding, such as a query that
                        could not run, shows none of them (review
                        2026-12-06, hunt-w9). */}
                    {complete && data.findings.some((f) => (f.category ?? 'threat') === 'threat') && (
                      <div
                        data-testid="findings-help"
                        className="text-meta leading-[1.5] text-faint"
                        style={{ textWrap: 'pretty' }}
                      >
                        {findingsHelp(sigmaOn)}
                      </div>
                    )}
                    {data.findings.map((f, i) => (
                      <FindingCard
                        key={i}
                        f={f}
                        huntId={data.id}
                        huntAt={data.ts}
                        ordinal={i}
                        noteAlso={noRunPage && isUncitedGap(f) ? null : sharedNotes(notedFindings, i)}
                        catalog={catalog}
                        sigmaOn={sigmaOn}
                        sigmaOff={sigmaOff}
                        targeted={targetCard === findingCardId(i)}
                        onChanged={() => setReloadKey((k) => k + 1)}
                      />
                    ))}
                  </div>
                )}
              </CollapsibleSection>
              )}

              {/* An errored hunt's narrative IS the failure sentence, and it
                  already sits under the verdict. One sentence twice on one
                  page reads as two facts. */}
              {/* The bottom line states the first two sentences. The whole
                  text follows the findings, and it shows only when it holds
                  more than those two sentences. */}
              {data.narrative && !failed && narrativeHasMore(data.narrative) && (
                // The brief states the opening of the narrative, so the
                // whole text waits behind a closed fold (review 2026-12-05,
                // hunt-11).
                <CollapsibleSection title="Narrative" defaultOpen={false} testId="hunt-narrative" openKey={narrativeKey}>
                  <Panel>
                    <div
                      className="max-w-[80ch] p-4 text-body leading-[1.6] text-text-2"
                      style={{ textWrap: 'pretty' }}
                    >
                      {/* The catalog composer writes plain text, and an index
                          pattern such as .ds-logs-*-so-* read as emphasis
                          (R3-D13). A model's narrative is Markdown. */}
                      {catalog ? (
                        <p data-testid="hunt-narrative-plain" className="whitespace-pre-line">
                          <TimeText text={utcTimesInText(data.narrative)} />
                        </p>
                      ) : (
                        <Markdown>{data.narrative}</Markdown>
                      )}
                    </div>
                  </Panel>
                </CollapsibleSection>
              )}

              {/* The documents the findings cite, in event time, in UTC, with
                  the waves (change D). The step timeline below keeps the
                  order of the tool calls. */}
              {data.eventTimeline?.entries.length ? (
                <CollapsibleSection
                  title="Event timeline"
                  tour="hunt-event-timeline"
                  meta={eventTimelineMeta(data.eventTimeline)}
                >
                  <EventTimelinePanel timeline={data.eventTimeline} />
                </CollapsibleSection>
              ) : null}

              {/* The order is the pictures, the findings, the narrative, the
                  event timeline, then three folds: the history of the lead,
                  the diff and the steps. The findings sat under the lead
                  timeline, two charts, a node map and the diff (review
                  2026-11-12, L1). The brief states the observations that
                  formed the lead, so the whole history waits for a click
                  (design of 2026-11-24). */}
              {lead.data && (
                <CollapsibleSection
                  title={`History of lead ${lead.data.id}`}
                  testId="hunt-lead-timeline"
                  meta={`${lead.data.observations.length} observation${lead.data.observations.length === 1 ? '' : 's'}`}
                  defaultOpen={false}
                >
                  <LeadTimeline lead={lead.data} title="Lead timeline" className="" />
                </CollapsibleSection>
              )}

              {/* "vs last run" diff — only when a prior COMPLETE run of this
                  same objective exists (server omits diff otherwise). */}
              {complete && data.diff && <HuntDiffStrip diff={data.diff} />}

              {/* A catalog hunt has no steps BY CONSTRUCTION — it is one query
                  from a spec, not an agent loop — so "0 steps" and "No steps
                  yet." promised a second act that never arrives on a hunt
                  already marked Complete. Say what it actually did instead.
                  The step clock is the recorder's UTC wall clock, and the
                  meta names its zone. */}
              <CollapsibleSection
                title="Hunt timeline"
                tour="hunt-timeline"
                testId="hunt-timeline"
                meta={
                  <span title={COUNT_STEPS}>
                    {catalog && data.timeline.length === 0
                      ? `single query · ${data.elapsedLabel}`
                      : `${data.timeline.length} step${data.timeline.length === 1 ? '' : 's'} · ${data.elapsedLabel}${
                          data.timeline.length > 0 ? ' · step times in UTC' : ''
                        }`}
                  </span>
                }
                // Open while the hunt runs or investigates: the newest step is
                // the news. A finished hunt states its answer in the brief.
                // The line of a stopped hunt points to the trace, so the
                // trace is open (review 2026-12-06, hunt-w5).
                defaultOpen={running || data.status === 'investigating' || failed}
              >
                <Panel>
                  {data.timeline.length === 0 ? (
                    <div className="px-4 py-3.5 text-body text-dim">
                      {catalog
                        ? 'This hunt has no steps. A catalog hunt runs its analytic as one grid query.'
                        : 'No steps yet.'}
                    </div>
                  ) : (
                    data.timeline.map((step, i) => (
                      <TimelineRow
                        showGroup={i === 0 || data.timeline[i - 1].group !== step.group}
                        key={step.id}
                        step={step}
                        last={i === data.timeline.length - 1}
                      />
                    ))
                  )}
                </Panel>
              </CollapsibleSection>

            </div>

            {/* right rail: the recommended actions first, because they are
                what the analyst does next, then the hosts and MITRE. Under
                xl it is one band after the pictures. */}
            <div
              data-testid="hunt-rail"
              className="order-2 flex min-w-0 flex-col gap-6 xl:grid xl:grid-cols-[repeat(auto-fit,minmax(280px,1fr))] xl:items-start"
            >
              {/* The panel lists what the analyst can do from the console
                  (C5). A step that needs the grid or the sensors sits apart,
                  behind a toggle. */}
              {(data.recommendedActions.length > 0 ||
                (data.operatorActions?.length ?? 0) > 0) && (
                <Panel>
                  <PanelHeader title="Recommended actions" />
                  <div className="flex flex-col gap-3 p-4">
                    {data.recommendedActions.map((a, i) => (
                      <ActionRow key={i} title={a.title} rationale={a.rationale} />
                    ))}
                    {(data.operatorActions?.length ?? 0) > 0 && (
                      <OperatorSteps steps={data.operatorActions ?? []} />
                    )}
                  </div>
                </Panel>
              )}
              {hostList.length > 0 && (
                <Panel>
                  <PanelHeader
                    // One list with the map: the hosts the findings name,
                    // then the hosts the report marked affected. The panel
                    // read 12 hosts from the report beside a map of 18
                    // (dogfood 2026-11-17, AB3). A hunt that found no threat
                    // affected no host (C5), so the title names hosts.
                    title="Hosts named"
                    right={
                      // A count is no thing to press, so it is no accent
                      // (review 2026-12-06, hunt-x10).
                      <CountBadge testId="hunt-hosts-count" count={hostList.length} title={COUNT_AFFECTED_HOSTS} />
                    }
                  />
                  {affected.size > 0 && (
                    <div data-testid="hunt-hosts-affected" className="px-4 pt-3 text-meta text-text-2">
                      {`${affected.size} affected: a threat finding or the report names ${affected.size === 1 ? 'it' : 'them'}.`}
                    </div>
                  )}
                  <div className="flex flex-wrap gap-1.5 p-4">
                    {hostList.map(({ host: h }) => (
                      // Host chip → the page that holds what this grid knows about the
                      // entity. `entityPath` picks it: an address has a host page, a name
                      // has the entity page. The chip linked every host to /entity/, so
                      // one address had two pages and neither knew about the other.
                      // Each host is a neutral data token. An affected host
                      // carries a 6 px red marker, not a red box (N4).
                      <Link
                        key={h}
                        to={entityPath('host', h)}
                        data-affected={affected.has(h) ? 'true' : undefined}
                        title={affected.has(h) ? `${h} is affected. Open its page.` : `Pivot to ${h}`}
                        className="inline-flex items-center gap-1.5 rounded-chip bg-surface-3 px-1.5 font-mono text-meta text-text-2 transition-colors duration-120 ease-out hover:text-text hover:underline"
                      >
                        {affected.has(h) && (
                          <span aria-hidden className="h-1.5 w-1.5 flex-none rounded-none bg-danger" />
                        )}
                        {h}
                      </Link>
                    ))}
                  </div>
                </Panel>
              )}

              {/* A technique shows only beside a threat finding (C5). The
                  server sends none without one. An older server sent the
                  analytic's techniques whatever the run found. */}
              {outcome === 'threat_found' && data.mitreTechniques.length > 0 && (
                <Panel>
                  <PanelHeader
                    title="MITRE ATT&CK"
                    right={
                      <CountBadge count={data.mitreTechniques.length} title={COUNT_MITRE} />
                    }
                  />
                  <div className="flex flex-wrap gap-1.5 p-4">
                    {/* A technique is a datum, not a control (review
                        2026-12-06, hunt-x10). */}
                    {data.mitreTechniques.map((m) => (
                      <DataToken key={m} title={CHIP_MITRE}>
                        {m}
                      </DataToken>
                    ))}
                  </div>
                </Panel>
              )}

            </div>
          </div>
        </div>
      )}

      {/* What a hunt is, in a closed fold at the end of the page. An
          analyst who lands here from a link never saw the line the Hunt
          Console carries. The plain paragraph stood in the first screen of a
          short page (review 2026-12-06, hunt-w9), so it folds, as the fold
          of the lead list does. */}
      <div className="mx-auto mt-8 max-w-workstation">
        <details data-testid="hunt-what-is" className="text-meta leading-[1.6] text-dim">
          <summary className="cursor-pointer select-none font-semibold text-text-2 hover:text-text">
            What a hunt is
          </summary>
          <Definition of="hunt" className="mt-1 max-w-[80ch]" />
        </details>
      </div>
    </div>
  );
}
