// ---------------------------------------------------------------------------
// The brief at the top of the hunt page (design of 2026-11-24).
//
// One framed block answers three questions in order: why soc-ai hunted, what
// the hunt found, and what waits on the analyst. The flow strip closes it.
// The owner read the old page as "exceptionally hard to read": the answer
// floated over a definition, a large card repeated the count sentence, and
// the alert that formed the lead sat 5,000 px down.
//
// The frame, the state rail, the head, the labeled sections and the aside are
// the shared Brief of components/ui (design system of 2026-12-05). This file
// holds the words of a hunt, and they come from lib/huntBrief.ts. The page
// reads the data and passes the chips and the toolbar, because their state
// lives with the page.
// ---------------------------------------------------------------------------

import { ChevronRight, Loader2 } from 'lucide-react';
import { type ReactNode, useState } from 'react';
import { Link } from 'react-router-dom';
import type { LeadDetail } from '../../lib/api';
import { HUNT_IN_CAMPAIGN } from '../../lib/campaignWords';
import type { FlowFinding, FlowStep } from '../../lib/flowSteps';
import {
  HUNT_CONFIDENCE_LABEL,
  HUNT_CONFIDENCE_TITLE,
  TESTED,
  answerSplit,
  clearedLine,
  findingCardId,
  headlineOverOpening,
  huntMetaParts,
  narrativeOpening,
  newerHuntLine,
  nextLines,
  notConfirmedVerdict,
  objectiveHasMore,
  outcomeChipLabel,
  personDecided,
  personVerdictLines,
  runningLine,
  showObservationsLabel,
  splitSupportLine,
  splitWindowLine,
  supportLine,
  whyContent,
  type NextLine,
  type WhyContent,
} from '../../lib/huntBrief';
import { type HuntOutcomeKey, outcomeLabel, outcomeMeta } from '../../lib/labels';
import { leadWaitSentence, verdictToDecide } from '../../lib/leadWords';
import { useDemo } from '../../lib/demo';
import { CHIP_LEAD, DISPOSITION_TITLE } from '../../lib/tooltips';
import type { HuntDetailData } from '../../lib/types';
import { ConfidenceRing } from '../ConfidenceRing';
import { DEGRADED_FALLBACK_NOTE } from '../HuntDegradedChip';
import { FlowStrip } from '../FlowStrip';
import { closedByHunt, closedOnVerdicts, heldByCampaign, huntQueued, leadState } from '../LeadsStrip';
import { Brief, BriefSection, type BriefTone } from '../ui/Brief';
import { Button } from '../ui/Button';
import { StateChip, stateTone } from '../ui/Chip';
import { ToolText } from '../ToolText';
import { MetaLead, MetaLine, MetaPart } from '../ui/MetaPart';
import { NavArrow } from '../ui/NavArrow';
import { TimeText } from '../TimeText';

/** A long title steps down to the lead role, so a paragraph-length objective
 *  reads as text and not as a wall of headline type. Brief holds the rule. */
export { LONG_TITLE_CHARS } from '../ui/Brief';

/** The sentence of the state of a lead that waits on no decision of this
 *  page: the words of the lead page (lib/leadWords.ts leadWaitSentence). */
export function leadStateLine(lead: LeadDetail, demo = false): string {
  return leadWaitSentence({
    state: leadState(lead),
    queued: huntQueued(lead),
    demo,
    verdictToDecide: Boolean(verdictToDecide(lead)),
    closedBySocAi: closedByHunt(lead) || closedOnVerdicts(lead),
    campaign: heldByCampaign(lead) ? lead.campaign : null,
    dismissedReason: lead.dismissed_reason,
    campaignReopened: Boolean(lead.campaign_context?.closed_with_campaign && lead.campaign_context.reopened_at),
  });
}

/** The keys of the next lines that wait on a decision of the analyst. */
const WAITS_ON_ANALYST: ReadonlySet<NextLine['key']> = new Set(['lead-decision', 'actions', 'set-verdict', 'open-investigation']);

/** A line waits on the analyst. A quiet line of a hunt whose lead is closed
 *  waits on nothing (review 2026-12-07, hunt-y3). */
function lineWaits(line: NextLine): boolean {
  return WAITS_ON_ANALYST.has(line.key) && !(line.key === 'open-investigation' && line.quiet);
}

/** The lead of the hunt is closed or dismissed, so it waits on nothing. */
export function leadIsClosed(lead: Pick<LeadDetail, 'status'> | null | undefined): boolean {
  return !!lead && (lead.status === 'dismissed' || lead.status === 'promoted' || lead.status === 'closed');
}

/** The rail of the brief: red for a threat outcome, amber when a decision of
 *  the analyst waits or the outcome asks for one, grey otherwise. */
export function huntBriefTone(outcome: HuntOutcomeKey | null, waits: boolean): BriefTone {
  const tone = outcome ? outcomeMeta(outcome).tone : null;
  if (tone === 'danger') return 'threat';
  if (waits || tone === 'warn') return 'waits';
  return 'neutral';
}

/** The outcome chip. The verdicts of the investigations keep the chip when the
 *  hunt states the opposite (H8, and decision D-39 for a false positive). */
function DispositionBadge({ label, outcome, split }: { label: string; outcome: HuntOutcomeKey; split: boolean }) {
  return (
    <StateChip
      testId="hunt-disposition"
      data-split={split ? 'verdicts' : undefined}
      tone={stateTone(outcomeMeta(outcome).tone)}
      title={DISPOSITION_TITLE[outcome]}
    >
      {label}
    </StateChip>
  );
}

/** The label before the narrative of a hunt whose verdicts read above it. The
 *  chip states the verdicts, so the narrative names its source. */
export const HUNT_ANSWER_LABEL = 'Hunt answer:';

/** The link after the verdict sentence: the words of the Leads tab. */
const VIEW_INVESTIGATION = 'View investigation';

/** The link to the newest hunt of the lead, in the answer and in the aside. */
const READ_NEWER_HUNT = 'Read the newer hunt';

const linkClass = 'font-medium text-accent hover:underline';
const quoteClass = 'mt-1 border-l-2 border-border-2 pl-3 text-body text-text';

function WhyBody({ why, campaign }: { why: WhyContent; campaign: HuntDetailData['campaign'] }) {
  // The campaign of a hunt of another type: the campaign that holds its lead,
  // or the campaign an analyst hunted on.
  const inCampaign = why.type !== 'campaign' && campaign && (
    <p data-testid="hunt-campaign" className="mt-1.5 text-body text-text-2">
      {HUNT_IN_CAMPAIGN.before}
      <Link data-testid="hunt-campaign-chip" to={`/campaigns/${campaign.id}`} className={linkClass}>
        {campaign.title.trim()}
      </Link>
      {HUNT_IN_CAMPAIGN.after}
    </p>
  );
  let body: ReactNode;
  switch (why.type) {
    case 'lead':
      body = (
        <>
          <p className="text-body text-text">
            <Link data-testid="hunt-lead-chip" to={`/leads/${why.leadId}`} title={CHIP_LEAD} className={linkClass}>
              {why.head}
            </Link>{' '}
            {why.newer ? `${why.seen} ${why.newer}` : why.seen}
          </p>
        </>
      );
      break;
    case 'lead-objective':
      body = (
        <>
          {why.leadId != null && (
            <p className="text-body text-text">
              <Link data-testid="hunt-lead-chip" to={`/leads/${why.leadId}`} title={CHIP_LEAD} className={linkClass}>
                {`Lead ${why.leadId}.`}
              </Link>
            </p>
          )}
          <p className={quoteClass}>{why.paragraph}</p>
        </>
      );
      break;
    case 'campaign':
      body = (
        <>
          <p className="text-body text-text">
            {why.campaignId != null ? (
              <Link data-testid="hunt-campaign-chip" to={`/campaigns/${why.campaignId}`} className={linkClass}>
                {why.head}
              </Link>
            ) : (
              why.head
            )}
          </p>
          <p data-testid="hunt-campaign" className="mt-1 text-body text-text-2">
            {why.sentence}
          </p>
        </>
      );
      break;
    case 'scheduled':
    case 'manual':
      // The quote is the question in the words of its author. The title
      // over the brief states it when it holds the same words.
      body = (
        <>
          <p className={why.quote ? 'text-body text-dim' : 'text-body text-text-2'}>{why.sentence}</p>
          {why.quote && <p className={quoteClass}>{why.quote}</p>}
        </>
      );
      break;
    case 'catalog':
      body = <p className="text-body text-text">{why.sentence}</p>;
      break;
  }
  return (
    <>
      {body}
      {inCampaign}
    </>
  );
}

/** The observations of a lead, newest first: the event time in UTC, then the
 *  type and the summary. The time column aligns. */
function Observations({ why }: { why: Extract<WhyContent, { type: 'lead' }> }) {
  return (
    <>
      <ul
        data-testid="hunt-why-observations"
        className="mt-2 grid max-w-[80ch] grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-body"
      >
        {why.observations.map((o, i) => (
          <li key={i} className="contents">
            <span className="whitespace-nowrap font-mono text-meta leading-5 text-faint">{o.at}</span>
            <span className="min-w-0 break-words">
              <span className="font-medium text-text-2">{o.type}</span>
              {o.summary && <span className="text-text">{`: ${o.summary}`}</span>}
            </span>
          </li>
        ))}
      </ul>
      {why.more && (
        <p className="mt-1.5 text-meta text-dim">
          <Link to={`/leads/${why.leadId}`} className="hover:text-text hover:underline">
            {why.more}
          </Link>
        </p>
      )}
    </>
  );
}

/** A closed fold of the Why section: the observations or the objective. */
function FoldToggle({
  open,
  onToggle,
  testId,
  icon,
  children,
}: {
  open: boolean;
  onToggle: () => void;
  testId: string;
  icon: ReactNode;
  children: ReactNode;
}) {
  return (
    <Button variant="quiet" size="sm" data-testid={testId} aria-expanded={open} onClick={onToggle} icon={icon} className="-ml-2">
      {children}
    </Button>
  );
}

function Why({ data, why }: { data: HuntDetailData; why: WhyContent }) {
  const [open, setOpen] = useState(false);
  const [obsOpen, setObsOpen] = useState(false);
  const more = objectiveHasMore(why, data.objective);
  // The head sentence states the lead with its counts. The observations sit
  // behind a closed fold, so the answer of the hunt is in the first screen
  // (review 2026-12-05, hunt-10).
  const obs = why.type === 'lead' && why.observations.length > 0 ? why : null;
  return (
    <BriefSection label="Why soc-ai hunted" testId="hunt-why">
      <WhyBody why={why} campaign={data.campaign} />
      {(obs || more) && (
        <div className="mt-1.5 flex flex-wrap items-center gap-x-2">
          {obs && (
            <FoldToggle
              open={obsOpen}
              onToggle={() => setObsOpen((v) => !v)}
              testId="hunt-observations-toggle"
              icon={<ChevronRight size={13} className={`flex-none text-faint transition-transform duration-120 ${obsOpen ? 'rotate-90' : ''}`} />}
            >
              {obsOpen ? 'Hide the observations' : showObservationsLabel(obs.observations.length, obs.total)}
            </FoldToggle>
          )}
          {more && (
            <FoldToggle
              open={open}
              onToggle={() => setOpen((v) => !v)}
              testId="hunt-objective-toggle"
              icon={<ChevronRight size={13} className={`flex-none text-faint transition-transform duration-120 ${open ? 'rotate-90' : ''}`} />}
            >
              {open ? 'Hide the objective' : 'Show the objective'}
            </FoldToggle>
          )}
        </div>
      )}
      {obs && obsOpen && <Observations why={obs} />}
      {more && open && (
        <div
          data-testid="hunt-objective"
          className="mt-1.5 max-w-[80ch] whitespace-pre-line break-words text-body text-dim"
        >
          {data.objective}
        </div>
      )}
    </BriefSection>
  );
}

function Found({
  data,
  outcome,
  statusColor,
  catalog,
  outcomeHeadline,
  lead,
}: {
  data: HuntDetailData;
  outcome: HuntOutcomeKey | null;
  statusColor: string;
  catalog: boolean;
  outcomeHeadline: string;
  lead: LeadDetail | null;
}) {
  const running = data.status === 'running';
  const failed = data.status === 'error' || data.status === 'cancelled' || data.status === 'interrupted';
  const complete = data.status === 'complete';
  if (running) {
    return (
      <BriefSection label="What the hunt does now" testId="hunt-found">
        <div data-testid="hunt-running-line" className="flex items-start gap-2 text-body text-text-2">
          <Loader2 size={15} className="mt-0.5 flex-none animate-spin text-accent" />
          <span className="min-w-0 max-w-[80ch] break-words">{runningLine(data)}</span>
        </div>
      </BriefSection>
    );
  }
  const opening = failed ? '' : narrativeOpening(data.narrative);
  const windowLine = splitWindowLine(data.narrative).window;
  const label = outcome ? outcomeChipLabel(outcome, data.outcome_label, data, data.findingsConfirmed) : null;
  const split = complete ? answerSplit(data, outcome) : null;
  // The verdicts replaced the threat that the hunt stated.
  const cleared = complete ? clearedLine(data, outcome) : null;
  // The verdicts as the large sentence of the block.
  const verdict =
    split?.confirmed ??
    (complete && outcome === 'not_confirmed' ? notConfirmedVerdict(data.findings as FlowFinding[]) : null);
  const people = personVerdictLines(data.findings);
  // The confidence belongs to the conclusion of the hunt. It does not show
  // beside a result that a false positive or a person decided.
  const ring =
    complete &&
    data.confidence !== null &&
    outcome &&
    TESTED.has(outcome) &&
    !cleared &&
    !personDecided(data.findings);
  const newer = newerHuntLine(data.id, lead);
  const headline = cleared ?? headlineOverOpening(outcomeHeadline, opening);
  const supportText = verdict || cleared ? splitSupportLine(data, { confirmed: verdict }) : supportLine(data);
  return (
    <BriefSection label="What the hunt found" testId="hunt-found">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        {label && outcome && <DispositionBadge label={label} outcome={outcome} split={split !== null} />}
        {/* The confidence shows only once the hunt concludes, and only when
            something scored it. A null confidence is a report that carries
            none: the catalog path, one query from a written analytic. A
            zero is a measurement and keeps its ring. A hunt that did not
            test its objective shows no ring. */}
        {ring && data.confidence !== null && (
          <span className="inline-flex items-center gap-1.5" title={HUNT_CONFIDENCE_TITLE}>
            <ConfidenceRing conf={data.confidence} color={statusColor} size={28} />
            <span className="text-meta text-dim">{HUNT_CONFIDENCE_LABEL}</span>
            <span className="font-mono text-meta font-medium tabular-nums text-text">{data.confidence.toFixed(2)}</span>
          </span>
        )}
        {complete && data.confidence === null && catalog && (
          <span className="inline-flex flex-wrap items-baseline gap-x-2">
            <span className="text-meta font-medium text-text-2">No model call</span>
            <span className="text-meta text-faint">
              This hunt ran one query from a written analytic. No model scored it.
            </span>
          </span>
        )}
      </div>
      {people.map((line) => (
        <p key={line} data-testid="hunt-verdict-person" className="mt-2.5 max-w-[80ch] text-body text-text">
          {line}
        </p>
      ))}
      {/* The sentence that names why the hunt could not run or could not
          answer goes under the chip it explains. */}
      {headline && (
        // Dim words: amber marks a wait, never a paragraph (review
        // 2026-12-06, N10). The chip and the rail state the tone.
        <p data-testid={failed ? 'hunt-failure-reason' : 'hunt-outcome-headline'} className="mt-2.5 max-w-[80ch] text-body text-dim">
          {headline}
        </p>
      )}
      {data.degraded && (
        <p data-testid="hunt-degraded-note" className="mt-2 max-w-[80ch] text-body text-dim">
          {data.degradedNote || DEGRADED_FALLBACK_NOTE}
        </p>
      )}
      {/* The reads of the grid that failed or left out a cluster. The amber
          is that of the same line on an investigation (panel 1.6.2, F4). */}
      {data.gridNote && (
        <p data-testid="hunt-grid-note" className="mt-2 max-w-[80ch] text-body text-warn">
          {data.gridNote}
        </p>
      )}
      <div data-testid="hunt-bottom-line" className="mt-3">
        {verdict && (
          // The verdicts are the answer of the brief, so they read first and
          // in the answer size. A stranger read the red chip over "No
          // malicious indication" (seam X2), and the amber chip "Did not
          // confirm a threat" over "Malicious: ..." (HHC-03).
          <p
            data-testid={split?.confirmed ? 'hunt-confirmed-verdict' : 'hunt-verdict-lead'}
            className="max-w-[80ch] text-lead text-text"
          >
            {verdict.sentence}
            {verdict.investigationId && (
              <>
                {' '}
                <NavArrow
                  to={`/investigation/${encodeURIComponent(verdict.investigationId)}`}
                  size="body"
                  className="inline-flex"
                >
                  {VIEW_INVESTIGATION}
                </NavArrow>
              </>
            )}
          </p>
        )}
        {opening && (
          <p
            data-testid="hunt-bottom-line-narrative"
            className={verdict || cleared ? 'mt-1.5 max-w-[80ch] text-body text-text' : 'text-lead text-text'}
          >
            {(verdict || cleared) && (
              <span data-testid="hunt-answer-label" className="text-dim">{`${HUNT_ANSWER_LABEL} `}</span>
            )}
            {/* A tool id that the model named reads in words, and the hover
                keeps the id. "t_first_seen" stood raw in the answer of a
                manual hunt (review 2026-12-06, round 3 H3). */}
            <ToolText text={opening} />
          </p>
        )}
        {supportText && (
          <p data-testid="hunt-bottom-line-count" className="mt-1.5 text-body text-dim">
            {supportText}
          </p>
        )}
        {windowLine && (
          // The true positives of the window that the hunt does not name.
          // They are no part of the answer, so the line reads small under it.
          <p data-testid="hunt-window-line" className="mt-1.5 max-w-[80ch] break-words text-meta text-dim">
            {windowLine}
          </p>
        )}
      </div>
      {newer && (
        // hunt-f4: this hunt is not the newest hunt of its lead.
        <p data-testid="hunt-newer-hunt" className="mt-2 max-w-[80ch] text-body text-text">
          {newer.text}{' '}
          <NavArrow to={`/hunts/${newer.id}`} className="inline-flex">
            {READ_NEWER_HUNT}
          </NavArrow>
        </p>
      )}
      {data.status === 'investigating' && (
        <div data-testid="hunt-found-progress" className="mt-2 flex items-center gap-2 text-body text-text-2">
          <Loader2 size={14} className="flex-none animate-spin text-accent" />
          {outcomeLabel('investigating', { investigated: data.findingsInvestigated, total: data.findingsTotal })}
        </div>
      )}
    </BriefSection>
  );
}

const nextText = 'text-body text-text';
const nextHint = 'mt-0.5 text-meta text-dim';

function NextItem({
  line,
  huntId,
  leadDecision,
  huntAgain,
}: {
  line: NextLine;
  huntId: string;
  leadDecision: ReactNode;
  /** The Hunt again button, when the aside holds it. */
  huntAgain?: ReactNode;
}) {
  const invLink = (id: string | null) =>
    id ? (
      <NavArrow
        to={`/investigation/${encodeURIComponent(id)}`}
        state={{ from: `/hunts/${huntId}` }}
        className="mt-1"
      >
        Open the investigation
      </NavArrow>
    ) : null;
  switch (line.key) {
    case 'lead-decision':
      return <>{leadDecision}</>;
    case 'actions':
      return (
        <>
          <p className={`${nextText} font-medium`}>{line.text}</p>
          <p className={nextHint}>{line.hint}</p>
          {invLink(line.investigationId)}
        </>
      );
    case 'set-verdict':
      return (
        <>
          <p className={`${nextText} font-medium`}>{line.text}</p>
          <p className={nextHint}>{line.hint}</p>
          {invLink(line.investigationId)}
        </>
      );
    case 'read-investigations':
      return (
        <>
          <p className={nextText}>{line.text}</p>
          {invLink(line.investigationId)}
        </>
      );
    case 'open-investigation':
      if (line.quiet) {
        return (
          <p data-quiet="true" className="text-meta text-dim">
            {line.text}{' '}
            <NavArrow to={`#${findingCardId(line.ordinal)}`} className="inline-flex">
              Open an investigation
            </NavArrow>
          </p>
        );
      }
      return (
        <>
          <p className={`${nextText} font-medium`}>{line.text}</p>
          <NavArrow to={`#${findingCardId(line.ordinal)}`} className="mt-1">
            Open an investigation
          </NavArrow>
        </>
      );
    case 'hunt-again':
      // The aside asks for Hunt again, so it holds the one Hunt again button
      // as its primary, and the toolbar holds none (review 2026-12-06, N10).
      // A caller with no button gets the sentence alone.
      return (
        <>
          <p className={nextText}>{line.text}</p>
          {huntAgain && <div className="mt-2">{huntAgain}</div>}
        </>
      );
    case 'newer-hunt':
      return (
        <>
          <p className={nextText}>{line.text}</p>
          <NavArrow to={`/hunts/${line.huntId}`} className="mt-1">
            {READ_NEWER_HUNT}
          </NavArrow>
        </>
      );
    case 'lead-state':
      return (
        <p data-testid="hunt-lead-state" className={nextText}>
          {line.text}
        </p>
      );
    case 'soc-ai':
    case 'nothing':
      return <p className={`${nextText} text-text-2`}>{line.text}</p>;
  }
}

export interface HuntBriefProps {
  data: HuntDetailData;
  /** The plain title of the hunt. */
  title: string;
  outcome: HuntOutcomeKey | null;
  /** The tone of the outcome, for the confidence ring. */
  statusColor: string;
  /** The steps of the flow strip (lib/flowSteps.ts huntFlow). */
  flow: FlowStep[];
  leadId: number | null;
  /** The lead read, or null while the read is in work or when it failed. */
  lead: LeadDetail | null;
  /** The hunt is a declarative catalog run. */
  catalog: boolean;
  /** The sentence of a stop or of an outcome with no answer, or ''. */
  outcomeHeadline: string;
  /** The state chips of the head row. */
  chips: ReactNode;
  /** Hunt again, Cancel hunt and the menu. */
  toolbar: ReactNode;
  /** The lead decision bar, or null when the lead waits on no decision here. */
  leadDecision: ReactNode;
  /** The Hunt again button for the aside, when the aside asks for it
   *  (briefAsksHuntAgain). The toolbar then holds no Hunt again. */
  huntAgain?: ReactNode;
}

/** The lines of "What waits on you". The page asks it to know whether the
 *  aside holds the Hunt again button. */
function briefLines({
  data,
  flow,
  lead,
  outcome,
  hasLeadDecision,
  demo = false,
}: {
  data: HuntDetailData;
  flow: FlowStep[];
  lead: LeadDetail | null;
  outcome: HuntOutcomeKey | null;
  hasLeadDecision: boolean;
  demo?: boolean;
}) {
  const running = data.status === 'running';
  const terminal = !running && data.status !== 'investigating';
  const newer = newerHuntLine(data.id, lead);
  return nextLines({
    status: data.status,
    findings: data.findings as FlowFinding[],
    flow,
    leadDecision: hasLeadDecision,
    leadState: terminal && lead && !hasLeadDecision ? leadStateLine(lead, demo) : null,
    outcome,
    leadClosed: terminal && !hasLeadDecision && leadIsClosed(lead),
    newerHunt: newer && lead ? { id: newer.id, leadId: lead.id } : null,
  });
}

/** True when "What waits on you" asks the analyst to hunt again. */
export function briefAsksHuntAgain(args: Parameters<typeof briefLines>[0]): boolean {
  return briefLines(args).some((line) => line.key === 'hunt-again');
}

export function HuntBrief({
  data,
  title,
  outcome,
  statusColor,
  flow,
  leadId,
  lead,
  catalog,
  outcomeHeadline,
  chips,
  toolbar,
  leadDecision,
  huntAgain,
}: HuntBriefProps) {
  const demo = useDemo();
  const running = data.status === 'running';
  const why = whyContent(data, leadId, lead, title);
  const meta = huntMetaParts({ ...data, leadId: leadId ?? data.leadId });
  const lines = briefLines({ data, flow, lead, outcome, hasLeadDecision: leadDecision != null, demo });
  const waits = lines.some(lineWaits);
  return (
    <Brief
      testId="hunt-brief"
      tour="hunt-hero"
      ariaLabel="Hunt brief"
      tone={huntBriefTone(outcome, waits)}
      busy={running}
      title={title}
      titleTestId="hunt-title"
      titleHint={data.objective}
      metaTestId="hunt-meta"
      meta={
        <MetaLine>
          {meta.map((p, i) => {
            const Part = i > 0 ? MetaPart : MetaLead;
            return (
              <Part key={i}>
                {p.label && `${p.label} `}
                <span className={p.mono ? 'whitespace-nowrap font-mono text-text-2' : 'text-text-2'}><TimeText text={p.value} /></span>
              </Part>
            );
          })}
        </MetaLine>
      }
      chips={chips}
      toolbar={toolbar}
      asideTestId="hunt-next"
      asideWaits={waits}
      // A hunt that waits on no decision of the analyst names its next
      // step. "What waits on you" stood on a catalog hunt of 14 days ago
      // (review 2026-12-06, hunt-x11).
      asideLabel={waits ? 'What waits on you' : 'Next step'}
      aside={
        <ul className="flex flex-col gap-3">
          {lines.map((line, i) => (
            <li key={`${line.key}-${i}`} data-testid={`hunt-next-${line.key}`}>
              <NextItem line={line} huntId={data.id} leadDecision={leadDecision} huntAgain={huntAgain} />
            </li>
          ))}
        </ul>
      }
      // The path of the hunt through the pipeline, with the links to the
      // lead and the investigations.
      footer={<FlowStrip steps={flow} />}
    >
      <Why data={data} why={why} />
      <Found
        data={data}
        outcome={outcome}
        statusColor={statusColor}
        catalog={catalog}
        outcomeHeadline={outcomeHeadline}
        lead={lead}
      />
    </Brief>
  );
}
