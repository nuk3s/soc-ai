import { usePageScroll } from '../lib/pageScroll';
import { useBackLinkClick } from '../lib/backLink';
import { Button, ButtonLink } from '../components/ui/Button';
import { Brief, BriefSection } from '../components/ui/Brief';
import { flagWords } from '../lib/huntBrief';
import { StateChip, stateTone } from '../components/ui/Chip';
import { NavArrow } from '../components/ui/NavArrow';
import { Receipt } from '../components/ui/Receipt';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import React, { useEffect, useRef, useState } from 'react';
import { useOptionalShell } from '../shell/ShellContext';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  LEAD_ACTION as ACTIONS,
  LEAD_FORMS_AT,
  FormedFromBacktestChip,
  INVESTIGATION_GONE_LABEL,
  LEFT_TO_YOU_LABEL,
  LeadStatePill,
  dismissReasonLabel,
  earlierThreat,
  heldByCampaign,
  leadCampaignWaits,
  huntQueued,
  leadState,
  leftToYou,
} from '../components/LeadsStrip';
import { CampaignChip } from '../components/campaign/CampaignChip';
import { LeadCampaignContext, LeadOtherHunts } from '../components/LeadCampaignContext';
import { HowLeadsWork } from '../components/HowLeadsWork';
import { FlowStrip } from '../components/FlowStrip';
import { LeadTimeline } from '../components/LeadTimeline';
import { LeadVerdictAsk } from '../components/LeadVerdictAsk';
import { NextWaitsBar } from '../components/NextWaitsBar';
import {
  CAMPAIGN_REASON_LABEL,
  DismissLeadForm,
  HUNT_CLOSED_ACTOR,
  closedByHunt,
  closedOnVerdicts,
  dismissEffect,
  leadFoundThreat,
  leadThreatIsEarlier,
  openThreatTitles,
} from '../components/LeadsStrip';
import { Panel, PanelHeader } from '../components/Panel';
import { ErrorState, NotFoundState, ObjectSkeleton, StaleNotice } from '../components/States';
import {
  ApiError,
  getHunt,
  getLead,
  getNeedsYou,
  huntLead,
  isNotFound,
  reopenLead,
  listMachines,
  type LeadDetail as LeadDetailT,
  type LeadHunt as LeadHuntT,
  type RelatedLead as RelatedLeadT,
} from '../lib/api';
import { entityPath } from '../lib/entityPath';
import { useTabTitle } from '../lib/useTabTitle';
import { type FlowHunt, leadFlow } from '../lib/flowSteps';
import { isIpKey } from '../lib/ip';
import { campaignCloseReasonWords } from '../lib/campaignWords';
import { kindLabel } from '../lib/kinds';
import { formedFromBacktest, holdSentence, liveDecisions, type LeadDecisionFields } from '../lib/leadDecisions';
import {
  entityCountWords,
  huntRecordSentence,
  assessmentOfText,
  answerSetsTone,
  leadAnswerSetsTone,
  leadAnswerOpposes,
  leadAnswerSplit,
  leadSplitVerdicts,
  leadHuntLabel,
  leadHuntSentence,
  leadPrimary,
  openCampaignWords,
  withStop,
  leadSeenSentence,
  leadWaitSentence,
  repeatsAfterCloseLine,
  staleHuntSentence,
  verdictToDecide,
  huntAgainClose,
  huntAgainWords,
  leadDismissedWords,
} from '../lib/leadWords';
import { plural } from '../lib/plural';
import { huntOutcome, huntStopLabel, outcomeLabel, outcomeMeta, statusLabel } from '../lib/labels';
import {
  ACTION_HUNT,
  ACTION_HUNT_NOW,
  ACTION_REOPEN,
  CHIP_CLOSED_BY_HUNT,
  CHIP_CLOSED_ON_VERDICTS,
  CHIP_DISMISS_REASON,
  CHIP_LEFT_TO_YOU,
  CHIP_ONE_SIGNAL,
  CHIP_SHADOW_LEAD,
  CHIP_TYPE,
  INVESTIGATION_GONE,
  LEAD_ACTION_EFFECT,
  RELATED_REASON,
  REPEATS_AFTER_CLOSE,
  WEIGHT_AT_FORMATION,
  WEIGHT_BY_TYPE,
  WEIGHT_DECAYED,
  WEIGHT_NOW,
  huntStatusTitle,
} from '../lib/tooltips';
import { useAsync } from '../lib/useAsync';
import { useChatActionRefresh } from '../lib/chatActions';
import { useChatScope } from '../lib/chatScope';
import { RelTime, UtcTime } from '../components/RelTime';
import { ToolText } from '../components/ToolText';
import { pageFrame } from '../components/ui/PageFrame';
import { TimeText } from '../components/TimeText';
import { PressError } from '../components/PressError';
import { useFormInPlace } from '../lib/useInlineConfirmFocus';
import { useDemo } from '../lib/demo';

// ---------------------------------------------------------------------------
// Lead detail — one lead, its timeline and its actions.
//
// The page answers one question: is this worth an hour? So it states the
// weight now beside the weight at formation. A lead that has gone quiet reads
// the same as a fresh one without both numbers.
//
// An evidence id is a document id, and it is the proof the analytic matched
// the right thing. It opens the document in a drawer. An id that looked like a
// link and opened nothing was the earlier defect here.
// ---------------------------------------------------------------------------

/** One hunt on the lead. A row the server named carries its answer. A row
 *  built from the lead's own `hunt_id` carries only what the lead record
 *  states about the hunt, and `fromLead` says so. */
type LeadHuntRow = LeadHuntT & { fromLead?: boolean };

/** The hunts on this lead, newest first, each with its answer. The page named
 *  one hunt, from `hunt_id`, so a lead hunted twice showed the first hunt
 *  forever. The server now sends every hunt on the lead.
 *
 *  A server that sends no list leaves the hunt the lead record names. That row
 *  reads the status the record states. It stated "complete" whatever the hunt
 *  was doing, so a running hunt read as finished and an errored one read as
 *  clean, against the pill on the same page. */
function huntsOnLead(lead: LeadDetailT): LeadHuntRow[] {
  if (lead.hunts) return lead.hunts;
  if (!lead.hunt_id) return [];
  return [
    {
      id: lead.hunt_id,
      status: lead.hunt_status ?? 'complete',
      outcome: '',
      outcome_label: lead.hunt_outcome_label ?? '',
      threat_findings: 0,
      steps: 0,
      elapsed_sec: 0,
      started_at: null,
      started_by: '',
      answer: '',
      not_checked: [],
      fromLead: true,
    },
  ];
}

/** The outcome key of one hunt row, or null. A row the server never named
 *  carries no count. It states the outcome the lead record holds, and "0
 *  threat findings" over a hunt that found some was the earlier defect. An
 *  older server sends the label alone, and the row then states no outcome. */
function rowOutcome(h: LeadHuntRow, lead: LeadDetailT): string | null {
  if (h.status === 'running' || h.status === 'queued') return null;
  return huntOutcome({ status: h.status, outcome: h.fromLead ? lead.hunt_outcome : h.outcome });
}

/** The outcome words of one hunt row. The server's label carries the counts
 *  of a hunt that investigated its findings, "2 confirmed · 0 not judged · of 2 threat findings".
 *  The client word stands in for an older server. */
function rowOutcomeLabel(h: LeadHuntRow, lead: LeadDetailT): string {
  const outcome = rowOutcome(h, lead);
  if (!outcome) return '';
  const server = h.fromLead ? lead.hunt_outcome_label : h.outcome_label;
  return COUNTED_OUTCOMES.has(outcome) && server ? server : outcomeLabel(outcome);
}

/** The outcomes whose label carries a count the client cannot compute. */
const COUNTED_OUTCOMES: ReadonlySet<string> = new Set([
  'investigating',
  'threats_confirmed',
  'no_threat_confirmed',
  'not_confirmed',
]);

/** The words that name one hunt in a sentence or a link. */
function huntName(h: LeadHuntRow): string {
  return h.fromLead ? 'Lead hunt' : leadHuntLabel(h);
}

/** One part of the fact line of the lead, with its separator. */
function MetaPart({ children }: { children: React.ReactNode }) {
  return (
    <span className="inline-flex min-w-0 max-w-full items-baseline">
      <span className="w-4 flex-none text-center text-ghost">·</span>
      <span className="min-w-0">{children}</span>
    </span>
  );
}

export function LeadDetail() {
  const { id = '' } = useParams();
  const leadId = Number(id);
  const navigate = useNavigate();
  // The way back is the page the analyst came from: Needs you, a hunt, a
  // host. The top bar crumb is no link, and the page had no way back
  // (review 2026-12-05, hunt-18). A previous page that is this lead is none.
  // The default link names the page it opens, as the crumb does: "Hunts".
  // It read "Leads" over the address /hunts (round 3, H10).
  const prev = useOptionalShell()?.previousPage ?? null;
  const back =
    prev && !prev.path.split(/[?#]/, 1)[0].endsWith(`/leads/${id}`) ? prev : { path: '/hunts', label: 'Hunts' };
  // The link goes one step back in the history when it names the page the
  // analyst came from, so the list opens at its place (hunt-x12).
  const onBack = useBackLinkClick(back === prev);
  const [dismissing, setDismissing] = useState(false);
  // Cancel and Escape give the focus back to the button of the form.
  const dismissForm = useFormInPlace(dismissing, () => setDismissing(false));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [confirmAgain, setConfirmAgain] = useState(false);
  const demo = useDemo();
  // Escape closes the Hunt again confirm, and the focus goes back to its
  // button (V1-H4).
  const huntAgainRef = useRef<HTMLButtonElement>(null);
  // The confirm opens in place of the buttons, so Hunt again is back in the
  // page only after the render that closes the confirm.
  const refocus = useRef(false);
  const closeConfirm = () => {
    refocus.current = true;
    setConfirmAgain(false);
  };
  useEffect(() => {
    if (confirmAgain || !refocus.current) return;
    refocus.current = false;
    huntAgainRef.current?.focus();
  }, [confirmAgain]);
  // C2: the weights and the z scores sit behind this toggle.
  const [scoring, setScoring] = useState(false);
  // A lead id is an integer. Anything else in the address is a wrong link,
  // not a read to retry: `Number('01BOGUS')` is NaN, the request went out as
  // /leads/NaN, and the 422 rendered an error card whose Retry could never
  // succeed. A 404 here takes the not-found branch below without a request.
  const validId = Number.isInteger(leadId) && leadId > 0;
  const lead = useAsync<LeadDetailT & LeadDecisionFields>(
    () => (validId ? getLead(leadId) : Promise.reject(new ApiError(`Lead ${id} not found`, 404))),
    [leadId],
  );
  // A press, an undo or a discard of a chat card changes this record. The
  // page reads it again, as the lists do (dogfood 2026-12-15, F11).
  useChatActionRefresh(lead.refetch);
  // The server states whether the loop runs. The legend is a taxonomy of the
  // deployment, not of this one lead, and the page read the lead's own queued
  // hunt: every hunted, promoted and reopened lead then read the legend
  // without the sentence the strip carries. The read is best-effort, because
  // the counts are not what the page is for.
  const needsYou = useAsync(() => getNeedsYou().catch(() => null), [leadId]);
  // W7: the machine behind the lead's first address, read from the machine
  // list. The title named the address alone, so the analyst opened the host
  // page to learn that 10.1.10.254 is the router. Best-effort: a value no
  // machine holds keeps the title it has.
  //
  // The list answers an address no machine holds with no row. The resolve
  // route answers it with a 404, and the browser logged one on every lead of
  // an address outside the Hosts list (R3-D15). A search can match a longer
  // address, so the row must hold the address itself.
  const firstEntity = lead.data?.entities[0];
  const machineKey =
    firstEntity && firstEntity[0] === 'host' && isIpKey(String(firstEntity[1]))
      ? String(firstEntity[1])
      : '';
  const machine = useAsync(
    () =>
      machineKey
        ? listMachines({ q: machineKey, activity: 'all', limit: 5 })
            .then(
              (list) =>
                list.rows.find(
                  (r) => r.primary_ip === machineKey || r.addresses.includes(machineKey),
                ) ?? null,
            )
            .catch(() => null)
        : Promise.resolve(null),
    [machineKey],
  );
  // The Ask soc-ai panel's lead scope, once the lead is read.
  const leadRead = lead.data ? lead.data.id : null;
  // The tab names the lead. Every tab read the one title of index.html.
  useTabTitle(leadRead != null ? `Lead ${leadRead}` : validId ? `Lead ${leadId}` : null);
  useChatScope(
    leadRead != null ? { scope: { kind: 'lead', id: String(leadRead), name: `Lead ${leadRead}` } } : null,
  );
  // The hunt the lead points at, for the flow strip: its findings and their
  // investigations. Best-effort. A failed read leaves the strip with what the
  // lead record states, and the page stays as it is.
  const attachedHuntId = lead.data?.hunt_id ?? null;
  const flowHunt = useAsync<FlowHunt | null>(
    () =>
      attachedHuntId
        ? getHunt(attachedHuntId)
            .then((h) => h as FlowHunt)
            .catch(() => null)
        : Promise.resolve(null),
    [attachedHuntId, lead.data?.hunt_status],
  );

  // The place of the page on Back (lib/pageScroll.ts).
  const pageScrollRef = usePageScroll(!!lead.data);

  // The skeleton of the page: the h1 stands at its y before and after the
  // load (review 2026-12-06, shell-w2).
  if (lead.loading && !lead.data) {
    return (
      <div className={pageFrame('object')}>
        <ObjectSkeleton label="Reading the lead" />
      </div>
    );
  }
  // A 404 is an answer, and retrying one fails again. Any other failure keeps
  // the error card and its Retry: the page answered every failure with "does
  // not exist", so a grid outage read as a deleted record. Both branches wait
  // on `!data`, the way the hunt and host pages do: the re-read behind
  // Reopen and Dismiss keeps the lead on screen when it fails.
  if (lead.error && !lead.data) {
    // The card keeps the page gutter. It ran edge to edge.
    return (
      <div className={pageFrame('object')}>
        {isNotFound(lead.error) ? (
          <NotFoundState what="lead" id={id} backTo="/hunts#leads" backLabel="Back to leads" />
        ) : (
          <ErrorState error={lead.error} onRetry={lead.refetch} label="this lead" />
        )}
      </div>
    );
  }
  if (!lead.data) return null;
  const d = lead.data;
  // The state the strip shows, derived once. The page said "Hunting" over a
  // hunt that had already finished, and the strip said "Hunted".
  const state = leadState(d);
  const closed = state === 'dismissed' || state === 'promoted';
  // An analyst dismissed the lead. The page states it in the chip, in one
  // receipt with the reason, the UTC time and the undo, and in the
  // timeline. It stated the dismissal five times (round 3, H9).
  const analystDismissed =
    state === 'dismissed' && !closedByHunt(d) && !((d.dismissed_reason ?? '') in CAMPAIGN_REASON_LABEL);
  // soc-ai closed the lead on its hunt: the clean-hunt rule or the verdicts
  // of the hunt findings. The aside states the close as a receipt: who,
  // what, the UTC time and the undo, as a dismissal does (review
  // 2026-12-06, L-H2). The time is the newest close decision on record.
  const socAiClose = closed && !analystDismissed && (closedByHunt(d) || closedOnVerdicts(d));
  const closeAt = socAiClose
    ? ([...liveDecisions(d.decisions)].reverse().find((x) => x.action === 'promoted' || x.action === 'dismissed')?.at ??
      (state === 'dismissed' ? d.dismissed_at : null) ??
      null)
    : null;
  // A closed lead that no dismissal receipt and no close of soc-ai states:
  // an analyst promoted it, or a campaign closed it. The aside states the
  // close as the same receipt, with the newest close decision on record. It
  // held a plain sentence and an inline Reopen: a third recipe for one state
  // (review 2026-12-06, hunt-x3).
  const otherClose = closed && !analystDismissed && !socAiClose;
  const otherCloseDecision = otherClose
    ? [...liveDecisions(d.decisions)].reverse().find((x) => x.action === 'promoted' || x.action === 'dismissed')
    : undefined;
  const otherCloseBy = otherCloseDecision?.by && !otherCloseDecision.by.startsWith('system:') ? otherCloseDecision.by : null;
  const otherCloseAt = otherCloseDecision?.at ?? (state === 'dismissed' ? d.dismissed_at : null) ?? null;
  const hunted = state === 'hunted';
  // The loop owns this lead's next move. The page reads the strip's words for
  // it: the same pill, the same secondary Hunt, the same legend sentence.
  const queued = huntQueued(d);
  // A campaign holds the lead: the analyst decides on the campaign, so the
  // page asks for no decision on the lead and no act is the primary one.
  const held = heldByCampaign(d);
  // A server that sends no setting leaves the page with this lead's own
  // queued hunt, which proves the loop runs and never disproves it.
  const autoHunt =
    typeof needsYou.data?.lead_auto_hunt === 'boolean' ? needsYou.data.lead_auto_hunt : queued;
  // A closed lead states the weight it formed at. The live weight of a lead
  // nobody works any more is a number that moves and means nothing.
  const liveWeight = !closed;
  const hunts = huntsOnLead(d);
  // The name and the role of the machine, when the resolve route found one.
  // A role the server holds back as a guess is not stated.
  const resolved = machine.data ?? null;
  const machineName = resolved?.name && resolved.name !== machineKey ? resolved.name : null;
  const machineRole =
    resolved && (resolved.role.state === 'declared' || resolved.role.state === 'inferred')
      ? (resolved.role.label ?? resolved.role.value)
      : null;
  // The verdict of a promoted finding the analyst has not answered yet. A
  // campaign that holds the lead owns the decision, so the page asks no
  // close, as the hunt page and leadPrimary do (review hunt-r7).
  const ask = held ? null : verdictToDecide(d);
  // R3-I4: the Dismiss form names the open threat findings of the lead's
  // hunt. The page holds the hunt when it could read it, and the lead record
  // says whether a hunt found a threat when it could not.
  const threatTitles = flowHunt.data ? openThreatTitles(flowHunt.data.findings) : [];
  const dismissThreat =
    threatTitles.length > 0 || leadFoundThreat(d)
      ? { huntId: d.hunt_id ?? null, titles: threatTitles, earlier: threatTitles.length === 0 && leadThreatIsEarlier(d) }
      : null;
  const attached = hunts[0] ?? null;
  // The hunt the actions point at. A link goes to the hunt page, so the
  // address is written once.
  const huntHref = attached ? `/hunts/${attached.id}` : d.hunt_id ? `/hunts/${d.hunt_id}` : null;
  // F5: the live weight fell under the weight a lead forms at. A closed lead
  // states no live weight, so it carries no mark.
  const weightDecayed = liveWeight && d.weight_now < LEAD_FORMS_AT;

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError('');
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'The action failed.');
    } finally {
      setBusy(false);
    }
  };

  // The act that leaves the page, written once. The New block offers it
  // twice, and two copies drifted the moment one of them grew a rule.
  //
  // A lead offers no "Open an investigation" (owner, 2026-10-07). The hunt
  // investigates what it finds and brings back the verdicts, and the manual
  // control sits on a finding with no investigation, on the hunt page.
  const startHunt = async () => {
    const r = await huntLead(d.id);
    navigate(`/hunts/${r.hunt_id}`);
  };

  // The flow strip of the lead. A lead offers no "Open an investigation"
  // (owner, 2026-10-07), and the accent words of that control did nothing on
  // this page (review 2026-12-05, hunt-9). The step names Read hunt, the
  // control the brief holds, and links to the hunt.
  // Under the question of a verdict, the question holds the one primary and
  // the aside holds Read hunt. The strip keeps the note of each step and
  // names no second next step (review 2026-12-06, hunt-x6).
  const flow = leadFlow(d, flowHunt.data ?? null, demo).map((s) => {
    if (ask && s.state === 'next') {
      const { control: _control, ...rest } = s;
      void _control;
      return { ...rest, state: 'not_yet' as const };
    }
    return s.state === 'next' && s.control === 'Open an investigation'
      ? { ...s, control: ACTIONS.readHunt, to: huntHref ?? s.to }
      : s;
  });

  // The rail of the brief: red when the hunt of the lead holds a threat,
  // amber when a decision of the analyst waits, grey otherwise.
  const huntKey = huntOutcome({ status: d.hunt_status, outcome: d.hunt_outcome });
  const worstOnRecord = hunted && earlierThreat(d);
  const split = !worstOnRecord && leadAnswerSplit(d);
  // The answer of the hunt states the opposite of its outcome. The outcome
  // stays the answer line, and the hunt answer follows as a named, dim
  // source. Display only: the tone does not change (review 2026-12-06,
  // hunt-w3, LEAD RULING).
  const answerOpposes = !worstOnRecord && leadAnswerOpposes(d);
  // The verdicts set the rail, over a hunt answer that states the opposite
  // too (decision D-39).
  const answerTone = !worstOnRecord && leadAnswerSetsTone(d);
  const threat =
    (hunted || closedOnVerdicts(d)) && !answerTone && (worstOnRecord || (huntKey !== null && outcomeMeta(huntKey).tone === 'danger'));
  const waits = !held && !queued && (state === 'new' || hunted || Boolean(ask));
  const briefTone = threat ? 'threat' : waits ? 'waits' : 'neutral';

  // The one primary of the brief, chosen by the state. A verdict to answer
  // wins. A hunted lead reads its hunt. A new lead is hunted.
  // The one function that the Leads row and the hunt page call too
  // (lib/leadWords.ts leadPrimary, round 3, H5). The verdict question holds
  // its own primary, Close the lead.
  const primary = leadPrimary({ state, queued, held, campaignWaits: leadCampaignWaits(d), verdictToDecide: Boolean(ask), huntOutcome: huntKey });
  const primaryKey: keyof typeof LEAD_ACTION_EFFECT | null =
    primary === 'hunt'
      ? 'hunt'
      : primary === 'hunt-again'
        ? 'huntAgain'
        : primary === 'read-hunt' && huntHref
          ? 'readHunt'
          : null;
  const quietButton = (key: keyof typeof LEAD_ACTION_EFFECT, label: string, onClick: () => void, ref?: React.Ref<HTMLButtonElement>) => (
    <Button ref={ref} variant="quiet" size="sm" disabled={busy} title={LEAD_ACTION_EFFECT[key]} onClick={onClick}>
      {label}
    </Button>
  );
  const openDismiss = () => {
    setConfirmAgain(false);
    setDismissing((v) => !v);
  };
  const openHuntAgain = () => {
    setDismissing(false);
    setConfirmAgain(true);
  };
  const reopen = () =>
    run(async () => {
      await reopenLead(d.id);
      lead.refetch();
    });

  // One set of actions per state, in the words of the strip. A closed lead
  // offers one act: every other act answers 409 from the server. A lead under
  // a running hunt offers one act: follow the hunt.
  const actions = (
    <>
      {state === 'new' && !queued && (
        <Button
          variant={primaryKey === 'hunt' ? 'primary' : 'quiet'}
          size="sm"
          disabled={busy}
          title={ACTION_HUNT}
          onClick={() => run(startHunt)}
        >
          {ACTIONS.hunt}
        </Button>
      )}
      {state === 'fleet_condition' &&
        quietButton('hunt', ACTIONS.hunt, () => void run(startHunt))}
      {(state === 'new' || state === 'fleet_condition') && quietButton('dismiss', ACTIONS.dismiss, openDismiss, dismissForm.openerRef)}
      {state === 'new' && queued && (
        <Button variant="quiet" size="sm" disabled={busy} title={ACTION_HUNT_NOW} onClick={() => run(startHunt)}>
          {ACTIONS.huntNow}
        </Button>
      )}
      {state === 'in_progress' && huntHref && (
        <NavArrow to={huntHref} title={LEAD_ACTION_EFFECT.viewHunt}>
          {ACTIONS.viewHunt}
        </NavArrow>
      )}
      {hunted && (
        <>
          {/* Under the question of a verdict, the flow strip holds Read
              hunt: the aside named it beside the strip (review 2026-12-06,
              lead 16). A hunt with no answer asks for Hunt again first,
              and Read hunt is the link after the acts (round 3, H5). */}
          {primaryKey === 'huntAgain' ? (
            <>
              <Button
                ref={huntAgainRef}
                variant="primary"
                size="sm"
                disabled={busy}
                title={LEAD_ACTION_EFFECT.huntAgain}
                onClick={openHuntAgain}
              >
                {ACTIONS.huntAgain}
              </Button>
              {quietButton('dismiss', ACTIONS.dismiss, openDismiss, dismissForm.openerRef)}
              {huntHref && (
                <NavArrow to={huntHref} title={LEAD_ACTION_EFFECT.readHunt}>
                  {ACTIONS.readHunt}
                </NavArrow>
              )}
            </>
          ) : primary === 'campaign' && d.campaign ? (
            // The campaign that holds the lead waits on a decision, so the
            // primary opens it (decision D-21).
            <>
              <ButtonLink to={`/campaigns/${d.campaign.id}`} variant="primary" size="sm">
                {openCampaignWords(d.campaign)}
              </ButtonLink>
              {quietButton('dismiss', ACTIONS.dismiss, openDismiss, dismissForm.openerRef)}
              {quietButton('huntAgain', ACTIONS.huntAgain, openHuntAgain, huntAgainRef)}
              {huntHref && (
                <NavArrow to={huntHref} title={LEAD_ACTION_EFFECT.readHunt}>
                  {ACTIONS.readHunt}
                </NavArrow>
              )}
            </>
          ) : (
            <>
              {huntHref &&
                (primaryKey === 'readHunt' && !ask ? (
                  <ButtonLink to={huntHref} variant="primary" size="sm" title={LEAD_ACTION_EFFECT.readHunt}>
                    {ACTIONS.readHunt}
                  </ButtonLink>
                ) : (
                  <NavArrow to={huntHref} title={LEAD_ACTION_EFFECT.readHunt}>
                    {ACTIONS.readHunt}
                  </NavArrow>
                ))}
              {quietButton('dismiss', ACTIONS.dismiss, openDismiss, dismissForm.openerRef)}
              {quietButton('huntAgain', ACTIONS.huntAgain, openHuntAgain, huntAgainRef)}
            </>
          )}
        </>
      )}
      {/* A link goes to a page. This lead kept the id of an investigation the
          store no longer holds, so the link promised a page and landed on "No
          such investigation". */}
      {state === 'promoted' &&
        d.investigation_id &&
        (d.investigation_exists === false ? (
          <span className="text-meta text-dim" title={INVESTIGATION_GONE}>
            {INVESTIGATION_GONE_LABEL}
          </span>
        ) : (
          <NavArrow
            to={`/investigation/${encodeURIComponent(d.investigation_id)}`}
            title={LEAD_ACTION_EFFECT.viewInvestigation}
          >
            {ACTIONS.viewInvestigation}
          </NavArrow>
        ))}
    </>
  );

  // The confirm of Hunt again and the Dismiss form open in place of the
  // buttons, where the pointer is (finding system-18).
  const decision = confirmAgain ? (
    // A second hunt on one lead is a real thing to want and a common
    // mis-click. The confirm names the hunt that already exists.
    <div
      className="flex flex-col gap-2"
      onKeyDown={(e) => {
        if (e.key !== 'Escape') return;
        e.stopPropagation();
        closeConfirm();
      }}
    >
      <p data-testid="lead-hunt-again-confirm" className="text-body text-text">
        {/* R3-I5: when the hunt on record ran, how long it took, and the
            close that follows the new hunt. */}
        {huntAgainWords(attached).head} Read{' '}
        {attached ? (
          <Link to={`/hunts/${attached.id}`} className="text-accent hover:underline" title={`${huntName(attached)}, hunt ${attached.id}`}>
            that hunt
          </Link>
        ) : (
          'that hunt'
        )}{' '}
        first.
        {huntAgainWords(attached).run ? ` ${huntAgainWords(attached).run}` : ''} {huntAgainClose(d)}
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="primary"
          size="sm"
          disabled={busy}
          onClick={() =>
            run(async () => {
              const r = await huntLead(d.id);
              setConfirmAgain(false);
              navigate(`/hunts/${r.hunt_id}`);
            })
          }
        >
          Start another hunt
        </Button>
        {/* The keyboard lands on Cancel, so Enter starts nothing and Escape
            closes the confirm. */}
        <Button variant="quiet" size="sm" autoFocus onClick={closeConfirm}>
          Cancel
        </Button>
      </div>
    </div>
  ) : dismissing && !closed ? (
    // The same form the leads strip mounts, so one dismissal reads the same
    // wherever an analyst takes it.
    <DismissLeadForm
      leadId={d.id}
      reasons={d.dismiss_reasons}
      threat={dismissThreat}
      onCancel={dismissForm.cancel}
      onDone={() => {
        setDismissing(false);
        lead.refetch();
      }}
    />
  ) : (
    <div className="flex flex-wrap items-center gap-2" data-tour="lead-actions">
      {actions}
    </div>
  );

  const stale = !closed ? staleHuntSentence(d.hunts?.[0], d.observations) : null;
  // The found line above states the newest hunt, so the record states the
  // count alone (round 3, H4).
  const record = huntRecordSentence(d.hunts ?? [], { newest: false });
  // An earlier threat reads in the pill and in one support line: the record
  // of the hunts, or the found line when there is no record. The aside states
  // the decision alone (review 2026-12-06, N6: Lead 8 said it four times).
  const holdRaw = hunted ? holdSentence(d) : null;
  const hold = holdRaw && worstOnRecord && /earlier hunt found a threat/i.test(holdRaw) ? null : holdRaw;
  const repeats = repeatsAfterCloseLine(d);
  const whyLine = leadSeenSentence(d, machineName);
  const waitLine = leadWaitSentence({
    state,
    queued,
    demo,
    verdictToDecide: Boolean(ask),
    closedBySocAi: closedByHunt(d) || closedOnVerdicts(d),
    campaign: held ? d.campaign : null,
    dismissedReason: d.dismissed_reason,
    campaignReopened: Boolean(d.campaign_context?.closed_with_campaign && d.campaign_context.reopened_at),
    primary,
  });
  // What the hunt found: the result of the newest hunt, then its answer. With
  // an answer split the two come from two sources, and each is named.
  const foundLine = split
    ? leadSplitVerdicts(d.hunt_outcome)
    : leadHuntSentence(record ? { ...d, hunt_threat_count: 0 } : d);
  const newestAnswer = attached?.answer?.trim() ?? '';
  const facts = [
    ...d.kinds.map((k, i) => ({ key: `kind-${k}`, text: kindLabel(k, d.kind_labels?.[i]), title: CHIP_TYPE })),
    ...(d.single_signal ? [{ key: 'one', text: 'one signal, repeated', title: CHIP_ONE_SIGNAL }] : []),
    ...(d.shadow ? [{ key: 'shadow', text: 'shadow', title: CHIP_SHADOW_LEAD }] : []),
  ];

  return (
    <div ref={pageScrollRef} className={pageFrame('object')}>
      {/* The re-read failed and the page still shows the record it read
          before. Nothing polls underneath, so the line offers the refresh. */}
      {lead.error && (
        <StaleNotice
          since={lead.lastUpdated}
          reason="refresh-failed"
          onRefresh={lead.refetch}
          className="mb-3"
        />
      )}
      <div className="mx-auto max-w-workstation">
        <Link
          to={back.path}
          onClick={onBack}
          // The link means Back: the list opens at the place that the
          // analyst left (lib/pageScroll.ts, triage-x4).
          state={{ back: true }}
          data-testid="lead-back"
          className="mb-3 inline-flex items-center gap-1.5 text-body text-dim hover:text-text"
        >
          <ChevronLeft size={13} /> {back.label}
        </Link>
        {/* The brief of the lead (components/ui/Brief, review 2026-12-05,
            hunt-4 and system-18): why the lead formed, what the hunt found,
            and what waits on the analyst with one primary, in one framed
            block. The flow strip closes it. */}
        <Brief
          testId="lead-brief"
          tour="lead-header"
          ariaLabel="Lead brief"
          tone={briefTone}
          busy={state === 'in_progress'}
          titleTestId="lead-title"
          title={
            <>
              Lead {d.id} ·{' '}
              {/* W7: the machine name first, then the address, then the role. */}
              {machineName && (
                <span data-testid="lead-machine-name">
                  <Link to={entityPath(d.entities[0][0], d.entities[0][1])} className="text-text hover:text-accent hover:underline">
                    {machineName}
                  </Link>
                  <span className="text-dim">{' · '}</span>
                </span>
              )}
              {d.entities.map((e, i) => (
                <span key={e[1]}>
                  {/* The dot carries a space on each side. A margin is not a
                      space: the two names ran together under one dot. */}
                  {i > 0 && <span className="text-dim">{' · '}</span>}
                  <Link to={entityPath(e[0], e[1])} className="font-mono text-text hover:text-accent hover:underline">
                    {e[1]}
                  </Link>
                  {i === 0 && machineRole && (
                    <span data-testid="lead-machine-role" className="font-normal text-text-2">
                      {' · '}
                      {machineRole}
                    </span>
                  )}
                </span>
              ))}
            </>
          }
          metaTestId="lead-meta-line"
          meta={
            // Each part holds the separator before it, in the gap at its left.
            // The part that starts a line has that gap outside the box, and
            // the box clips it, so no line starts or ends with a separator
            // (dogfood 2026-12-25, HHC-52).
            <span className="block overflow-x-clip">
              <span className="-ml-4 flex flex-wrap items-baseline gap-y-0.5" data-tour="lead-weight">
                {/* A time that dates the record reads in UTC, with the age in
                    the hover (round 3, H2). */}
                <span data-testid="lead-formed" className="pl-4">
                  formed{' '}
                  <UtcTime iso={d.formed_at} className="whitespace-nowrap font-mono text-text-2" />
                </span>
                {facts.map((f) => (
                  <MetaPart key={f.key}>
                    <span title={f.title}>{f.text}</span>
                  </MetaPart>
                ))}
                {/* A closed lead states why it was closed beside its status.
                    The word is the strip's word. */}
                {closedByHunt(d) || closedOnVerdicts(d) ? (
                  <MetaPart>
                    <span
                      data-testid="lead-closed-reason"
                      title={closedByHunt(d) ? CHIP_CLOSED_BY_HUNT : CHIP_CLOSED_ON_VERDICTS}
                    >
                      closed by {HUNT_CLOSED_ACTOR}
                    </span>
                  </MetaPart>
                ) : (
                  closed &&
                  !analystDismissed &&
                  d.dismissed_reason && (
                    <MetaPart>
                      <span data-testid="lead-closed-reason" title={CHIP_DISMISS_REASON}>
                        reason: {campaignCloseReasonWords(dismissReasonLabel(d.dismissed_reason), d.campaign_context)}
                      </span>
                    </MetaPart>
                  )
                )}
                {/* The loop starts a hunt on every new lead but three: a shadow
                    lead, a reopened lead and a lead with no documents. This is
                    one of the three. */}
                {leftToYou(d, autoHunt) && (
                  <MetaPart>
                    <span data-testid="lead-left-to-you" title={CHIP_LEFT_TO_YOU}>
                      {LEFT_TO_YOU_LABEL}
                    </span>
                  </MetaPart>
                )}
                {/* F5: a lead that has gone quiet says so in plain view, in
                    words. Neutral: a decayed weight is a fact about age, and it
                    is no alarm (review 2026-12-05, hunt-8). */}
                {weightDecayed && (
                  <MetaPart>
                    <span data-testid="lead-weight-decayed" title={WEIGHT_DECAYED}>
                      {`The weight fell to ${d.weight_now.toFixed(2)}. A lead forms at ${LEAD_FORMS_AT.toFixed(2)}.`}
                    </span>
                  </MetaPart>
                )}
                <MetaPart>
                  {/* A chevron marks the word as a control that opens a
                      section. The bold word read as a state beside the chips
                      (review 2026-12-06, shell-w11). */}
                  <Button
                    variant="quiet"
                    size="sm"
                    aria-expanded={scoring}
                    aria-controls="lead-scoring"
                    data-testid="lead-scoring-toggle"
                    onClick={() => setScoring((v) => !v)}
                    icon={
                      <ChevronRight
                        size={12}
                        aria-hidden
                        className={scoring ? '-ml-1 rotate-90 transition-transform' : '-ml-1 transition-transform'}
                      />
                    }
                    // The arrow of the chevron starts where the text of each
                    // other part starts: no padding, and the icon gives back
                    // the 4 px of its empty edge. The baseline of the button is the
                    // foot of the icon, so 2 px bring the word to the line.
                    className="-my-1 top-0.5 pl-0"
                    title="Show the weights and the statistics that formed this lead."
                  >
                    {scoring ? 'Hide scoring' : 'Scoring'}
                  </Button>
                </MetaPart>
              </span>
            </span>
          }
          chips={
            <>
              {/* The pill the strip wears. The page and the strip read one
                  word for one state. */}
              <LeadStatePill lead={d} />
              {/* The campaign that holds the lead. The analyst decides on it. */}
              <CampaignChip campaign={d.campaign} testId="lead-campaign-chip" />
              {formedFromBacktest(d) && <FormedFromBacktestChip />}
            </>
          }
          asideTestId="lead-next"
          // Each closed lead labels its aside the same way: the aside holds
          // the receipt of the close (review 2026-12-06, hunt-x3).
          asideLabel={closed ? 'Decision' : 'What waits on you'}
          asideWaits={waits}
          aside={
            <div className="flex flex-col gap-3">
              {/* S2: a finding of this lead's hunt has an investigation, and
                  the investigation reached a verdict. The question waits on
                  the analyst, so it is the primary of the brief. */}
              {/* The question of a verdict states the wait itself, so the
                  wait sentence would say it twice. */}
              {!(ask && !confirmAgain && !dismissing) && !closed && (
                <p data-testid="lead-wait-sentence" className="text-body text-text">
                  {waitLine}
                </p>
              )}
              {otherClose && (
                <Receipt
                  testId="lead-close-receipt"
                  who={state === 'promoted' ? (otherCloseBy ?? 'An analyst') : 'soc-ai'}
                  at={otherCloseAt}
                  undo={{
                    label: 'Reopen the lead',
                    onUndo: () => reopen(),
                    title: ACTION_REOPEN,
                    testId: 'lead-reopen',
                  }}
                >
                  <span data-testid="lead-wait-sentence">
                    {state === 'promoted'
                      ? 'closed the lead with an investigation. It waits on nothing.'
                      : waitLine.replace(/^soc-ai /, '')}
                  </span>
                </Receipt>
              )}
              {socAiClose && (
                // lead-wait-sentence stays the id of the sentence, inside
                // the receipt.
                <Receipt
                  testId="lead-close-receipt"
                  who="soc-ai"
                  at={closeAt}
                  undo={{
                    label: 'Reopen the lead',
                    onUndo: () => reopen(),
                    title: ACTION_REOPEN,
                    testId: 'lead-reopen',
                  }}
                >
                  <span data-testid="lead-wait-sentence">{waitLine.replace(/^soc-ai /, '')}</span>
                </Receipt>
              )}
              {analystDismissed && (
                // The hover states what the dismissal does next (C9). The
                // paragraph stated it under the receipt (round 3, H9).
                <div data-testid="lead-dismiss-effect" title={dismissEffect(d.entities[0]?.[1] ?? null, { undo: false })}>
                <Receipt
                  testId="lead-dismiss-receipt"
                  undo={{
                    label: 'Reopen the lead',
                    onUndo: () => reopen(),
                    title: ACTION_REOPEN,
                    testId: 'lead-reopen',
                  }}
                >
                  {/* The Leads tab and Needs you state a dismissal in the
                      same form: who, what, and when in UTC (seams Y2). */}
                  <TimeText text={`${leadDismissedWords(d.id, d.dismissed_reason, d.dismissed_by || 'An analyst', d.dismissed_at)}${
                    d.dismissed_note ? ` ${withStop(d.dismissed_note)}` : ''
                  }`} />
                </Receipt>
                </div>
              )}
              {ask && !confirmAgain && !dismissing && (
                // The one block of the question: the hunt page and the list
                // row of this lead ask it in the same words (hunt-f2).
                <LeadVerdictAsk
                  leadId={d.id}
                  ask={ask}
                  disabled={busy}
                  tour="lead-verdict"
                  onChanged={lead.refetch}
                />
              )}
              {/* W5: the newest hunt ran before some of the evidence arrived.
                  RH1: a hunt that answered clean and did not close the lead.
                  Each line says why the lead waits. */}
              {stale && (
                <p data-testid="lead-stale-hunt" className="text-body text-text-2">
                  {stale}
                </p>
              )}
              {hold && (
                <p data-testid="lead-hold-reason" className="text-body text-text-2">
                  {`The hunt did not close this lead. ${hold} Decide on the lead.`}
                </p>
              )}
              {/* What the dismissal does next rides in the hover of the
                  undo of the receipt (round 3, H9). */}
              {/* A true-positive alert of a rule this lead held joins the
                  closed lead and starts no hunt. */}
              {repeats && (
                <p data-testid="lead-repeats-after-close" className="text-body text-text-2" title={REPEATS_AFTER_CLOSE}>
                  {repeats}
                </p>
              )}
              {decision}
              {/* The consequence of the primary, before the click (C8, F5).
                  Each other button states its effect in its hover, and the
                  Dismiss form and the Hunt again confirm state theirs. */}
              {primaryKey === 'hunt' && !confirmAgain && !dismissing && (
                <p data-testid="lead-action-effect-hunt" className="text-meta text-dim">
                  {LEAD_ACTION_EFFECT.hunt}
                </p>
              )}
              {leftToYou(d, autoHunt) && (
                <p data-testid="lead-left-to-you-reason" className="text-meta text-dim">
                  {CHIP_LEFT_TO_YOU}
                </p>
              )}
              {error && (
                <PressError as="p" alert text={error} className="text-meta text-danger" />
              )}
            </div>
          }
          footer={<FlowStrip steps={flow} />}
        >
          <BriefSection label="Why this lead formed" testId="lead-why">
            <p data-testid="lead-why-sentence" className="text-body text-text">
              <TimeText text={whyLine} />
            </p>
          </BriefSection>
          <BriefSection label="What the hunt found" testId="lead-found">
            {/* lead-state-sentence is the id that the browser walk reads
                (tests/browser/test_demo_content.py). It holds the state of
                the newest hunt in words (review 2026-12-06, N5). */}
            <div data-testid="lead-state-sentence">
              <p data-testid="lead-found-sentence" className="text-body text-text-2">
                {foundLine}
              </p>
            </div>
            {newestAnswer && (
              <p
                data-testid="lead-found-answer"
                data-weight={answerOpposes ? 'source' : 'answer'}
                className={answerOpposes ? 'mt-1.5 max-w-[80ch] text-body text-dim' : 'mt-1.5 text-lead text-text'}
              >
                {/* A tool id that the model named reads in plain words, and
                    the hover keeps the id (review 2026-12-05, hunt-20). */}
                <ToolText text={answerOpposes ? `Hunt answer: ${newestAnswer}` : newestAnswer} />
              </p>
            )}
            {/* S3: the record of every hunt, beside the newest answer. */}
            {record && (
              <p data-testid="lead-hunt-record" className="mt-1.5 text-body text-dim">
                {record}
              </p>
            )}
          </BriefSection>
          {/* Two weights, two sentences. One decays and one is the record of
              a moment. The weights are the numbers of the scoring, so they
              sit behind it. */}
          {scoring && (
            <BriefSection label="Scoring" testId="lead-scoring-section">
              <div id="lead-scoring" data-testid="lead-meta" className="text-body text-dim">
                {liveWeight && (
                  <>
                    <b className="font-medium text-text-2" title={WEIGHT_NOW}>
                      weight now {d.weight_now.toFixed(2)}
                    </b>{' '}
                    ·{' '}
                  </>
                )}
                <span title={WEIGHT_AT_FORMATION}>at formation {d.weight_at_formation.toFixed(2)}</span>{' '}
                {/* One line per type, each against the cap one type can
                    reach. */}
                {liveWeight &&
                  (d.weight_by_kind ?? []).map((k) => (
                    <span key={k.kind} className="ml-1 font-mono text-meta" title={WEIGHT_BY_TYPE} data-testid={`weight-kind-${k.kind}`}>
                      {kindLabel(k.kind, k.kind_label)} {k.weight.toFixed(2)} of {k.cap.toFixed(2)}
                      {k.saturated ? ', saturated' : ''}
                    </span>
                  ))}{' '}
                · {plural(d.kinds.length, 'type')} · {entityCountWords(d.entities)}
              </div>
            </BriefSection>
          )}
        </Brief>

        {/* The history of the lead leads the page, under the brief (owner
            rule: graph and timeline lead an object page). The dismissal stays
            on the record, and the timeline names the reopen. The hunt page
            renders the same component, so the entry reads one way on both. */}
        <div data-tour="lead-timeline" className="mt-6">
          <LeadTimeline lead={d} scoring={scoring} />
        </div>

        {/* LH4 and LH3: the campaign of the lead and its decision, the
            authorized observations, and the newest answer of a hunt that read
            the lead. */}
        <LeadCampaignContext lead={d} />

        {/* Every hunt this lead started. The tour anchor wraps the panel. */}
        {hunts.length > 0 && (
          <div data-tour="lead-hunts">
            <Panel className="mt-6">
              <PanelHeader title="Hunts on this lead" count={hunts.length} />
              <ul data-testid="lead-hunts" className="divide-y divide-border-2">
                {hunts.map((h) => (
                  <li key={h.id} data-testid={`lead-hunt-${h.id}`} className="px-4 py-3 text-body">
                    <div className="flex flex-wrap items-center gap-2.5">
                      {/* K5: the label states the type, the steps, the run
                          time and the threat findings. The id moves to the
                          hover. */}
                      <Link to={`/hunts/${h.id}`} className="font-medium text-text hover:text-accent hover:underline" title={`Open hunt ${h.id}.`}>
                        {huntName(h)}
                      </Link>
                      {/* A hunt that stopped says so in one chip, in the words
                          of the list, the hunt page and the campaign fold. */}
                      {huntStopLabel(h) ? (
                        <StateChip
                          testId={`lead-hunt-stopped-${h.id}`}
                          title={huntStatusTitle(h.status, 'row')}
                          tone={stateTone(outcomeMeta('could_not_run').tone)}
                        >
                          {huntStopLabel(h)}
                        </StateChip>
                      ) : (
                        <span className="text-meta text-dim" title={huntStatusTitle(h.status, 'row')}>
                          {statusLabel(h.status)}
                        </span>
                      )}
                      {/* The outcome, in the words and the tone of the one
                          label map. A threat is never green. */}
                      {!huntStopLabel(h) && rowOutcome(h, d) && (
                        <StateChip
                          testId={`lead-hunt-outcome-${h.id}`}
                          // An answer that the verdicts oppose wears no
                          // colour of the verdicts (hunt-1).
                          tone={
                            answerSetsTone(rowOutcome(h, d), assessmentOfText(h.answer))
                              ? 'neutral'
                              : stateTone(outcomeMeta(rowOutcome(h, d)).tone)
                          }
                        >
                          {rowOutcomeLabel(h, d)}
                        </StateChip>
                      )}
                      {h.started_at && (
                        <span className="text-meta text-faint" data-testid={`lead-hunt-started-${h.id}`}>
                          started <UtcTime iso={h.started_at} className="whitespace-nowrap font-mono" />
                        </span>
                      )}
                    </div>
                    {/* W3: the hunt's answer, and what it could not check. */}
                    {h.answer && (
                      <div data-testid={`lead-hunt-answer-${h.id}`} className="mt-1 max-w-[80ch] text-text-2">
                        <span className="font-medium">Answer: </span>
                        <ToolText text={h.answer} />
                      </div>
                    )}
                    {h.not_checked.length > 0 && (
                      <div data-testid={`lead-hunt-gaps-${h.id}`} className="mt-0.5 max-w-[80ch] text-dim">
                        <span className="font-medium">Not checked: </span>
                        <ToolText text={flagWords(h.not_checked.join(' '))} />
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            </Panel>
          </div>
        )}
        {/* The other hunts that read this lead: the scheduled hunt reads the
            open leads of its window. */}
        <LeadOtherHunts answers={d.answers} />

        {/* One entity is one lead. The panel joins the leads that relate, on
            read: nothing here is stored. */}
        <RelatedLeadsPanel related={d.related} />

        {/* What a lead is, the four states and who starts a hunt, behind one
            closed disclosure at the end of the page (dogfood 2026-11-17, N8;
            review 2026-12-05, hunt-15). */}
        <HowLeadsWork autoHunt={autoHunt} className="mt-6" legendTestId="lead-legend" noteTestId="lead-note" />
        {/* After a decision on this lead: the next item that waits in Needs
            you, or the way back to it, as the investigation page offers. The
            bar stays hidden while this lead still waits (review 2026-12-05,
            hunt-x1). */}
        <NextWaitsBar currentId={String(d.id)} itemType="lead" />
      </div>
    </div>
  );
}

/**
 * The open leads that relate to this one.
 *
 * A related lead shares an analytic within 24 hours, an external address, or a
 * technique, and it formed in the last 7 days. The reason rides on the row,
 * because "related" without a reason is an assertion the analyst cannot check.
 *
 * `undefined` means the API sent nothing, and the panel does not render. An
 * empty panel there would read as "nothing relates", which is an answer no
 * deployment gave.
 */
function RelatedLeadsPanel({ related }: { related?: RelatedLeadT[] }) {
  if (!related) return null;
  return (
    <Panel className="mt-6">
      <PanelHeader title="Related leads" count={related.length} />
      {related.length === 0 ? (
        <div data-testid="lead-related" className="px-4 py-2.5 text-body text-dim">
          No related lead in the last 7 days.
        </div>
      ) : (
        <ul data-testid="lead-related" className="divide-y divide-border-faint">
          {related.map((r) => {
            const primary = r.entities[0];
            // The host name comes before the address, as on the Leads tab.
            const machine = primary ? r.machine_names?.[primary[1]] : undefined;
            return (
              <li
                key={r.lead_id}
                data-testid={`related-lead-${r.lead_id}`}
                className="flex flex-wrap items-center gap-2.5 px-4 py-2.5 text-body"
              >
                {primary && (
                  <Link
                    to={entityPath(primary[0], primary[1])}
                    className="font-mono text-accent hover:underline"
                  >
                    {machine && machine !== primary[1] ? (
                      <>
                        {machine} <span className="text-dim">{primary[1]}</span>
                      </>
                    ) : (
                      primary[1]
                    )}
                  </Link>
                )}
                <Link to={`/leads/${r.lead_id}`} className="text-accent hover:underline">
                  Lead {r.lead_id}
                </Link>
                {/* The whole row, not the stored status alone. The pill reads
                    the hunt status and the outcome, and a row built from
                    `status` on its own could not tell a running hunt from a
                    finished one. */}
                <LeadStatePill lead={r} />
                <span className="text-dim" title={RELATED_REASON}>
                  {r.reason}
                </span>
                {r.formed_at && (
                  <span className="text-meta text-faint">formed <RelTime iso={r.formed_at} /></span>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </Panel>
  );
}
