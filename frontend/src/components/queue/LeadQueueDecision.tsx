import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ApiError, huntLead, type Lead, type LeadDetail } from '../../lib/api';
import { huntOutcome } from '../../lib/labels';
import { holdSentence } from '../../lib/leadDecisions';
import {
  campaignLeadSentence,
  huntAgainClose,
  leadPrimary,
  openCampaignWords,
  repeatsAfterCloseLine,
  verdictToDecide,
  withStop,
} from '../../lib/leadWords';
import { ACTION_HUNT, ACTION_HUNT_NOW, REPEATS_AFTER_CLOSE } from '../../lib/tooltips';
import { DismissLeadForm } from '../DismissLeadForm';
import { DISMISS_REASONS, LEAD_ACTION, heldByCampaign, huntQueued, leadCampaignWaits, leadFoundThreat, leadState, leadThreatIsEarlier } from '../../lib/leadState';
import { LeadVerdictAsk } from '../LeadVerdictAsk';
import { Button, ButtonLink } from '../ui/Button';
import { NavArrow } from '../ui/NavArrow';
import { PressError } from '../PressError';

/**
 * The decision line of a lead row on Needs you: the line of the lead row of
 * the Leads tab of Hunts (components/LeadsStrip.tsx, LeadRow), with the same
 * controls, the same primary and the same writes.
 *
 * A lead row on Needs you offered only "Decide on the lead". 7 of 12 items
 * on the range were leads, so the decide loop and the keyboard loop stopped
 * at each lead (round 3, Q3). The primary comes from leadPrimary
 * (lib/leadWords.ts), the one rule that the Leads tab, the lead page and the
 * hunt page call. The row asks the verdict question when the lead waits on
 * a verdict. Hunt again leads when the newest hunt gave no answer, could not
 * run or left a gap. Read hunt leads when the hunt answered. Hunt this lead
 * leads on a lead with no hunt. A lead of a campaign waits on its campaign,
 * so its row holds no decision and opens the campaign.
 *
 * The Dismiss form and the confirm of Hunt again open in place of the
 * buttons, as on the Leads tab. A Dismiss and a Close the lead hand the
 * page the write, and the page holds the receipt with "Reopen the lead".
 */
export function LeadQueueDecision({
  lead,
  onDismissed,
  onClosed,
}: {
  lead: Lead;
  /** The lead is dismissed: the reason that the form sent, and the record that
   *  the server answered. A colleague can have decided first. */
  onDismissed: (reason: string, answer: LeadDetail) => void;
  /** The lead is closed on the verdict of the investigation, with the record
   *  that the server answered. */
  onClosed: (answer: LeadDetail) => void;
}) {
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);
  const [dismissing, setDismissing] = useState(false);
  const [confirmAgain, setConfirmAgain] = useState(false);
  // Escape and Cancel close the confirm or the Dismiss form, and the focus goes
  // back to the button that opened it, as on the Leads tab (V1-H4). After a
  // write the row takes the focus (NeedsYou.tsx HoldRow).
  const huntAgainRef = useRef<HTMLButtonElement>(null);
  const dismissRef = useRef<HTMLButtonElement>(null);
  const refocus = useRef<typeof huntAgainRef | null>(null);
  const closeConfirm = () => {
    refocus.current = huntAgainRef;
    setConfirmAgain(false);
  };
  const cancelDismiss = () => {
    refocus.current = dismissRef;
    setDismissing(false);
  };
  useEffect(() => {
    if (confirmAgain || dismissing || !refocus.current) return;
    refocus.current.current?.focus();
    refocus.current = null;
  }, [confirmAgain, dismissing]);

  const state = leadState(lead);
  const queued = huntQueued(lead);
  const held = heldByCampaign(lead);
  const huntPath = lead.hunt_id ? `/hunts/${lead.hunt_id}` : `/leads/${lead.id}`;
  const verdictAsk = verdictToDecide(lead);
  // The one primary of the lead, from the rule of the Leads tab (seam X1).
  const primaryAct = leadPrimary({
    state,
    queued,
    held,
    campaignWaits: leadCampaignWaits(lead),
    verdictToDecide: Boolean(verdictAsk),
    huntOutcome: huntOutcome({ status: lead.hunt_status, outcome: lead.hunt_outcome }),
  });

  // The hunt starts and opens, as on the Leads tab.
  const hunt = async () => {
    setBusy(true);
    setFailed(null);
    try {
      const r = await huntLead(lead.id);
      navigate(`/hunts/${r.hunt_id}`);
    } catch (e) {
      setFailed(e instanceof ApiError && e.reason ? e.message : 'The hunt did not start. Try again.');
    } finally {
      setBusy(false);
    }
  };
  const openDismiss = () => {
    setConfirmAgain(false);
    setDismissing((v) => !v);
  };
  // Each control names its lead: a list of controls reads the names alone.
  const named = (words: string) => `${words}: lead ${lead.id}`;
  const dismiss = (
    // The key d presses this button (screens/NeedsYou.tsx useQueueKeys).
    <Button ref={dismissRef} variant="quiet" size="sm" disabled={busy} onClick={openDismiss} data-key-action="dismiss" aria-label={named(LEAD_ACTION.dismiss)}>
      {LEAD_ACTION.dismiss}
    </Button>
  );
  const huntAgain = (
    <Button
      ref={huntAgainRef}
      variant={primaryAct === 'hunt-again' ? 'primary' : 'quiet'}
      size="sm"
      disabled={busy}
      aria-label={named(LEAD_ACTION.huntAgain)}
      onClick={() => {
        setDismissing(false);
        setConfirmAgain(true);
      }}
    >
      {LEAD_ACTION.huntAgain}
    </Button>
  );

  // The consequence sentences of the Leads tab: the campaign that decides
  // the lead, why the hunt did not settle it, the repeats after a close.
  const hold = holdSentence(lead);
  const repeats = repeatsAfterCloseLine(lead);
  const consequence =
    (held && lead.campaign) || hold || repeats ? (
      <>
        {held && lead.campaign && (
          <span data-testid={`needs-you-lead-campaign-${lead.id}`} className="text-text-2">
            {campaignLeadSentence(lead.campaign)}
          </span>
        )}{' '}
        {hold && <span>{withStop(hold)}</span>} {repeats && <span title={REPEATS_AFTER_CLOSE}>{repeats}</span>}
      </>
    ) : null;

  // The consequence sits after the controls, as the Row places it on line 3.
  const after = (node: ReactNode) =>
    node ? (
      <span
        data-testid={`needs-you-lead-consequence-${lead.id}`}
        className="min-w-0 max-w-[80ch] flex-[1_1_16rem] break-words text-meta text-dim"
      >
        {node}
      </span>
    ) : null;

  // A lead of a campaign waits on its campaign: no decision on the row. The
  // primary opens the campaign that waits (decision D-21).
  if (held) {
    return (
      <>
        {primaryAct === 'campaign' && lead.campaign && (
          <ButtonLink
            to={`/campaigns/${lead.campaign.id}`}
            variant="primary"
            size="sm"
            aria-label={named(openCampaignWords(lead.campaign))}
          >
            {openCampaignWords(lead.campaign)}
          </ButtonLink>
        )}
        {after(consequence)}
      </>
    );
  }

  let buttons: ReactNode = null;
  if (state === 'new' && queued) {
    buttons = (
      <>
        {dismiss}
        <Button variant="quiet" size="sm" disabled={busy} onClick={() => void hunt()} title={ACTION_HUNT_NOW} aria-label={named(LEAD_ACTION.huntNow)}>
          {LEAD_ACTION.huntNow}
        </Button>
      </>
    );
  } else if (state === 'new' && primaryAct === 'hunt') {
    buttons = (
      <>
        <Button variant="primary" size="sm" disabled={busy} onClick={() => void hunt()} title={ACTION_HUNT} aria-label={named(LEAD_ACTION.hunt)}>
          {LEAD_ACTION.hunt}
        </Button>
        {dismiss}
      </>
    );
  } else if (state === 'fleet_condition') {
    buttons = (
      <>
        <Button variant="quiet" size="sm" disabled={busy} onClick={() => void hunt()} title={ACTION_HUNT} aria-label={named(LEAD_ACTION.hunt)}>
          {LEAD_ACTION.hunt}
        </Button>
        {dismiss}
      </>
    );
  } else if (state === 'in_progress') {
    buttons = <NavArrow to={huntPath} aria-label={named(LEAD_ACTION.viewHunt)}>{LEAD_ACTION.viewHunt}</NavArrow>;
  } else if (state === 'hunted' && primaryAct === 'close' && verdictAsk) {
    buttons = (
      <LeadVerdictAsk
        layout="row"
        leadId={lead.id}
        ask={verdictAsk}
        disabled={busy}
        testId={`needs-you-lead-verdict-ask-${lead.id}`}
        effectsTestId={`needs-you-lead-verdict-ask-effects-${lead.id}`}
        from="/needs-you"
        onChanged={(write, answer) => {
          if (write === 'close') onClosed(answer);
        }}
      >
        {dismiss}
        {/* Read hunt, as on the Leads tab: the h key and the lead page keep
            Hunt again (review 2026-12-06, hunt-x6). */}
        <NavArrow to={huntPath} aria-label={named(LEAD_ACTION.readHunt)}>{LEAD_ACTION.readHunt}</NavArrow>
      </LeadVerdictAsk>
    );
  } else if (state === 'hunted' && primaryAct === 'hunt-again') {
    // The newest hunt answered nothing: Hunt again first, Read hunt last,
    // in the order of the Leads tab.
    buttons = (
      <>
        {huntAgain}
        {dismiss}
        <NavArrow to={huntPath} aria-label={named(LEAD_ACTION.readHunt)}>{LEAD_ACTION.readHunt}</NavArrow>
      </>
    );
  } else if (state === 'hunted') {
    buttons = (
      <>
        <ButtonLink to={huntPath} variant="primary" size="sm" aria-label={named(LEAD_ACTION.readHunt)}>
          {LEAD_ACTION.readHunt}
        </ButtonLink>
        {dismiss}
        {huntAgain}
      </>
    );
  }

  const decision = confirmAgain ? (
    <div
      className="flex basis-full flex-col gap-2"
      onKeyDown={(e) => {
        if (e.key !== 'Escape') return;
        e.stopPropagation();
        closeConfirm();
      }}
    >
      <span className="max-w-[80ch] text-meta text-dim" data-testid={`needs-you-lead-hunt-again-confirm-${lead.id}`}>
        This lead has a hunt. Read{' '}
        <Link to={huntPath} className="text-accent hover:underline">
          that hunt
        </Link>{' '}
        first. {huntAgainClose(lead)}
      </span>
      <span className="flex flex-wrap items-center gap-2">
        <Button
          variant="primary"
          size="sm"
          disabled={busy}
          onClick={() => {
            setConfirmAgain(false);
            void hunt();
          }}
          aria-label={named('Start another hunt')}
        >
          Start another hunt
        </Button>
        {/* The keyboard lands on Cancel, so Enter starts nothing and Escape
            closes the confirm. */}
        <Button variant="quiet" size="sm" autoFocus onClick={closeConfirm} aria-label={named('Cancel')}>
          Cancel
        </Button>
      </span>
    </div>
  ) : dismissing ? (
    <div className="min-w-0 basis-full">
      <DismissLeadForm
        leadId={lead.id}
        reasons={DISMISS_REASONS}
        rowName={`lead ${lead.id}`}
        threat={
          leadFoundThreat(lead)
            ? { huntId: lead.hunt_id ?? null, titles: [], earlier: leadThreatIsEarlier(lead) }
            : null
        }
        onCancel={cancelDismiss}
        onDone={(reason, answer) => {
          setDismissing(false);
          onDismissed(reason, answer);
        }}
      />
    </div>
  ) : (
    buttons
  );

  return (
    <>
      {decision}
      {/* The form and the confirm state their own words. */}
      {!dismissing && !confirmAgain && after(consequence)}
      {failed && (
        <PressError as="span" alert text={failed} className="basis-full text-meta text-danger" />
      )}
    </>
  );
}
