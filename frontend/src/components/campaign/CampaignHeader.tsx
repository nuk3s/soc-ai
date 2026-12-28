import { ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { getHunt, type CampaignDetail, type CampaignHuntAnswer } from '../../lib/api';
import { decisionState, isActiveCampaign } from '../../lib/campaignDecision';
import {
  HEADER_ROW,
  NOTHING_WAITS,
  NO_DECISION,
  NO_DECISION_INACTIVE,
  authorizationSentence,
  campaignLaterSentence,
  decisionSentence,
  heldInvestigations,
  HUNT_DUE_WORDS,
  huntAnswerCounted,
  huntAnswerStuck,
  outsideFacts,
  shownBottomLine,
  STUCK_FINDING_LINK,
  WITHDRAWN_DECISION_WORDS,
  WITHDRAWN_WORDS,
} from '../../lib/campaignWords';
import { campaignStory } from '../../lib/campaignStory';
import { useAsync } from '../../lib/useAsync';

import { Brief, BriefSection, type BriefTone } from '../ui/Brief';
import { BeyondBanner, waitingBeyond } from './CampaignBeyond';
import { AcknowledgeRest, DecisionBar, sinceInBar, type RestState } from './DecisionBar';
import { HuntAnswerLine } from './HuntAnswerLine';
import { SinceDecisionLines } from './SinceDecision';
import { CampaignStageChip, CampaignStateChip } from './shared';
import { TimeText } from '../TimeText';

const LINK = 'text-accent hover:underline';

/** The status of the investigation of the finding behind an answer of new
 *  activity with no verdict, as the hunt page states it. The answer names the
 *  hunt and the ordinal of the finding. Null while the hunt is not read, and
 *  for an answer with a verdict, with no verdict field, or that waits. */
function useFindingStatus(answer: CampaignHuntAnswer | undefined): string | null {
  const huntId =
    answer &&
    answer.outcome === 'new_activity' &&
    answer.findingVerdict === null &&
    answer.findingWaits !== true &&
    answer.findingOrdinal != null
      ? answer.huntId
      : null;
  const hunt = useAsync(() => (huntId ? getHunt(huntId) : Promise.resolve(null)), [huntId]);
  if (!huntId || !answer || hunt.data?.id !== huntId) return null;
  return hunt.data.findings?.[answer.findingOrdinal ?? -1]?.investigationStatus ?? null;
}

/**
 * The header of the campaign page (design refresh 2026-11-22).
 *
 * The header renders through Brief (design system, 2026-12-05): the title,
 * the bottom line, the labeled part Decision in force, and the aside "Waits
 * on the analyst" with the one amber wash of the page.
 *
 * The header held six lines with no label. One chip stated the decision, and
 * no line said whether the activity goes on. The past decision and the open
 * question shared one bar (usability study 2026-11-22, C4 and C11). The
 * header now states the bottom line, then one labeled row for each question
 * of the analyst:
 *
 *   Decision in force    What did an analyst decide, and what holds now?
 *   Waits on the analyst What must I decide? The write buttons are here.
 *
 * The parts Activity and Order of events moved to a closed fold under the
 * timeline and the graph (`CampaignActivity`, walk 2026-12-06, objects-w4):
 * the brief stood about 600 px tall, and the graph started under the first
 * screen. The owner rule is that the graph and the timeline lead the page.
 *
 * The decision bar sits in the row of its state. A campaign with no decision
 * shows the bar in "Waits on the analyst". A campaign with a decision shows
 * it in "Decision in force", with the control that ends the decision. A
 * merged campaign names the campaign that holds it.
 *
 * The line of a due campaign hunt follows the bar into its row (lab round
 * 2026-11-22, EX3b). A withdrawn campaign states above the rows that soc-ai
 * withdrew it, and its row "Decision in force" names the stored decision
 * (EX1b). The fold Excluded of the page keeps the record of the excluded
 * investigations.
 */
export function CampaignHeader({
  campaign: c,
  onCloseRequest = () => {},
  onDecided = () => {},
  onAuthorizeRequest,
  onCaseRequest,
  canAuthorize = false,
  onShowBeyond,
  onShowNew,
}: {
  campaign: CampaignDetail;
  onCloseRequest?: () => void;
  onDecided?: (next: CampaignDetail) => void;
  onAuthorizeRequest?: () => void;
  /** Opens the dialog "Open one case". */
  onCaseRequest?: () => void;
  canAuthorize?: boolean;
  /** Opens the fold of the investigations beyond the authorization. */
  onShowBeyond?: () => void;
  /** Opens the investigations of the campaign with only the new ones. */
  onShowNew?: () => void;
}) {
  const outside = outsideFacts(c.events, (c.parties ?? []).map((p) => p.machineKey));
  const bottomLine = c.bottomLine ? shownBottomLine(c.bottomLine, outside) : '';
  const story = campaignStory(c);
  const state = decisionState(c);
  // The decision bar states the authorization on the campaign. The lines
  // under it state the stored records with a rule list.
  const older = c.authorizations.filter((a) => a.id !== c.authorization?.id);
  // The newest hunt that read the campaign, with the status of the
  // investigation of its finding as the hunt page states it. The status is
  // read before the split between the header and the bar, so the bar of a
  // reopened campaign states the same words: a failed investigation read
  // "The finding has no verdict yet." there (review 2026-12-05, objects-1).
  const first = c.answers?.[0];
  const status = useFindingStatus(first);
  const firstAnswer = first ? { ...first, findingStatus: status } : undefined;
  // A reopened campaign states the answer beside the hunt of the reopen, in
  // the lines of the earlier decision. An answer with a true positive that
  // waits, or with a finding whose investigation stopped, is work for the
  // analyst: it goes to the aside. Any other answer is a fact of the
  // activity.
  const inBar = sinceInBar(c);
  const stuck = (a: typeof firstAnswer) => Boolean(a && huntAnswerStuck(a));
  const answerCounted = Boolean(firstAnswer && huntAnswerCounted(firstAnswer));
  const answerInAside = answerCounted || stuck(firstAnswer);
  const answer = inBar && !answerInAside ? undefined : firstAnswer;
  const sinceAnswer = inBar && !answerInAside ? firstAnswer : undefined;
  const answerStuck = stuck(answer);
  // The hunt that the campaign hunt loop starts at its next wake. The answer
  // of a decision states it (range walk 2026-11-22, w15). The server sends
  // it only for an active campaign, and a campaign with a decision can be
  // due too: the line goes with the bar into the part of its state.
  const bar = (
    <>
      <DecisionBar
        campaign={c}
        onCloseRequest={onCloseRequest}
        onDecided={onDecided}
        onAuthorizeRequest={onAuthorizeRequest}
        onCaseRequest={onCaseRequest}
        canAuthorize={canAuthorize}
        onShowNew={onShowNew}
        since={false}
      />
      {c.huntDue && (
        <p data-testid="campaign-hunt-due" className="mt-2 break-words text-body text-text-2">
          {HUNT_DUE_WORDS}
        </p>
      )}
    </>
  );
  const waits = state === 'waits';
  const decided = state !== 'waits' && state !== 'unknown';
  // A server of an earlier release sends no decision for an active campaign.
  // The part then has nothing to state, and the page does not draw it.
  const inactive = state === 'unknown' && !isActiveCampaign(c.status);
  // A withdrawn campaign keeps its stored decision, and the decision covers
  // no investigation (lab round 2026-11-22, EX1b). The part names the stored
  // decision and does not state "None".
  const storedDecision = c.status === 'withdrawn' && c.decision ? c.decision : null;
  const answerLine = (
    <HuntAnswerLine
      subject="campaign"
      answer={answer}
      testId="campaign-hunt-answer"
      later={(c.sinceDecision?.laterAlerts ?? 0) > 0 ? null : campaignLaterSentence(c.events)}
      linkText={answerStuck ? STUCK_FINDING_LINK : undefined}
    />
  );
  // The aside states each write that waits (review R18): the decision of a
  // campaign with none, each investigation beyond the authorization that the
  // server marks as waiting, and a hunt answer with a true positive that
  // waits or a finding whose investigation stopped. "Nothing waits" needs
  // each one read as none, so the aside never states an item and "Nothing
  // waits" together (review 2026-12-05, objects-1).
  //
  // The remaining alerts of a close and a finding whose investigation
  // stopped are a follow-up, not a wait: Needs you and the sidebar count
  // neither. The header said "Waits on the analyst" under an amber rail with
  // a filled button while the sidebar had dropped the campaign (review
  // 2026-12-06, objects-r1). The aside then reads "Follow-up" with a
  // secondary button and no amber. A true positive that waits is counted by
  // Needs you, so it keeps the wait.
  const [rest, setRest] = useState<RestState>('unknown');
  const beyond = waitingBeyond(c.beyond).length;
  const somethingWaits = waits || beyond > 0 || answerCounted;
  const followUp = !somethingWaits && (rest === 'waits' || answerInAside);
  const nothingWaits = !somethingWaits && !answerInAside && rest === 'none';
  // The rail: red for activity beyond an authorization, the one alarm of a
  // campaign; amber while a write waits on the analyst; else neutral.
  const tone: BriefTone = beyond > 0 ? 'threat' : somethingWaits ? 'waits' : 'neutral';
  return (
    // The bar of the decision changes its place after a write. The header stays,
    // so it takes the focus of the form.
    <div tabIndex={-1} className="outline-none">
    <Brief
      testId="campaign-header"
      tour="campaign-header"
      tone={tone}
      title={c.title}
      chips={
        <>
          {/* The state chip stands beside the stage in each state, as on a
              row of the Campaigns list. The chip of a decided campaign stood
              in "Decision in force", so one fact changed its place with the
              state (CI-24, decision D-13 of the dogfood of 1.6.2). The chip
              still shows once. */}
          <CampaignStateChip campaign={c} waitWord />
          <CampaignStageChip stage={c.stage} />
        </>
      }
      asideLabel={followUp ? HEADER_ROW.followUp : HEADER_ROW.waits}
      asideTestId="campaign-row-waits"
      asideWaits={somethingWaits}
      aside={
        <div data-tour="campaign-waits" className="flex flex-col gap-2">
          {/* The write buttons of a campaign with no decision. */}
          {waits && bar}
          <AcknowledgeRest campaign={c} onDecided={onDecided} onState={setRest} primary={somethingWaits} />
          <BeyondBanner beyond={c.beyond} onShow={onShowBeyond} />
          {answerInAside && answerLine}
          {nothingWaits && (
            <p
              data-testid="campaign-nothing-waits"
              className={`text-body text-dim ${state === 'closed' ? 'flex min-h-8 items-center' : ''}`}
            >
              {NOTHING_WAITS}
            </p>
          )}
        </div>
      }
    >
      {bottomLine && (
        <p data-testid="campaign-bottom-line" className="max-w-[80ch] break-words text-lead text-text">
          <TimeText text={bottomLine} />
        </p>
      )}
      {/* The engine stores the bottom line at the build, and its last sentence
          counts the investigations beyond the target. A grid
          read that puts alerts on a machine that is no party is a second
          fact, so it stands under the bottom line in the same tone, and the
          reader sees both facts together (review 2026-12-06, round 3, O1). */}
      {outside && (
        <p
          data-testid="campaign-outside"
          className={`${bottomLine ? '-mt-2 ' : ''}max-w-[80ch] break-words text-body text-text`}
        >
          {outside}
        </p>
      )}
      {c.status === 'merged' && c.mergedInto != null && (
        <p data-testid="campaign-merged" className="text-body text-text-2">
          This campaign is part of{' '}
          <Link to={`/campaigns/${c.mergedInto}`} className={LINK}>
            campaign {c.mergedInto}
          </Link>
          .
        </p>
      )}
      {c.status === 'withdrawn' && (
        <p data-testid="campaign-withdrawn" className="break-words text-body text-text-2">
          {WITHDRAWN_WORDS}
        </p>
      )}
      {/* The answer of the newest hunt is a fact of the activity. It stays
          in the brief under the bottom line. The labeled facts and the order
          of events moved to the fold "Activity and order of events" under
          the timeline and the graph (walk 2026-12-06, objects-w4). */}
      {!answerInAside && answer && <div data-testid="campaign-answer-fact">{answerLine}</div>}
      <div data-testid="campaign-rows" className="flex flex-col gap-5">
        {/* What happened, in the order of time, between which machines
            (review 2, E2). The story sat in the stage ladder under the two
            charts. It is a short list here, and the charts still lead the
            body of the page. */}
        {story.length >= 2 && (
          <BriefSection label="What happened" testId="campaign-story">
            <ol className="flex flex-col gap-1 text-body text-text-2">
              {story.map((step) => (
                <li key={step.stage} data-testid="campaign-story-step" className="break-words">
                  <TimeText text={step.text} />
                  {/* The words of the proof investigation, marked as its
                      own. Code wrote the line above (E2, owner question:
                      may the page quote the model headlines). */}
                  {step.headline && (
                    <span data-testid="campaign-story-quote" className="block text-meta text-dim">
                      {step.runId ? (
                        <Link to={`/investigation/${step.runId}`} className={LINK}>
                          The investigation states
                        </Link>
                      ) : (
                        'The investigation states'
                      )}
                      <TimeText text={`: ${step.headline}`} />
                    </span>
                  )}
                </li>
              ))}
            </ol>
          </BriefSection>
        )}
        {(waits || decided || inactive || older.length > 0) && (
        <BriefSection label={HEADER_ROW.decision} testId="campaign-row-decision">
          {/* A decided campaign states its decision in the bar. A merged or
              a withdrawn campaign has none in force. A withdrawn campaign
              names its stored decision, and that the decision covers no
              investigation. */}
          {(waits || inactive) && (
            <div className="text-body text-text-2">
              {storedDecision ? (
                <span data-testid="campaign-stored-decision" className="break-words">
                  <TimeText text={decisionSentence(storedDecision)} /> {WITHDRAWN_DECISION_WORDS}
                </span>
              ) : (
                <span data-testid="campaign-no-decision">{waits ? NO_DECISION : NO_DECISION_INACTIVE}</span>
              )}
            </div>
          )}
          {decided && bar}
          {/* A campaign that opened again states the earlier decision and
              what is new since it in this part, beside "None". The lines sat
              in the aside under the decisions, and the aside stood about
              420 px tall beside a main column of 380 px (review 2026-12-06). */}
          {inBar && c.sinceDecision && (
            <SinceDecisionLines
              since={c.sinceDecision}
              onShowNew={onShowNew}
              answer={sinceAnswer ?? null}
              answerLinkText={stuck(sinceAnswer) ? STUCK_FINDING_LINK : undefined}
              framed={false}
            />
          )}
          {older.length > 0 && (
            <ul data-testid="campaign-authorizations" className="mt-2 space-y-1">
              {older.map((a) => (
                <li key={a.id} className="flex items-start gap-2 text-body text-text-2">
                  <ShieldCheck size={14} aria-hidden className="mt-0.5 flex-none text-dim" />
                  <span className="min-w-0 break-words">
                    <TimeText text={authorizationSentence(a, heldInvestigations(c.members), c.authorization)} />
                  </span>
                </li>
              ))}
            </ul>
          )}
        </BriefSection>
        )}
      </div>
      {c.earlierCampaign && (
        <p data-testid="campaign-earlier" className="text-body text-dim">
          The same machines formed an earlier campaign:{' '}
          <Link to={`/campaigns/${c.earlierCampaign.id}`} className={`break-words ${LINK}`}>
            {c.earlierCampaign.title}
          </Link>
          .
        </p>
      )}
    </Brief>
    </div>
  );
}
