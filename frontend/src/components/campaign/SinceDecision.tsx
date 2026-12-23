import { Radar } from 'lucide-react';
import { Link } from 'react-router-dom';
import type { CampaignHuntAnswer, CampaignSinceDecision } from '../../lib/api';
import {
  SHOW_NEW_ACTION,
  SINCE_CHIP,
  SINCE_CHIP_TITLE,
  sinceEarlierSentence,
  sinceLaterSentence,
  sinceMachinesSentence,
  sinceNewSentence,
  sinceNoteSentence,
  sinceReopenHuntSentence,
  sinceReopenSentence,
  sinceStageSentence,
} from '../../lib/campaignWords';
import { Button } from '../ui/Button';
import { StateChip } from '../ui/Chip';
import { HuntAnswerLine } from './HuntAnswerLine';
import { TimeText } from '../TimeText';

/** What is new since the earlier decision, at the top of the bar of a
 *  campaign that waits (SD3). A chip leads. Then the reopen and the earlier
 *  decision, the new facts, the stage, and each machine that the decision
 *  did not hold. One control shows only the new investigations.
 *
 *  Production, 2026-11-18: campaign 2 opened again three days after a close,
 *  and the page read only "This campaign waits on your decision since ...".
 *  The analyst had to find the new events by hand.
 *
 *  Round 3 part 2 (W1): the last line links the hunt that the reopen started
 *  with its outcome, beside the newest answer of a hunt that read the
 *  campaign. The analyst read "found no activity" of a scheduled hunt, and
 *  the hunt of the reopen had confirmed a true positive. */
export function SinceDecisionLines({
  since,
  onShowNew,
  answer,
  answerLinkText,
  framed = true,
}: {
  since: CampaignSinceDecision;
  /** Opens the investigations of the campaign with only the new ones. */
  onShowNew?: () => void;
  /** The newest answer of a hunt that read the campaign. */
  answer?: (CampaignHuntAnswer & { findingStatus?: string | null }) | null;
  /** The words of the link of the answer: the link of a stuck finding
   *  names the work (objects-1). */
  answerLinkText?: string;
  /** False in the part "Decision in force" of the campaign header: the lines
   *  follow the words of the part with no divider. */
  framed?: boolean;
}) {
  const hunt = since.reopenHunt ?? null;
  const note = sinceNoteSentence(since);
  const machines = sinceMachinesSentence(since);
  const later = sinceLaterSentence(since);
  return (
    <div data-testid="campaign-since" className={framed ? 'mt-3 border-t border-border-2 pt-3' : 'mt-2'}>
      <div className="flex flex-wrap items-start gap-x-2.5 gap-y-1">
        {/* The chip states the cause of the wait in the neutral tone: the
            rail and the aside of the header carry the wait (review
            2026-12-06, objects-r3). */}
        <StateChip tone="neutral" testId="campaign-since-chip" title={SINCE_CHIP_TITLE} className="flex-none whitespace-nowrap">
          {SINCE_CHIP}
        </StateChip>
        <span data-testid="campaign-since-earlier" className="min-w-0 flex-[1_1_20rem] break-words text-body text-text">
          <TimeText text={sinceReopenSentence(since)} /> <TimeText text={sinceEarlierSentence(since)} />
          {note && <span className="text-text-2"> {note}</span>}
        </span>
      </div>
      <div className="mt-1 flex flex-wrap items-start gap-x-3 gap-y-1.5">
        <span className="min-w-0 flex-[1_1_20rem] break-words text-body text-text-2">
          <span data-testid="campaign-since-new"><TimeText text={sinceNewSentence(since)} /></span>{' '}
          <span data-testid="campaign-since-stage">{sinceStageSentence(since)}</span>
          {machines && (
            <>
              {' '}
              <span data-testid="campaign-since-machines">{machines}</span>
            </>
          )}
          {later && (
            <>
              {' '}
              <span data-testid="campaign-since-later">{later}</span>
            </>
          )}
        </span>
        {onShowNew && since.investigations > 0 && (
          <Button variant="quiet" data-testid="campaign-show-new" onClick={onShowNew} className="flex-none">
            {SHOW_NEW_ACTION}
          </Button>
        )}
      </div>
      {(hunt || answer) && (
        <div data-testid="campaign-since-hunts" className="mt-1.5 flex flex-col gap-1">
          {hunt && (
            <div data-testid="campaign-since-reopen-hunt" className="flex items-start gap-2 text-body text-text-2">
              <Radar size={14} aria-hidden className="mt-px flex-none text-dim" />
              <span className="min-w-0 break-words">
                <TimeText text={sinceReopenHuntSentence(hunt)} />{' '}
                <Link to={`/hunts/${encodeURIComponent(hunt.id)}`} className="text-accent hover:underline">
                  Open the hunt
                </Link>
              </span>
            </div>
          )}
          {answer && answer.huntId !== hunt?.id && (
            <HuntAnswerLine subject="campaign" answer={answer} testId="campaign-hunt-answer" linkText={answerLinkText} />
          )}
        </div>
      )}
    </div>
  );
}
