import { Radar } from 'lucide-react';
import { Link } from 'react-router-dom';
import { HUNT_ANSWER_TITLE, huntAnswerAlarm, huntAnswerSentence, type HuntFindingFacts } from '../../lib/campaignWords';
import { TimeText } from '../TimeText';

/** The tone of an answer. An outcome alone: new activity is an alarm, the
 *  other two are calm. An answer with the facts of its finding is an alarm
 *  only for a true positive that waits or a finding with no verdict yet (CB3). */
export function huntAnswerTone(answer: string | HuntFindingFacts): string {
  const alarm = typeof answer === 'string' ? answer === 'new_activity' : huntAnswerAlarm(answer);
  return alarm ? 'rgb(var(--danger))' : 'rgb(var(--text-2))';
}

/** The newest answer of a hunt that read a campaign or a lead, as one line
 *  with a mark: the hunt, the time and what it found. The line links to the
 *  hunt. Nothing renders with no answer. `later` states the later alert
 *  events of a campaign after the answer (G6). */
export function HuntAnswerLine({
  subject,
  answer,
  testId,
  className = '',
  later = null,
  linkText = 'Open the hunt',
}: {
  subject: 'campaign' | 'lead';
  answer:
    | (HuntFindingFacts & { huntId: string; huntAt: string | null; findingTitle: string | null })
    | null
    | undefined;
  testId: string;
  className?: string;
  later?: string | null;
  /** The words of the link to the hunt. */
  linkText?: string;
}) {
  if (!answer) return null;
  const alarm = huntAnswerAlarm(answer);
  const tone = huntAnswerTone(answer);
  return (
    <div
      data-testid={testId}
      data-outcome={answer.outcome}
      data-alarm={alarm}
      title={HUNT_ANSWER_TITLE}
      className={`flex items-start gap-2 text-body leading-snug text-text-2 ${className}`}
    >
      <Radar size={14} aria-hidden className="mt-px flex-none" style={{ color: tone }} />
      <span className="min-w-0 break-words">
        <span className={alarm ? 'font-semibold text-text' : undefined}>
          <TimeText text={huntAnswerSentence(subject, answer)} />
        </span>{' '}
        {later && (
          <>
            <span data-testid={`${testId}-later`}>{later}</span>{' '}
          </>
        )}
        <Link to={`/hunts/${encodeURIComponent(answer.huntId)}`} className="text-accent hover:underline">
          {linkText}
        </Link>
      </span>
    </div>
  );
}
