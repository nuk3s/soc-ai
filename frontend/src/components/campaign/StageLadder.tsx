import { Link } from 'react-router-dom';
import type { CampaignLadderStep } from '../../lib/api';
import {
  NOT_PROVEN,
  NO_OWN_PROOF,
  STAGE_ORDER,
  VIEW_EVIDENCE,
  heldByWords,
  ownProofWords,
  stageLabel,
} from '../../lib/campaignWords';
import { STAGE_COLOR, stageRank } from '../../lib/campaignViz';
import { utcStamp } from '../../lib/timeRange';
import { Panel, PanelHeader } from '../Panel';
import { runHref } from './shared';
import { UtcTime } from '../UtcTime';
import { TimeText } from '../TimeText';

/** The five stages as one row of steps, lowest first. A reached step wears
 *  the color of its stage and states what happened, its first time, the
 *  record that proves it and a link to the investigation that holds that
 *  record. A stage the server did not send reads "Not proven", so the row
 *  always has five steps. The two charts below use the same colors.
 *
 *  A later stage can prove a stage earlier than its own first proof: an
 *  action on a target needs access to it. The step then states "by" and that
 *  earlier time, so the times never run backward along the ladder. A stage
 *  with no proof of its own that a later stage needs wears a ring in its
 *  color, and says that no investigation proves the stage itself.
 *
 *  A server of an earlier release sends no headline and no evidence: the step
 *  then states its time and the link. */
export function StageLadder({ ladder }: { ladder: CampaignLadderStep[] }) {
  const byStage = new Map(ladder.map((s) => [s.stage, s]));
  return (
    <Panel>
      {/* The title has the style of Timeline and Attack graph: the page has
          one style of section title (review 2026-12-05, R6). */}
      <PanelHeader title="Stage ladder" />
      <div className="px-4 pb-3 pt-3">
        {/* Under 1024 px the five steps stack in one column. Five columns of
            about 50 px broke "Reconnaissance" inside the word, and a time ran
            past its column, up to a window of 820 px (final review F11). */}
        <ol data-testid="stage-ladder" className="relative grid grid-cols-1 gap-y-3 lg:grid-cols-5 lg:gap-x-3 lg:gap-y-0">
          {/* The rail behind the five steps: across a row, or down a column. */}
          <span aria-hidden className="absolute left-[9px] right-[9px] top-[9px] hidden h-px bg-border-strong lg:block" />
          <span aria-hidden className="absolute bottom-[9px] left-[9px] top-[9px] w-px bg-border-strong lg:hidden" />
          {STAGE_ORDER.map((stage, i) => {
            const step = byStage.get(stage);
            const reached = Boolean(step?.reached);
            const held = step?.heldBy ?? null;
            // A later stage needs this one, and no investigation proves it.
            const implied = !reached && held !== null;
            return (
              <li
                key={stage}
                data-testid={`ladder-${stage}`}
                data-reached={reached}
                data-implied={implied}
                className="relative flex min-w-0 gap-3 lg:block"
              >
                <span
                  aria-hidden
                  className={`flex h-[19px] w-[19px] flex-none items-center justify-center rounded-full font-mono text-micro font-semibold ${
                    reached ? '' : implied ? 'border-2 bg-surface-1 text-text-2' : 'border border-ghost bg-surface-1 text-faint'
                  }`}
                  style={
                    reached
                      ? {
                          background: STAGE_COLOR[stage],
                          color: stageRank(stage) >= 1 ? 'rgb(var(--surface-1))' : 'rgb(var(--text))',
                          boxShadow: '0 0 0 3px rgb(var(--surface-1))',
                        }
                      : implied
                        ? { borderColor: STAGE_COLOR[stage], boxShadow: '0 0 0 3px rgb(var(--surface-1))' }
                        : { boxShadow: '0 0 0 3px rgb(var(--surface-1))' }
                  }
                >
                  {i + 1}
                </span>
                <div className="min-w-0 flex-1">
                  <div
                    className={`mt-0.5 break-words text-body leading-tight lg:mt-1.5 ${
                      reached ? 'font-semibold text-text' : implied ? 'text-text-2' : 'text-dim'
                    }`}
                  >
                    {stageLabel(stage)}
                  </div>
                  {reached && step ? (
                    <div className="mt-1 text-micro leading-snug text-dim">
                      {step.headline?.trim() && (
                        <p data-testid="ladder-headline" className="break-words text-meta leading-snug text-text-2">
                          {step.headline.trim()}
                        </p>
                      )}
                      {held ? (
                        <>
                          <div data-testid="ladder-time" className="mt-0.5 font-mono text-micro text-text-2">
                            by <UtcTime iso={held.at} />
                          </div>
                          <p data-testid="ladder-held" className="mt-0.5 break-words text-micro leading-snug text-faint">
                            {heldByWords(held.stage)} <TimeText text={ownProofWords(utcStamp(step.firstAt, { seconds: true }))} />
                          </p>
                        </>
                      ) : (
                        <div data-testid="ladder-time" className="mt-0.5 whitespace-nowrap font-mono text-micro text-text-2 lg:whitespace-normal xl:whitespace-nowrap">
                          <UtcTime iso={step.firstAt} />
                        </div>
                      )}
                      {step.evidence?.label?.trim() && (
                        <div
                          data-testid="ladder-evidence"
                          className="mt-0.5 break-words font-mono text-micro leading-snug text-faint"
                        >
                          {step.evidence.label.trim()}
                        </div>
                      )}
                      {step.proofRunId && (
                        <Link
                          to={runHref(step.proofRunId)}
                          className="mt-0.5 inline-block font-semibold text-accent hover:underline"
                        >
                          {VIEW_EVIDENCE}
                        </Link>
                      )}
                    </div>
                  ) : held ? (
                    <div className="mt-1 text-micro leading-snug text-dim">
                      <div data-testid="ladder-time" className="font-mono text-micro text-text-2">
                        by <UtcTime iso={held.at} />
                      </div>
                      <p data-testid="ladder-held" className="mt-0.5 break-words text-micro leading-snug text-faint">
                        {NO_OWN_PROOF} {heldByWords(held.stage)}
                      </p>
                    </div>
                  ) : (
                    <div className="mt-1 text-micro text-faint">{NOT_PROVEN}</div>
                  )}
                </div>
              </li>
            );
          })}
        </ol>
      </div>
    </Panel>
  );
}
