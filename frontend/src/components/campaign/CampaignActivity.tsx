import { ArrowRight } from 'lucide-react';
import { type ReactNode } from 'react';
import type { CampaignDetail } from '../../lib/api';
import type { FactPart } from '../../lib/campaignWords';
import {
  HEADER_ROW,
  NO_ORDER,
  activityEnd,
  activityStateWord,
  compactOrder,
  eventsFactRows,
  lastActivityOf,
  lateActivityRow,
  orderOfEvents,
  orderStepWords,
} from '../../lib/campaignWords';
import { stageColor } from '../../lib/campaignViz';
import { agoWords, utcStamp, withLocalTime } from '../../lib/timeRange';
import { UtcTime } from '../UtcTime';
import { TimeText } from '../TimeText';
import { RelTime } from '../RelTime';
import { useConsoleTimeZone } from '../../lib/clock';

/** One labeled fact of the part Activity: the label at the left, the value
 *  at the right. A long value wraps in its own column. */
function Fact({ label, testId, children }: { label: string; testId?: string; children: ReactNode }) {
  return (
    <div data-testid={testId} className="contents">
      <dt className="text-meta text-dim">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

/** The value of a fact: a datum (a count or a time) in mono, words in sans. */
function FactParts({ parts }: { parts: FactPart[] }) {
  return (
    <>
      {parts.map((p, i) =>
        p.data ? (
          <span key={i} className="font-mono text-meta tabular-nums text-text">
            <TimeText text={p.text} />
          </span>
        ) : (
          <TimeText key={i} text={p.text} />
        ),
      )}
    </>
  );
}

/**
 * The activity of a campaign and the order of its events: the body of the
 * fold "Activity and order of events" under the timeline and the graph.
 *
 * The two parts stood in the brief of the page. The brief then stood about
 * 600 px tall, and the timeline and the graph started under the first screen
 * (walk 2026-12-06, objects-w4). The owner rule is that the graph and the
 * timeline lead an object page. The brief keeps the bottom line, the note on
 * the machines that are no party, the decision in force and what waits. The
 * labeled list of round 3 (O1) stays as it was built.
 */
export function CampaignActivity({ campaign: c }: { campaign: CampaignDetail }) {
  // The tooltips state the local time of the console.
  const timeZone = useConsoleTimeZone();
  const late = lateActivityRow(c);
  const facts = [...(late ? [late] : []), ...eventsFactRows(c.events, (c.parties ?? []).map((p) => p.machineKey))];
  const end = activityEnd(c);
  const last = lastActivityOf(c);
  const order = compactOrder(orderOfEvents(c));
  // The times of the decisions that the brief states in its receipt: the
  // decision in force and the reopen that ended the last one.
  const inBrief = new Set(
    [c.decision?.at, c.sinceDecision?.reopenedAt].filter((t): t is string => Boolean(t)).map((t) => utcStamp(t)),
  );
  return (
    <div className="flex flex-col gap-5 px-4 pb-4 pt-1">
      <div data-testid="campaign-row-activity" className="min-w-0">
        <div className="label-caps mb-1.5">{HEADER_ROW.activity}</div>
        <dl
          data-testid="campaign-facts"
          className="grid grid-cols-[max-content_minmax(0,1fr)] items-baseline gap-x-4 gap-y-1 text-body text-text-2"
        >
          {/* The line "Ends" or "Ended" states whether the activity goes
              on. The state word stands only with no such line: "State: Open"
              under the decision "Closed" read as a second state (CI-11,
              decision D-12 of the dogfood of 1.6.2). */}
          {!end && (
            <Fact label="State">
              <span data-testid="campaign-activity-state" data-status={c.status} className="font-medium text-text">
                {activityStateWord(c.status)}
              </span>
            </Fact>
          )}
          <Fact label="Period">
            <span data-testid="campaign-period" className="font-mono text-meta text-text">
              <UtcTime iso={c.firstEvent} to={last} seconds={false} />
            </span>
          </Fact>
          {last && (
            <Fact label="Last event">
              <RelTime testId="campaign-last-event" iso={last} text={agoWords(last)} />
            </Fact>
          )}
          {end && (
            <Fact label={end.label}>
              <span data-testid="campaign-activity">
                <span className="font-mono text-meta text-text"><UtcTime iso={end.at} seconds={false} /></span>
                {end.tail && (end.label === 'Ended' ? `, ${end.tail}` : ` ${end.tail}`)}
              </span>
            </Fact>
          )}
          {facts.map((f) => (
            <Fact key={f.key} label={f.label} testId={`campaign-fact-${f.key}`}>
              <FactParts parts={f.parts} />
            </Fact>
          ))}
        </dl>
      </div>
      <div data-testid="campaign-row-order">
        <div className="label-caps mb-1.5">{HEADER_ROW.order}</div>
        {order.length === 0 && (
          <span data-testid="campaign-order-none" className="text-body text-dim">
            {NO_ORDER}
          </span>
        )}
        {order.length > 0 && (
          <ol data-testid="campaign-order" className="flex flex-wrap items-center gap-x-1.5 gap-y-1.5 text-meta">
            {order.map((step, i) => (
              <li
                key={step.key}
                data-testid="campaign-order-step"
                data-type={step.type}
                data-inferred={step.inferred}
                aria-label={orderStepWords(step)}
                title={withLocalTime(orderStepWords(step), { timeZone })}
                className="inline-flex items-center gap-1.5"
              >
                {i > 0 && <ArrowRight size={12} aria-hidden className="flex-none text-faint" />}
                {step.type === 'more' ? (
                  <span className="text-dim">{step.label}</span>
                ) : (
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-chip px-1.5 ${
                      step.inferred ? 'border border-dashed border-border-strong' : 'bg-surface-3'
                    }`}
                  >
                    {step.type === 'stage' && (
                      <span
                        aria-hidden
                        className="h-[7px] w-[7px] flex-none rotate-45"
                        style={
                          step.inferred
                            ? { border: `1.5px dashed ${stageColor(step.stage ?? null)}` }
                            : { background: stageColor(step.stage ?? null) }
                        }
                      />
                    )}
                    <span className="font-medium text-text">{step.label}</span>
                    {/* The step of the decision in force states its place
                        in the order. Its time is in the receipt of the
                        brief and in the Changes fold, so the step does not
                        state it a third time (seams Y3). The hover keeps the
                        time. An earlier decision keeps its time. */}
                    {!(step.type === 'decision' && inBrief.has(utcStamp(step.at))) && (
                      <span className="font-mono text-dim">
                        {step.inferred ? 'by ' : ''}
                        <UtcTime iso={step.at} seconds={false} />
                      </span>
                    )}
                  </span>
                )}
              </li>
            ))}
          </ol>
        )}
      </div>
    </div>
  );
}
