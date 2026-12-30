import { AlertTriangle } from 'lucide-react';
import { useEffect } from 'react';
import { Link, useLocation } from 'react-router-dom';

import type { NeedsYouItem, RelatedActivity, RelatedObject } from '../lib/api';
import { OUTCOME_LABELS, outcomeMeta, verdictLabel } from '../lib/labels';
import { EARLIER_THREAT_SHORT, SHORT_OUTCOME } from '../lib/leadState';
import { plural } from '../lib/plural';
import { scrollIntoViewSettled } from '../lib/scrollSettled';
import type { Verdict } from '../lib/types';
import { VerdictPill } from './Badges';
import { StateChip, stateTone, type StateTone } from './ui/Chip';
import { UtcTime } from './UtcTime';
import { AboutFold } from './AboutFold';
import { Panel } from './Panel';
import { NavArrow } from './ui/NavArrow';
import { SectionHead } from './ui/SectionHead';

/** The anchor of the block. The Needs you line links to it. */
export const RELATED_ANCHOR = 'related';

const TYPE_LABEL: Record<RelatedObject['type'], string> = {
  investigation: 'Investigation',
  lead: 'Lead',
  hunt: 'Hunt',
};

/** The tone of the outcome words of a lead or a hunt. The server sends the
 *  words and no outcome code, so the words of a known hunt outcome take its
 *  tone, and all other words are neutral: a colour states a known condition
 *  only. A lead whose hunt ended has the short words of its pill, and they
 *  take the tone of the pill. A lead reads "No threat confirmed" over a true
 *  positive alert only, and its pill is neutral then (decision E-18). */
export function relatedOutcomeTone(words: string | null | undefined, type?: RelatedObject['type']): StateTone {
  if (type === 'lead' && words === OUTCOME_LABELS.no_threat_confirmed.label) return 'neutral';
  const hit = Object.values(OUTCOME_LABELS).find((m) => m.label === words);
  if (hit) return stateTone(hit.tone);
  if (words === EARLIER_THREAT_SHORT) return stateTone(outcomeMeta('threat_found').tone);
  const short = Object.entries(SHORT_OUTCOME).find(([, label]) => label === words);
  return short ? stateTone(outcomeMeta(short[0]).tone) : 'neutral';
}

/** "The verdicts on this activity differ: true positive, false positive,
 *  needs more info." Null when the set holds one verdict or none. */
export function disagreementLine(related: RelatedActivity | null | undefined): string | null {
  if (!related?.verdictsDiffer || related.verdicts.length < 2) return null;
  const words = related.verdicts.map((v) => verdictLabel(v).toLowerCase());
  return `The verdicts on this activity differ: ${words.join(', ')}.`;
}

/** "2 other verdicts on this activity differ." Null when none differs, and
 *  for an item that is no investigation. */
export function differingLine(item: NeedsYouItem): string | null {
  const n = item.differingVerdicts ?? 0;
  if (item.type !== 'investigation' || !item.verdictsDiffer || n <= 0) return null;
  return n === 1
    ? '1 other verdict on this activity differs.'
    : `${n.toLocaleString()} other verdicts on this activity differ.`;
}

/**
 * The other verdicts on the activity of one investigation (lab round
 * 2026-11-22, B1 and W1).
 *
 * One DNS event gave a true positive that waited in the queue, a false
 * positive of the same rule and the same second to a second resolver, two
 * leads, two lead hunts and a scheduled hunt finding that needed more info.
 * The page of the true positive named none of them. This block lists each
 * related object with its verdict or its outcome and the exact relation. The
 * first line states a disagreement. The block draws nothing when the set is
 * empty, and when the server could not read it.
 */
export function RelatedVerdicts({
  related,
  className,
  framed = true,
}: {
  related: RelatedActivity | null | undefined;
  className?: string;
  /** Draw the Panel frame. A block inside a row that has a frame sets false:
   *  one border depth (design system, 2026-12-05, finding system-13). */
  framed?: boolean;
}) {
  const { hash } = useLocation();
  const items = related?.items ?? [];
  const shown = items.length > 0;
  useEffect(() => {
    if (!shown || hash !== `#${RELATED_ANCHOR}`) return;
    return scrollIntoViewSettled(RELATED_ANCHOR);
  }, [shown, hash]);
  if (!related || !shown) return null;
  const differ = disagreementLine(related);
  const body = (
      <div
        data-testid="related-verdicts"
        data-tone={differ ? 'warning' : 'neutral'}
        className={framed ? 'flex flex-col gap-2 px-4 py-3' : 'flex flex-col gap-2'}
      >
        {/* One section recipe on the page (review 2026-12-06, round 4, fC).
            The amber line under the head states a difference. */}
        <SectionHead flush title="Other verdicts on this activity" count={items.length + related.more} />
        {differ && (
          <div data-testid="related-verdicts-differ" className="text-meta font-semibold text-warn">
            {differ}
          </div>
        )}
        {/* Dividers between the objects, and no box around each: one
            border depth (finding system-13). */}
        <ul className="flex flex-col divide-y divide-border-2">
          {items.map((o) => (
            <li
              key={`${o.type}:${o.id}`}
              data-testid="related-verdicts-row"
              data-relation={o.relation}
              className="flex flex-col gap-0.5 py-2"
            >
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <span className="flex-none text-meta text-dim">{TYPE_LABEL[o.type] ?? o.type}</span>
                {o.type === 'investigation' ? (
                  o.verdict ? (
                    <VerdictPill verdict={o.verdict as Verdict} conf={o.confidence} inherited={false} showConf={false} showInherited={false} />
                  ) : (
                    <span className="flex-none text-meta text-faint">No verdict</span>
                  )
                ) : (
                  // The state of a lead or a hunt in the chip of the lists,
                  // and its time in the UTC form of the lists (review
                  // 2026-12-06, triage-x15).
                  o.outcome && (
                    <StateChip tone={relatedOutcomeTone(o.outcome, o.type)} testId="related-verdicts-outcome">
                      {o.outcome}
                    </StateChip>
                  )
                )}
                {o.superseded && <span className="flex-none text-meta text-faint">Replaced</span>}
                <span className="min-w-0 break-words text-meta font-medium text-text">{o.title}</span>
                {o.type !== 'investigation' && o.eventAt && (
                  <UtcTime
                    iso={o.eventAt}
                    seconds={false}
                    age
                    testId="related-verdicts-time"
                    className="flex-none font-mono text-meta tabular-nums text-dim"
                  />
                )}
              </div>
              <div className="flex items-center justify-between gap-2 text-meta text-dim">
                <span data-testid="related-verdicts-sentence" className="max-w-[80ch]">
                  {o.sentence}
                </span>
                <NavArrow to={o.href} aria-label={`Open ${o.title}`} className="flex-none">
                  Open
                </NavArrow>
              </div>
            </li>
          ))}
        </ul>
        {related.more > 0 && (
          <div className="text-meta text-faint">
            {plural(related.more, 'more object')} {related.more === 1 ? 'relates' : 'relate'} to this activity.
          </div>
        )}
        <AboutFold testId="related-verdicts-about">
          Each object relates through a stored link or the same rule from the same machine within 1 hour. soc-ai
          changes no verdict because of it.
        </AboutFold>
      </div>
  );
  if (!framed) {
    return (
      <div id={RELATED_ANCHOR} className={className}>
        {body}
      </div>
    );
  }
  return (
    <Panel id={RELATED_ANCHOR} className={className}>
      {body}
    </Panel>
  );
}

/**
 * The disagreement line of the block, before the decision of an
 * investigation (review of the design refresh, R15).
 *
 * The decision follows the verdict card, and the block follows the decision.
 * The acknowledge of a false positive writes for every alert of the rule, the
 * alerts of a true positive of the same rule too. So the line of the block
 * stands before the first write button. It draws nothing when the block draws
 * no disagreement.
 */
export function RelatedVerdictsWarning({ related, className = '' }: { related: RelatedActivity | null | undefined; className?: string }) {
  const differ = (related?.items?.length ?? 0) > 0 ? disagreementLine(related) : null;
  if (!differ) return null;
  return (
    <div
      role="note"
      data-testid="related-verdicts-warning"
      // A sentence with a small warning icon in the dim tone, and no box.
      // The amber box with its border sat inside the amber wait frame: a
      // second border depth and a second tint. The sentence states no wait,
      // so it is not amber (review round 3, T2).
      className={`flex items-start gap-2 text-meta font-medium text-text-2 ${className}`}
    >
      <AlertTriangle size={13} className="mt-0.5 flex-none text-dim" aria-hidden />
      <span className="min-w-0 break-words">{differ}</span>
    </div>
  );
}

/** The Needs you line of an investigation item whose activity holds another
 *  verdict. It links to the block on the investigation page. */
export function RelatedVerdictsLine({ item }: { item: NeedsYouItem }) {
  const line = differingLine(item);
  if (!line) return null;
  return (
    <Link
      to={`${item.href}#${RELATED_ANCHOR}`}
      data-testid="needs-you-item-related"
      className="block break-words text-meta font-semibold text-warn hover:underline"
    >
      {line}
    </Link>
  );
}
