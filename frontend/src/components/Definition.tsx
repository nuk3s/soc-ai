import type { ReactNode } from 'react';
import { cn } from '../lib/cn';
import {
  DEFINE_ANALYTIC,
  DEFINE_HIT,
  DEFINE_HUNT,
  DEFINE_LEAD,
  DEFINE_SCHEDULE,
} from '../lib/tooltips';
import { FlowLink } from './HowThisFlows';
import { Term } from './Term';

// ---------------------------------------------------------------------------
// One dim line that states what a thing is.
//
// The Hunts page names five things: a hit, a lead, a hunt, a schedule and an
// analytic. It named all five and said what none of them was, so the owner read
// the page and could not tell one from another.
//
// The line sits under the section header, before the content, and under the
// title of the page or the drawer that holds one of those things. One component
// renders it everywhere, so a thing reads the same wherever an analyst meets
// it.
//
// The line ends in the link to the chart: one sentence states what a thing is,
// and the chart states where it sits in the flow.
// ---------------------------------------------------------------------------

/** The sentence per thing. The sentences themselves live with the other
 *  tooltip copy, because the chips and the pills read them too. */
const SENTENCE = {
  hit: DEFINE_HIT,
  lead: DEFINE_LEAD,
  hunt: DEFINE_HUNT,
  schedule: DEFINE_SCHEDULE,
  analytic: DEFINE_ANALYTIC,
} as const;

/** The words of a sentence that open the glossary, in the order of the
 *  sentence: the first place of each. */
const WORDS: Partial<Record<keyof typeof SENTENCE, readonly { word: string; term: string }[]>> = {
  hit: [{ word: 'shadow hit', term: 'Shadow hit' }],
  lead: [{ word: 'lead', term: 'Lead' }],
  hunt: [
    { word: 'hunt', term: 'Hunt' },
    { word: 'grid', term: 'Grid' },
  ],
  analytic: [{ word: 'analytic', term: 'Analytic' }],
};

/** The sentence with its words as links to the glossary. */
function withTerms(of: keyof typeof SENTENCE): ReactNode {
  const out: ReactNode[] = [];
  let rest: string = SENTENCE[of];
  for (const { word, term } of WORDS[of] ?? []) {
    const at = rest.indexOf(word);
    if (at < 0) continue;
    out.push(
      rest.slice(0, at),
      <Term key={term} term={term}>
        {word}
      </Term>,
    );
    rest = rest.slice(at + word.length);
  }
  return [...out, rest];
}

/** The things this app defines on screen. */
export type DefinedThing = keyof typeof SENTENCE;

export function Definition({
  of,
  className,
  link = true,
  terms = true,
}: {
  of: DefinedThing;
  className?: string;
  /** `false` drops the link to the chart, for a line on a screen that holds
   *  the link once already (review 2026-12-06, hunt-x7). */
  link?: boolean;
  /** `false` links no word to the glossary, for a line inside a drawer. */
  terms?: boolean;
}) {
  return (
    <p
      data-testid={`define-${of}`}
      className={cn('text-meta leading-[1.6] text-dim', className)}
    >
      {terms ? withTerms(of) : SENTENCE[of]}
      {link && (
        <>
          {' '}
          <FlowLink />
        </>
      )}
    </p>
  );
}
