import { useEffect, useState } from 'react';
import { NavArrow } from '../ui/NavArrow';
import { getRuleDecisions, onNeedsYouChanged, type RuleDecisionList } from '../../lib/api';
import {
  LEFT_OPEN_FOLD_TITLE,
  STANDING_FOLD_TITLE,
  leftOpenEntryWords,
  standingEntryRule,
  standingEntryWords,
} from '../../lib/ruleDecision';
import { useAsync } from '../../lib/useAsync';
import { Fold } from '../campaign/Fold';
import { TimeText } from '../TimeText';

const REFETCH_MS = 60_000;

/**
 * The standing rule decisions in force (round 3, RC5): one fold under the
 * list of Needs you. Each row names the rule with a link to its page, the end
 * date and the false positives that soc-ai acknowledged under it. The fold is
 * closed by default. It is absent when no standing decision is in force and
 * when the read fails: a standing decision waits on no one.
 *
 * A second fold names each rule that an analyst left open (RU1). Such a rule
 * is in no row of Needs you, and this fold is the path to its page.
 *
 * A decision in force is a state, not an event of the window. Under a time
 * filter of the page each fold states "at any age" in its title, so the page
 * keeps the rule that each list obeys the filter or states its own window.
 */
export const ANY_AGE_SUFFIX = ', at any age';

export function StandingRuleDecisions({ windowed = false }: { windowed?: boolean } = {}) {
  const list = useAsync<RuleDecisionList>(() => getRuleDecisions(), [], { refetchInterval: REFETCH_MS });
  const { refetch } = list;
  useEffect(() => onNeedsYouChanged(() => refetch()), [refetch]);
  const [open, setOpen] = useState(false);
  const [leftOpen, setLeftOpen] = useState(false);
  const rows = (list.data?.standing ?? []).flatMap((entry) => {
    const rule = standingEntryRule(entry);
    return rule ? [{ entry, rule }] : [];
  });
  const left = (list.data?.leftOpen ?? []).flatMap((entry) => {
    const rule = standingEntryRule(entry);
    return rule ? [{ entry, rule }] : [];
  });
  if (rows.length === 0 && left.length === 0) return null;
  return (
    <>
      {rows.length > 0 && (
    <div className="mt-3">
      <Fold
        title={windowed ? `${STANDING_FOLD_TITLE}${ANY_AGE_SUFFIX}` : STANDING_FOLD_TITLE}
        count={rows.length}
        open={open}
        onToggle={() => setOpen((o) => !o)}
        testId="needs-you-standing"
      >
        <ol>
          {rows.map(({ entry, rule }) => (
            <li
              key={String(entry.id)}
              data-testid="needs-you-standing-row"
              className="flex flex-wrap items-baseline gap-x-4 gap-y-1 border-t border-border-faint px-4 py-2.5 first:border-t-0"
            >
              <span className="flex min-w-0 flex-[1_1_22rem] flex-col gap-0.5">
                <span className="break-words text-body font-medium text-text">{rule.name}</span>
                <span data-testid="needs-you-standing-facts" className="break-words text-meta text-text-2">
                  <TimeText text={standingEntryWords(entry)} />
                </span>
              </span>
              <NavArrow to={rule.href} className="flex-none whitespace-nowrap">
                Open the rule
              </NavArrow>
            </li>
          ))}
        </ol>
      </Fold>
    </div>
      )}
      {left.length > 0 && (
        <div className="mt-3">
          <Fold
            title={windowed ? `${LEFT_OPEN_FOLD_TITLE}${ANY_AGE_SUFFIX}` : LEFT_OPEN_FOLD_TITLE}
            count={left.length}
            open={leftOpen}
            onToggle={() => setLeftOpen((o) => !o)}
            testId="needs-you-left-open"
          >
            <ol>
              {left.map(({ entry, rule }) => (
                <li
                  key={String(entry.id)}
                  data-testid="needs-you-left-open-row"
                  className="flex flex-wrap items-baseline gap-x-4 gap-y-1 border-t border-border-faint px-4 py-2.5 first:border-t-0"
                >
                  <span className="flex min-w-0 flex-[1_1_22rem] flex-col gap-0.5">
                    <span className="break-words text-body font-medium text-text">{rule.name}</span>
                    <span data-testid="needs-you-left-open-facts" className="break-words text-meta text-text-2">
                      <TimeText text={leftOpenEntryWords(entry)} />
                    </span>
                  </span>
                  <NavArrow to={rule.href} className="flex-none whitespace-nowrap">
                    Open the rule
                  </NavArrow>
                </li>
              ))}
            </ol>
          </Fold>
        </div>
      )}
    </>
  );
}
