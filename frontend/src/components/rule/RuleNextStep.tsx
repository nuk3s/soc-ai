import { getNeedsYouItems, type NeedsYouItem } from '../../lib/api';
import { useAsync } from '../../lib/useAsync';
import { NavArrow } from '../ui/NavArrow';

/** The words of the link back to the queue. */
export const BACK_TO_NEEDS_YOU = 'Back to Needs you';
/** The words when no other decision waits. */
export const NOTHING_ELSE_WAITS = 'No other decision waits on you.';

/** The first item of the queue that is not this rule: the next decision in
 *  the order of the server. Null when no other item waits. */
export function nextItemAfterRule(items: readonly NeedsYouItem[], ruleKey: string): NeedsYouItem | null {
  const own = `/needs-you/rule/${ruleKey}`;
  return items.find((item) => !(item.type === 'rule' && (item.id === ruleKey || item.href === own))) ?? null;
}

/**
 * The step after a decision on a rule: the next decision of the queue and
 * the way back to the queue. The decision on the rule page was a dead end:
 * the analyst had to find the sidebar to go on (finding queue-14).
 *
 * The block reads the queue once, when the decision is done. A failed read
 * leaves the way back.
 */
export function RuleNextStep({ ruleKey }: { ruleKey: string }) {
  const list = useAsync(() => getNeedsYouItems(), [ruleKey]);
  const next = list.data ? nextItemAfterRule(list.data.items, ruleKey) : null;
  return (
    <div data-testid="rule-next-step" className="mt-2 flex flex-wrap items-center gap-x-5 gap-y-1">
      {next ? (
        <NavArrow to={next.href} size="body" data-testid="rule-next-item">
          Next decision: {next.title}
        </NavArrow>
      ) : (
        list.data && <span className="text-body text-dim">{NOTHING_ELSE_WAITS}</span>
      )}
      <NavArrow to="/needs-you" size="body" data-testid="rule-back-to-needs-you">
        {BACK_TO_NEEDS_YOU}
      </NavArrow>
    </div>
  );
}
