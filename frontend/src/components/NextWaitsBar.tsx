import { X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { getNeedsYouItems, onNeedsYouChanged, type NeedsYouItem } from '../lib/api';
import { NEEDS_YOU_TYPE_LABEL } from '../lib/needsYouItems';
import { ButtonLink, Button } from './ui/Button';
import { NavArrow } from './ui/NavArrow';
import { BACK_TO_NEEDS_YOU } from './rule/RuleNextStep';

/** The first item of Needs you that is not the object on this page. The
 *  list is in the order of Needs you, so the first is the next to decide. */
export function nextWaitingItem(
  items: readonly NeedsYouItem[],
  currentId: string,
  itemType?: string,
): NeedsYouItem | null {
  return items.find((i) => !isCurrent(i, currentId, itemType)) ?? null;
}

/** The item of this page. With a type, the id must match exactly: a lead id
 *  "16" is a substring of many links (hunt-x1). */
function isCurrent(item: NeedsYouItem, currentId: string, itemType?: string): boolean {
  if (itemType) return item.type === itemType && item.id === currentId;
  return item.id === currentId || item.href.includes(currentId);
}

/** The type word before the title of the next item: "campaign". The bar
 *  printed the title alone, and "10.99.0.40 against 10.99.0.30" did not say
 *  that the next item is a campaign (review 2026-12-05, triage-f15). A title
 *  that starts with the word, such as "Lead 12 on 10.99.0.10", needs none. */
export function nextTypeWord(item: NeedsYouItem): string | null {
  const label = NEEDS_YOU_TYPE_LABEL[item.type];
  if (!label) return null;
  return item.title.trim().toLowerCase().startsWith(label.toLowerCase()) ? null : label.toLowerCase();
}

/** True when Needs you still holds the object of this page. The page then
 *  shows its own wait with its own primary, and the bar would be a second
 *  primary that sends the analyst away from that wait (review N2). */
export function waitsHere(items: readonly NeedsYouItem[], currentId: string, itemType?: string): boolean {
  return items.some((i) => isCurrent(i, currentId, itemType));
}

/**
 * The next item that waits on the analyst, after a decision on this page
 * (triage-5). The page ended at the model notes, and the analyst went back
 * to Needs you to find the next item. The bar shows only after a write on
 * this page: a decision, an undo or a dismissal. It sits at the foot of the
 * screen and moves nothing above it. It shows nothing while the object of
 * this page still waits on the analyst, for example after an override that
 * opens a new action.
 */
export function NextWaitsBar({ currentId, itemType }: { currentId: string; itemType?: string }) {
  const [state, setState] = useState<{ for: string; item: NeedsYouItem | null; here: boolean } | null>(null);
  const [closed, setClosed] = useState(false);
  useEffect(() => {
    setState(null);
    setClosed(false);
    let live = true;
    const off = onNeedsYouChanged(() => {
      getNeedsYouItems()
        .then((r) => {
          const items = r.items ?? [];
          if (live)
            setState({
              for: currentId,
              item: nextWaitingItem(items, currentId, itemType),
              here: waitsHere(items, currentId, itemType),
            });
        })
        .catch(() => undefined);
    });
    return () => {
      live = false;
      off();
    };
  }, [currentId, itemType]);
  if (!state || state.for !== currentId || state.here || closed) return null;
  // The bar is the toast slot of the design system: bottom right, at most
  // 360 px wide, the prompt on at most three lines. A wide bar in the center
  // covered the timeline and the alert details (review 2026-12-06,
  // triage-w14). The trigger rule of triage-5 stays.
  return (
    <div
      data-testid="next-waits-slot"
      className="pointer-events-none sticky bottom-4 z-20 mx-auto mt-6 flex max-w-workstation justify-end"
    >
      <div
        role="status"
        data-testid="next-waits-bar"
        className="pointer-events-auto flex w-[360px] max-w-full animate-fadeUp flex-col gap-2 rounded-panel border border-border-2 bg-surface-1 px-4 py-3 text-body shadow-palette"
      >
        <div className="flex items-start gap-2">
          {state.item ? (
            <span className="min-w-0 flex-1 break-words">
              <span className="text-dim">Next that waits on you: </span>
              {nextTypeWord(state.item) && (
                <span data-testid="next-waits-type" className="text-text-2">
                  {nextTypeWord(state.item)}{' '}
                </span>
              )}
              <span data-testid="next-waits-title" className="font-medium text-text">
                {state.item.title}
              </span>
            </span>
          ) : (
            <span className="min-w-0 flex-1 text-text-2">Nothing else waits on you.</span>
          )}
          <Button
            variant="quiet"
            size="sm"
            aria-label="Close"
            onClick={() => setClosed(true)}
            icon={<X size={14} />}
            className="-mr-2 -mt-1"
          />
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
          {state.item ? (
            <>
              <ButtonLink variant="primary" size="sm" to={state.item.href} state={{ from: '/needs-you' }}>
                Open
              </ButtonLink>
              {/* The way back to the queue, as the rule page offers it
                  (review 2026-12-05, hunt-x1). */}
              <NavArrow to="/needs-you" data-testid="next-waits-back">
                {BACK_TO_NEEDS_YOU}
              </NavArrow>
            </>
          ) : (
            <NavArrow to="/needs-you">Needs you</NavArrow>
          )}
        </div>
      </div>
    </div>
  );
}
