import { ChevronRight } from 'lucide-react';
import { useId, useState, type ReactNode } from 'react';
import { cn } from '../../lib/cn';
import { Button } from '../ui/Button';

/** The words of the fold. */
export const BUTTONS_FOLD_TITLE = 'What the buttons do';

export interface ButtonHelp {
  /** The label of the button, as the page shows it. */
  label: string;
  /** What a press does, in one sentence. */
  does: string;
  /** The place of a button that is on no row, "In the bar of a selection". The
   *  buttons of one place stand together. */
  where?: string;
}

export interface ButtonsFoldProps {
  /** Each button of the page, in the order of the page. */
  buttons: readonly ButtonHelp[];
  /** The heading that stands before the button on its line. */
  lead?: ReactNode;
  className?: string;
}

/** One closed fold with the sentence of each button of the page (plan
 *  1.7.0-rc2, P-06). Each row had the sentence of its buttons before. */
export function ButtonsFold({ buttons, lead, className }: ButtonsFoldProps) {
  const [open, setOpen] = useState(false);
  const listId = useId();
  if (buttons.length === 0) return <>{lead}</>;
  const places = [...new Set(buttons.map((b) => b.where))];
  return (
    <div data-testid="buttons-fold" className={cn('min-w-0', className)}>
      {/* The button keeps its place when the list opens under the line. */}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
        {lead && <div className="min-w-0 flex-[1_1_20rem]">{lead}</div>}
        {/* `aria-expanded` and the chevron give the state one time. */}
        <Button
          variant="quiet"
          aria-expanded={open}
          aria-controls={open ? listId : undefined}
          onClick={() => setOpen((v) => !v)}
          className={lead ? 'max-md:-ml-2.5 md:-mr-2.5' : '-ml-2.5'}
          icon={
            <ChevronRight
              size={13}
              className={cn('text-faint transition-transform duration-120 ease-out', open && 'rotate-90')}
            />
          }
        >
          {BUTTONS_FOLD_TITLE}
        </Button>
      </div>
      {open && (
        <div id={listId} className="mt-1 flex flex-col gap-3 pb-2 text-meta">
          {places.map((where) => (
            <div key={where ?? ''}>
              {where && <p className="mb-1 text-faint">{where}</p>}
              <dl
                aria-label={where ? `${BUTTONS_FOLD_TITLE}: ${where}` : BUTTONS_FOLD_TITLE}
                className="grid gap-x-4 sm:grid-cols-[minmax(11rem,max-content)_minmax(0,1fr)] sm:gap-y-1.5"
              >
                {buttons
                  .filter((b) => b.where === where)
                  .map((b) => (
                    <div key={b.label} className="mb-2 sm:mb-0 sm:contents">
                      <dt className="font-medium text-text-2">{b.label}</dt>
                      <dd className="m-0 min-w-0 max-w-[80ch] break-words text-dim">{b.does}</dd>
                    </div>
                  ))}
              </dl>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
