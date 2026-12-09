import type { HostActivityRange } from '../../lib/types';

const RANGES: readonly HostActivityRange[] = ['24h', '7d'];

/** The window control of a host page and an address page: the time segment
 *  of the list pages, 30 px segments in a 32 px frame at weight 500. The
 *  pages had a 22 px toggle at weight 600 beside the 32 px controls of the
 *  lists (walk 4, shell-y4). The words are no data, so they are sans. */
export function WindowSegment({
  range,
  onChange,
  title,
  testId,
  label,
}: {
  range: HostActivityRange;
  onChange: (next: HostActivityRange) => void;
  /** The hover of one segment. */
  title?: (r: HostActivityRange) => string;
  testId?: string;
  label?: string;
}) {
  return (
    <div
      role={label ? 'group' : undefined}
      aria-label={label}
      data-testid={testId}
      className="flex items-center rounded-control border border-border-2 bg-surface-1"
    >
      {RANGES.map((r) => (
        <button
          key={r}
          type="button"
          aria-pressed={range === r}
          onClick={() => onChange(r)}
          title={title?.(r)}
          className={`relative h-[30px] border-r border-border-2 px-2.5 text-meta font-medium transition-colors duration-120 ease-out first:rounded-l-control last:rounded-r-control last:border-r-0 focus-visible:z-10 ${
            range === r ? 'bg-surface-3 text-text' : 'text-dim hover:text-text'
          }`}
        >
          {r}
        </button>
      ))}
    </div>
  );
}
