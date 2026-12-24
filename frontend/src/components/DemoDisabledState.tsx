import { SearchX } from 'lucide-react';
import { useDemoCopy } from '../lib/demoCopy';

/**
 * A surface the read-only demo deliberately refuses: a policy, not an incident.
 *
 * Same reasoning as NotFoundState of States.tsx: the demo's admin-read lock (403
 * `demo_mode`, a security fix. The public demo used to answer the full user
 * table and which secrets are set) rendered as the alarm-red "Could not load
 * this view" card, so a visitor's first look at Config read as breakage. No
 * Retry: retrying a policy answers the same policy.
 */
export function DemoDisabledState({ what }: { what: string }) {
  const copies = useDemoCopy().mode !== 'closed';
  return (
    <div className="flex flex-col items-center gap-2 rounded-panel border border-border bg-surface-1 px-4 py-8 text-center">
      <span className="text-faint">
        <SearchX size={20} />
      </span>
      <div className="text-body font-semibold text-text-2">{copies ? 'Off in the demo' : 'Read-only demo'}</div>
      <div className="max-w-[460px] text-body leading-[1.6] text-faint">
        {copies
          ? `${what} is off here. The demo does not show or change its settings, users, and secrets. Run your own soc-ai to see this page.`
          : `${what} is off here. The demo replays recorded investigations. It does not show or change its settings, users and secrets. Run your own soc-ai to see this screen live.`}
      </div>
    </div>
  );
}
