import { AlertTriangle } from 'lucide-react';
import { cn } from '../lib/cn';

// The notes under an event of an alert group, in the list and in the drawer.
// The style names the columns of the event table. A line that is no grid
// ignores it.

/** Why soc-ai leaves this alert open under a false positive that it inherits. */
export function EventHold({ note, className }: { note: string; className?: string }) {
  return (
    <div
      data-testid="event-hold"
      className={cn('flex min-w-0 items-start gap-1.5 text-text-2', className)}
      style={{ gridColumn: '2 / -1' }}
    >
      <AlertTriangle size={12} className="mt-0.5 flex-none text-warn" aria-hidden />
      <span className="min-w-0 break-words">{note}</span>
    </div>
  );
}

/** The mark of an event whose escalate got no answer of Security Onion (panel
 *  1.6.2, F10). A case can exist, and the event holds no escalated flag. The
 *  tooltip says where to look. */
export function LostEscalate({ note, className }: { note: string; className?: string }) {
  return (
    <div className={cn('flex min-w-0 items-center gap-1.5 text-warn', className)} style={{ gridColumn: '2 / -1' }}>
      <AlertTriangle size={12} className="flex-none" aria-hidden />
      <span title={note} className="cursor-help">
        Escalation not confirmed
      </span>
    </div>
  );
}
