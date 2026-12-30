import { useRef } from 'react';
import { AlertTriangle } from 'lucide-react';
import { countNoun } from '../lib/bulkWords';
import { useDialogOverDrawer } from '../lib/useInlineConfirmFocus';
import { NO_UNDO } from '../lib/writeWords';
import { Button } from './ui/Button';

/** A bulk Acknowledge of more groups than this asks first. */
export const ASK_ABOVE_GROUPS = 20;

/** The true positives that the question names. It counts the others. */
const NAMES_SHOWN = 3;

/** A question before a write on Alerts. `go` sends the write. */
export interface AckAsk {
  title: string;
  text: string;
  /** The words of the button of a write that stays in soc-ai, such as the
   *  release of an owner. Absent for an acknowledge, which writes to Security
   *  Onion and has no undo. */
  confirm?: string;
  go: () => void;
}

/** The first names, and the count of the others. */
function named(names: readonly string[]): string {
  const more = names.length - NAMES_SHOWN;
  return `${names.slice(0, NAMES_SHOWN).join(', ')}${more > 0 ? `, and ${more} more` : ''}`;
}

/** The sentence of the groups of other people. `owners` has one name for each
 *  such group. It adds no question: it stands in a question that opens for
 *  another reason (AL-16). */
export function ownedSentence(groups: number, owners: readonly string[]): string {
  if (!owners.length) return '';
  const names = named([...new Set(owners)]);
  if (groups === 1) return ` The alert group has another owner: ${names}.`;
  return ` ${owners.length} of these alert groups ${owners.length === 1 ? 'has' : 'have'} another owner: ${names}.`;
}

/** The question of a bulk Acknowledge, or null when the press writes at once.
 *  `alerts` is the count of the press, or null when it is not known. */
export function bulkAckAsk(
  groups: number,
  truePositives: readonly string[],
  alerts: number | null,
  owners: readonly string[] = [],
): Omit<AckAsk, 'go'> | null {
  const n = truePositives.length;
  if (n === 0 && groups <= ASK_ABOVE_GROUPS) return null;
  const what = countNoun(groups, 'group', 'groups');
  // A statement. "Acknowledge 3 alerts" after "This writes to Security Onion."
  // read as an order to the analyst (WK-19).
  const head = `The press acknowledges ${countNoun(groups, 'alert group', 'alert groups')}${alerts == null ? '' : ` with ${countNoun(alerts, 'alert', 'alerts')}`}.`;
  const owned = ownedSentence(groups, owners);
  if (n === 0) return { title: `Acknowledge ${what}`, text: `${head}${owned}` };
  return {
    title: n === 1 ? 'Acknowledge a true positive' : `Acknowledge ${n} true positives`,
    text: `${head} ${countNoun(n, 'alert group has', 'alert groups have')} a true positive verdict: ${named(truePositives)}.${owned}`,
  };
}

/** The question before an acknowledge of a true positive or of a large
 *  selection (panel 1.6.2, F1), and before a press on the owner mark of
 *  another person (P-09). The focus goes to Cancel, which writes
 *  nothing, so Enter after a stray key writes nothing. */
export function AckConfirm({ ask, onClose }: { ask: AckAsk; onClose: () => void }) {
  const boxRef = useRef<HTMLDivElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  useDialogOverDrawer(true, onClose, boxRef, cancelRef);
  return (
    <div
      className="fixed inset-0 z-[70] flex items-center justify-center bg-black/65"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={boxRef}
        role="dialog"
        aria-modal="true"
        aria-label={ask.confirm ? ask.title : 'Confirm acknowledge'}
        data-testid={ask.confirm ? 'owner-confirm' : 'ack-confirm'}
        className="relative w-[460px] max-w-[calc(100vw-32px)] rounded-panel border border-border-strong bg-surface-card p-6"
      >
        <div className="mb-4 text-body font-semibold">{ask.title}</div>
        <div className="mb-5 flex items-start gap-2 text-body leading-[1.5] text-text-2">
          <AlertTriangle size={13} className="mt-1 flex-none text-warn" />
          <span className="min-w-0 break-words">
            {ask.confirm ? ask.text : `This writes to Security Onion. ${ask.text} ${NO_UNDO}`}
          </span>
        </div>
        <div className="flex justify-end gap-2.5">
          <Button ref={cancelRef} size="md" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant={ask.confirm ? 'primary' : 'danger'}
            size="md"
            onClick={() => {
              onClose();
              ask.go();
            }}
          >
            {ask.confirm ?? 'Acknowledge'}
          </Button>
        </div>
      </div>
    </div>
  );
}
