import { Check } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { getAckGroupScope, type ActionScope } from '../lib/api';
import type { DetectionKind } from '../lib/types';
import { NO_UNDO } from '../lib/writeWords';
import { ACK_COUNT_FRESH_MS, AckRuleLabel, ackRuleButton } from './ActionCard';
import { Spinner } from './States';
import { Button } from './ui/Button';

// The Acknowledge of the bar "No automatic action" (panel 1.6.2, M20). The
// label read "Acknowledge rule · alert count not known" on each page, also
// when the grid answered: the bar asked for no count. The button now reads
// the plan of the press, states its count, and sends the count with the
// press. One press still writes at once (owner rule: the console Acknowledge
// never asks first).

/** The hover after a failed read. The press still writes. */
export const SETTLED_COUNT_FAILED =
  'soc-ai could not count the alerts. One press acknowledges at most 199 alerts of this rule from the last 24 hours.';
/** The press with nothing to write: Security Onion holds each alert as
 *  acknowledged or on a case, and the decision of the analyst is not on
 *  record. The label is the one of an escalate that opens no case. */
export const RECORD_AS_DONE = 'Record as done';

/** Whether a press writes nothing to Security Onion and records the decision. */
export function recordsOnly(scope: ActionScope | null): boolean {
  return scope?.count === 0 && (scope.already ?? 0) > 0 && !scope.recorded;
}

export function SettledAck({
  invId,
  name,
  kind,
  primary,
  busy,
  disabled,
  lockedReason,
  readKey,
  known,
  onScope,
  onPress,
}: {
  invId: string;
  name: string;
  kind: DetectionKind;
  primary: boolean;
  /** The acknowledge of this bar is on its way. */
  busy: boolean;
  /** A write of this bar is on its way. */
  disabled: boolean;
  /** A newer investigation replaced this one. The button reads no count. */
  lockedReason?: string;
  /** A new value reads the count again: after a press or a refused count. */
  readKey: number;
  /** The scope that the page holds from an earlier read. The confirm of the
   *  escalate takes this button away, and it comes back with its count. */
  known: ActionScope | null;
  /** The newest scope, or null while no count is known. */
  onScope: (scope: ActionScope | null) => void;
  /** `expected` is the count that the label stated, if it stated one. */
  onPress: (expected?: number) => void;
}) {
  const canWrite = !lockedReason;
  const [scope, setScope] = useState<ActionScope | null>(known);
  const [state, setState] = useState<'loading' | 'idle' | 'error'>(known ? 'idle' : 'loading');
  const [again, setAgain] = useState(0);
  const readAt = useRef(0);
  const report = useRef(onScope);
  report.current = onScope;

  useEffect(() => {
    if (!canWrite) return;
    let live = true;
    readAt.current = Date.now();
    // A read again keeps the old label until its answer lands, so the button
    // does not turn off under the pointer.
    const land = (next: ActionScope | null) => {
      if (!live) return;
      readAt.current = Date.now();
      setScope(next);
      setState(next ? 'idle' : 'error');
      report.current(next);
    };
    Promise.resolve()
      .then(() => (live ? getAckGroupScope({ name, kind }, invId) : null))
      // An answer with no count is a failed read.
      .then((s) => land(typeof s?.count === 'number' ? s : null))
      .catch(() => land(null));
    return () => {
      live = false;
    };
  }, [canWrite, invId, name, kind, readKey, again]);

  const readAgainWhenOld = () => {
    if (!canWrite || disabled || Date.now() - readAt.current < ACK_COUNT_FRESH_MS) return;
    readAt.current = Date.now();
    setAgain((n) => n + 1);
  };

  const button = ackRuleButton(scope, state, canWrite);
  const record = recordsOnly(scope);
  const label = record ? RECORD_AS_DONE : button.label;
  const title =
    lockedReason ??
    (state === 'error' ? `${SETTLED_COUNT_FAILED} ${NO_UNDO}` : record || button.off ? button.title : `${button.title} ${NO_UNDO}`);
  return (
    <Button
      data-testid="settled-ack"
      variant={primary ? 'primary' : 'secondary'}
      // The label wraps inside its border, as on the rows and the card. At
      // 390 px the button ran past the card and the window (recheck of round
      // 2, RC-CON-02).
      className="wrap-label shrink max-w-full"
      size="md"
      onClick={() => onPress(state === 'idle' && scope?.count != null ? scope.count : undefined)}
      onPointerEnter={readAgainWhenOld}
      onFocus={readAgainWhenOld}
      disabled={disabled || (button.off && !record)}
      title={title}
      icon={busy ? <Spinner size={13} color="currentColor" /> : <Check size={13} />}
    >
      {busy ? 'Acknowledging' : <AckRuleLabel label={label} />}
    </Button>
  );
}
