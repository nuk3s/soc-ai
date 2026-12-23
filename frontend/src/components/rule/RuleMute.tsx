import { useState } from 'react';
import { Volume2, VolumeX } from 'lucide-react';
import { emitNeedsYouChanged, muteRule, unmuteRule, type RuleDecisionDetail } from '../../lib/api';
import { seesAdminControls } from '../../lib/adminRead';
import { demoBlocked, useDemo } from '../../lib/demo';
import {
  MUTED_EFFECT,
  MUTE_ABOUT,
  MUTE_ADMIN_ONLY,
  MUTE_LABEL,
  UNMUTE_LABEL,
  muteStateWords,
} from '../../lib/ruleDecision';
import { useSession } from '../../shell/Session';
import { Button } from '../ui/Button';
import { TimeText } from '../TimeText';
import { PressError } from '../PressError';

/**
 * The mute of a rule on its decision page (RU2). Mute and the rule decision
 * were two places: "Tune rule" opened Settings, and no page of a rule stated
 * that the rule was muted. The block sits in the decision bar. It states the
 * mute state, and it offers Mute or Unmute with the routes of Detection
 * tuning. Those routes take an admin, so an analyst reads the state and the
 * reason for no button.
 *
 * A mute writes nothing to Security Onion, and Unmute removes it. The block
 * therefore carries no sentence on an undo in Security Onion.
 */
export function RuleMute({ detail: d, onRefresh }: { detail: RuleDecisionDetail; onRefresh: () => void }) {
  const demo = useDemo();
  const { me } = useSession();
  const canMute = !me || seesAdminControls(me.role);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const mute = d.mute ?? null;

  const press = () => {
    const blocked = demoBlocked(demo);
    if (blocked) {
      setError(blocked);
      return;
    }
    setBusy(true);
    setError(null);
    (mute ? unmuteRule(mute.id) : muteRule(d.ruleName))
      .then(() => {
        // A mute takes the rule out of Needs you, and Unmute puts it back.
        emitNeedsYouChanged();
        onRefresh();
      })
      .catch((err: unknown) =>
        setError(err instanceof Error && err.message ? err.message : 'soc-ai did not store the change. Try again.'),
      )
      .finally(() => setBusy(false));
  };

  return (
    <section
      aria-label="Mute"
      data-testid="rule-mute"
      data-muted={mute ? 'true' : 'false'}
      // A divider in place of a box: the mute sits inside the amber frame of
      // the rule decision, and one border depth holds (finding queue-11).
      className="mt-2.5 border-t border-border-2 pt-2.5 first:mt-0 first:border-t-0 first:pt-0"
    >
      <div className="flex items-start gap-2 text-body leading-[1.5] text-text">
        {/* The crossed speaker states a mute. A rule that is not muted wears
            the plain speaker (review 2026-12-06, decide-f12). */}
        {mute ? (
          <VolumeX size={14} aria-hidden data-icon="muted" className="mt-1 flex-none text-warn" />
        ) : (
          <Volume2 size={14} aria-hidden data-icon="not-muted" className="mt-1 flex-none text-dim" />
        )}
        <span className="min-w-0 break-words">
          <span data-testid="rule-mute-state" className="font-semibold">
            <TimeText text={muteStateWords(mute)} />
          </span>
          {mute?.reason && <span className="text-text-2"> Reason: {mute.reason}</span>}
          {mute && <span className="block text-text-2">{MUTED_EFFECT}</span>}
        </span>
      </div>
      <div className="mt-2 pl-6">
        {canMute ? (
          <Button size="md" data-testid="rule-mute-button" loading={busy} onClick={press}>
            {mute ? UNMUTE_LABEL : MUTE_LABEL}
          </Button>
        ) : (
          <p data-testid="rule-mute-admin-only" className="break-words text-meta text-dim">
            {MUTE_ADMIN_ONLY}
          </p>
        )}
        <div data-testid="rule-mute-about" className="mt-1 break-words text-meta leading-[1.5] text-dim">
          {MUTE_ABOUT}
        </div>
      </div>
      {error && (
        <PressError alert testId="rule-mute-error" text={error} className="mt-2 break-words text-body text-danger" />
      )}
    </section>
  );
}
