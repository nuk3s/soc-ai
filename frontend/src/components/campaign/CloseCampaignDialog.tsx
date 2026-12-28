import { useEffect, useId, useRef, useState } from 'react';
import { X } from 'lucide-react';
import {
  closeCampaign,
  getCampaignCloseScope,
  type CampaignCloseReason,
  type CampaignCloseScope,
  type CampaignDetail,
} from '../../lib/api';
import {
  CLOSE_REASONS,
  CLOSE_SUBMIT,
  CLOSE_TITLE,
  DECISION_FAILED,
  NOTE_OPTIONAL,
  NO_VERDICT_CHANGE,
  REOPENS_SENTENCE,
  SCOPE_COUNTING,
  SCOPE_NONE,
  SCOPE_UNREAD,
  acknowledgeLabel,
  closeReasonLabel,
  closeWritesSentence,
  alertCounts,
  outsideMachines,
  scopeCappedSentence,
  scopeGapSentence,
  scopeOutsideSentence,
} from '../../lib/campaignWords';
import { actionsClosed, useDemo } from '../../lib/demo';
import { Spinner } from '../States';
import { Button } from '../ui/Button';
import { useModalSurface } from '../../lib/useModalSurface';
import { PressError } from '../PressError';
import { ReasonMark } from './ReasonMark';

const LABEL = 'mb-1.5 block text-meta font-semibold text-dim';
/** The scope of a failed read: an unknown count, never a zero. */
const UNREAD: CampaignCloseScope = { alerts: null, rules: null, capped: false };

/**
 * The dialog of "Close with a reason". The analyst picks one of three
 * reasons, can add a note, and decides whether soc-ai acknowledges the alerts
 * of the campaign in Security Onion. The server counts those alerts before
 * the press: the alerts of the confirmed rules between the machines of the
 * campaign, in its period, that no analyst acknowledged. A count that soc-ai
 * cannot read is no zero: the box stays, it starts clear, and the dialog says
 * that soc-ai cannot read the count.
 *
 * The dialog states what the press writes, and that new activity opens the
 * campaign again. The press waits for a reason and for the count.
 */

/** A radio mark of the tokens: a round control border, the accent when
 *  chosen, and a round focus ring. The native grey marks read as disabled
 *  and drew a square focus ring (walk 3, objects-x12). The border is the one
 *  of a control: the weaker one stood at 1.5 to 1 on the card (CI-45). */
const RADIO =
  'h-4 w-4 flex-none cursor-pointer appearance-none rounded-full border border-border-input bg-surface-3 transition-colors duration-120 ease-out checked:border-accent checked:bg-accent checked:shadow-[inset_0_0_0_3px_rgb(var(--surface-3))] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-surface-card';
export function CloseCampaignDialog({
  campaign,
  open,
  onClose,
  onClosed,
}: {
  campaign: Pick<CampaignDetail, 'id' | 'title'> & {
    events?: CampaignDetail['events'];
    parties?: CampaignDetail['parties'];
  };
  open: boolean;
  onClose: () => void;
  onClosed: (next: CampaignDetail) => void;
}) {
  const demo = useDemo();
  const titleId = useId();
  const noteId = useId();
  const markId = useId();
  const [scope, setScope] = useState<CampaignCloseScope | null>(null);
  const [reason, setReason] = useState<CampaignCloseReason | null>(null);
  const [note, setNote] = useState('');
  const [acknowledge, setAcknowledge] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // A fresh dialog and a fresh count for each open.
  useEffect(() => {
    if (!open) return;
    let alive = true;
    setScope(null);
    setReason(null);
    setNote('');
    setAcknowledge(false);
    setError(null);
    getCampaignCloseScope(campaign.id)
      .then((answer) => {
        if (!alive) return;
        setScope(answer);
        setAcknowledge(typeof answer.alerts === 'number' && answer.alerts > 0);
      })
      .catch(() => {
        if (alive) setScope(UNREAD);
      });
    return () => {
      alive = false;
    };
  }, [open, campaign.id]);

  // The dialog keeps the modal contract: the row keys of the page under it
  // stop, focus moves in and comes back, Tab stays inside, Escape closes it
  // (review 2026-12-06, shell-r2).
  const dialogRef = useRef<HTMLDivElement>(null);
  // The first focus is on the first reason. It chooses none. It was on the X,
  // so Enter closed the dialog (CI-45).
  const firstReasonRef = useRef<HTMLInputElement>(null);
  useModalSurface({ open, onClose, containerRef: dialogRef, initialFocusRef: firstReasonRef });

  if (!open) return null;

  // A count of zero offers no acknowledgement. An unknown count keeps the box.
  const offered = scope !== null && scope.alerts !== 0;
  const willAcknowledge = offered && acknowledge;
  // The header counts the confirmed alerts of the grid read. A capped count
  // is no total, so it gets no gap sentence.
  const headerAlerts = campaign.events?.source === 'grid' ? alertCounts(campaign.events).confirmedAlerts : null;
  // A grid read of an earlier set of parties can put alerts on a machine
  // that is no party. The close reads the pairs of the parties, so it takes
  // none of those alerts. The gap sentence then gave a false reason: alerts
  // that are acknowledged or on a case (review 2026-12-06, objects-r1). The
  // dialog names the machine in its place.
  const outside =
    campaign.events?.source === 'grid' && (campaign.parties?.length ?? 0) > 0
      ? outsideMachines(campaign.events.pairs ?? [], (campaign.parties ?? []).map((p) => p.machineKey))
      : [];
  const gap =
    outside.length > 0
      ? scopeOutsideSentence(outside)
      : scope && !scope.capped
        ? scopeGapSentence(scope.alerts, headerAlerts)
        : '';
  const canSave = reason !== null && scope !== null && !saving;

  const save = () => {
    if (!reason || !scope) return;
    const blocked = actionsClosed(demo);
    if (blocked) {
      setError(blocked);
      return;
    }
    setSaving(true);
    setError(null);
    closeCampaign(campaign.id, { reason, note: note.trim(), acknowledge: willAcknowledge })
      .then((next) => {
        onClosed(next);
        onClose();
      })
      .catch((err: unknown) => setError(err instanceof Error && err.message ? err.message : DECISION_FAILED))
      .finally(() => setSaving(false));
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center"
      style={{ background: 'rgba(0,0,0,.65)' }}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        data-testid="close-campaign-dialog"
        ref={dialogRef}
        className="relative max-h-[calc(100vh-48px)] w-[540px] max-w-[calc(100vw-32px)] overflow-y-auto rounded-panel border p-6"
        style={{ background: 'rgb(var(--surface-card))', borderColor: 'rgb(var(--border-2))' }}
      >
        <Button variant="quiet" onClick={onClose} className="absolute right-3 top-3 w-7 px-0" aria-label="Close">
          <X size={16} aria-hidden />
        </Button>
        <div id={titleId} className="mb-1 pr-6 text-body font-semibold">
          {CLOSE_TITLE}
        </div>
        <p className="mb-4 break-words pr-6 text-body leading-[1.5] text-dim">{campaign.title}</p>

        <fieldset aria-describedby={markId} className="mb-4">
          {/* A legend takes a line of its own. The float puts the mark beside it. */}
          <legend className="float-left text-meta font-semibold text-dim">Reason</legend>
          <div className="text-meta">
            <ReasonMark id={markId} />
          </div>
          <div className="clear-both flex flex-col gap-1.5 pt-1.5">
            {CLOSE_REASONS.map((r, i) => (
              <label key={r} className="flex cursor-pointer items-center gap-2 text-body text-text">
                <input
                  ref={i === 0 ? firstReasonRef : undefined}
                  type="radio"
                  name={`close-reason-${campaign.id}`}
                  value={r}
                  checked={reason === r}
                  onChange={() => setReason(r)}
                  className={RADIO}
                />
                {closeReasonLabel(r)}
              </label>
            ))}
          </div>
        </fieldset>

        <div className="mb-4">
          <label htmlFor={noteId} className={LABEL}>
            Note
          </label>
          <textarea
            id={noteId}
            value={note}
            maxLength={2000}
            rows={3}
            onChange={(e) => setNote(e.target.value)}
            className="w-full rounded-control border border-border-input bg-bg px-3 py-2 text-body text-text outline-none focus:border-accent"
          />
          <div className="mt-1 text-meta text-faint">{NOTE_OPTIONAL}</div>
        </div>

        <div className="mb-4 text-body leading-[1.5]">
          {scope === null ? (
            <div className="flex items-center gap-2 text-dim">
              <Spinner size={13} /> {SCOPE_COUNTING}
            </div>
          ) : !offered ? (
            <div data-testid="close-scope-none" className="text-dim">
              {SCOPE_NONE}
            </div>
          ) : (
            <>
              <label className="flex cursor-pointer items-start gap-2 text-text">
                <input
                  type="checkbox"
                  className="mt-1"
                  checked={acknowledge}
                  onChange={(e) => setAcknowledge(e.target.checked)}
                />
                <span className="min-w-0 break-words">{acknowledgeLabel(scope)}</span>
              </label>
              {scope.alerts === null && (
                <div data-testid="close-scope-unread" className="mt-1 pl-6 text-warn">
                  {SCOPE_UNREAD}
                </div>
              )}
              {scope.capped && typeof scope.alerts === 'number' && (
                <div data-testid="close-scope-capped" className="mt-1 pl-6 text-dim">
                  {scopeCappedSentence(scope.alerts)}
                </div>
              )}
              {gap && (
                <div data-testid="close-scope-gap" className="mt-1 break-words pl-6 text-dim">
                  {gap}
                </div>
              )}
            </>
          )}
        </div>

        {/* The consequence of the press, in plain dim text above the
            buttons. Amber is for what waits on the analyst, and a write
            consequence waits on nobody (review 2026-12-06, objects-f6). */}
        <div data-testid="close-consequence" className="mb-4 min-w-0 break-words text-meta text-dim">
          <div data-testid="close-writes">{closeWritesSentence(willAcknowledge, scope?.alerts ?? null)}</div>
          <div>{REOPENS_SENTENCE}</div>
          <div>{NO_VERDICT_CHANGE}</div>
        </div>

        {error && (
          <PressError alert text={error} className="mb-3 break-words text-body text-danger" />
        )}

        {/* The buttons stay in view at the foot of a dialog that scrolls.
            At 1100 by 800 the primary sat under the visible area (walk 3,
            objects-x12). The DOM order does not change. */}
        <div
          data-testid="dialog-footer"
          className="sticky -bottom-6 -mx-6 -mb-6 flex flex-wrap justify-end gap-2 border-t border-border-2 bg-surface-card px-6 pb-6 pt-3"
        >
          <Button variant="quiet" size="md" onClick={onClose}>
            Cancel
          </Button>
          {/* The spinner keeps the width of the button, so Cancel does not
              move (walk 3, objects-x12). */}
          <Button variant="primary" size="md" disabled={!canSave} loading={saving} onClick={save}>
            {CLOSE_SUBMIT}
          </Button>
        </div>
      </div>
    </div>
  );
}
