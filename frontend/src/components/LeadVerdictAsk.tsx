import { type ReactNode, useState } from 'react';
import { ApiError, closeLeadAsPromoted, keepLeadOpen, type LeadDetail } from '../lib/api';
import { verdictAskSentence } from '../lib/leadWords';
import { LEAD_VERDICT_EFFECT } from '../lib/tooltips';
import { Button } from './ui/Button';
import { NavArrow } from './ui/NavArrow';
import { PressError } from './PressError';

/** The investigation whose verdict the lead waits on (lib/leadWords.ts
 *  verdictToDecide). */
export interface LeadVerdictAskFacts {
  investigation_id: string;
  verdict: string | null;
  confidence: number | null;
}

/** The words of the controls of the question. */
export const VERDICT_ASK_ACTION = {
  close: 'Close the lead',
  keep: 'Keep open',
  view: 'View investigation',
} as const;

/**
 * The question of a verdict that an open lead waits on: "Verdict: true
 * positive 0.75. Close the lead on this investigation?", with Close the lead,
 * Keep open and View investigation.
 *
 * The lead page asked it, the hunt page of the same lead offered only
 * Dismiss lead, and the list row offered Read hunt (review 2026-12-05,
 * hunt-f2). Each surface of a lead renders this one block, so the three ask
 * one question with one primary.
 *
 * `layout="row"` is the line of decisions of a list row: the question in a
 * dim line, then the controls. `emphasis` picks the primary of the row: a
 * list holds one primary.
 */
export function LeadVerdictAsk({
  leadId,
  ask,
  onChanged,
  disabled = false,
  layout = 'block',
  emphasis = true,
  from,
  testId = 'lead-verdict-strip',
  effectsTestId = 'lead-verdict-effects',
  tour,
  children,
}: {
  leadId: number;
  ask: LeadVerdictAskFacts;
  /** After a write: the caller reads the lead again. The argument names
   *  the write, so a list row can hold its receipt (Needs you, round 3). The
   *  answer is the record of the lead: a colleague can have closed it first. */
  onChanged: (write: 'close' | 'keep', answer: LeadDetail) => void;
  disabled?: boolean;
  layout?: 'block' | 'row';
  emphasis?: boolean;
  /** The page the investigation link returns to. */
  from?: string;
  testId?: string;
  effectsTestId?: string;
  tour?: string;
  /** Further secondary controls, after Keep open. */
  children?: ReactNode;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const write = async (fn: () => Promise<LeadDetail>, kind: 'close' | 'keep') => {
    setBusy(true);
    setError('');
    try {
      onChanged(kind, await fn());
    } catch (e) {
      setError(e instanceof ApiError && e.reason ? e.message : e instanceof Error ? e.message : 'The action failed.');
    } finally {
      setBusy(false);
    }
  };
  const off = busy || disabled;
  // A list holds this block on many rows, so each control names its lead.
  const named = (words: string) => (layout === 'row' ? `${words}: lead ${leadId}` : undefined);
  const controls = (
    <>
      <Button
        variant={emphasis ? 'primary' : 'secondary'}
        size="sm"
        disabled={off}
        title={LEAD_VERDICT_EFFECT.close}
        aria-label={named(VERDICT_ASK_ACTION.close)}
        onClick={() => void write(() => closeLeadAsPromoted(leadId, ask.investigation_id), 'close')}
      >
        {VERDICT_ASK_ACTION.close}
      </Button>
      <Button
        variant="quiet"
        size="sm"
        disabled={off}
        title={LEAD_VERDICT_EFFECT.keep}
        aria-label={named(VERDICT_ASK_ACTION.keep)}
        onClick={() => void write(() => keepLeadOpen(leadId, ask.investigation_id), 'keep')}
      >
        {VERDICT_ASK_ACTION.keep}
      </Button>
      {children}
      <NavArrow
        to={`/investigation/${encodeURIComponent(ask.investigation_id)}`}
        state={from ? { from } : undefined}
        title={`Investigation ${ask.investigation_id}`}
        aria-label={named(VERDICT_ASK_ACTION.view)}
      >
        {VERDICT_ASK_ACTION.view}
      </NavArrow>
    </>
  );
  const failed = error && (
    <PressError as="p" alert text={error} className="basis-full text-meta text-danger" />
  );
  if (layout === 'row') {
    return (
      <>
        <span className="basis-full">
          <span data-testid={testId} className="block max-w-[80ch] text-meta text-text-2">
            {verdictAskSentence(ask)}
          </span>
        </span>
        {controls}
        {failed}
      </>
    );
  }
  return (
    <div data-testid={testId} data-tour={tour} className="flex flex-col gap-2">
      <p className="text-body text-text">{verdictAskSentence(ask)}</p>
      <div className="flex flex-wrap items-center gap-2">{controls}</div>
      {/* The effect of each control, in one dim line under the controls.
          It stood between the question and the controls (review 2026-12-06,
          lead 16), then in a screen reader only, and the analyst did not
          see what Close and Keep open do (review 2026-12-06, hunt-x6). */}
      <p data-testid={effectsTestId} className="max-w-[80ch] text-meta text-dim">
        {`${LEAD_VERDICT_EFFECT.close} ${LEAD_VERDICT_EFFECT.keep}`}
      </p>
      {failed}
    </div>
  );
}
