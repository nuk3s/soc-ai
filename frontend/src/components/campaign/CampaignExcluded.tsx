import { useState } from 'react';
import { Link } from 'react-router-dom';
import { undoCampaignOverride, type CampaignDetail, type CampaignExcludedRun } from '../../lib/api';
import { INCLUDE_ACTION, INCLUDE_AGAIN_CONFIRM, excludedSentence } from '../../lib/campaignWords';
import { useFormInPlace } from '../../lib/useInlineConfirmFocus';
import { RowConfirm } from './RowWrite';
import { Button } from '../ui/Button';
import { runHref } from './shared';
import { TimeText } from '../TimeText';

/** The investigations that an analyst excluded from the campaign, newest
 *  first: the investigation, who excluded it, when, the reason, and Include.
 *  Include clears the exclude (w18). A withdrawn campaign keeps the list as a
 *  record with no Include: the server refuses an Include on a withdrawn
 *  campaign (w1, Y1). */
export function CampaignExcluded({
  excluded,
  campaignId,
  onChanged,
  record = false,
}: {
  excluded: readonly CampaignExcludedRun[];
  campaignId: number;
  onChanged: (next: CampaignDetail) => void;
  /** True for the record of a withdrawn campaign: the rows offer no Include. */
  record?: boolean;
}) {
  const rows = [...excluded].sort((a, b) => b.at.localeCompare(a.at));
  return (
    <ul data-testid="campaign-excluded" className="divide-y divide-border-faint">
      {rows.map((e) => (
        <ExcludedRow key={e.runId} e={e} campaignId={campaignId} onChanged={onChanged} record={record} />
      ))}
    </ul>
  );
}

function ExcludedRow({
  e,
  campaignId,
  onChanged,
  record,
}: {
  e: CampaignExcludedRun;
  campaignId: number;
  onChanged: (next: CampaignDetail) => void;
  record: boolean;
}) {
  const [confirming, setConfirming] = useState(false);
  const form = useFormInPlace(confirming, () => setConfirming(false));
  return (
    <li data-testid={`excluded-${e.runId}`} className="px-4 py-2.5 text-body">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <span className="min-w-0 flex-[1_1_22rem]">
          <Link to={runHref(e.runId)} className="break-words font-semibold text-accent hover:underline">
            {e.label}
          </Link>
          <span data-testid="excluded-words" className="mt-0.5 block break-words text-text-2">
            <TimeText text={excludedSentence(e)} />
          </span>
        </span>
        {!confirming && !record && (
          <Button
            ref={form.openerRef}
            data-testid="excluded-include"
            onClick={() => setConfirming(true)}
            aria-label={`${INCLUDE_ACTION}: ${e.label}`}
          >
            {INCLUDE_ACTION}
          </Button>
        )}
      </div>
      {confirming && !record && (
        <div className="mt-2">
          <RowConfirm
            testId="excluded-include-confirm"
            sentence={INCLUDE_AGAIN_CONFIRM}
            action={INCLUDE_ACTION}
            needsReason={false}
            write={() => undoCampaignOverride(campaignId, e.runId)}
            onDone={(next) => {
              setConfirming(false);
              onChanged(next);
            }}
            form={form}
          />
        </div>
      )}
    </li>
  );
}
