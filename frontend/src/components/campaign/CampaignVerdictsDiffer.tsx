import { useState } from 'react';
import { Link } from 'react-router-dom';
import { undoCampaignOverride, type CampaignDetail, type CampaignMember } from '../../lib/api';
import {
  UNDO_ACTION,
  UNDO_INCLUDE_CONFIRM,
  includedVerdictWords,
  verdictsStandWords,
} from '../../lib/campaignWords';
import { useFormInPlace } from '../../lib/useInlineConfirmFocus';
import { VerdictPill } from '../Badges';
import { Panel, PanelHeader } from '../Panel';
import { TimeText } from '../TimeText';
import { Button } from '../ui/Button';
import { RowConfirm } from './RowWrite';
import { runHref } from './shared';

interface Writes {
  campaignId: number;
  onChanged: (next: CampaignDetail) => void;
}

const isIncluded = (m: CampaignMember) => m.included === true || m.link === 'included';

/** The investigations of the campaign with another verdict: on a connection of
 *  it, or included by an analyst.
 *  The engine changes no verdict. One line over the list states it, and an
 *  included row names the person and the time. An included investigation that
 *  needs more info is in this list only, so its row holds the Undo.
 *  No such investigation renders nothing. `embedded` drops the panel and the
 *  title: a fold of the page holds them. */
export function CampaignVerdictsDiffer({
  members,
  writes,
  embedded = false,
}: {
  members: CampaignMember[];
  writes?: Writes;
  embedded?: boolean;
}) {
  const rows = members.filter((m) => m.verdictDiffers);
  if (rows.length === 0) return null;
  const included = rows.filter(isIncluded).length;
  const note = verdictsStandWords(rows.length - included, included);
  const body = (
    <>
      {note && (
        <p data-testid="differs-note" className="border-b border-border-faint px-4 py-2 text-body text-dim">
          {note}
        </p>
      )}
      <ul data-testid="campaign-verdicts-differ" className="divide-y divide-border-faint">
        {rows.map((m) => (
          <DiffersRow
            key={m.runId}
            m={m}
            note={isIncluded(m) ? includedVerdictWords(m) : null}
            writes={writes}
          />
        ))}
      </ul>
    </>
  );
  if (embedded) return body;
  return (
    <Panel>
      <PanelHeader title="Verdicts that differ" />
      {body}
    </Panel>
  );
}

/** One investigation. `note` is the sentence of an included one. */
function DiffersRow({ m, note, writes }: { m: CampaignMember; note: string | null; writes?: Writes }) {
  const [confirming, setConfirming] = useState(false);
  const form = useFormInPlace(confirming, () => setConfirming(false));
  return (
    <li data-testid={`differs-${m.runId}`} className="px-4 py-2.5 text-body">
      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
        <VerdictPill verdict={m.verdict} showConf={false} />
        <Link to={runHref(m.runId)} className="break-words text-accent hover:underline">
          {m.label}
        </Link>
        {note && (
          <span className="text-dim">
            <TimeText text={note} />
          </span>
        )}
        {note && writes && !confirming && (
          <Button
            ref={form.openerRef}
            data-testid="differs-undo"
            onClick={() => setConfirming(true)}
            aria-label={`${UNDO_ACTION}: ${m.label}`}
            className="ml-auto"
          >
            {UNDO_ACTION}
          </Button>
        )}
      </div>
      {note && writes && confirming && (
        <div className="mt-2">
          <RowConfirm
            testId="differs-undo-confirm"
            sentence={UNDO_INCLUDE_CONFIRM}
            action={UNDO_ACTION}
            needsReason={false}
            write={() => undoCampaignOverride(writes.campaignId, m.runId)}
            onDone={(next) => {
              setConfirming(false);
              writes.onChanged(next);
            }}
            form={form}
          />
        </div>
      )}
    </li>
  );
}
