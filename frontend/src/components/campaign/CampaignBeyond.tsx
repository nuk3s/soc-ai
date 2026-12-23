import { Button } from '../ui/Button';
import { AlertTriangle } from 'lucide-react';
import { Link } from 'react-router-dom';
import type { CampaignBeyondRun, CampaignParty } from '../../lib/api';
import {
  BEYOND_ACTION_LEAD,
  BEYOND_MACHINE_OPEN,
  BEYOND_NOTHING_WAITS,
  BEYOND_SHOW,
  BEYOND_TAIL,
  beyondBlockSentence,
  beyondReasonWords,
  beyondSentence,
  partyName,
} from '../../lib/campaignWords';
import { machineHref } from '../../lib/hostsList';
import { UNKNOWN, UNKNOWN_TONE } from '../Kpi';
import { runHref } from './shared';
import { UtcTime } from '../UtcTime';

/** The investigations outside the authorization that wait on the analyst.
 *  The server marks an investigation that the analyst handled `waits: false`.
 *  An earlier server sends no `waits`, and each row then waits. */
export function waitingBeyond(beyond: readonly CampaignBeyondRun[] | undefined): CampaignBeyondRun[] {
  return (beyond ?? []).filter((b) => b.waits !== false);
}

/** The one alarm of an authorized campaign, under the decision bar: the count
 *  of the investigations outside the authorization that wait, in the danger
 *  tone, and a button that opens their fold. The banner counted each row, and
 *  stated "Its actions wait on you" for a row that waits on nothing (review
 *  R18). No investigation that waits, no banner: the fold states the rest. */
export function BeyondBanner({
  beyond,
  onShow,
}: {
  beyond: readonly CampaignBeyondRun[] | undefined;
  onShow?: () => void;
}) {
  const n = waitingBeyond(beyond).length;
  if (n === 0) return null;
  return (
    <div data-testid="campaign-beyond-banner" className="flex flex-wrap items-center gap-x-3 gap-y-2">
      {/* The icon and the text are one item, so the text wraps beside the icon. */}
      <div className="flex min-w-0 flex-[1_1_20rem] items-start gap-3">
        <AlertTriangle size={15} aria-hidden className="mt-0.5 flex-none text-danger" />
        <span data-testid="campaign-beyond-text" className="min-w-0 flex-1 break-words text-body">
          <span data-testid="campaign-beyond-count" className="font-semibold text-danger">
            {beyondSentence(n)}
          </span>{' '}
          <span className="text-text-2">{BEYOND_TAIL}</span>
        </span>
      </div>
      {onShow && (
        <Button size="md" data-testid="campaign-beyond-show" onClick={onShow} className="flex-none">
          {BEYOND_SHOW}
        </Button>
      )}
    </div>
  );
}

/** The line at the top of the block of the investigations outside the
 *  authorization: the count, and how many wait on the analyst (CB4). */
export function BeyondSummary({ beyond }: { beyond: readonly CampaignBeyondRun[] }) {
  return (
    <p
      data-testid="campaign-beyond-summary"
      className="border-b border-border-faint px-4 py-2 text-body text-text-2"
    >
      {beyondBlockSentence(beyond)}
    </p>
  );
}

/** The investigations outside the authorization, oldest event first: the
 *  event time, the investigation, the two machines and why it is outside.
 *  The reason names the machine that the authorization does not list, with a
 *  link to its page when the Hosts data holds the machine. Each row states
 *  the action that waits, as its Needs you row does, with a link to the
 *  investigation that holds the action (CB4). */
export function CampaignBeyond({
  beyond,
  parties,
}: {
  beyond: readonly CampaignBeyondRun[];
  parties: readonly CampaignParty[];
}) {
  const names = new Map(parties.map((p) => [p.machineKey, partyName(p)]));
  const name = (key: string | null) => (key ? (names.get(key) ?? key) : UNKNOWN);
  const rows = [...beyond].sort((a, b) => (a.eventAt ?? '').localeCompare(b.eventAt ?? ''));
  return (
    <ul data-testid="campaign-beyond" className="divide-y divide-border-faint">
      {rows.map((r) => (
        <li
          key={r.runId}
          data-testid={`beyond-${r.runId}`}
          data-why={r.why}
          className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-4 py-2.5 text-body"
        >
          <span className="w-[150px] flex-none whitespace-nowrap font-mono text-meta text-text-2">
            {r.eventAt ? <UtcTime iso={r.eventAt} seconds={false} /> : <span className={UNKNOWN_TONE}>{UNKNOWN}</span>}
          </span>
          <span className="min-w-0 flex-[1_1_22rem]">
            <Link to={runHref(r.runId)} className="break-words font-semibold text-accent hover:underline">
              {r.label}
            </Link>
            <span className="ml-2 break-words text-text-2">
              {name(r.sourceKey)} to {name(r.targetKey)}
            </span>
            <span data-testid="beyond-why" className="mt-0.5 block break-words font-semibold text-danger">
              {beyondReasonWords(r.why, r.machine)}
            </span>
            {r.machine?.key && (
              <Link
                data-testid="beyond-machine"
                to={machineHref(r.machine.key)}
                className="mt-0.5 inline-block text-meta font-semibold text-accent hover:underline"
              >
                {BEYOND_MACHINE_OPEN}
              </Link>
            )}
            {r.action ? (
              <span data-testid="beyond-action" className="mt-0.5 block break-words text-meta text-text-2">
                {BEYOND_ACTION_LEAD}
                <Link to={runHref(r.runId)} className="font-semibold text-accent hover:underline">
                  {r.action.label}
                </Link>
                <span className="text-dim">. {r.action.writes}</span>
              </span>
            ) : r.waits === false ? (
              <span data-testid="beyond-action" className="mt-0.5 block text-meta text-dim">
                {BEYOND_NOTHING_WAITS}
              </span>
            ) : null}
          </span>
        </li>
      ))}
    </ul>
  );
}
