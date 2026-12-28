import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { SectionHead } from './ui/SectionHead';

import {
  getAuthorizedActivity,
  onNeedsYouChanged,
  revokeAuthorizedActivity,
  type AuthorizedActivity,
} from '../lib/api';
import {
  AUTHORIZED_MARK,
  AUTHORIZED_STATE,
  CAMPAIGN_RECORD_NOTE,
  OPEN_RECORD_CAMPAIGN,
  expiryWords,
  isCampaignRecord,
  recordTimeSentence,
  revokeControl,
  ruleCountWords,
  runCountWords,
  scopeTitle,
  scopeWords,
} from '../lib/authorizedActivity';
import { actionsClosed, useDemo } from '../lib/demo';
import { plural } from '../lib/plural';
import { rowName } from '../lib/rowName';
import { useToast } from '../lib/toast';
import { agoWords, utcStamp, withLocalTime } from '../lib/timeRange';
import { DEFINE_AUTHORIZED_ACTIVITY } from '../lib/tooltips';
import { Spinner } from './States';
import { TimeText } from './TimeText';
import { useConsoleTimeZone } from '../lib/clock';
import { useFormInPlace } from '../lib/useInlineConfirmFocus';
import { PressError } from './PressError';

// ---------------------------------------------------------------------------
// The cards of authorized activity: one card for each record, full width.
//
// A run inside an authorized scope raises no notification of its own, so the
// card is where the analyst sees it: the label, the scope, the expiry and the
// count of the runs that matched since the decision, on one row. The count
// links to the runs. The rule names, the note and who recorded the record sit
// behind a toggle. Revoke asks for a reason and returns the runs to normal
// handling.
//
// A campaign record lists the machines of a campaign and no rule. Its card
// states the actors and the targets, and links to the campaign. A record
// whose term ended keeps the mark on its investigations until a revoke, so
// its control states the marks that the revoke ends. With no mark, the card
// shows no control.
//
// The strip renders nothing when no record is active or ended in the last 7
// days.
//
// On the Investigations page the cards obey the window of the page (bulk
// plan, decision 45): the strip holds each record in force at some time of
// the window, the counts of a card take the investigations whose event is
// in the window, and the link of the count opens the list with the same
// window.
// ---------------------------------------------------------------------------

/** The window of the page that the cards obey. `key` changes with the
 *  window, `query` reads the bounds from the clock at each call, and
 *  `linkParams` holds the window parameters of the list link. */
export interface CardsWindow {
  key: string;
  query: () => { since?: string; until?: string };
  linkParams: Record<string, string>;
}

/** The link of the count with the window of the page in place of `range=all`. */
export function runsHref(href: string, pageWindow?: CardsWindow): string {
  if (!pageWindow) return href;
  const at = href.indexOf('?');
  const base = at < 0 ? href : href.slice(0, at);
  const params = new URLSearchParams(at < 0 ? '' : href.slice(at + 1));
  params.delete('range');
  params.delete('from');
  params.delete('to');
  for (const [key, value] of Object.entries(pageWindow.linkParams)) params.set(key, value);
  return `${base}?${params.toString()}`;
}

const POLL_MS = 60_000;

const STATE_TONE: Record<AuthorizedActivity['state'], string> = {
  active: 'border-accent text-accent',
  expired: 'border-border-2 text-dim',
  revoked: 'border-border-2 text-faint',
};

function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

function Card({
  record,
  onRevoked,
  pageWindow,
}: {
  record: AuthorizedActivity;
  pageWindow?: CardsWindow;
  /** The count of the runs that went back to normal handling. */
  onRevoked: (returned: number) => void;
}) {
  const demo = useDemo();
  const [asking, setAsking] = useState(false);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showRules, setShowRules] = useState(false);
  const form = useFormInPlace(asking, () => setAsking(false), busy);
  const refuse = (text: string) => {
    setError(text);
    form.refused();
  };

  const revoke = () => {
    const blocked = actionsClosed(demo);
    if (blocked) {
      refuse(blocked);
      return;
    }
    setBusy(true);
    setError(null);
    revokeAuthorizedActivity(record.id, reason.trim())
      .then((answer) => {
        form.landed();
        setAsking(false);
        setReason('');
        onRevoked(answer.runs_returned ?? answer.runs_total);
      })
      .catch((err: unknown) => refuse(errorText(err, 'The revoke failed. Try again.')))
      .finally(() => setBusy(false));
  };

  const timeZone = useConsoleTimeZone();
  const rulesId = `authorized-rules-${record.id}`;
  const ofCampaign = isCampaignRecord(record);
  const scope = scopeWords(record);
  const control = revokeControl(record);
  // Each button names its record: a list of controls reads the names alone.
  const name = rowName(record.label, `from ${utcStamp(record.starts_at)}`);
  const toggle = ofCampaign
    ? showRules
      ? 'Hide the details'
      : 'Show the details'
    : showRules
      ? 'Hide the rules'
      : `Show the ${plural(record.rule_names.length, 'rule')}`;
  return (
    <article
      data-testid={`authorized-card-${record.id}`}
      tabIndex={-1}
      className="rounded-panel border border-border-2 bg-surface-2 px-3.5 py-2.5 text-body leading-[1.55] text-text-2"
    >
      {/* One row: the label, the state, the scope, the expiry, the runs and
          Revoke. The card listed every rule name and took about 400 px at
          the top of Investigations and the Hunt Console (polish review
          2026-11-13). The rules sit behind a toggle, closed by default. */}
      <div data-testid="authorized-row" className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="text-body font-semibold text-text">{record.label}</span>
        <span
          data-testid="authorized-state"
          className={`rounded-chip border px-1.5 py-px text-micro font-semibold ${STATE_TONE[record.state]}`}
        >
          {AUTHORIZED_STATE[record.state]}
        </span>
        {scope && (
          <span data-testid="authorized-scope" title={scopeTitle(record) || undefined}>
            {scope}
          </span>
        )}
        <span data-testid="authorized-expiry" title={withLocalTime(recordTimeSentence(record), { timeZone })} className="text-dim">
          <TimeText text={expiryWords(record)} />
        </span>
        <Link
          to={runsHref(record.runs_href, pageWindow)}
          data-testid="authorized-runs-link"
          title={record.last_match_at ? `The last match was ${agoWords(record.last_match_at)}.` : undefined}
          className="font-semibold text-accent underline hover:opacity-80"
        >
          {runCountWords(record)}
        </Link>
        {record.campaign_id != null && (
          <Link
            to={`/campaigns/${record.campaign_id}`}
            data-testid="authorized-campaign-link"
            className="font-semibold text-accent underline hover:opacity-80"
          >
            {OPEN_RECORD_CAMPAIGN}
          </Link>
        )}
        <span className="flex-1" />
        <button
          type="button"
          data-testid="authorized-rules-toggle"
          aria-expanded={showRules}
          aria-controls={rulesId}
          aria-label={`${toggle}: ${name}`}
          onClick={() => setShowRules((open) => !open)}
          className="inline-flex items-center gap-1 text-meta font-semibold text-dim hover:text-text"
        >
          {showRules ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
          {toggle}
        </button>
        {control && !asking && (
          <button
            ref={form.openerRef}
            type="button"
            data-testid="authorized-revoke"
            aria-label={`${control.label}: ${name}`}
            title={control.note ? withLocalTime(control.note, { timeZone }) : undefined}
            onClick={() => {
              setAsking(true);
              setError(null);
            }}
            className="rounded-control border border-border-strong bg-surface-3 px-2.5 py-0.5 text-meta font-semibold text-dim hover:border-warn hover:text-text"
          >
            {control.label}
          </button>
        )}
      </div>
      {showRules && (
        <div id={rulesId} data-testid="authorized-rules" className="mt-1.5 border-t border-border-faint pt-1.5">
          <div><TimeText text={recordTimeSentence(record)} /></div>
          {record.note && <div className="text-dim">Note: {record.note}</div>}
          {ofCampaign ? (
            <div>{CAMPAIGN_RECORD_NOTE}</div>
          ) : (
            <>
              {ruleCountWords(record)}:
              <ul className="list-disc pl-5">
                {record.rule_names.map((name) => (
                  <li key={name} className="font-mono text-meta text-text">
                    {name}
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}
      {asking && control && (
        <div ref={form.formRef} onKeyDown={form.onKeyDown} data-testid="authorized-revoke-form" className="mt-2 flex flex-col gap-1.5">
          <label htmlFor={`revoke-reason-${record.id}`} className="text-meta font-semibold text-dim">
            Reason for the revoke
          </label>
          <input
            id={`revoke-reason-${record.id}`}
            value={reason}
            maxLength={512}
            onChange={(e) => setReason(e.target.value)}
            className="w-full rounded-control border border-border-input bg-bg px-3 py-1.5 text-body text-text outline-none focus:border-accent"
          />
          <div data-testid="authorized-revoke-note" className="text-dim">
            {control.note}
          </div>
          {error && (
            <PressError alert text={error} className="text-danger" />
          )}
          <div className="flex gap-2">
            <button
              type="button"
              disabled={busy || !reason.trim()}
              onClick={revoke}
              aria-label={`Confirm revoke: ${name}`}
              className="flex items-center gap-1.5 rounded-control border border-warn bg-[rgba(245,166,35,.12)] px-3 py-1 text-meta font-semibold text-warn hover:bg-[rgba(245,166,35,.2)] disabled:opacity-60"
            >
              {busy && <Spinner size={12} />}
              Confirm revoke
            </button>
            <button
              type="button"
              data-form-cancel
              onClick={form.cancel}
              aria-label={`Cancel: ${name}`}
              className="rounded-control border border-border-strong bg-surface-3 px-3 py-1 text-meta font-semibold text-text-2 hover:text-text"
            >
              Cancel
            </button>
          </div>
        </div>
      )}
    </article>
  );
}

export function AuthorizedActivityCards({
  className = '',
  pageWindow,
}: {
  className?: string;
  /** The window of the page. Without it the strip holds the active records
   *  and the records that ended in the last 7 days. */
  pageWindow?: CardsWindow;
}) {
  const { toast } = useToast();
  const [rows, setRows] = useState<AuthorizedActivity[] | null>(null);
  const [failed, setFailed] = useState(false);
  const windowRef = useRef(pageWindow);
  windowRef.current = pageWindow;
  const windowKey = pageWindow?.key ?? '';

  const load = useCallback(() => {
    getAuthorizedActivity(true, windowRef.current?.query())
      .then((answer) => {
        setRows(answer.rows);
        setFailed(false);
      })
      .catch(() => setFailed(true));
    // The key names the window: a new window reads again.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [windowKey]);

  useEffect(() => {
    load();
    const stop = onNeedsYouChanged(load);
    const timer = window.setInterval(load, POLL_MS);
    return () => {
      stop();
      window.clearInterval(timer);
    };
  }, [load]);

  if (failed && rows === null) {
    return (
      <div role="status" data-testid="authorized-cards-error" className={`text-body text-dim ${className}`}>
        soc-ai could not read the authorized activity.
      </div>
    );
  }
  if (!rows || rows.length === 0) return null;

  return (
    <section data-testid="authorized-cards" aria-label={AUTHORIZED_MARK} className={className}>
      {/* One section recipe on the host page (review 2026-12-06, round 4, fC). */}
      <SectionHead flush className="mb-2" title={<span title={DEFINE_AUTHORIZED_ACTIVITY}>{AUTHORIZED_MARK}</span>} />
      <div className="flex flex-col gap-2">
        {rows.map((record) => (
          <Card
            key={record.id}
            record={record}
            pageWindow={pageWindow}
            onRevoked={(returned) => {
              toast({
                tone: 'success',
                message: `soc-ai revoked "${record.label}". ${plural(returned, 'investigation')} went back to normal handling.`,
              });
              load();
            }}
          />
        ))}
      </div>
    </section>
  );
}
