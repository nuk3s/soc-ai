import { useEffect, useId, useRef, useState } from 'react';
import { Briefcase, Crosshair, ExternalLink, Server, X } from 'lucide-react';
import {
  getCampaign,
  getCampaignCaseScope,
  openCampaignCase,
  type CampaignCaseScope,
  type CampaignDetail,
  type CampaignParty,
} from '../../lib/api';
import {
  CASE_ALERTS_CAP_RULE,
  CASE_ALERTS_RULE,
  CASE_HELD_HEADING,
  CASE_INTRO,
  CASE_INTRO_EXISTING,
  CASE_LINK,
  CASE_NEW_HEADING,
  CASE_NOTE_TAIL,
  CASE_OPEN_FAILED,
  CASE_READING,
  CASE_SKIPPED_HEADING,
  CASE_SUBMIT_EXISTING,
  CASE_TITLE,
  lastActivityOf,
  caseAlertsSentence,
  caseCappedSentence,
  caseExistingSentence,
  caseSkippedLines,
  caseTitleWords,
  caseWritesLines,
  partyName,
  stageMeterWords,
} from '../../lib/campaignWords';
import { stageColor } from '../../lib/campaignViz';
import { actionsClosed, useDemo } from '../../lib/demo';
import { useDemoCopy } from '../../lib/demoCopy';
import { DEMO_CASE_HEADING, DEMO_CASE_INTRO, DEMO_CASE_INTRO_EXISTING, demoCaseExisting } from '../../lib/demoWords';

import { Spinner } from '../States';
import { MachinesPicture } from './MachinesPicture';
import { StageMeter } from './StageMeter';
import { UtcTime } from '../UtcTime';
import { Button } from '../ui/Button';
import { useModalSurface } from '../../lib/useModalSurface';
import { PressError } from '../PressError';

const LABEL = 'mb-1 block text-meta text-dim';
const BOX = 'rounded-control border px-3 py-2.5 text-body leading-[1.5]';

/** The scope of a failed read: an unknown count, never a zero. */
function unread(title: string): CampaignCaseScope {
  return {
    title: caseTitleWords(title),
    alerts: null,
    capped: false,
    skipped: { acknowledged: 0, escalated: 0, noAlert: 0 },
    existing: null,
  };
}

/**
 * The dialog "Open one case" of a campaign. The analyst sees the case that
 * soc-ai sends before the press, in one box: the title, the bottom
 * line and the period, then the picture of the stage meter and the machines,
 * then the numbers of the alerts that go on the case and of the alerts that
 * it skips, then the note. The intro states that the press
 * writes to Security Onion. Under the box, the dialog states what it writes.
 *
 * The server counts the alerts before the press. A count that soc-ai cannot
 * read is no zero. A campaign that holds a case already names that case, and
 * the press opens no second one. A refusal of Security Onion keeps the
 * dialog open with the reason, and the page reads the campaign again.
 */
export function OpenCaseDialog({
  campaign,
  open,
  onClose,
  onOpened,
}: {
  campaign: Pick<CampaignDetail, 'id' | 'title' | 'bottomLine' | 'stage' | 'parties' | 'graph' | 'firstEvent' | 'lastEvent' | 'lastActivity'>;
  open: boolean;
  onClose: () => void;
  onOpened: (next: CampaignDetail) => void;
}) {
  const demo = useDemo();
  const titleId = useId();
  const noteId = useId();
  const [scope, setScope] = useState<CampaignCaseScope | null>(null);
  const [failedRead, setFailedRead] = useState(false);
  const [note, setNote] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // A fresh dialog and a fresh count for each open.
  useEffect(() => {
    if (!open) return;
    let alive = true;
    setScope(null);
    setFailedRead(false);
    setNote('');
    setError(null);
    getCampaignCaseScope(campaign.id)
      .then((answer) => {
        if (alive) setScope(answer);
      })
      .catch(() => {
        if (!alive) return;
        setScope(unread(campaign.title));
        setFailedRead(true);
      });
    return () => {
      alive = false;
    };
  }, [open, campaign.id, campaign.title]);

  // The dialog keeps the modal contract: the row keys of the page under it
  // stop, focus moves in and comes back, Tab stays inside, Escape closes it
  // (review 2026-12-06, shell-r2).
  const dialogRef = useRef<HTMLDivElement>(null);
  // The first focus is on the dialog itself. The X would take Enter, and the
  // note is at the foot, so a focus there can scroll the case out of view.
  useModalSurface({ open, onClose, containerRef: dialogRef, initialFocusRef: dialogRef });

  const copies = useDemoCopy().mode === 'open';
  const intro = copies ? DEMO_CASE_INTRO : CASE_INTRO;
  const introExisting = copies ? DEMO_CASE_INTRO_EXISTING : CASE_INTRO_EXISTING;

  if (!open) return null;

  const existing = scope?.existing ?? null;
  const heading = copies ? DEMO_CASE_HEADING : existing ? CASE_HELD_HEADING : CASE_NEW_HEADING;
  const canSave = scope !== null && !saving;
  const parties = campaign.parties ?? [];
  const actors = parties.filter((p) => p.role === 'actor');
  const targets = parties.filter((p) => p.role !== 'actor' && !p.beyond);
  const further = parties.filter((p) => p.role !== 'actor' && p.beyond);
  const skipped = scope && !failedRead ? caseSkippedLines(scope.skipped) : [];

  const save = () => {
    if (!scope) return;
    const blocked = actionsClosed(demo);
    if (blocked) {
      setError(blocked);
      return;
    }
    setSaving(true);
    setError(null);
    openCampaignCase(campaign.id, { note: note.trim() })
      .then((next) => {
        onOpened(next);
        onClose();
      })
      .catch((err: unknown) => {
        setError(err instanceof Error && err.message ? err.message : CASE_OPEN_FAILED);
        // A refusal leaves a change on the campaign, and an unreadable
        // answer leaves an open request. The page reads the campaign again.
        getCampaign(campaign.id)
          .then(onOpened)
          .catch(() => {});
      })
      .finally(() => setSaving(false));
  };

  const row = (p: CampaignParty) => {
    const Icon = p.role === 'actor' ? Crosshair : Server;
    const name = partyName(p);
    const address = p.addresses[0] ?? null;
    return (
      <div
        data-testid="case-party"
        data-machine={p.machineKey}
        className="flex min-h-[40px] items-start gap-2 rounded-panel border border-border-strong bg-surface-3 px-2.5 py-1.5"
      >
        <Icon size={14} aria-hidden className="mt-0.5 flex-none text-text-2" />
        <span className="min-w-0 flex-1">
          <span className="block break-words text-body font-semibold leading-tight text-text">{name}</span>
          {address && address !== name && (
            <span className="mt-0.5 block break-words font-mono text-micro leading-tight text-faint">{address}</span>
          )}
        </span>
      </div>
    );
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
        data-testid="open-case-dialog"
        ref={dialogRef}
        tabIndex={-1}
        className="relative max-h-[calc(100vh-48px)] w-[720px] max-w-[calc(100vw-32px)] overflow-y-auto rounded-panel border p-6 outline-none"
        style={{ background: 'rgb(var(--surface-card))', borderColor: 'rgb(var(--border-2))' }}
      >
        <Button variant="quiet" onClick={onClose} className="absolute right-3 top-3 w-7 px-0" aria-label="Close">
          <X size={16} aria-hidden />
        </Button>
        <div id={titleId} className="mb-1 pr-6 text-body font-semibold">
          {existing ? CASE_SUBMIT_EXISTING : CASE_TITLE}
        </div>
        <p className="mb-4 break-words pr-6 text-body leading-[1.5] text-dim">
          {existing ? introExisting : intro}
        </p>

        <section
          data-testid="case-preview"
          aria-label={heading}
          className="mb-4 rounded-control border border-border-strong bg-surface-2 px-4 py-3.5"
        >
          <div className="mb-2.5 flex items-center gap-1.5 text-meta text-dim">
            <Briefcase size={12} aria-hidden className="flex-none" />
            {heading}
          </div>
          <div data-testid="case-title" className="break-words text-body font-semibold leading-snug text-text">
            {scope?.title || caseTitleWords(campaign.title)}
          </div>
          {campaign.bottomLine && (
            <p data-testid="case-bottom-line" className="mt-1 break-words text-body leading-[1.5] text-text-2">
              {campaign.bottomLine}
            </p>
          )}
          <div data-testid="case-period" className="mt-1 font-mono text-meta text-dim">
            <UtcTime iso={campaign.firstEvent} to={lastActivityOf(campaign)} seconds={false} />
          </div>

          <div
            data-testid="case-stage"
            className="mb-3 mt-3 flex flex-wrap items-center gap-x-2.5 gap-y-1 border-t border-border pt-3 text-body text-text-2"
          >
            <StageMeter stage={campaign.stage} size="md" testId="case-stage-meter" />
            <span className="min-w-0 break-words">{stageMeterWords(campaign.stage)}</span>
          </div>
          {parties.length > 0 && (
            <MachinesPicture
              testId="case"
              actors={actors}
              targets={targets}
              further={further}
              lines={campaign.graph?.edges ?? []}
              row={row}
              color={(e) => stageColor(e.stage)}
            />
          )}

          {scope === null ? (
            <div className="mb-3 flex items-center gap-2 text-body text-dim">
              <Spinner size={13} /> {CASE_READING}
            </div>
          ) : existing ? (
            <div data-testid="case-existing" className={`mb-3 border-border-strong bg-surface-3 ${BOX}`}>
              <span className="break-words font-semibold text-text">{(copies ? demoCaseExisting : caseExistingSentence)(existing.id)}</span>
              {existing.url && (
                <a
                  href={existing.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="ml-2 inline-flex items-center gap-1 whitespace-nowrap font-semibold text-accent hover:underline"
                >
                  {CASE_LINK}
                  <ExternalLink size={12} aria-hidden />
                </a>
              )}
            </div>
          ) : (
            <div className={`mb-3 grid grid-cols-1 gap-2.5 ${skipped.length > 0 ? 'sm:grid-cols-2' : ''}`}>
              <div className={`border-border-strong bg-surface-3 ${BOX}`}>
                <div data-testid="case-alerts" className="break-words text-body font-semibold text-text">
                  {caseAlertsSentence(scope.alerts, scope.skipped)}
                </div>
                {scope.capped && typeof scope.alerts === 'number' && (
                  <div data-testid="case-capped" className="mt-0.5 break-words text-text-2">
                    {caseCappedSentence(scope.alerts)}
                  </div>
                )}
                {/* A known count states its rule in the sentence above. */}
                {scope.alerts === null && (
                  <div data-testid="case-rule" className="mt-0.5 break-words text-dim">
                    {CASE_ALERTS_RULE}
                  </div>
                )}
                {/* The press is possible with no count, so the cap of the
                    server stands before the press. */}
                {scope.alerts === null && (
                  <div data-testid="case-cap-rule" className="mt-0.5 break-words text-dim">
                    {CASE_ALERTS_CAP_RULE}
                  </div>
                )}
              </div>
              {skipped.length > 0 && (
                <div data-testid="case-skipped" className={`border-border bg-transparent ${BOX}`}>
                  <div className={LABEL}>{CASE_SKIPPED_HEADING}</div>
                  {skipped.map((line) => (
                    <div key={line} className="break-words text-text-2">
                      {line}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          <div data-testid="case-note">
            <label htmlFor={noteId} className="mb-1.5 block text-meta font-semibold text-dim">
              Note
            </label>
            <textarea
              id={noteId}
              value={note}
              maxLength={2000}
              rows={2}
              onChange={(e) => setNote(e.target.value)}
              className="w-full rounded-control border border-border-input bg-bg px-3 py-2 text-body text-text outline-none focus:border-accent"
            />
            <div className="mt-1 text-meta text-faint">{CASE_NOTE_TAIL}</div>
          </div>
        </section>

        {/* The consequence of the press, in plain dim text above the
            buttons, with no amber box (review 2026-12-06, objects-f6). */}
        <div data-testid="case-writes" className="mb-4 min-w-0 break-words text-meta text-dim">
          {/* The first line of a case that exists names Security Onion. The intro of the demo names the sample case. */}
          {caseWritesLines(scope?.alerts ?? null, !!existing)
            .slice(copies && existing ? 1 : 0)
            .map((line, i) => (
            <div key={line} className={i === 0 ? 'font-medium text-text-2' : undefined}>
              {line}
            </div>
          ))}
        </div>

        {error && (
          <PressError alert text={error} className="mb-3 break-words text-body text-danger" />
        )}

        {/* The buttons stay in view at the foot of a dialog that scrolls.
            At 1100 by 800 the primary sat under the visible area (walk 3,
            objects-x12). The DOM order does not change. */}
        <div
          data-testid="case-actions"
          className="sticky -bottom-6 -mx-6 -mb-6 flex flex-wrap justify-end gap-2 border-t border-border-2 bg-surface-card px-6 pb-6 pt-3"
        >
          <Button variant="quiet" size="md" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" size="md" disabled={!canSave} onClick={save}>
            {saving ? <Spinner size={13} /> : <Briefcase size={13} aria-hidden />}
            {existing ? CASE_SUBMIT_EXISTING : CASE_TITLE}
          </Button>
        </div>
      </div>
    </div>
  );
}
