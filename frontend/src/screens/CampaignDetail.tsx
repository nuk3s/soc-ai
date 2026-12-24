import { ChevronLeft } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { CampaignView } from '../components/campaign/CampaignView';
import { NextWaitsBar } from '../components/NextWaitsBar';
import { ErrorState, NotFoundState, ObjectSkeleton, StaleNotice } from '../components/States';
import { ApiError, getCampaign, isNotFound, type CampaignDetail as CampaignDetailT } from '../lib/api';
import { useAsync } from '../lib/useAsync';
import { useChatActionRefresh } from '../lib/chatActions';
import { useTabTitle } from '../lib/useTabTitle';
import { useOptionalShell } from '../shell/ShellContext';
import { pageFrame } from '../components/ui/PageFrame';
import { backLabel } from '../lib/campaignWords';
import { ARCHIVED_EFFECT, RESTORE_LABEL, archiveStateOf, archivedSentence, restoreRecord } from '../lib/archiveViews';
import { actionsClosed, useDemo } from '../lib/demo';
import { Button } from '../components/ui/Button';
import { PressError } from '../components/PressError';

// ---------------------------------------------------------------------------
// One campaign. The page loads it and gates the states. CampaignView draws
// the campaign: the graphics first, then the folds that hold the tables. Each
// part is one file under components/campaign/.
//
// The engine rebuilds the campaign when the route is read and the store
// changed, so the page reads again once a minute. A merged or a withdrawn
// campaign has empty lists, and the page shows its header only. The one write
// is the decision: a close or an Open again answers with the campaign after
// it, and the page shows that answer until the next read lands.
// ---------------------------------------------------------------------------

const REFETCH_MS = 60_000;

export function CampaignDetail() {
  const { id = '' } = useParams();
  // A campaign id is a positive integer. Anything else is a wrong link: the
  // page answers it as not found and sends no request.
  const validId = /^\d+$/.test(id) && Number(id) > 0;
  const campaignId = Number(id);
  const campaign = useAsync<CampaignDetailT>(
    () =>
      validId
        ? getCampaign(campaignId)
        : Promise.reject(new ApiError(`Campaign ${id} not found`, 404, 'campaign_not_found')),
    [id],
    { refetchInterval: validId ? REFETCH_MS : 0 },
  );
  // A press, an undo or a discard of a chat card changes this record. The
  // page reads it again, as the lists do (dogfood 2026-12-15, F11).
  useChatActionRefresh(campaign.refetch);
  // The answer of the last decision, and the moment it landed. A read that
  // lands after it is newer and wins.
  const [decided, setDecided] = useState<{ data: CampaignDetailT; at: number } | null>(null);
  // The Restore of an archived campaign (bulk plan, lane C).
  const demo = useDemo();
  const [restoring, setRestoring] = useState(false);
  const [restoreError, setRestoreError] = useState<string | null>(null);
  const fresh =
    decided && decided.data.id === campaignId && decided.at > (campaign.lastUpdated ?? 0) ? decided.data : null;
  // useAsync keeps the last campaign through the read of a new address and
  // through its failure. After a link to the earlier campaign, the page
  // showed the campaign before it under the new address, with its decision,
  // and a 404 showed it too (review of the design refresh, X6). The route
  // answers each id with its own campaign.
  const read = campaign.data && campaign.data.id === campaignId ? campaign.data : null;
  const d = fresh ?? read;
  useTabTitle(d ? `Campaign ${d.id}` : validId ? `Campaign ${campaignId}` : null);
  // The top bar names the campaign by its number. The title holds the names
  // of the parties and is long: the top bar broke it inside a word at 900 px.
  // The header of the page states the title.
  const shell = useOptionalShell();
  const setCrumbName = shell?.setCrumbName;
  // The way back is the page the analyst came from: Needs you, a host, the
  // Campaigns list. The other object pages had a back link and the campaign
  // page had none (review 2026-12-06, shell-f4 and objects-x1). A previous
  // page that is this campaign is none.
  const prev = shell?.previousPage ?? null;
  const back =
    prev && !prev.path.split(/[?#]/, 1)[0].endsWith(`/campaigns/${id}`) ? prev : { path: '/campaigns', label: 'Campaigns' };
  const crumb = d ? `Campaign ${d.id}` : null;
  useEffect(() => {
    if (!setCrumbName || !crumb) return;
    setCrumbName({ key: id, name: crumb });
    return () => setCrumbName(null);
  }, [setCrumbName, id, crumb]);

  // The skeleton of the page: the h1 stands at its y before and after the
  // load (review 2026-12-06, shell-w2).
  if (campaign.loading && !d) {
    return (
      <div className={pageFrame('object')}>
        <ObjectSkeleton label="Reading the campaign" />
      </div>
    );
  }
  // A 404 is an answer, and a Retry of it fails again. Any other failure keeps
  // the error card and its Retry.
  if (campaign.error && !d) {
    // The card keeps the page gutter. It ran edge to edge.
    return (
      <div className={pageFrame('object')}>
        {isNotFound(campaign.error) ? (
          <NotFoundState what="campaign" id={id} backTo="/campaigns" backLabel="Back to campaigns" />
        ) : (
          <ErrorState error={campaign.error} onRetry={campaign.refetch} label="this campaign" />
        )}
      </div>
    );
  }
  if (!d) return null;
  const builtAt = Date.parse(d.builtAt);
  const archived = archiveStateOf(d);
  const restore = () => {
    const blocked = actionsClosed(demo);
    if (blocked) {
      setRestoreError(blocked);
      return;
    }
    setRestoring(true);
    setRestoreError(null);
    restoreRecord('campaigns', 'campaign', String(d.id))
      .then(() => campaign.refetch())
      .catch((e: unknown) =>
        setRestoreError(e instanceof Error && e.message ? e.message : 'The restore failed. Try again.'),
      )
      .finally(() => setRestoring(false));
  };

  return (
    <div className={pageFrame('object')}>
      <Link
        to={back.path}
        // The link means Back: the list opens at the place that the
        // analyst left (lib/pageScroll.ts, triage-x4).
        state={{ back: true }}
        data-testid="campaign-back"
        className="mb-3 inline-flex items-center gap-1.5 text-body text-dim hover:text-text"
      >
        <ChevronLeft size={13} /> {backLabel(back, d.parties)}
      </Link>
      {campaign.error ? (
        // The re-read failed. The page keeps the campaign it read before.
        <StaleNotice
          since={campaign.lastUpdated}
          reason="refresh-failed"
          retrying
          onRefresh={campaign.refetch}
          className="mb-3"
        />
      ) : (
        // The rebuild failed. The campaign is the campaign of the last build.
        d.stale && (
          <StaleNotice
            since={Number.isNaN(builtAt) ? null : builtAt}
            onRefresh={campaign.refetch}
            className="mb-3"
          />
        )
      )}
      {/* The archive state: who archived the campaign, when and why, and
          Restore. A campaign with a new event leaves the archive. */}
      {archived && (
        <div
          role="status"
          data-testid="campaign-archived-banner"
          className="mb-3 flex flex-wrap items-center gap-x-2 gap-y-1 rounded-control border border-border-2 bg-surface-2 px-3 py-2 text-body"
        >
          <span className="text-text-2">{archivedSentence(archived, 'campaign')}</span>
          <span className="text-dim">{ARCHIVED_EFFECT}</span>
          <Button size="md" variant="secondary" data-testid="campaign-restore" loading={restoring} onClick={restore}>
            {RESTORE_LABEL}
          </Button>
          {restoreError && (
            <PressError alert text={restoreError} className="basis-full text-danger" />
          )}
        </div>
      )}
      {/* The key resets the selection, the folds and the member filter when
          a link opens another campaign. */}
      <CampaignView key={d.id} campaign={d} onDecided={(next) => setDecided({ data: next, at: Date.now() })} />
      {/* After a decision on this page, the next item that waits on the
          analyst, as on the page of an investigation (objects-x1). The bar
          shows nothing while the campaign still waits. */}
      <NextWaitsBar currentId={String(d.id)} itemType="campaign" />
    </div>
  );
}
