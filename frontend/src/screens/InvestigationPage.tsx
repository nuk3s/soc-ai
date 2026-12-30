import { usePageScroll } from '../lib/pageScroll';
import { ChevronLeft, Trash2 } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';
import { cancelHunt, deleteInvestigation, getInvestigation, isNotFound, type InvestigationCampaign } from '../lib/api';
import { demoRefusal, useActionsClosed } from '../lib/demo';
import { useToast } from '../lib/toast';
import { useAsync } from '../lib/useAsync';
import { useMediaQuery } from '../lib/useMediaQuery';
import { useChatActionRefresh } from '../lib/chatActions';
import { useTabTitle } from '../lib/useTabTitle';
import { TOPBAR_NAME_CHARS } from '../lib/huntBrief';
import { DeleteScopeNote } from '../components/DeleteScopeNote';
import { NextWaitsBar } from '../components/NextWaitsBar';
import { InvestigationCampaignLeft, InvestigationCampaignStrip } from '../components/campaign/InvestigationCampaignStrip';
import { ErrorState, NotFoundState, ObjectSkeleton, StaleNotice, notFoundTitle } from '../components/States';
import { useAwaitableReload } from '../lib/useAwaitableReload';
import { seesAdminControls } from '../lib/adminRead';
import { useSession } from '../shell/Session';
import { useOptionalShell } from '../shell/ShellContext';
import { Button } from '../components/ui/Button';
import { DataToken } from '../components/ui/Chip';
import { Investigation, type MoreItem } from './Investigation';
import { pageFrame } from '../components/ui/PageFrame';
import { PressError } from '../components/PressError';

/** The reads after a verdict write, in ms after the press. soc-ai builds the
 *  campaigns again in the background, about 3 seconds after the write. A
 *  campaign that stays the same gives no signal, so the reads have a limit. */
const CAMPAIGN_READS_MS = [3000, 6000, 12_000];

/** The investigation that a press on this page started, until its page shows.
 *  The shell mounts the page again for each address, so no ref can hold it. */
let startedId: string | null = null;

/** Investigation permalink: /investigation/:id — wide workstation layout. */
export function InvestigationPage() {
  const { id = '' } = useParams();
  const navigate = useNavigate();
  const location = useLocation();
  const from = (location.state as { from?: string } | null)?.from;
  // A promoted finding's back-link returns to the hunt it came from. The
  // hunt page holds the finding and the other findings of the hunt.
  const fromHunt = from?.startsWith('/hunts/') ? from : null;
  // A write on the page waits for the read that shows its result (review
  // N6), so its receipt and the new verdict show in one render.
  const { key: reloadKey, reload, landed } = useAwaitableReload();
  // useAsync captures pauseWhen at setup and can't see `inv` there, so track the
  // status in a ref and let pauseWhen consult it. Driving the live refresh
  // through refetchInterval (background polls) instead of a foreground `tick`
  // dep means a single failed poll keeps the last-good report on screen and
  // never wedges the view — a foreground fetch nulls data on error, which used
  // to discard the report and stop the poll loop permanently.
  const statusRef = useRef<string | undefined>(undefined);
  // Each read carries its address. useAsync keeps the last data through the
  // read of a new address and through its failure, so after a link to C the
  // page showed A under the address of C, with the writes of A, and a 404 of
  // C showed A (review of the design refresh, X6). The page shows only the
  // investigation that the read of its address returned. An alert es-id in
  // the address reads the newest investigation of the alert, so that answer
  // is the investigation of the address too (X7).
  const { data: read, loading, error, lastUpdated, poll } = useAsync(
    () => getInvestigation(id).then((found) => ({ address: id, inv: found, key: reloadKey })),
    [id, reloadKey],
    {
      refetchInterval: 2500,
      pauseWhen: () => {
        const s = statusRef.current;
        return s !== undefined && s !== 'investigating';
      },
    },
  );
  const inv = read && read.address === id ? read.inv : null;
  statusRef.current = inv?.status;
  useEffect(() => {
    if (read) landed(read.key);
  }, [read, landed]);
  useEffect(() => {
    if (error) landed(reloadKey);
  }, [error, reloadKey, landed]);
  // The campaign strip leads the page. After a write on this page, its slot
  // keeps the presence that it had at the write: an override to true
  // positive and its undo made the strip appear above the brief, and the
  // brief and the Undo moved 54 px down under the pointer (review N6).
  // The freeze holds for the reads of the writes on this investigation. A
  // move to another investigation and a refresh that the analyst asks for
  // release it. Nothing released it, so a campaign that the write linked
  // stayed hidden while the page showed the investigation (review
  // 2026-12-06, triage-r5).
  const stripAtWrite = useRef<{
    id: string;
    verdict: string | null;
    campaign: InvestigationCampaign | null;
  } | null>(null);
  // The read of the write comes before the campaigns are built again. The
  // strip then stated the old stage, and "Part of the campaign", until a
  // reload (dogfood 1.6.3, CI-09). The page reads again until the campaign
  // differs from the answer of the first read after the write.
  const follow = useRef<{ timers: number[]; first?: string } | null>(null);
  const stopFollow = () => {
    follow.current?.timers.forEach((t) => window.clearTimeout(t));
    follow.current = null;
  };
  useEffect(() => {
    stripAtWrite.current = null;
    return stopFollow;
  }, [id]);
  useEffect(() => {
    if (!read) return;
    const campaign = read.inv.campaign ?? null;
    if (campaign && stripAtWrite.current?.id === read.inv.id && stripAtWrite.current.campaign) {
      stripAtWrite.current.campaign = campaign;
    }
    if (!follow.current) return;
    const answer = JSON.stringify(campaign);
    if (follow.current.first === undefined) follow.current.first = answer;
    else if (follow.current.first !== answer) stopFollow();
  }, [read]);
  const startFollow = () => {
    stopFollow();
    follow.current = { timers: CAMPAIGN_READS_MS.map((ms) => window.setTimeout(() => poll?.(), ms)) };
  };
  const onVerdictApplied = () => {
    if (inv && stripAtWrite.current?.id !== inv.id) {
      stripAtWrite.current = { id: inv.id, verdict: inv.verdict, campaign: inv.campaign ?? null };
    }
    if (stripAtWrite.current?.campaign) startFollow();
    else stopFollow();
    return reload();
  };
  const refresh = () => {
    stripAtWrite.current = null;
    return reload();
  };
  // A press, an undo or a discard of a chat card changes this record. The
  // page reads it again, as the lists do (dogfood 2026-12-15, F11). A card can
  // take the investigation out of its campaign, or start a new build of the
  // campaigns, as a verdict write does. So the page follows the campaign that
  // it shows, or the campaign that the investigation left.
  useChatActionRefresh(() => {
    const held = inv && stripAtWrite.current?.id === inv.id ? stripAtWrite.current.campaign : null;
    if (!inv || !(inv.campaign || held)) return void refresh();
    if (!inv.campaign) stripAtWrite.current = null;
    else if (!held) stripAtWrite.current = { id: inv.id, verdict: inv.verdict, campaign: inv.campaign };
    startFollow();
    void reload();
  });
  const frozenStrip = inv && stripAtWrite.current?.id === inv.id ? stripAtWrite.current : null;
  const stripCampaign = frozenStrip && !frozenStrip.campaign ? null : inv?.campaign;
  const leftCampaign = inv && !inv.campaign ? (frozenStrip?.campaign ?? null) : null;
  // The press that starts a new investigation leaves the page with its report,
  // and the focus went to the body. It goes to the part of the page that holds
  // the title of the new investigation (dogfood 1.6.3, obs-4). A poll and a
  // link move no focus.
  const reportRef = useRef<HTMLDivElement>(null);
  const shownInv = inv?.id;
  useEffect(() => {
    if (startedId !== id) startedId = null;
    if (!startedId || !shownInv) return;
    startedId = null;
    if (document.activeElement === document.body) reportRef.current?.focus({ preventScroll: true });
  }, [id, shownInv]);
  // The tab names the rule, as the title does. Every investigation tab read
  // "Investigation" (review of the design refresh, R37). The drawer renders
  // the report too, so the page sets the title and the report does not.
  useTabTitle(inv?.name ?? null);
  // Where the back link goes, and the word on it: the page the analyst left,
  // with its search, from the shell. The page said "Back to Alerts" to an
  // analyst who came from Investigations. A hunt page that opened a promoted
  // finding also sends its path in the router state, and that state outlives
  // a reload. With neither, the way out is the list of investigations, which
  // holds every run, a run that does not exist included.
  const shell = useOptionalShell();
  const wide = useMediaQuery('(min-width: 640px)');
  const previousPage = shell?.previousPage ?? null;
  // The top bar names the investigation with its rule, as the title does,
  // and keeps the id in the hover text. It read "Investigation / <ULID>"
  // (review 2026-12-05, shell-f4). A name too long for the bar keeps the id.
  const setCrumbName = shell?.setCrumbName;
  const crumbName = inv?.name ?? null;
  useEffect(() => {
    if (!setCrumbName || !crumbName || crumbName.length > TOPBAR_NAME_CHARS) return;
    setCrumbName({ key: id ?? '', name: crumbName, title: id });
    return () => setCrumbName(null);
  }, [setCrumbName, id, crumbName]);
  const missing = !inv && !!error && isNotFound(error);
  const backTo = previousPage?.path ?? fromHunt ?? '/investigations';
  // Between two investigations the link named the page that is open. It names
  // the previous one, and each other back link names its page only (E-13).
  const fromInvestigation = previousPage?.path.startsWith('/investigation/') ?? false;
  const backLabel = fromInvestigation
    ? 'Previous investigation'
    : previousPage?.label ?? (fromHunt ? 'Hunt' : 'Investigations');
  // The confirm of Delete holds the id of the investigation that the analyst
  // opened it on. The confirm is no modal, the page body links other
  // investigations, and the route keeps this page for each of them. The
  // confirm of A stayed open on B and its press deleted B. Before B loaded,
  // the press deleted A under the address of B (review of the design
  // refresh, M2). The confirm shows while the page shows its investigation,
  // and a change of the investigation closes it, so A, B, A opens none.
  // The cancel of an investigation in progress or stuck. Only the Alerts
  // drawer passed it, so a hung investigation opened from Needs you or a
  // link had no stop on its own page (skeptic round 4).
  const noCancel = useActionsClosed();
  const [cancellingId, setCancellingId] = useState<string | null>(null);
  const [confirmDel, setConfirmDel] = useState<string | null>(null);
  const [delErr, setDelErr] = useState('');
  const { toast } = useToast();
  // The server holds the admin rule. A session the console cannot read keeps
  // the control.
  const { me } = useSession();
  const canDelete = !me || seesAdminControls(me.role);
  const shownId = useRef(id);
  shownId.current = id;
  useEffect(() => {
    setConfirmDel(null);
    setDelErr('');
  }, [id]);
  // The answer of a delete belongs to the investigation of the press. After
  // a move to another investigation it moves the page nowhere and states
  // nothing there. The press names the investigation, and the page compares
  // the address, because an alert es-id is an address too (X7).
  const doDelete = async (target: string, name: string) => {
    const address = id;
    setDelErr('');
    try {
      await deleteInvestigation(target);
      if (shownId.current === address) {
        navigate(backTo);
        // The page goes away with the delete, so the toast states the result
        // on the page the analyst lands on (walk 2026-11-23, Q9).
        toast({ message: `Deleted the investigation ${name}.`, tone: 'success' });
      }
    } catch (e) {
      if (shownId.current !== address) return;
      setDelErr(e instanceof Error ? e.message : 'The delete failed. Only an admin can delete an investigation.');
      setConfirmDel(null);
    }
  };

  // The place of the page on Back (lib/pageScroll.ts). The report panels
  // render with the investigation, and the restore tries again as they grow.
  const pageScrollRef = usePageScroll(!!inv);

  // Guard: no id means this route was reached without a valid investigation id.
  if (!id) {
    return (
      <div className={pageFrame('object')}>
        <div className="mx-auto max-w-workstation">
          <ErrorState error={new Error('The URL has no investigation id.')} />
        </div>
      </div>
    );
  }

  // Delete lives in the overflow menu of the brief, with a confirm step. The
  // confirm takes the place of the menu while it is open. Only an admin can
  // delete, so an analyst sees no Delete: the server refused after the
  // confirm (panel, F6).
  const deleteItems: MoreItem[] =
    inv && canDelete && inv.status !== 'investigating'
      ? [
          {
            key: 'delete',
            label: 'Delete investigation',
            icon: <Trash2 size={13} />,
            danger: true,
            title: 'This button deletes the investigation. Only an admin can delete an investigation.',
            onSelect: () => setConfirmDel(inv.id),
          },
        ]
      : [];
  const deleteConfirm =
    inv && inv.status !== 'investigating' && confirmDel === inv.id ? (
      <div className="flex items-center gap-1.5">
        <Button
          variant="danger"
          icon={<Trash2 size={12} />}
          onClick={() => {
            void doDelete(inv.id, inv.name || inv.id);
          }}
          aria-describedby="delete-confirm-note"
        >
          Confirm delete
        </Button>
        <Button variant="quiet" onClick={() => setConfirmDel(null)}>
          Cancel
        </Button>
      </div>
    ) : undefined;

  // The campaign leads the page: the campaign is the unit of work, and this
  // investigation is one part of it (owner, 2026-11-14). Under 640 px the
  // strip follows the brief, because it pushed the verdict to 64 percent of
  // the first screen of a phone (CI-42, decision E-14).
  const campaignEl = (space: string) => (
    <>
      <InvestigationCampaignStrip campaign={stripCampaign} className={`mx-auto max-w-workstation ${space}`} />
      {leftCampaign && (
        <InvestigationCampaignLeft
          campaign={leftCampaign}
          verdictChanged={frozenStrip?.verdict !== inv?.verdict}
          className={`mx-auto max-w-workstation ${space}`}
        />
      )}
    </>
  );

  return (
    <div ref={pageScrollRef} className={pageFrame('object')}>
      {/* The way back. The title of the page is the title of the brief, so
          this line states it only while no investigation shows (system-5). */}
      {/* The back row is one line of text tall, 12 px above the brief, as
          on every object page and on the skeleton of the page: the h1
          stands at one y before and after the load (review 2026-12-06,
          shell-w2). */}
      <div data-tour="investigation-header" className="mx-auto mb-3 flex min-h-5 max-w-workstation flex-wrap items-center gap-x-3 gap-y-1">
        <Link
          to={backTo}
          // The link means Back: the list opens at the place that the
          // analyst left (lib/pageScroll.ts, triage-x4).
          state={{ back: true }}
          className="flex flex-none items-center gap-1.5 whitespace-nowrap text-body text-dim transition-colors duration-120 ease-out hover:text-text"
        >
          {/* The back link names the page and no more, as on the hunt, the
              lead and the host page (seams 2026-12-06, S8). The link to
              another investigation adds "Previous" (E-13). */}
          <ChevronLeft size={13} /> {backLabel}
        </Link>
        {!inv && (
          <>
            <span className="text-ghost">/</span>
            {/* While the read runs, the h1 is the h1 of the skeleton below,
                at the y of the brief. */}
            {!(loading && !error) && (
              <h1 className="min-w-0 break-words text-body font-semibold" data-testid="investigation-page-title">
                {missing ? notFoundTitle('investigation') : 'Investigation'}
              </h1>
            )}
            {/* The address, while no investigation shows. The brief offers
                the id of the investigation in its menu. */}
            <DataToken testId="investigation-page-id" title="The investigation id" className="flex-none">
              {id}
            </DataToken>
          </>
        )}
      </div>
      {inv && inv.status !== 'investigating' && confirmDel === inv.id && (
        <DeleteScopeNote
          invId={inv.id}
          id="delete-confirm-note"
          className="mx-auto mb-3 max-w-workstation text-right text-meta text-text-2"
        />
      )}
      {delErr && (
        <PressError text={delErr} className="mx-auto mb-3 max-w-workstation text-meta text-danger" />
      )}
      {wide && campaignEl('mb-3')}


      {/* Only on the first load — never on a poll refresh (it would remount the
          page subtree, causing the flicker + scanline reset). */}
      {loading && !inv && !error && (
        <div className="mx-auto max-w-workstation">
          <ObjectSkeleton label="Loading investigation" back={false} />
        </div>
      )}
      {/* A 404 is an answer, not an incident: "this run doesn't exist" and "the
          grid is down" read identically when both render the alarm card.

          Gated on `!inv`, matching HostDetail and HuntDetail: this block and
          the investigation below are siblings, not a chain, so without it a
          failure arriving after the page was populated stacked an error card ON
          TOP of the report it was reporting the loss of. These states answer
          "the first load failed", and only that. */}
      {error && !inv && (
        <div className="mx-auto max-w-workstation">
          {isNotFound(error) ? (
            <NotFoundState
              what="investigation"
              id={id}
              backTo={backTo}
              backLabel={fromInvestigation ? 'Back to the previous investigation' : `Back to ${backLabel}`}
            />
          ) : (
            // A genuine outage is the one failure the analyst can act on: wait
            // a moment and ask again. Without this the card's only affordance
            // was a Details disclosure, leaving a browser reload as the way
            // forward — on the one detail screen of the three that never wired
            // the Retry the card already had. (NotFoundState above still has
            // none, deliberately: retrying a 404 fails again.)
            <ErrorState
              error={error}
              onRetry={() => void refresh()}
              label="this investigation"
            />
          )}
        </div>
      )}
      {/* The other half of the `!inv` gate above. Keeping the report on screen
          through a failure is right; saying NOTHING about the failure is not —
          the analyst goes on reading a report that may have moved on (a verdict
          applied in another tab, a run that finished) with no sign the refresh
          never landed. Non-destructive by construction: a strip above the
          report, and the report itself untouched.

          A run still investigating is still polled (pauseWhen only stops on a
          terminal status), so there the failed click is not the last word and
          the copy keeps the retry promise; on a finished run the poll loop is
          parked and the Refresh button really is the whole way forward. */}
      {inv && error && (
        <div className="mx-auto mb-3 max-w-workstation">
          <StaleNotice
            since={lastUpdated}
            onRefresh={() => void refresh()}
            reason="refresh-failed"
            retrying={inv.status === 'investigating'}
          />
        </div>
      )}
      {inv && (
        <div ref={reportRef} tabIndex={-1} className="outline-none">
          <Investigation
            inv={inv}
            layout="page"
            afterBrief={wide ? undefined : campaignEl('mt-4')}
            onReHunt={(newId) => {
              if (newId !== id) startedId = newId;
              navigate(`/investigation/${newId}`);
            }}
            onVerdictApplied={onVerdictApplied}
            menuItems={deleteItems}
            menuReplace={deleteConfirm}
            onCancelRun={
              inv.status === 'investigating' && !noCancel
                ? () => {
                    const runId = inv.id;
                    setCancellingId(runId);
                    void cancelHunt(runId)
                      .then(() => refresh())
                      .catch((e: unknown) =>
                        toast({ message: demoRefusal(e) ?? 'soc-ai could not cancel the investigation.', tone: 'danger' }),
                      )
                      .finally(() => setCancellingId((cur) => (cur === runId ? null : cur)));
                  }
                : undefined
            }
            cancelling={cancellingId === inv.id}
          />
        </div>
      )}
      {/* After a decision on this page, the next item that waits on the
          analyst (triage-5). */}
      {inv && <NextWaitsBar currentId={inv.id} />}
    </div>
  );
}
