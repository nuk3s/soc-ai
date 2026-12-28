import { useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import type { CampaignDetail } from '../../lib/api';
import { useSession } from '../../shell/Session';
import { AttackGraph } from './AttackGraph';
import { AuthorizeCampaignDialog } from './AuthorizeCampaignDialog';
import {
  ACTIVITY_FOLD_TITLE,
  BEYOND_TITLE,
  EXCLUDED_TITLE,
  FINDINGS_FOLD_DETAIL,
  FOLD_WAITS_DECISION,
  LEADS_HUNTS_TITLE,
  foldNeedsMoreInfo,
  foldOpenLeads,
  foldWaitsOnYou,
  activityWords,
  alertsFoldDetail,
  heldInvestigations,
  lastActivityOf,
  leadsHuntsDetail,
  listedChanges,
  showingNewWords,
  sinceBandWords,
} from '../../lib/campaignWords';
import { CampaignActivity } from './CampaignActivity';
import { CampaignAlerts, distinctRules } from './CampaignAlerts';
import { BeyondSummary, CampaignBeyond, waitingBeyond } from './CampaignBeyond';
import { seesAdminControls } from '../../lib/adminRead';
import { decisionState } from '../../lib/campaignDecision';
import { useCampaignScroll } from '../../lib/campaignScroll';
import { isOneAlert } from '../../lib/campaignStory';
import { CampaignChanges } from './CampaignChanges';
import { CampaignExcluded } from './CampaignExcluded';
import { CampaignFindings, findingRows } from './CampaignFindings';
import { CampaignHeader } from './CampaignHeader';
import { CampaignLeadsHunts } from './CampaignLeadsHunts';
import { CampaignMembers } from './CampaignMembers';
import { CampaignParties } from './CampaignParties';
import { CampaignRelated } from './CampaignRelated';
import { CampaignTimeline } from './CampaignTimeline';
import { CampaignVerdictsDiffer } from './CampaignVerdictsDiffer';
import { CloseCampaignDialog } from './CloseCampaignDialog';
import { DetectionRecord } from './DetectionRecord';
import { Fold, FoldPanel } from './Fold';
import { OpenCaseDialog } from './OpenCaseDialog';
import { StageLadder } from './StageLadder';
import { selectionKeepsAll, type CampaignSelection } from './selection';

type FoldName =
  | 'beyond'
  | 'activity'
  | 'alerts'
  | 'findings'
  | 'leadsHunts'
  | 'machines'
  | 'related'
  | 'differ'
  | 'detection'
  | 'investigations'
  | 'excluded'
  | 'changes';

const FOLD_NAMES: readonly FoldName[] = [
  'beyond',
  'activity',
  'alerts',
  'findings',
  'leadsHunts',
  'machines',
  'related',
  'differ',
  'detection',
  'investigations',
  'excluded',
  'changes',
];

/** The open folds of the address `?open=a,b`, or null when the address
 *  names none: the page then opens its default folds. */
export function openFromSearch(raw: string | null): Record<FoldName, boolean> | null {
  if (raw === null) return null;
  const names = new Set(raw.split(',').map((n) => n.trim()));
  return Object.fromEntries(FOLD_NAMES.map((n) => [n, names.has(n)])) as Record<FoldName, boolean>;
}

/** The value of `?open=` for a set of open folds. */
export function openToSearch(open: Record<FoldName, boolean>): string {
  return FOLD_NAMES.filter((n) => open[n]).join(',');
}

/** One campaign, graphical first: the timeline, the attack graph and the stage
 *  ladder state the campaign. A campaign of one alert shows the attack graph
 *  alone, see `isOneAlert`. The folds under them hold the tables. The first
 *  fold lists the investigations beyond the authorization, the one alarm of an
 *  authorized campaign, and it starts open. The alerts, the machines and the
 *  changes follow: a reader looks for them first, and they stood at the end
 *  of the page (panel of 1.6.2, O8). Then come the activity, the findings, the
 *  leads and the hunts, the related candidates, the verdicts that differ, the
 *  detection record, the investigations and the excluded investigations. The
 *  Investigations fold starts open on a campaign that waits and on a campaign
 *  of one alert, and the Excluded fold on a withdrawn campaign. Each other
 *  fold starts closed. A fold with nothing to show does not render.
 *  `FOLD_NAMES` keeps its own order, because it orders the address.
 *
 *  A machine or an arrow picked on the attack graph opens the Alerts fold. A
 *  mark picked on the timeline opens the Investigations fold. The page then
 *  scrolls the fold into view. With no Alerts fold, a machine or an arrow
 *  opens the Investigations fold. A cleared pick leaves the fold open. */
export function CampaignView({
  campaign,
  onDecided = () => {},
}: {
  campaign: CampaignDetail;
  /** A close, a case or an Open again landed: the answer is the campaign after it. */
  onDecided?: (next: CampaignDetail) => void;
}) {
  const [closing, setClosing] = useState(false);
  const [authorizing, setAuthorizing] = useState(false);
  const [casing, setCasing] = useState(false);
  // The server holds the admin rule. A session the console cannot read keeps
  // the button, as the dialog of an investigation does.
  const { me } = useSession();
  // The demo shows the control, and the press shows the demo note.
  const canAuthorize = !me || seesAdminControls(me.role);
  const [selection, setSelection] = useState<CampaignSelection | null>(null);
  const [target, setTarget] = useState<FoldName | null>(null);
  // True while the table shows only the investigations that are new since
  // the earlier decision (SD3).
  const [newOnly, setNewOnly] = useState(false);
  // The open folds live in the address (`?open=`), written with replace, so
  // a visit to an investigation and Back gives the same folds (review
  // 2026-12-05, objects-5). With no `?open=`, the fold of the investigations
  // beyond the authorization starts open: it is the one alarm of an
  // authorized campaign. On a withdrawn campaign the Excluded fold holds the
  // record of the exclusions, so it starts open too.
  const [params, setParams] = useSearchParams();
  // The defaults are read once, at the mount. A close, a case or a reopen
  // that a refetch brings changed the state of the decision, and the
  // Investigations fold closed or opened under the analyst (review
  // 2026-12-06, objects-r3). The fold still starts open on a campaign that
  // waits (review 2026-12-05, objects-8). It also starts open on a campaign of
  // one alert, in each state of the decision: the page then has no stage
  // ladder, and the row holds the link to the evidence (panel of 1.6.2, O8).
  const [defaults] = useState<Record<FoldName, boolean>>(() => ({
    ...(Object.fromEntries(FOLD_NAMES.map((n) => [n, false])) as Record<FoldName, boolean>),
    beyond: true,
    excluded: campaign.status === 'withdrawn',
    investigations: decisionState(campaign) === 'waits' || isOneAlert(campaign),
  }));
  const open = openFromSearch(params.get('open')) ?? defaults;
  const setOpen = (next: (o: Record<FoldName, boolean>) => Record<FoldName, boolean>) => {
    const value = openToSearch(next(open));
    setParams(
      (p) => {
        const q = new URLSearchParams(p);
        q.set('open', value);
        return q;
      },
      { replace: true },
    );
  };
  const scrollRef = useCampaignScroll(campaign.id, true);
  const alertsRef = useRef<HTMLDivElement>(null);
  const beyondRef = useRef<HTMLDivElement>(null);
  const investigationsRef = useRef<HTMLDivElement>(null);
  const d = campaign;
  const closed = d.status === 'merged' || d.status === 'withdrawn';
  const oneAlert = isOneAlert(d);
  // A server of an earlier release sends no events.
  const pairs = d.events?.pairs ?? [];
  const rules = distinctRules(pairs);
  const findings = findingRows(d.members).length;

  const toggle = (name: FoldName) => setOpen((o) => ({ ...o, [name]: !o[name] }));
  const select = (next: CampaignSelection | null) => {
    // A selection that removes no row selects nothing (walk 4, objects-y5).
    if (next && selectionKeepsAll(next, d.members, pairs)) return;
    setSelection(next);
    if (!next) return;
    setNewOnly(false);
    const fold: FoldName = next.kind !== 'runs' && rules > 0 ? 'alerts' : 'investigations';
    setTarget(fold);
    setOpen((o) => (o[fold] ? o : { ...o, [fold]: true }));
  };
  // The effect runs after the render that opened the fold, so the scroll
  // reaches the table. A runtime with no scrollIntoView skips the scroll.
  useEffect(() => {
    if (!selection || !target) return;
    const el = (target === 'alerts' ? alertsRef : investigationsRef).current;
    if (el && typeof el.scrollIntoView === 'function') {
      el.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }
  }, [selection, target]);
  // The control "Show the new investigations" opens the fold; the effect runs
  // after the render that opened it, so the scroll reaches the table.
  useEffect(() => {
    if (!newOnly) return;
    const el = investigationsRef.current;
    if (el && typeof el.scrollIntoView === 'function') el.scrollIntoView({ block: 'start', behavior: 'smooth' });
  }, [newOnly]);

  const memberRows = heldInvestigations(d.members);
  const differ = d.members.length - memberRows;
  const { needsMoreInfo, sessions, named, falsePositiveFromTargets } = d.related;
  // The false positive line is a count of alerts that are no candidates, so
  // it adds nothing to the count of the fold. It still opens the fold.
  // An earlier server sends no leads and no hunts.
  const leads = d.leads ?? [];
  const hunts = d.hunts ?? [];
  const ownLeads = leads.filter((l) => !l.related).length;
  const relatedLeads = leads.length - ownLeads;
  const relatedCount = needsMoreInfo.length + relatedLeads + sessions.length + named.length;
  const hasRelated = relatedCount > 0 || falsePositiveFromTargets > 0;
  const clear = () => setSelection(null);
  // The acts of people on the investigations stand in the fold Changes too.
  const changeCount = listedChanges(d.changes ?? []).length + (d.memberActions?.length ?? 0);
  const beyond = d.beyond ?? [];
  const excluded = d.excluded ?? [];
  // A server of an earlier release has no route for Exclude and Include: it
  // sends no list of excluded investigations, so the rows offer no write.
  const writes = d.excluded !== undefined ? { campaignId: d.id, onChanged: onDecided } : undefined;
  const outsideIds = new Set(beyond.map((b) => b.runId));
  const labels = Object.fromEntries(
    [...d.members, ...beyond, ...excluded, ...d.related.needsMoreInfo].map((r) => [r.runId, r.label]),
  );
  // The investigations that are new since the earlier decision, from the
  // one reader of the server. The control opens exactly these rows.
  const since = d.sinceDecision ?? null;
  const fresh = new Set(since?.runIds ?? []);
  const showNew = () => {
    setSelection(null);
    setNewOnly(true);
    setOpen((o) => (o.investigations ? o : { ...o, investigations: true }));
  };
  const showBeyond = () => {
    setOpen((o) => (o.beyond ? o : { ...o, beyond: true }));
    const el = beyondRef.current;
    if (el && typeof el.scrollIntoView === 'function') el.scrollIntoView({ block: 'start', behavior: 'smooth' });
  };

  return (
    <div ref={scrollRef} data-testid="campaign-view" className="flex flex-col gap-6">
      <CampaignHeader
        campaign={d}
        onCloseRequest={() => setClosing(true)}
        onDecided={onDecided}
        onAuthorizeRequest={() => setAuthorizing(true)}
        onCaseRequest={() => setCasing(true)}
        canAuthorize={canAuthorize}
        onShowBeyond={beyond.length > 0 ? showBeyond : undefined}
        onShowNew={fresh.size > 0 ? showNew : undefined}
      />
      <CloseCampaignDialog campaign={d} open={closing} onClose={() => setClosing(false)} onClosed={onDecided} />
      <AuthorizeCampaignDialog
        campaign={d}
        open={authorizing}
        onClose={() => setAuthorizing(false)}
        onAuthorized={onDecided}
      />
      <OpenCaseDialog campaign={d} open={casing} onClose={() => setCasing(false)} onOpened={onDecided} />
      {!closed && (
        <>
          {/* The order of the page (design refresh 2026-11-22): the picture
              follows the bottom line. The timeline leads at the full width,
              then the attack graph. The stage ladder holds the proof of each
              stage and sits under the two charts. One alert gives one mark
              and one step, so the graph stands alone. */}
          {!oneAlert && (
            <div data-tour="campaign-timeline" className="empty:hidden">
              <CampaignTimeline
                events={d.events}
                members={d.members}
                parties={d.parties}
                ladder={d.ladder}
                changes={d.changes}
                authorization={d.authorization}
                selection={selection}
                onSelect={select}
                answer={d.answers?.[0] ?? null}
                since={since ? { boundary: since.boundary, words: sinceBandWords(since) } : null}
              />
            </div>
          )}
          <div data-tour="campaign-graph" className="empty:hidden">
            <AttackGraph
              parties={d.parties}
              edges={d.graph?.edges ?? []}
              related={d.related}
              members={d.members}
              pairs={pairs}
              selection={selection}
              onSelect={select}
              authorization={d.authorization}
              outside={beyond}
            />
          </div>
          {!oneAlert && (
            <div data-tour="campaign-ladder">
              <StageLadder ladder={d.ladder} />
            </div>
          )}
        </>
      )}
      {/* The folds read as one panel with dividers (review 2026-12-05,
          objects-8). Each fold that holds work states it in amber. */}
      <FoldPanel testId="campaign-folds">
        {!closed && (
          <>
            {beyond.length > 0 && (
              <Fold
                title={BEYOND_TITLE}
                count={beyond.length}
                open={open.beyond}
                onToggle={() => toggle('beyond')}
                testId="fold-beyond"
                foldRef={beyondRef}
                tone="danger"
                waits={foldWaitsOnYou(waitingBeyond(beyond).length)}
              >
                <BeyondSummary beyond={beyond} />
                <CampaignBeyond beyond={beyond} parties={d.parties} />
              </Fold>
            )}
            {rules > 0 && (
              <Fold
                title="Alerts"
                count={null}
                detail={alertsFoldDetail(d.events)}
                open={open.alerts}
                onToggle={() => toggle('alerts')}
                testId="fold-alerts"
                foldRef={alertsRef}
              >
                <CampaignAlerts
                  pairs={pairs}
                  parties={d.parties}
                  selection={selection}
                  onClearSelection={clear}
                  period={{ from: d.firstEvent, to: lastActivityOf(d) }}
                  readAt={d.events?.readAt}
                  listed={Object.values(labels)}
                />
              </Fold>
            )}
            {d.parties.length > 0 && (
              <Fold
                title="Machines"
                count={d.parties.length}
                open={open.machines}
                onToggle={() => toggle('machines')}
                testId="fold-machines"
              >
                <CampaignParties
                  parties={d.parties}
                  embedded
                  investigationsHref={memberRows > 0 ? `/investigations?campaign=${d.id}&range=all` : undefined}
                />
              </Fold>
            )}
          </>
        )}
        {/* A withdrawn campaign keeps its changes as a record (range walk
            2026-11-22, w1, Y1). A merged campaign names the campaign that
            holds its activity. */}
        {d.status !== 'merged' && changeCount > 0 && (
          <Fold
            title="Changes"
            count={changeCount}
            open={open.changes}
            onToggle={() => toggle('changes')}
            testId="fold-changes"
          >
            <CampaignChanges
              changes={d.changes ?? []}
              actions={d.memberActions ?? []}
              labels={labels}
              members={d.excluded !== undefined ? new Set(d.members.map((m) => m.runId)) : undefined}
              excluded={d.excluded !== undefined ? new Set(excluded.map((e) => e.runId)) : undefined}
            />
          </Fold>
        )}
        {/* The labeled facts of the activity and the order of events
            (walk 2026-12-06, objects-w4). The fold starts closed: the
            timeline and the graph state the activity. A merged campaign
            shows no fold: the campaign that holds it states the activity. */}
        {d.status !== 'merged' && (
        <Fold
          title={ACTIVITY_FOLD_TITLE}
          count={null}
          detail={activityWords(d) || undefined}
          open={open.activity}
          onToggle={() => toggle('activity')}
          testId="fold-activity"
          tour="campaign-order"
        >
          <CampaignActivity campaign={d} />
        </Fold>
        )}
        {!closed && (
          <>
            {findings > 0 && (
              <Fold
                title="Findings"
                count={findings}
                detail={FINDINGS_FOLD_DETAIL}
                open={open.findings}
                onToggle={() => toggle('findings')}
                testId="fold-findings"
              >
                <CampaignFindings members={d.members} />
              </Fold>
            )}
            {(ownLeads > 0 || hunts.length > 0) && (
              <Fold
                title={LEADS_HUNTS_TITLE}
                count={null}
                detail={leadsHuntsDetail(ownLeads, hunts.length)}
                // A lead of the campaign waits on the decision on the campaign,
                // so a decided campaign has no lead that waits (panel, L10).
                waits={
                  decisionState(d) === 'waits'
                    ? foldOpenLeads(leads.filter((l) => !l.related && l.state === 'open').length)
                    : null
                }
                open={open.leadsHunts}
                onToggle={() => toggle('leadsHunts')}
                testId="fold-leads-hunts"
              >
                <CampaignLeadsHunts
                  leads={leads}
                  hunts={hunts}
                  changes={d.changes ?? []}
                  firstEvent={d.firstEvent}
                  lastEvent={lastActivityOf(d)}
                  answers={d.answers ?? []}
                  decided={!['waits', 'unknown'].includes(decisionState(d))}
                />
              </Fold>
            )}
            {hasRelated && (
              <Fold
                title="Related, not proven"
                // The fold can hold only the line of the false positive alerts: it then states no count.
                count={relatedCount > 0 ? relatedCount : null}
                waits={foldNeedsMoreInfo(needsMoreInfo.length)}
                open={open.related}
                onToggle={() => toggle('related')}
                testId="fold-related"
              >
                <CampaignRelated related={d.related} leads={leads} embedded writes={writes} />
              </Fold>
            )}
            {differ > 0 && (
              <Fold
                title="Verdicts that differ"
                count={differ}
                open={open.differ}
                onToggle={() => toggle('differ')}
                testId="fold-differ"
              >
                <CampaignVerdictsDiffer members={d.members} writes={writes} embedded />
              </Fold>
            )}
            {d.detection.length > 0 && (
              <Fold
                title="Detection record"
                count={null}
                open={open.detection}
                onToggle={() => toggle('detection')}
                testId="fold-detection"
              >
                <DetectionRecord detection={d.detection} embedded />
              </Fold>
            )}
            {(memberRows > 0 || (newOnly && fresh.size > 0)) && (
              <Fold
                title="Investigations"
                count={memberRows}
                waits={decisionState(d) === 'waits' ? FOLD_WAITS_DECISION : null}
                open={open.investigations}
                onToggle={() => toggle('investigations')}
                testId="fold-investigations"
                foldRef={investigationsRef}
              >
                <CampaignMembers
                  members={d.members}
                  parties={d.parties}
                  selection={selection}
                  onClearSelection={clear}
                  embedded
                  writes={writes ? { ...writes, outside: outsideIds } : undefined}
                  fresh={fresh}
                  newOnly={newOnly && fresh.size > 0}
                  newWords={since ? showingNewWords(since) : undefined}
                  onShowAll={() => setNewOnly(false)}
                />
              </Fold>
            )}
          </>
        )}
        {/* A withdrawn campaign keeps its excluded investigations as a
            record, with no Include (range walk 2026-11-22, w1, Y1). */}
        {d.status !== 'merged' && writes && excluded.length > 0 && (
          <Fold
            title={EXCLUDED_TITLE}
            count={excluded.length}
            open={open.excluded}
            onToggle={() => toggle('excluded')}
            testId="fold-excluded"
          >
            <CampaignExcluded
              excluded={excluded}
              campaignId={d.id}
              onChanged={onDecided}
              record={d.status === 'withdrawn'}
            />
          </Fold>
        )}
      </FoldPanel>
    </div>
  );
}
