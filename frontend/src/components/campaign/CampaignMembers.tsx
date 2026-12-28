import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  excludeFromCampaign,
  getCampaignExcludeScope,
  undoCampaignOverride,
  type CampaignDetail,
  type CampaignLink,
  type CampaignMember,
  type CampaignParty,
} from '../../lib/api';
import {
  AUTHORIZED_CHIP,
  AUTHORIZED_CHIP_TITLE,
  NEW_CHIP,
  NEW_CHIP_TITLE,
  EXCLUDE_ACTION,
  EXCLUDE_CONFIRM,
  EXCLUDE_SCOPE_FAILED,
  EXCLUDE_SCOPE_READING,
  excludeScopeWords,
  INCLUDED_CHIP,
  INCLUDED_CHIP_TITLE,
  LINK_ORDER,
  OUTSIDE_MARK,
  UNDO_ACTION,
  UNDO_INCLUDE_CONFIRM,
  VIEW_HUNT,
  linkLabel,
  linkPieces,
  memberTypeLabel,
  partyName,
  stageLabel,
} from '../../lib/campaignWords';
import { plural } from '../../lib/plural';
import { VerdictPill } from '../Badges';
import { UNKNOWN, UNKNOWN_TONE } from '../Kpi';
import { Panel, PanelHeader } from '../Panel';
import { useFormInPlace } from '../../lib/useInlineConfirmFocus';
import { useMediaQuery } from '../../lib/useMediaQuery';
import { RowConfirm } from './RowWrite';
import { Button } from '../ui/Button';
import { StateChip } from '../ui/Chip';
import { NavArrow } from '../ui/NavArrow';
import { SidewaysScroll } from '../ui/SidewaysScroll';
import { MemberImpact } from './MemberImpact';
import { selectionHolds, type CampaignSelection } from './selection';
import { runHref } from './shared';
import { UtcTime } from '../UtcTime';


/** The writes of the rows: the campaign, the answer of a write, and the
 *  investigations beyond the authorization. With none, the table has no
 *  column of actions. */
export interface MemberWrites {
  campaignId: number;
  onChanged: (next: CampaignDetail) => void;
  /** The investigations outside the authorization. */
  outside?: ReadonlySet<string>;
}

/** Tailwind's `sm` breakpoint. Under it each investigation is a block: the
 *  table was 786 px wide in a panel of 340 px, and the verdict was out of
 *  view (dogfood 1.6.3, CI-14). */
const TABLE_QUERY = '(min-width: 640px)';

const TH = 'px-2.5 py-2 text-left font-semibold';

type LinkFilter = CampaignLink | 'all';

/** The investigations of the campaign, with the link that made each one
 *  part of it and why. A campaign can hold sixty investigations and more, so
 *  a row of buttons filters the table by link. The investigations whose
 *  verdict differs have their own section.
 *
 *  A selection on a graphic shows only its investigations, under a line that
 *  names it and a button that clears it. The link buttons then count those
 *  investigations. `embedded` drops the panel and the title: a fold of the
 *  page holds them. */
export function CampaignMembers({
  members,
  parties,
  selection = null,
  onClearSelection,
  embedded = false,
  writes,
  fresh,
  newOnly = false,
  newWords,
  onShowAll,
}: {
  members: CampaignMember[];
  parties: CampaignParty[];
  selection?: CampaignSelection | null;
  onClearSelection?: () => void;
  embedded?: boolean;
  /** Exclude and Undo on each row. */
  writes?: MemberWrites;
  /** The investigations that are new since the earlier decision. Each row
   *  of one carries the chip "New". */
  fresh?: ReadonlySet<string>;
  /** Show only the new investigations, with any verdict. */
  newOnly?: boolean;
  /** The line over the table while it shows only the new investigations. */
  newWords?: string;
  onShowAll?: () => void;
}) {
  const [filter, setFilter] = useState<LinkFilter>('all');
  const table = useMediaQuery(TABLE_QUERY);
  // The new investigations are the rows of the control "Show the new
  // investigations": a new one whose verdict differs is one of them too, so
  // the count of the server and the rows are the same list.
  const rows = newOnly && fresh ? members.filter((m) => fresh.has(m.runId)) : members.filter((m) => !m.verdictDiffers);
  if (rows.length === 0) return null;
  const picked = selection ? rows.filter((m) => selectionHolds(selection, m)) : rows;

  const counts = new Map<CampaignLink, number>();
  for (const m of picked) counts.set(m.link, (counts.get(m.link) ?? 0) + 1);
  // The links in the engine's order, then a link a newer server sends.
  const links = [
    ...LINK_ORDER.filter((l) => counts.has(l)),
    ...[...counts.keys()].filter((l) => !LINK_ORDER.includes(l)),
  ];
  // A filter whose link left the campaign on a re-read shows every row.
  const active: LinkFilter = filter !== 'all' && !counts.has(filter) ? 'all' : filter;
  const shown = active === 'all' ? picked : picked.filter((m) => m.link === active);

  const names = Object.fromEntries(parties.map((p) => [p.machineKey, partyName(p)]));
  // A link sentence names the other investigation by its label, never by its id.
  const labels = Object.fromEntries(rows.map((m) => [m.runId, m.label]));
  // The investigations of the campaign as one value. An open Exclude confirm
  // reads its scope again when this value changes: an exclude, an include or
  // a new verdict changes what the next exclude does (X12, X18).
  const held = members
    .map((m) => `${m.runId}:${m.verdictDiffers ? 1 : 0}`)
    .sort()
    .join(' ');

  const button = (value: LinkFilter, label: string, count: number) => (
    <button
      key={value}
      type="button"
      aria-pressed={active === value}
      onClick={() => setFilter(value)}
      className={`rounded-chip border px-2 py-px text-micro ${
        active === value ? 'border-accent text-accent' : 'border-border-faint text-dim hover:text-text-2'
      }`}
    >
      {label}{' '}
      <span className="font-mono tabular-nums text-faint">{count.toLocaleString()}</span>
    </button>
  );

  const list = shown.map((m) => (
    <MemberRow
      key={m.runId}
      m={m}
      names={names}
      labels={labels}
      writes={writes}
      held={held}
      isNew={fresh?.has(m.runId) ?? false}
      block={!table}
    />
  ));

  const body = (
    <>
      {newOnly && (
        <div
          data-testid="members-new-only"
          className="flex flex-wrap items-center gap-x-3 gap-y-1.5 border-b border-border-faint bg-warn/5 px-4 py-2 text-body text-text-2"
        >
          <span className="break-words">{newWords ?? `Showing ${plural(rows.length, 'new investigation')}.`}</span>
          {onShowAll && (
            <Button onClick={onShowAll}>Show all investigations</Button>
          )}
        </div>
      )}
      {selection && (
        <div
          data-testid="members-selection"
          className="flex flex-wrap items-center gap-x-3 gap-y-1.5 border-b border-border-faint bg-accent/5 px-4 py-2 text-body text-text-2"
        >
          <span className="break-words">
            {`Showing ${picked.length.toLocaleString()} of ${plural(rows.length, 'investigation')}: ${selection.label}.`}
          </span>
          {onClearSelection && (
            <Button onClick={onClearSelection}>Show all investigations</Button>
          )}
        </div>
      )}
      <div
        role="group"
        aria-label="Filter by link"
        data-testid="members-filter"
        className="flex flex-wrap items-center gap-1.5 border-b border-border-faint px-4 py-2"
      >
        {button('all', 'All', picked.length)}
        {links.map((l) => button(l, linkLabel(l), counts.get(l) ?? 0))}
      </div>
      {table ? (
        // The confirm of a row is sticky, so the box is no size container.
        <SidewaysScroll label="Investigations" sizeContainer={false}>
        <table data-testid="campaign-members" className="w-full text-body">
          <thead className="label-caps border-b border-border bg-surface-2">
            <tr>
              <th scope="col" className="px-4 py-2 text-left font-semibold">
                Event time
              </th>
              <th scope="col" className={TH}>
                Type
              </th>
              <th scope="col" className={TH}>
                Investigation
              </th>
              {/* The verdict cell holds the impact and the stage. Two columns
                  that were empty on most rows took the width of the link,
                  and the table ran past the panel at 1100 px (review
                  2026-12-05, objects-8). */}
              <th scope="col" className={TH}>
                Verdict
              </th>
              <th scope="col" className="px-4 py-2 text-left font-semibold">
                Link
              </th>
            </tr>
          </thead>
          <tbody>{list}</tbody>
        </table>
        </SidewaysScroll>
      ) : (
        <ul data-testid="campaign-members" aria-label="Investigations" className="text-body">
          {list}
        </ul>
      )}
    </>
  );
  if (embedded) return body;
  return (
    <Panel>
      <PanelHeader title="Investigations" />
      {body}
    </Panel>
  );
}

function MemberRow({
  m,
  names,
  labels,
  writes,
  held,
  isNew = false,
  block = false,
}: {
  m: CampaignMember;
  names: Record<string, string>;
  labels: Record<string, string>;
  writes?: MemberWrites;
  /** The investigations of the campaign as one value: the scope of an
   *  exclude is the scope of this campaign content only. */
  held: string;
  /** The event of the investigation is after the earlier decision. */
  isNew?: boolean;
  /** A block of a list in a narrow window, else a row of the table. */
  block?: boolean;
}) {
  const [confirming, setConfirming] = useState(false);
  const form = useFormInPlace(confirming, () => setConfirming(false));
  const outside = writes?.outside?.has(m.runId) ?? false;
  const included = m.included === true || m.link === 'included';
  // The confirm of an exclude states when the campaign is then withdrawn
  // (w1). The server reads the scope by a dry run of the rebuild. A failed
  // read says that the exclude can withdraw the campaign, and holds the
  // press no longer (X8).
  // The confirm reads again when the campaign changes under it, and holds
  // the press for that read: the answer of an older campaign is no answer.
  const [scope, setScope] = useState<{ note: string | null; reading: boolean }>({ note: null, reading: false });
  const campaignId = writes?.campaignId;
  const readsScope = confirming && !included && campaignId !== undefined;
  useEffect(() => {
    if (!readsScope || campaignId === undefined) return;
    let live = true;
    setScope({ note: null, reading: true });
    getCampaignExcludeScope(campaignId, m.runId)
      .then((s) => live && setScope({ note: excludeScopeWords(s), reading: false }))
      .catch(() => live && setScope({ note: EXCLUDE_SCOPE_FAILED, reading: false }));
    return () => {
      live = false;
    };
  }, [readsScope, campaignId, m.runId, held]);
  const time = m.eventAt ? <UtcTime iso={m.eventAt} /> : <span className={UNKNOWN_TONE}>{UNKNOWN}</span>;
  const name = (
    <>
      <Link to={runHref(m.runId)} className="break-words text-accent hover:underline">
        {m.label}
      </Link>
      {(m.authorized || included || outside || isNew) && (
        <div className="mt-1 flex flex-wrap gap-1.5">
          {isNew && (
            <StateChip tone="waits" testId="member-new" title={NEW_CHIP_TITLE}>
              {NEW_CHIP}
            </StateChip>
          )}
          {m.authorized && (
            <StateChip tone="neutral" testId="member-authorized" title={AUTHORIZED_CHIP_TITLE}>
              {AUTHORIZED_CHIP}
            </StateChip>
          )}
          {included && (
            <StateChip tone="info" testId="member-included" title={INCLUDED_CHIP_TITLE}>
              {INCLUDED_CHIP}
            </StateChip>
          )}
          {outside && (
            <StateChip tone="threat" testId="member-outside">
              {OUTSIDE_MARK}
            </StateChip>
          )}
        </div>
      )}
    </>
  );
  // The row actions on one line: the hunt of a finding, then the quiet
  // write. Exclude sat alone under each title (objects-8).
  const actions = ((m.kind === 'finding' && m.huntId) || (writes && !confirming)) && (
    <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1">
      {m.kind === 'finding' && m.huntId && (
        <NavArrow to={`/hunts/${encodeURIComponent(m.huntId)}`}>{VIEW_HUNT}</NavArrow>
      )}
      {writes && !confirming && (
        <Button
          ref={form.openerRef}
          variant="quiet"
          // The quiet button aligns its word with the title when it
          // leads the line.
          className={m.kind === 'finding' && m.huntId ? undefined : '-ml-2.5'}
          data-testid={included ? 'member-undo' : 'member-exclude'}
          onClick={() => setConfirming(true)}
          aria-label={`${included ? UNDO_ACTION : EXCLUDE_ACTION}: ${m.label}`}
        >
          {included ? UNDO_ACTION : EXCLUDE_ACTION}
        </Button>
      )}
    </div>
  );
  const verdict = (
    <>
      <VerdictPill verdict={m.verdict} showConf={false} />
      {m.impact && <MemberImpact impact={m.impact} stage={m.stage} />}
      <span data-testid="member-stage" className="text-meta text-text-2 empty:hidden">
        {m.stage ? stageLabel(m.stage) : ''}
      </span>
    </>
  );
  const link = (
    <>
      <div className="font-medium text-text">{linkLabel(m.link)}</div>
      <LinkSentence m={m} names={names} labels={labels} />
    </>
  );
  const confirm = writes && confirming && (
    <RowConfirm
      testId={included ? 'member-undo-confirm' : 'member-exclude-confirm'}
      sentence={included ? UNDO_INCLUDE_CONFIRM : EXCLUDE_CONFIRM}
      action={included ? UNDO_ACTION : EXCLUDE_ACTION}
      needsReason={!included}
      note={included ? null : scope.reading ? EXCLUDE_SCOPE_READING : scope.note}
      hold={!included && scope.reading}
      write={(reason) =>
        included
          ? undoCampaignOverride(writes.campaignId, m.runId)
          : excludeFromCampaign(writes.campaignId, { runId: m.runId, reason })
      }
      onDone={(next) => {
        setConfirming(false);
        writes.onChanged(next);
      }}
      form={form}
    />
  );
  if (block) {
    return (
      <li
        data-testid={`member-${m.runId}`}
        data-link={m.link}
        className="border-b border-border-faint px-4 py-3 last:border-b-0"
      >
        {name}
        <div className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-1">{verdict}</div>
        <div className="mt-1.5 flex flex-wrap gap-x-2.5 text-meta text-text-2">
          <span className="font-mono">{time}</span>
          <span>{memberTypeLabel(m.kind)}</span>
        </div>
        <div className="mt-1.5">{link}</div>
        {actions}
        {confirm && <div className="mt-2">{confirm}</div>}
      </li>
    );
  }
  return (
    <>
      <tr
        data-testid={`member-${m.runId}`}
        data-link={m.link}
        className={`align-top ${confirming ? '' : 'border-b border-border-faint last:border-b-0'}`}
      >
        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-meta text-text-2">{time}</td>
        <td className="px-2.5 py-2.5 text-text-2">{memberTypeLabel(m.kind)}</td>
        <td className="min-w-[11rem] px-2.5 py-2.5">
          {name}
          {actions}
        </td>
        <td className="px-2.5 py-2.5">
          <div className="flex flex-col items-start gap-1">{verdict}</div>
        </td>
        <td className="min-w-[14rem] px-4 py-2.5">{link}</td>
      </tr>
      {confirm && (
        <tr className="border-b border-border-faint last:border-b-0">
          <td colSpan={5} className="px-4 pb-2.5">
            {/* The table can be wider than the panel. The confirm holds to the
                left edge of the view, so no part of it scrolls out of sight. */}
            <div className="sticky left-[15px] max-w-[40rem]">{confirm}</div>
          </td>
        </tr>
      )}
    </>
  );
}

/** The link sentence of a row (W5). The id of the other investigation is
 *  behind its link, and the id of a shared connection is in the hover of the
 *  sentence. */
function LinkSentence({
  m,
  names,
  labels,
}: {
  m: CampaignMember;
  names: Record<string, string>;
  labels: Record<string, string>;
}) {
  const p = linkPieces(m, names, labels);
  return (
    <div data-testid="member-link-sentence" title={p.title} className="mt-0.5 text-meta text-dim [overflow-wrap:anywhere]">
      {p.before}
      {p.other &&
        (p.other.runId ? (
          <Link
            data-testid="member-link-other"
            to={runHref(p.other.runId)}
            className="text-text-2 hover:text-accent hover:underline"
          >
            {p.other.words}
          </Link>
        ) : (
          p.other.words
        ))}
      {p.after}
    </div>
  );
}
