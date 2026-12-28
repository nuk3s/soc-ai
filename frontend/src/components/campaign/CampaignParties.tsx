import { EyeOff } from 'lucide-react';
import { Link } from 'react-router-dom';
import type { CampaignParty } from '../../lib/api';
import {
  BEYOND_MARK,
  OPEN_IN_INVESTIGATIONS,
  OPEN_IN_INVESTIGATIONS_TITLE,
  NO_AGENT_NOTE,
  coverageSentence,
  coverageWord,
  joinLabel,
  partyName,
  roleLabel,
} from '../../lib/campaignWords';
import { UNKNOWN, UNKNOWN_TONE } from '../Kpi';
import { Panel, PanelHeader } from '../Panel';
import { PartyLink } from './shared';
import { SidewaysScroll } from '../ui/SidewaysScroll';
import { UtcTime } from '../UtcTime';

const TH = 'px-2.5 py-2 text-left font-semibold';

/** The actors and the targets, actors first, each with its addresses, the
 *  record that ties the addresses to the machine, and what soc-ai can read on
 *  it. A machine with no agent states that soc-ai cannot read processes or
 *  files on it. `embedded` drops the panel and the title: a fold of the page
 *  holds them. `investigationsHref` adds the link "Open in Investigations"
 *  under the table: the list with the filter of the campaign (CB5). */
export function CampaignParties({
  parties,
  embedded = false,
  investigationsHref,
}: {
  parties: CampaignParty[];
  embedded?: boolean;
  investigationsHref?: string;
}) {
  if (parties.length === 0) return null;
  const ordered = [
    ...parties.filter((p) => p.role === 'actor'),
    ...parties.filter((p) => p.role !== 'actor'),
  ];
  // The column Addresses repeats the column Name when each machine has no
  // name and one address. The fold showed the same value twice in each row
  // (walk 3, objects-x13), so the column goes.
  const addresses = !ordered.every((p) => p.addresses.length === 1 && partyName(p) === p.addresses[0]);
  const body = (
    <>
      <SidewaysScroll label="Machines">
      <table data-testid="campaign-parties" className="w-full text-body">
        <thead className="label-caps border-b border-border bg-surface-2">
          <tr>
            <th scope="col" className="px-4 py-2 text-left font-semibold">
              Name
            </th>
            <th scope="col" className={TH}>
              Role
            </th>
            {addresses && (
              <th scope="col" className={TH}>
                Addresses
              </th>
            )}
            <th scope="col" className={TH}>
              Address source
            </th>
            <th scope="col" className={TH}>
              Coverage
            </th>
            <th scope="col" className={TH}>
              First event
            </th>
            <th scope="col" className={TH}>
              Last event
            </th>
            <th scope="col" className="px-4 py-2 text-right font-semibold">
              Investigations
            </th>
          </tr>
        </thead>
        <tbody>
          {ordered.map((p) => (
            <PartyRow key={p.machineKey} p={p} addresses={addresses} />
          ))}
        </tbody>
      </table>
      </SidewaysScroll>
      {ordered.some((p) => !p.hasAgent) && (
        <p data-testid="campaign-parties-no-agent" className="border-t border-border-faint px-4 py-2 text-meta text-dim">
          {NO_AGENT_NOTE}
        </p>
      )}
      {investigationsHref && (
        <div className="border-t border-border-faint px-4 py-2 text-body">
          <Link
            data-testid="campaign-open-investigations"
            to={investigationsHref}
            title={OPEN_IN_INVESTIGATIONS_TITLE}
            className="font-semibold text-accent hover:underline"
          >
            {OPEN_IN_INVESTIGATIONS}
          </Link>
        </div>
      )}
    </>
  );
  if (embedded) return body;
  return (
    <Panel>
      <PanelHeader title="Machines" />
      {body}
    </Panel>
  );
}

function PartyRow({ p, addresses }: { p: CampaignParty; addresses: boolean }) {
  const time = (iso: string | null) =>
    iso ? <UtcTime iso={iso} seconds={false} /> : <span className={UNKNOWN_TONE}>{UNKNOWN}</span>;
  return (
    <tr
      data-testid={`party-${p.machineKey}`}
      className="border-b border-border-faint align-top last:border-b-0"
    >
      <td className="px-4 py-2.5">
        <PartyLink party={p} className="font-semibold" />
        {p.role === 'target' && p.beyond && (
          <span
            data-testid="party-beyond"
            className="ml-2 inline-flex whitespace-nowrap rounded-chip bg-surface-3 px-1.5 text-meta text-text-2"
          >
            {BEYOND_MARK}
          </span>
        )}
      </td>
      <td className="px-2.5 py-2.5 text-text-2">{roleLabel(p.role)}</td>
      {addresses && (
        <td className="px-2.5 py-2.5 font-mono text-meta text-text-2">
          {p.addresses.length > 0 ? (
            p.addresses.map((a) => (
              // An IPv4 address stays on one line. Only an IPv6 address is long
              // enough to need a break.
              <div key={a} className={a.includes(':') ? 'break-all' : 'whitespace-nowrap'}>
                {a}
              </div>
            ))
          ) : (
            <span className={UNKNOWN_TONE}>{UNKNOWN}</span>
          )}
        </td>
      )}
      <td className="px-2.5 py-2.5 text-text-2">
        {p.join ? joinLabel(p.join) : <span className={UNKNOWN_TONE}>{UNKNOWN}</span>}
      </td>
      <td data-testid="party-coverage" title={coverageSentence(p)} className="whitespace-nowrap px-2.5 py-2.5 text-text-2">
        {!p.hasAgent && <EyeOff size={13} aria-hidden className="mr-1.5 inline-block align-[-2px] text-dim" />}
        {coverageWord(p)}
      </td>
      <td className="px-2.5 py-2.5 font-mono text-meta text-text-2">{time(p.firstEvent)}</td>
      <td className="px-2.5 py-2.5 font-mono text-meta text-text-2">{time(p.lastEvent)}</td>
      <td className="px-4 py-2.5 text-right font-mono">{p.memberRuns.toLocaleString()}</td>
    </tr>
  );
}
