// The peer diagram on the host page: who this machine talks to, how much, and
// which peers an alert names. lib/peerGraph.ts shapes the data and
// components/Graph.tsx draws it. Graph.tsx states the library choice.
//
// The host page shows this diagram at once, so it imports Graph directly. The
// investigation graph in EntityGraph.tsx loads Graph on demand instead,
// because the Alerts page carries the investigation drawer.

import { useMemo } from 'react';
import { Link } from 'react-router-dom';
import { entityHref, guessEntityType } from '../lib/entityPath';
import { peerGraphView, type PeerGraphSubject } from '../lib/peerGraph';
import { plural } from '../lib/plural';
import type { HostPeer } from '../lib/types';
import { Graph } from './Graph';

/** The peers as text, under the map. The map fits its box, so its labels were
 *  4 px high at 390 px (WK-04). A window of 480 px or more shows the map only. */
function PeerList({ ip, peers }: { ip: string; peers: HostPeer[] }) {
  const others = peers.filter((p) => p.ip !== ip);
  if (others.length === 0) return null;
  return (
    <ul
      data-testid="peer-list"
      aria-label="Peers"
      className="divide-y divide-border-faint border-t border-border min-[480px]:hidden"
    >
      {others.map((p) => (
        <li key={p.ip} className="px-3.5 py-2 text-meta text-dim">
          <Link
            to={entityHref(p.ip, guessEntityType(p.ip), p.machine_key)}
            className="block break-words font-mono text-body text-accent hover:underline"
          >
            {p.hostname ?? p.ip}
          </Link>{' '}
          {p.hostname && <span className="mr-3 font-mono">{p.ip}</span>}{' '}
          <span>{plural(p.events, 'event')}</span>{' '}
          {p.alerted && <span className="block text-danger">An alert names this peer.</span>}
        </li>
      ))}
    </ul>
  );
}

export function PeerGraph({
  ip,
  name,
  peers,
  subject = 'host',
}: {
  ip: string;
  /** The name of the machine, when it has one. */
  name?: string | null;
  peers: HostPeer[];
  /** What the center of the graph is. An address that no machine holds is no host. */
  subject?: PeerGraphSubject;
}) {
  const view = useMemo(() => peerGraphView(ip, peers, subject, name), [ip, peers, subject, name]);
  return (
    <>
      <Graph
        view={view}
        ariaLabel={`Peers of ${name || ip}`}
        emptyText={
          subject === 'address'
            ? 'This address exchanged no traffic with another address in this window. There is nothing to draw.'
            : 'This host exchanged no traffic with another address in this window. There is nothing to draw.'
        }
      />
      <PeerList ip={ip} peers={peers} />
    </>
  );
}
