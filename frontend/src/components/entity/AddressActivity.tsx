import { AlertTriangle, RotateCw, Share2 } from 'lucide-react';
import { cn } from '../../lib/cn';
import type { ActivityState } from '../../lib/hostActivity';
import { plural } from '../../lib/plural';
import { hostWindowOf, type HostWindow } from '../../lib/hostWindow';
import type { HostActivity } from '../../lib/types';
import { VolumeChart } from '../HostActivityRow';
import { PeerGraph } from '../PeerGraph';
import { Panel, PanelHeader } from '../Panel';
import { LoadingInline } from '../States';
import { Button } from '../ui/Button';
import { TimeText } from '../TimeText';

// ---------------------------------------------------------------------------
// The picture of an address that no machine holds: the machines that
// exchanged traffic with it, and the connection records by time.
//
// The page of an external address was a header and a list of cards. It did
// not show which internal machines talked to the address, and that is the
// first question on an external address (usability study 2026-11-22). The
// grid answers the question with the read that the host page uses.
// ---------------------------------------------------------------------------


/** True when the window holds a connection record of the address: the chart
 *  beside the graph draws a line. The peer list leaves out the address itself
 *  and every address that is no machine (multicast, loopback, link-local), so
 *  the records of 127.0.0.1 gave no peer. The panel read "no connection
 *  record" beside a chart with "peak 15" (walk 2026-11-23, K4). */
function holdsRecords(activity: Pick<HostActivity, 'volume'>): boolean {
  return activity.volume.some((point) => point.events > 0);
}

/** One sentence on the machines of the graph: how many, and how many are
 *  internal. A loading read and a failed read state no count. */
export function talkersLine(
  activity: Pick<HostActivity, 'peers' | 'peers_truncated' | 'volume'>,
  range: string | HostWindow,
): string {
  const n = activity.peers.length;
  // The window of the page: "the last 24 hours", or a custom window (lane D2).
  const window = `the ${(typeof range === 'string' ? hostWindowOf(range) : range).label}`;
  if (n === 0 && holdsRecords(activity)) return `No other machine exchanged traffic with this address in ${window}.`;
  if (n === 0) return `No address exchanged traffic with this address in ${window}.`;
  const head = activity.peers_truncated
    ? `The ${n.toLocaleString()} busiest addresses that exchanged traffic with this address in ${window}.`
    : `${plural(n, 'address', 'addresses')} exchanged traffic with this address in ${window}.`;
  return head;
}

export interface AddressActivityProps {
  ip: string;
  activity: HostActivity | null;
  state: ActivityState;
  error: Error | null;
  loading: boolean;
  /** The window of the page (lib/hostWindow.ts). */
  win: HostWindow;
  onRetry: () => void;
}

export function AddressActivity({ ip, activity, state, error, loading, win, onRetry }: AddressActivityProps) {
  if (state === 'down') {
    return (
      <div
        data-testid="address-activity-degraded"
        role="status"
        className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-panel border border-warn/35 bg-warn/[0.06] px-4 py-3"
      >
        <AlertTriangle size={15} className="flex-none text-warn" />
        <div className="min-w-0 flex-1">
          <div className="text-body font-semibold text-warn">
            soc-ai could not read the traffic of this address from the grid
          </div>
          <div className="mt-0.5 text-meta leading-[1.5] text-dim">{error?.message}</div>
          <div className="mt-0.5 text-meta leading-[1.5] text-faint">
            The records below come from the soc-ai store. This failure does not affect them.
          </div>
        </div>
        <Button onClick={onRetry} loading={loading} icon={<RotateCw size={11} aria-hidden />}>
          Retry
        </Button>
      </div>
    );
  }
  if (state === 'loading' || !activity) {
    return (
      <Panel>
        <div data-testid="address-activity-loading" className="px-4 py-6">
          <LoadingInline>soc-ai reads the traffic of this address from the grid</LoadingInline>
        </div>
      </Panel>
    );
  }
  // A window with no record and no machine is one line, not two empty
  // panels (review 2026-12-05, system-19).
  if (state === 'ok' && activity.peers.length === 0 && !holdsRecords(activity)) {
    return (
      <div data-testid="address-activity" data-state="empty">
        <Panel className={cn(loading && 'opacity-60')}>
          <p className="flex items-baseline gap-2.5 px-4 py-2.5 text-body text-dim">
            <Share2 size={14} aria-hidden className="flex-none translate-y-0.5 text-faint" />
            <span className="min-w-0 break-words">
              <span data-testid="address-talkers-line"><TimeText text={talkersLine(activity, win)} /></span>{' '}
              <span data-testid="address-peers-empty">
                The grid answered. It holds no connection record of this address in the window.
              </span>
            </span>
          </p>
        </Panel>
      </div>
    );
  }
  return (
    <div data-testid="address-activity" className="grid grid-cols-1 gap-3 lg:grid-cols-3">
      <Panel className={cn('lg:col-span-2', loading && 'opacity-60')}>
        <PanelHeader title="Machines that talked with this address" note={win.note} />
        <p data-testid="address-talkers-line" className="border-b border-border-faint px-4 py-2 text-body text-text-2">
          <TimeText text={talkersLine(activity, win)} />
          {state === 'stale' && (
            <span className="text-warn"> The console could not read the grid again. This is the last good read.</span>
          )}
        </p>
        {activity.peers.length === 0 ? (
          <div data-testid="address-peers-empty" className="px-4 py-3 text-body text-dim">
            {holdsRecords(activity)
              ? 'The grid holds connection records of this address in the window. No record names another machine.'
              : 'The grid answered. It holds no connection record of this address in the window.'}
          </div>
        ) : (
          <div data-testid="address-peer-graph">
            <PeerGraph ip={ip} peers={activity.peers} subject="address" />
          </div>
        )}
      </Panel>
      <Panel className={cn(loading && 'opacity-60')}>
        <PanelHeader title="Connection records" note={win.note} />
        <div data-testid="address-volume">
          <VolumeChart
            volume={activity.volume}
            win={win}
            interval={activity.interval}
            datasets={activity.conn_datasets}
            noun="address"
          />
        </div>
      </Panel>
    </div>
  );
}
