// Every address of one machine, and the containers it runs.
//
// The host list used to show one row per address, so a machine with a bridge
// and a VPN leg was three rows that each told a third of the story (dogfood
// 2026-10-02, U3). The machine page now owns the addresses. Each row says how
// soc-ai tied the address to the machine, when it was first and last seen,
// and how many events it carries. Expand a row for the facts the sweep holds
// about that one address.

import { ChevronDown, ChevronRight, RotateCw } from 'lucide-react';
import { Button } from './ui/Button';
import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { getDossier } from '../lib/api';
import { cn } from '../lib/cn';
import {
  addressKindLabel,
  addressKindTitle,
  fieldLabel,
  newerStamp,
  partitionFields,
  provenancePhrase,
  sweepWindowWords,
  valueText,
} from '../lib/hostDossier';
import { plural } from '../lib/plural';
import { ago, timeTitle } from '../lib/timeRange';
import type { MachineAddress, MachineContainer, MachineDetail } from '../lib/types';
import { useAsync } from '../lib/useAsync';
import { Panel, PanelHeader } from './Panel';
import { Spinner } from './States';
import { SidewaysScroll } from './ui/SidewaysScroll';

/** The facts the sweep holds about one address, read-only. A declaration on
 *  this address is made on its own record page. */
function AddressFacts({
  ip,
  primary,
  focusField,
}: {
  ip: string;
  primary: boolean;
  focusField: string | null;
}) {
  const read = useAsync(() => getDossier(ip), [ip]);
  const d = read.data;
  const recordHref = `/hosts/${encodeURIComponent(ip)}?view=address`;
  return (
    <div data-testid={`address-facts-${ip}`} className="px-4 pb-3 pt-1">
      {read.loading && !d ? (
        <div className="flex items-center gap-2 text-meta text-dim">
          <Spinner size={12} /> Reading the facts for this address
        </div>
      ) : read.error && !d ? (
        <div className="flex flex-wrap items-center gap-2 text-meta text-danger">
          The facts for this address could not be read. {read.error.message}
          <Button onClick={read.refetch} icon={<RotateCw size={11} aria-hidden />}>
            Retry
          </Button>
        </div>
      ) : !d ? null : !d.found ? (
        <div className="text-meta text-faint">The sweep holds no record for this address.</div>
      ) : (
        <>
          {partitionFields(d.fields).known.length === 0 ? (
            // The Facts panel under this panel states the facts of the
            // primary address, so its row does not state "no fact" a second
            // time (review 2026-12-06, objects-f15).
            <div data-testid="address-facts-empty" className="text-meta text-faint">
              {primary
                ? 'The Facts panel below describes this address.'
                : 'The sweep has confirmed no fact for this address yet.'}
            </div>
          ) : (
            // On a phone the label is above the value. The two columns left
            // the value 144 px at 360 px, and the panel cut its source phrase.
            <dl className="grid grid-cols-1 gap-x-3 text-meta sm:grid-cols-[140px_minmax(0,1fr)] sm:gap-y-1">
              {partitionFields(d.fields).known.map((f) => {
                const phrase = provenancePhrase(f);
                return (
                  <div
                    key={f.field}
                    data-field={f.field}
                    data-highlight={focusField === f.field ? 'true' : 'false'}
                    className={cn(
                      'contents',
                      focusField === f.field && '[&>*]:bg-accent/[0.06]',
                    )}
                  >
                    <dt className="text-meta text-dim">
                      {fieldLabel(f.field)}
                    </dt>
                    <dd className="min-w-0 text-text-2 [overflow-wrap:anywhere] max-sm:pb-1.5">
                      {/* Mono is for data. A note and a role are words, so
                          they read in sans (walk 3, objects-x14). */}
                      <span
                        data-testid={`address-fact-${f.field}`}
                        className={cn('mr-1', !PROSE_FIELDS.has(f.field) && 'font-mono')}
                      >
                        {valueText(f.field, f.value, f.value_json) ?? ''}
                      </span>{' '}
                      {/* The space lets the line break before the phrase. */}
                      {phrase && <span className="inline-block text-micro text-faint">{phrase}</span>}
                    </dd>
                  </div>
                );
              })}
            </dl>
          )}
          {d.conflict_count > 0 && (
            <div className="mt-2 text-meta font-semibold text-warn">
              {plural(d.conflict_count, 'disagreement')} on this address. Open the record to decide.
            </div>
          )}
          {!primary && (
            <div className="mt-2 text-meta text-faint">
              The facts panels below describe the primary address.{' '}
              <Link to={recordHref} className="font-semibold text-accent hover:underline">
                Open the record for {ip}
              </Link>{' '}
              to declare a value on this address.
            </div>
          )}
        </>
      )}
    </div>
  );
}

function AddressRow({
  a,
  open,
  focused,
  onToggle,
  focusField,
}: {
  a: MachineAddress;
  open: boolean;
  focused: boolean;
  onToggle: () => void;
  focusField: string | null;
}) {
  return (
    <>
      <tr
        id={`address-${a.ip}`}
        data-testid={`address-row-${a.ip}`}
        data-focus={focused ? 'true' : 'false'}
        className={cn(
          'border-b border-border-faint',
          focused && 'border-l-2 border-l-accent bg-accent/[0.05]',
        )}
      >
        <td className="px-4 py-2">
          <span className="inline-flex items-center gap-1.5">
            <span className="font-mono text-body text-text">{a.ip}</span>
            {a.primary && (
              <span
                title="The primary address. The page reads its activity, observations and facts."
                className="rounded-chip bg-surface-3 px-1.5 text-meta text-text-2"
              >
                primary
              </span>
            )}
          </span>
        </td>
        <td className="px-2.5 py-2 text-meta text-text-2" title={addressKindTitle(a.kind)}>
          {addressKindLabel(a.kind)}
        </td>
        <td className="px-2.5 py-2 text-right font-mono text-meta text-faint" title={timeTitle(a.first_seen)}>
          {ago(a.first_seen)}
        </td>
        <td className="px-2.5 py-2 text-right font-mono text-meta text-faint" title={timeTitle(a.last_seen)}>
          {ago(a.last_seen)}
        </td>
        <td className="px-2.5 py-2 text-right font-mono text-meta text-dim">{a.events.toLocaleString()}</td>
        <td className="px-4 py-2 text-right">
          <Button
            variant="quiet"
            onClick={onToggle}
            aria-expanded={open}
            aria-label={`${open ? 'Hide' : 'Show'} the facts for ${a.ip}`}
            icon={open ? <ChevronDown size={11} aria-hidden /> : <ChevronRight size={11} aria-hidden />}
          >
            Facts
          </Button>
        </td>
      </tr>
      {open && (
        <tr className="border-b border-border-faint bg-surface-2/50">
          <td colSpan={6} className="p-0">
            {/* The facts keep the width and the place of the scroll box, so a
                press on Facts at the right end shows them whole. */}
            <div className="sticky left-0 max-w-[100cqw]">
              <AddressFacts ip={a.ip} primary={a.primary} focusField={focused ? focusField : null} />
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

function ContainerRow({ c }: { c: MachineContainer }) {
  return (
    <tr className="border-b border-border-faint last:border-0">
      <td className="px-4 py-1.5 font-mono text-meta text-text-2">{c.ip}</td>
      <td className="px-2.5 py-1.5 text-right font-mono text-meta text-faint" title={timeTitle(c.first_seen)}>
        {ago(c.first_seen)}
      </td>
      <td className="px-2.5 py-1.5 text-right font-mono text-meta text-faint" title={timeTitle(c.last_seen)}>
        {ago(c.last_seen)}
      </td>
      <td className="px-4 py-1.5 text-right font-mono text-meta text-dim">{c.events.toLocaleString()}</td>
    </tr>
  );
}

export interface HostAddressesProps {
  machine: MachineDetail;
  /** The newest activity the live read saw on the primary address. The
   *  machine header reads the newer of it and the sweep stamp, and the
   *  primary row reads the same, so the two show one time. */
  lastActivity?: string | null;
  /** The address the URL names (`?address=`). It opens expanded. The page
   *  scrolls to it only when it is not the primary address. */
  focusAddress: string | null;
  /** The field the URL names (`?field=`), highlighted in the focused facts. */
  focusField: string | null;
  /** The days of events each sweep counts. The Events columns say it in
   *  their header, because the time filter does not change them. */
  windowDays?: number | null;
  /** The time of the sweep of the primary address. An old sweep names its
   *  date in the Events header. */
  builtAt?: string | null;
}


/** The facts whose value is a sentence or a label, not a datum. */
const PROSE_FIELDS: ReadonlySet<string> = new Set(['policy_notes', 'role']);
export function HostAddresses({
  machine,
  focusAddress,
  focusField,
  lastActivity,
  windowDays,
  builtAt,
}: HostAddressesProps) {
  // The count of an address holds its network events only. The head of the
  // page adds the events of the agent, so the column names what it counts
  // (P-04).
  const eventsHeader = `Network events, ${sweepWindowWords(windowDays, builtAt)}`;
  const eventsTitle = machine.agent
    ? 'The count at the top of the page also holds the events of the agent on this machine.'
    : undefined;
  // Primary first, then the newest. The primary row takes the live stamp the
  // header reads (dogfood 2026-10-06, S4: "last seen 2m" over a row of "4d").
  const addresses = machine.addresses
    .map((a) => (a.primary ? { ...a, last_seen: newerStamp(a.last_seen, lastActivity) } : a))
    .sort(
    (a, b) =>
      Number(b.primary) - Number(a.primary) || (b.last_seen ?? '').localeCompare(a.last_seen ?? ''),
  );
  const focusIsAddress = !!focusAddress && addresses.some((a) => a.ip === focusAddress);
  const [open, setOpen] = useState<Set<string>>(
    () => new Set(focusIsAddress && focusAddress ? [focusAddress] : []),
  );
  const toggle = (ip: string) =>
    setOpen((prev) => {
      const next = new Set(prev);
      if (next.has(ip)) next.delete(ip);
      else next.add(ip);
      return next;
    });

  // Open the focused address, and bring it into view once per link. A redirect
  // adds the primary address to an ordinary link, and the page then opened
  // below its brief (hunts-hosts-chat:obs-21). So the primary address opens
  // in its place, and the page stays at the top.
  const focusIsPrimary = focusAddress === machine.primary_ip;
  const scrolledFor = useRef<string | null>(null);
  useEffect(() => {
    if (!focusIsAddress || !focusAddress || scrolledFor.current === focusAddress) return;
    scrolledFor.current = focusAddress;
    setOpen((prev) => (prev.has(focusAddress) ? prev : new Set(prev).add(focusAddress)));
    if (focusIsPrimary) return;
    const el = document.getElementById(`address-${focusAddress}`);
    (el as HTMLElement | null)?.scrollIntoView?.({ behavior: 'auto', block: 'center' });
  }, [focusAddress, focusIsAddress, focusIsPrimary]);

  const containers = machine.containers ?? [];
  return (
    <section id="addresses" data-testid="host-addresses" className="mb-3">
      <Panel>
        <PanelHeader
          title="Addresses"
          right={
            <span className="text-meta text-faint">
              {plural(addresses.length, 'address', 'addresses')}
            </span>
          }
        />
        {focusAddress && !focusIsAddress && (
          <div className="border-b border-border-faint px-4 py-2 text-meta text-dim">
            The link named {focusAddress}. This machine does not hold that address now.
          </div>
        )}
        <SidewaysScroll label="Addresses" testId="host-addresses-scroll">
          <table className="w-full text-body">
            <thead className="label-caps border-b border-border bg-surface-2">
              <tr>
                <th scope="col" className="px-4 py-2 text-left font-semibold">
                  Address
                </th>
                <th scope="col" className="px-2.5 py-2 text-left font-semibold">
                  Type
                </th>
                <th scope="col" className="px-2.5 py-2 text-right font-semibold">
                  First seen
                </th>
                <th scope="col" className="px-2.5 py-2 text-right font-semibold">
                  Last seen
                </th>
                <th scope="col" title={eventsTitle} className="px-2.5 py-2 text-right font-semibold">
                  {eventsHeader}
                </th>
                <th scope="col" className="px-4 py-2 text-right font-semibold">
                  <span className="sr-only">Facts</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {addresses.map((a) => (
                <AddressRow
                  key={a.ip}
                  a={a}
                  open={open.has(a.ip)}
                  focused={a.ip === focusAddress}
                  onToggle={() => toggle(a.ip)}
                  focusField={focusField}
                />
              ))}
            </tbody>
          </table>
        </SidewaysScroll>
        {containers.length > 0 && (
          <details data-testid="host-containers" className="border-t border-border">
            <summary className="cursor-pointer px-4 py-2.5 text-body font-semibold text-text-2 hover:text-text">
              {plural(containers.length, 'container')} on this machine
            </summary>
            <div className="px-4 pb-1 text-meta text-faint">
              A container address is in a bridge network that this machine owns. Only the
              endpoint sensor of this machine sees it.
            </div>
            <SidewaysScroll label="Containers" testId="host-containers-scroll">
              <table className="w-full text-body">
                <thead className="label-caps border-b border-border-faint">
                  <tr>
                    <th scope="col" className="px-4 py-1.5 text-left font-semibold">
                      Address
                    </th>
                    <th scope="col" className="px-2.5 py-1.5 text-right font-semibold">
                      First seen
                    </th>
                    <th scope="col" className="px-2.5 py-1.5 text-right font-semibold">
                      Last seen
                    </th>
                    <th scope="col" className="px-4 py-1.5 text-right font-semibold">
                      {eventsHeader}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {containers.map((c) => (
                    <ContainerRow key={c.ip} c={c} />
                  ))}
                </tbody>
              </table>
            </SidewaysScroll>
          </details>
        )}
      </Panel>
    </section>
  );
}
