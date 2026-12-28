import { Fragment, useMemo, useRef, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { cn } from '../../lib/cn';
import { Crosshair, EyeOff, ListFilter, Server, ShieldCheck } from 'lucide-react';
import type {
  CampaignStage,
  CampaignAuthorizationRecord,
  CampaignBeyondRun,
  CampaignEdge,
  CampaignMember,
  CampaignPairEvents,
  CampaignParty,
  CampaignRelated,
} from '../../lib/api';
import {
  LISTED_MARK,
  OUTSIDE_COUNT_MARK,
  alertsOfRules,
  alertsWords,
  findingsWords,
  graphOutsideCaption,
  outsideMachines,
  outsideLinkSentence,
  otherAlertsSentence,
  partyName,
  recordsSentence,
  stageLabel,
} from '../../lib/campaignWords';
import { plural } from '../../lib/plural';
import {
  FOLD_KEY,
  LABEL_HEIGHT,
  LISTED_COLOR,
  MAX_LABELS,
  NARROW_GAP,
  NARROW_GAP_FINDINGS,
  NARROW_LABEL_HEIGHT,
  NO_STAGE_COLOR,
  OUTSIDE_COLOR,
  OUTSIDE_MARK_HEIGHT,
  STAGE_COLOR,
  STAGE_SEQUENCE,
  highestStage,
  layoutGraph,
  linkOutside,
  nameParts,
  stageColor,
  type GraphLink,
  type GraphNode,
} from '../../lib/campaignViz';
import { fromCampaignState, machineHref } from '../../lib/hostsList';
import { utcWindow } from '../../lib/timeRange';
import { useElementWidth } from '../../lib/useElementWidth';
import { Panel, PanelHeader } from '../Panel';
import { TipTime } from '../TimeText';
import { ChartScroll } from './ChartScroll';
import { HoverTip } from './HoverTip';
import { sameSelection, selectionKeepsAll, type CampaignSelection } from './selection';

const COLUMN_TITLE = ['Actors', 'Targets', 'Beyond the first target'] as const;
const NONE_OUTSIDE: readonly CampaignBeyondRun[] = [];

function documentsWords(n: number): string {
  return n === 1 ? '1 event' : `${n} events`;
}

function portsWords(ports: number[]): string {
  return ports.length === 1 ? `port ${ports[0]}` : `ports ${ports.join(', ')}`;
}

function nodeName(node: GraphNode): string {
  if (node.party) return partyName(node.party);
  return node.folded.length === 1 ? '1 more host' : `${node.folded.length} more hosts`;
}

/** The most rule rows that the tooltip of an arrow lists. */
const MAX_RULES = 4;

/** The machine keys that a node stands for. */
function keysOf(node: GraphNode): Set<string> {
  return new Set(node.party ? [node.party.machineKey] : node.folded.map((p) => p.machineKey));
}

/** True when the two ends join the two nodes of the arrow, in either direction. */
function onLink(link: GraphLink, source: string | null, target: string | null): boolean {
  if (!source || !target) return false;
  const a = keysOf(link.source);
  const b = keysOf(link.target);
  return (a.has(source) && b.has(target)) || (b.has(source) && a.has(target));
}

/** What the grid holds between the two nodes of an arrow. */
interface LinkEvents {
  /** The confirmed rules, most alerts first. */
  rules: { name: string; alerts: number }[];
  otherAlerts: number;
  records: number | null;
  firstAt: string | null;
  lastAt: string | null;
}

function linkEvents(pairs: readonly CampaignPairEvents[], link: GraphLink): LinkEvents {
  const rules = new Map<string, number>();
  let otherAlerts = 0;
  let records: number | null = null;
  let firstAt: string | null = null;
  let lastAt: string | null = null;
  for (const p of pairs) {
    if (!onLink(link, p.source, p.target)) continue;
    for (const r of p.rules ?? []) {
      if (r.verdict === 'true_positive') rules.set(r.name, (rules.get(r.name) ?? 0) + r.alerts);
    }
    otherAlerts += p.otherAlerts ?? 0;
    if (typeof p.records === 'number') records = (records ?? 0) + p.records;
    if (p.firstAt && (!firstAt || p.firstAt < firstAt)) firstAt = p.firstAt;
    if (p.lastAt && (!lastAt || p.lastAt > lastAt)) lastAt = p.lastAt;
  }
  return {
    rules: [...rules.entries()]
      .map(([name, alerts]) => ({ name, alerts }))
      .sort((x, y) => y.alerts - x.alerts || x.name.localeCompare(y.name)),
    otherAlerts,
    records,
    firstAt,
    lastAt,
  };
}

/** The true positive findings of an arrow. An arrow that only a document
 *  shows has no investigation with its two ends: the findings that cite the
 *  document are its count. */
function findingsOf(members: readonly CampaignMember[], link: GraphLink): number {
  if (link.fromDocuments) return link.runs;
  return members.filter(
    (m) => !m.verdictDiffers && (m.kind === 'finding' || m.kind === 'lead') && onLink(link, m.sourceKey, m.targetKey),
  ).length;
}

/** The count that an arrow states: its alert events, else its findings, else none. */
function linkCount(members: readonly CampaignMember[], link: GraphLink): string | null {
  if ((link.alerts ?? 0) > 0) return alertsWords(link.alerts as number);
  const findings = findingsOf(members, link);
  return findings > 0 ? findingsWords(findings) : null;
}

/** The alert events of a machine: the sum over the pairs it is an end of. */
function machineAlerts(pairs: readonly CampaignPairEvents[], key: string): number {
  return pairs.reduce((n, p) => n + (p.source === key || p.target === key ? (p.alerts ?? 0) : 0), 0);
}

/** The key of the stage colors. Both charts wear it: a color alone must never
 *  carry the stage. `related` adds the dashed line of the attack graph.
 *
 *  The key holds the marks in use. `stages` lists the stage of each mark that
 *  the chart draws, with null for a mark with no proven stage. The key then
 *  holds those stages only. The key held each of the five stages, and a chart
 *  of one campaign drew two of them (usability study 2026-11-22, C5 and C18). */
export function StageLegend({
  related = false,
  agents = false,
  stages,
  reached = null,
  documents = false,
}: {
  related?: boolean;
  agents?: boolean;
  stages: readonly (CampaignStage | null | undefined)[];
  /** The highest stage of the dots that the graph draws on its machines.
   *  Null when no machine has a dot. The dot had no entry (O9). */
  reached?: CampaignStage | null;
  /** True when the graph draws the dotted arrow of an alert document. */
  documents?: boolean;
}) {
  const used = new Set(stages.map((stage) => stage ?? null));
  if (used.size === 0 && !related && !agents && !reached && !documents) return null;
  return (
    <div data-testid="stage-legend" className="flex flex-wrap items-center gap-x-3 gap-y-1 text-micro text-dim">
      {STAGE_SEQUENCE.filter((stage) => used.has(stage)).map((stage) => (
        <span key={stage} data-stage={stage} className="inline-flex items-center gap-1.5 whitespace-nowrap">
          <span aria-hidden className="h-[3px] w-4 rounded-full" style={{ background: STAGE_COLOR[stage] }} />
          {stageLabel(stage)}
        </span>
      ))}
      {used.has(null) && (
        <span data-stage="none" className="inline-flex items-center gap-1.5 whitespace-nowrap">
          <span aria-hidden className="h-[3px] w-4 rounded-full" style={{ background: NO_STAGE_COLOR }} />
          No proven stage
        </span>
      )}
      {reached && (
        <span data-testid="legend-reached" className="inline-flex items-center gap-1.5 whitespace-nowrap">
          <span
            aria-hidden
            data-mark="reached"
            className="h-2.5 w-2.5 flex-none rounded-full"
            style={{ background: stageColor(reached) }}
          />
          Stage reached on the machine
        </span>
      )}
      {related && (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
          <span aria-hidden className="h-0 w-4 border-t border-dashed" style={{ borderColor: NO_STAGE_COLOR }} />
          Related, not proven
        </span>
      )}
      {documents && (
        <span data-testid="legend-documents" className="inline-flex items-center gap-1.5 whitespace-nowrap">
          <span aria-hidden className="h-0 w-4 border-t-2 border-dotted" style={{ borderColor: NO_STAGE_COLOR }} />
          From the alert document of a finding
        </span>
      )}
      {agents && (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
          <EyeOff size={11} aria-hidden />
          No agent
        </span>
      )}
    </div>
  );
}

/** The line above a graph that is wider than its box. */
export const GRAPH_SCROLL_CUE = 'The graph is wider than the window. Scroll it sideways to read the rest.';

/** A name or an address that can break after a dot, a hyphen or a colon. A
 *  narrow box cut 192.0.2.161 inside a number (dogfood 1.6.3, CI-14). */
function Breakable({ text }: { text: string }) {
  return (
    <>
      {nameParts(text).map((part, i) => (
        <Fragment key={i}>
          {i > 0 && <wbr />}
          {part}
        </Fragment>
      ))}
    </>
  );
}

/** The size of the count mark of the investigations beyond the authorization. */
const outsideMarkWidth = (text: string) => Math.max(OUTSIDE_MARK_HEIGHT, text.length * 6.6 + 11);

/** The key of the marks of an authorization, on a row of its own under the
 *  header: the shield of a listed machine and the count mark of the
 *  investigations beyond the authorization. The key holds a mark only when
 *  the graph draws it. */
function AuthorizationLegend({ listed, outside }: { listed: boolean; outside: boolean }) {
  if (!listed && !outside) return null;
  return (
    <div data-testid="authorization-legend" className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 pt-2 text-micro text-dim">
      {listed && (
        <span data-testid="legend-listed" className="inline-flex items-center gap-1.5 whitespace-nowrap">
          <ShieldCheck size={11} aria-hidden style={{ color: LISTED_COLOR }} />
          {LISTED_MARK}
        </span>
      )}
      {outside && (
        <span data-testid="legend-outside" className="inline-flex items-center gap-1.5 whitespace-nowrap font-semibold text-danger">
          <span
            aria-hidden
            data-testid="legend-outside-mark"
            className="inline-flex h-[14px] min-w-[14px] items-center justify-center rounded-full px-1 font-mono text-micro font-semibold leading-none text-surface-1"
            style={{ background: OUTSIDE_COLOR }}
          >
            1
          </span>
          {OUTSIDE_COUNT_MARK}
        </span>
      )}
    </div>
  );
}

/** Who acted on what. The machines are the nodes: the actors on the left, the
 *  targets in the middle, and the hosts that a target acted on to the right.
 *  An arrow is the attack from one machine to another. It states the alert
 *  events of the grid between them, or its findings when it has no alert
 *  event. Its width states the count and its color states the highest stage.
 *  A dashed line is a session between two machines that the engine did not
 *  include. */
export function AttackGraph({
  parties,
  edges,
  related,
  members,
  pairs = [],
  selection,
  onSelect,
  authorization = null,
  outside = NONE_OUTSIDE,
}: {
  parties: CampaignParty[];
  edges: CampaignEdge[];
  related: CampaignRelated;
  members: CampaignMember[];
  /** The events between the machines. A server of an earlier release sends none. */
  pairs?: CampaignPairEvents[];
  selection: CampaignSelection | null;
  onSelect: (next: CampaignSelection | null) => void;
  /** The authorization on the campaign. A listed machine wears a shield. */
  authorization?: Pick<CampaignAuthorizationRecord, 'state' | 'machineKeys'> | null;
  /** The investigations outside the authorization. Their pairs wear the danger tone. */
  outside?: readonly CampaignBeyondRun[];
}) {
  // The width of the room, read from the box that scrolls. `ref` is the graph
  // itself: the pointer and the hover read its box, which moves with the scroll.
  const [boxRef, width] = useElementWidth<HTMLDivElement>(1080);
  const ref = useRef<HTMLDivElement>(null);
  // The host page names the campaign in its crumb, and its link goes back to
  // the campaign with the same open folds (objects-5).
  const location = useLocation();
  const fromCampaign = fromCampaignState(location.pathname, location.search);
  const [hover, setHover] = useState<{ key: string; x: number; y: number } | null>(null);
  // An arrow with no alert event states its findings, a wider word.
  // A count of seven digits is wider than the word under it.
  const digits = Math.max(0, ...edges.map((e) => (e.alerts ?? 0).toLocaleString().length));
  const narrowGap = Math.max(
    edges.some((e) => !e.alerts) ? NARROW_GAP_FINDINGS : NARROW_GAP,
    digits * 8 + 2,
  );
  const layout = useMemo(
    () => layoutGraph(parties, edges, related.sessions, width, narrowGap, partyName, outside),
    [parties, edges, related.sessions, width, narrowGap, outside],
  );
  if (parties.length === 0) return null;

  // A revoked authorization lists no machine any more.
  const listed = new Set(authorization && authorization.state !== 'revoked' ? authorization.machineKeys : []);
  const outsideOf = (l: GraphLink) => outside.filter((o) => linkOutside(l, [o])).length;
  const arrows = layout.links.filter((l) => !l.related);
  // The stage of the dot on a machine: the highest stage of the arrows into it.
  const reachedOn = (key: string): CampaignStage | null =>
    highestStage(layout.links.filter((l) => !l.related && l.target.key === key).map((l) => l.stage));
  const anyOutside = arrows.some((l) => outsideOf(l) > 0);
  const labelled = arrows.length <= MAX_LABELS;
  const scrolls = layout.width > width;
  // The count label of an arrow: one line on the arrow, or two lines beside
  // it in the narrow form.
  const labelHeight = layout.compact ? NARROW_LABEL_HEIGHT : LABEL_HEIGHT;
  const labelWidth = (text: string): number =>
    layout.compact ? Math.max(...text.split(' ').map((w) => w.length)) * 7 + 5 : text.length * 6.4 + 14;
  const hoveredLink = layout.links.find((l) => l.key === hover?.key) ?? null;
  const hoveredNode = layout.nodes.find((n) => n.key === hover?.key) ?? null;
  const caption = graphOutsideCaption(outsideMachines(pairs, parties.map((p) => p.machineKey)));

  // An arrow that only a document shows holds no investigation, so it selects nothing.
  const linkSelection = (l: GraphLink): CampaignSelection | null =>
    l.source.party && l.target.party && !l.fromDocuments
      ? {
          kind: 'edge',
          source: l.source.party.machineKey,
          target: l.target.party.machineKey,
          label: `${nodeName(l.source)} to ${nodeName(l.target)}`,
        }
      : null;
  const nodeSelection = (n: GraphNode): CampaignSelection | null =>
    n.party ? { kind: 'machine', key: n.party.machineKey, label: nodeName(n) } : null;

  const lit = (l: GraphLink): boolean => {
    if (hoveredLink) return hoveredLink.key === l.key;
    if (hoveredNode) return l.source.key === hoveredNode.key || l.target.key === hoveredNode.key;
    if (selection?.kind === 'edge') return sameSelection(selection, linkSelection(l));
    if (selection?.kind === 'machine') {
      return l.source.party?.machineKey === selection.key || l.target.party?.machineKey === selection.key;
    }
    return true;
  };
  const dimmed = Boolean(hoveredLink || hoveredNode || selection?.kind === 'edge' || selection?.kind === 'machine');

  const point = (e: React.PointerEvent | React.FocusEvent, key: string) => {
    const box = ref.current?.getBoundingClientRect();
    const at = 'clientX' in e ? { x: e.clientX, y: e.clientY } : null;
    const target = (e.currentTarget as Element).getBoundingClientRect();
    setHover({
      key,
      x: (at ? at.x : target.left + target.width / 2) - (box?.left ?? 0),
      y: (at ? at.y : target.bottom) - (box?.top ?? 0),
    });
  };
  // A selection that keeps each row removes nothing. It selects nothing
  // (walk 4, objects-y5).
  const removesNothing = (next: CampaignSelection | null): boolean =>
    !!next && selectionKeepsAll(next, members, pairs);
  const toggle = (next: CampaignSelection | null) => {
    if (!next) return;
    if (sameSelection(selection, next)) onSelect(null);
    else if (!removesNothing(next)) onSelect(next);
  };

  return (
    <Panel>
      <PanelHeader
        // The title keeps one line: the legend beside it wraps first.
        title={<span className="whitespace-nowrap">Attack graph</span>}
        right={
          <StageLegend
            // The stage of each arrow that the graph draws. The mark of a
            // machine wears the highest stage of its arrows.
            stages={arrows.map((l) => l.stage)}
            related={related.sessions.length > 0}
            agents={parties.some((p) => !p.hasAgent)}
            reached={highestStage(layout.nodes.map((n) => reachedOn(n.key)))}
            documents={arrows.some((l) => l.fromDocuments)}
          />
        }
      />
      <AuthorizationLegend listed={parties.some((p) => listed.has(p.machineKey))} outside={anyOutside} />
      <div className="px-4 pb-3 pt-2">
        <ChartScroll
          boxRef={boxRef}
          scrolls={scrolls}
          name="Attack graph"
          cue={GRAPH_SCROLL_CUE}
          testId="graph"
          boxTestId="attack-graph-scroll"
        >
        <div
          ref={ref}
          data-testid="attack-graph"
          className="relative"
          style={{ height: layout.height, width: scrolls ? layout.width : undefined }}
          onPointerLeave={() => setHover(null)}
        >
          {layout.columns.map((c) => (
            <div
              key={c.column}
              className="absolute top-0 text-meta text-dim"
              style={{ left: c.x, width: layout.nodeWidth }}
            >
              {COLUMN_TITLE[c.column]}
              <span className="ml-1.5 font-mono font-normal normal-case tracking-normal text-faint">{c.count}</span>
            </div>
          ))}

          <svg
            width={layout.width}
            height={layout.height}
            className="absolute left-0 top-0"
            role="img"
            aria-label="The machines of the campaign and the alerts between them"
          >
            {layout.links.map((l) => {
              const outsideCount = outsideOf(l);
              const out = outsideCount > 0;
              // The pair keeps the color of its stage. One investigation
              // beyond the authorization is a count mark on the arrow.
              const color = l.related ? NO_STAGE_COLOR : stageColor(l.stage);
              const on = lit(l);
              const count = l.related ? null : linkCount(members, l);
              return (
                <g
                  key={l.key}
                  opacity={dimmed && !on ? 0.18 : 1}
                  data-testid="graph-link"
                  data-stage={l.related ? undefined : (l.stage ?? 'none')}
                  data-related={l.related}
                  data-outside={out}
                >
                  <path
                    d={l.path}
                    fill="none"
                    stroke={color}
                    strokeWidth={l.width}
                    strokeLinecap="round"
                    strokeDasharray={l.related ? '4 5' : l.fromDocuments ? '1 6' : undefined}
                  />
                  {l.head && <polygon points={l.head} fill={color} />}
                  {/* The hit area is wider than the line. */}
                  <path
                    d={l.path}
                    fill="none"
                    stroke="transparent"
                    strokeWidth={Math.max(18, l.width + 12)}
                    className={`outline-none focus-visible:outline focus-visible:outline-1 focus-visible:outline-accent ${
                      linkSelection(l) && !l.related && !removesNothing(linkSelection(l)) ? 'cursor-pointer' : ''
                    }`}
                    tabIndex={0}
                    role="button"
                    aria-label={
                      l.related
                        ? `${nodeName(l.source)} to ${nodeName(l.target)}, ${portsWords(l.ports)}: ${documentsWords(l.documents)}. Related, not proven.`
                        : `${nodeName(l.source)} to ${nodeName(l.target)}${count ? `: ${count}` : ''}.${out ? ` ${outsideLinkSentence(outsideCount)}` : ''}`
                    }
                    onPointerMove={(e) => point(e, l.key)}
                    onFocus={(e) => point(e, l.key)}
                    onBlur={() => setHover(null)}
                    onClick={() => !l.related && toggle(linkSelection(l))}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' && !l.related) toggle(linkSelection(l));
                    }}
                  />
                </g>
              );
            })}
            {labelled &&
              arrows.map((l) => {
                const text = linkCount(members, l);
                if (!text) return null;
                const w = labelWidth(text);
                const lines = layout.compact ? text.split(' ') : [text];
                return (
                  <g
                    key={`label-${l.key}`}
                    data-testid="graph-link-label"
                    pointerEvents="none"
                    opacity={dimmed && !lit(l) ? 0.25 : 1}
                  >
                    <rect
                      x={l.labelX - w / 2}
                      y={l.labelY - labelHeight / 2}
                      width={w}
                      height={labelHeight}
                      rx={10}
                      fill="rgb(var(--surface-1))"
                      stroke="rgb(var(--border-strong))"
                      strokeWidth={1}
                    />
                    <text textAnchor="middle" className="fill-text-2 font-mono text-micro">
                      {lines.map((line, i) => (
                        <tspan key={line} x={l.labelX} y={l.labelY + 4 + (i - (lines.length - 1) / 2) * 12}>
                          {i < lines.length - 1 ? `${line} ` : line}
                        </tspan>
                      ))}
                    </text>
                  </g>
                );
              })}
            {/* The count of the investigations beyond the authorization, on
                the arrow: beside the count label, under it, or in its place. */}
            {arrows.map((l) => {
              const n = outsideOf(l);
              if (n === 0) return null;
              const text = n.toLocaleString();
              const label = labelled ? linkCount(members, l) : null;
              const mw = outsideMarkWidth(text);
              const beside = l.labelX + (label ? labelWidth(label) / 2 + 4 + mw / 2 : 0);
              // The narrow form has no room beside the label, so it keeps a
              // place for the mark under it.
              const under = label !== null && layout.compact;
              const cx = under ? l.labelX : beside;
              const cy = under ? l.labelY + labelHeight / 2 + 2 + OUTSIDE_MARK_HEIGHT / 2 : l.labelY;
              return (
                <g
                  key={`outside-${l.key}`}
                  data-testid="graph-link-outside"
                  data-count={n}
                  pointerEvents="none"
                  opacity={dimmed && !lit(l) ? 0.25 : 1}
                >
                  <title>{outsideLinkSentence(n)}</title>
                  <rect
                    x={cx - mw / 2}
                    y={cy - OUTSIDE_MARK_HEIGHT / 2}
                    width={mw}
                    height={OUTSIDE_MARK_HEIGHT}
                    rx={OUTSIDE_MARK_HEIGHT / 2}
                    fill={OUTSIDE_COLOR}
                  />
                  <text
                    x={cx}
                    y={cy + 4}
                    textAnchor="middle"
                    fill="rgb(var(--surface-1))"
                    className="font-mono text-micro font-semibold"
                  >
                    {text}
                  </text>
                </g>
              );
            })}
          </svg>

          {layout.nodes.map((n) => {
            const selected = selection?.kind === 'machine' && n.party?.machineKey === selection.key;
            const touched =
              !dimmed ||
              selected ||
              hoveredNode?.key === n.key ||
              layout.links.some((l) => lit(l) && (l.source.key === n.key || l.target.key === n.key));
            const Icon = n.column === 0 ? Crosshair : Server;
            const address = n.party?.addresses[0] ?? null;
            // How far the campaign got on this machine: the highest stage of the arrows into it.
            const reached = reachedOn(n.key);
            const name = nodeName(n);
            const words = layout.compact ? <Breakable text={name} /> : name;
            const icon = <Icon size={15} className={n.column === 0 ? 'flex-none text-text-2' : 'flex-none text-dim'} />;
            const noAgent = n.party && !n.party.hasAgent && (
              <span role="img" aria-label="No agent" title="This machine has no agent" className="flex-none">
                <EyeOff size={11} aria-hidden />
              </span>
            );
            const marks = (
              <>
                {n.party && listed.has(n.party.machineKey) && (
                  <span
                    role="img"
                    data-testid="node-listed"
                    aria-label={LISTED_MARK}
                    title={LISTED_MARK}
                    className="flex-none"
                  >
                    <ShieldCheck size={14} aria-hidden style={{ color: LISTED_COLOR }} />
                  </span>
                )}
                {reached && (
                  <span
                    data-testid="node-stage"
                    data-stage={reached}
                    title={`Stage reached on this machine: ${stageLabel(reached)}`}
                    aria-label={`Stage reached on this machine: ${stageLabel(reached)}`}
                    className="h-2.5 w-2.5 flex-none rounded-full"
                    style={{ background: stageColor(reached), boxShadow: '0 0 0 2px rgb(var(--surface-2))' }}
                  />
                )}
                {n.party && (
                  <button
                    type="button"
                    data-testid="graph-node-filter"
                    onClick={() => toggle(nodeSelection(n))}
                    onFocus={(e) => point(e, n.key)}
                    onBlur={() => setHover(null)}
                    aria-pressed={selected}
                    aria-disabled={!selected && removesNothing(nodeSelection(n)) ? true : undefined}
                    aria-label={`${name}: show its alerts`}
                    title={
                      !selected && removesNothing(nodeSelection(n))
                        ? 'Each alert and each investigation of the campaign names this machine. The filter removes no row.'
                        : 'Show the alerts of this machine.'
                    }
                    // A filter that removes no row stays, off, with its
                    // reason in the hover. Its tone reads 3 to 1 against the
                    // box (dogfood 1.6.3, CI-47, decision D-10).
                    className={cn(
                      'flex-none rounded-chip p-1',
                      selected
                        ? 'bg-accent/15 text-accent'
                        : removesNothing(nodeSelection(n))
                          ? 'cursor-default text-border-input'
                          : 'text-faint hover:bg-surface-3 hover:text-accent',
                    )}
                  >
                    <ListFilter size={13} aria-hidden />
                  </button>
                )}
              </>
            );
            return (
              <div
                key={n.key}
                data-testid="graph-node"
                data-role={n.column === 0 ? 'actor' : 'target'}
                className={cn(
                  'absolute flex rounded-panel border bg-surface-2 transition-opacity',
                  layout.compact ? 'flex-col justify-between gap-1 px-2 py-1.5' : 'items-center gap-2 px-2.5',
                  selected ? 'border-accent' : 'border-border-strong',
                  !touched && 'opacity-30',
                )}
                style={{ left: n.x, top: n.y, width: layout.nodeWidth, height: n.height }}
                onPointerMove={(e) => point(e, n.key)}
              >
                {!layout.compact && icon}
                <span className={layout.compact ? undefined : 'min-w-0 flex-1'}>
                  {/* The machine name is the link to the host page, the next
                      step of the job. The link was a 21 px arrow at the edge
                      of the node, and a press on the name set a filter
                      (walk 4, objects-y5). */}
                  {n.party ? (
                    <Link
                      to={machineHref(n.party.machineKey)}
                      state={fromCampaign}
                      aria-label={`Open the host page of ${name}`}
                      title="Open the host page"
                      onFocus={(e) => point(e, n.key)}
                      onBlur={() => setHover(null)}
                      className="block break-words text-body font-semibold leading-tight text-text hover:text-accent hover:underline"
                    >
                      {words}
                    </Link>
                  ) : (
                    <span className="block break-words text-body font-semibold leading-tight text-text">{words}</span>
                  )}
                  {n.party && (!layout.compact || (address && address !== name)) && (
                    <span className="mt-0.5 flex items-center gap-1.5 font-mono text-micro leading-tight text-faint">
                      {address && address !== name && (
                        <span className={layout.compact ? 'min-w-0 break-words' : 'whitespace-nowrap'}>
                          {layout.compact ? <Breakable text={address} /> : address}
                        </span>
                      )}
                      {!layout.compact && noAgent}
                    </span>
                  )}
                </span>
                {/* A narrow box holds its marks on a row of their own. */}
                {layout.compact ? (
                  <span className="flex min-h-[21px] items-center gap-0.5 text-faint">
                    {icon}
                    {noAgent}
                    <span className="flex-1" />
                    {marks}
                  </span>
                ) : (
                  marks
                )}
              </div>
            );
          })}

          {hover && (hoveredLink || hoveredNode) && (
            <HoverTip
              testId="graph-tooltip"
              container={ref.current}
              x={hover.x + 14}
              y={hover.y}
              width={280}
              gap={14}
            >
              {hoveredLink ? (
                <LinkTip
                  link={hoveredLink}
                  events={linkEvents(pairs, hoveredLink)}
                  findings={findingsOf(members, hoveredLink)}
                  outside={outsideOf(hoveredLink)}
                />
              ) : (
                hoveredNode && <NodeTip node={hoveredNode} pairs={pairs} />
              )}
            </HoverTip>
          )}
        </div>
        </ChartScroll>
        {caption && (
          <p data-testid="graph-outside-caption" className="mt-2 text-meta text-dim">
            {caption}
          </p>
        )}
      </div>
    </Panel>
  );
}

function LinkTip({
  link,
  events,
  findings,
  outside = 0,
}: {
  link: GraphLink;
  events: LinkEvents;
  findings: number;
  /** The investigations of the arrow outside the authorization. */
  outside?: number;
}) {
  // The period of the events, else the period of the investigations.
  const first = events.firstAt ?? link.firstAt;
  const last = events.lastAt ?? link.lastAt;
  const window = first && last ? utcWindow(first, last) : null;
  const alerts = link.alerts ?? 0;
  const count =
    alerts > 0
      ? events.rules.length > 0
        ? alertsOfRules(alerts, events.rules.length)
        : alertsWords(alerts)
      : findings > 0
        ? findingsWords(findings)
        : null;
  const other = otherAlertsSentence(events.otherAlerts);
  return (
    <>
      <div className="font-semibold text-text">
        {nodeName(link.source)} to {nodeName(link.target)}
      </div>
      {link.related ? (
        <>
          <div className="mt-1 text-text-2">
            <span className="font-semibold text-text">{documentsWords(link.documents)}</span> on{' '}
            {portsWords(link.ports)}
          </div>
          <div className="mt-0.5 text-dim">
            Related, not proven. No alert of the campaign is on {link.ports.length === 1 ? 'this port' : 'these ports'}.
          </div>
        </>
      ) : (
        <>
          <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-text-2">
            {count && (
              <span data-testid="link-tip-count" className="font-semibold text-text">
                {count}
              </span>
            )}
            <span className="inline-flex items-center gap-1.5">
              <span aria-hidden className="h-[3px] w-3 rounded-full" style={{ background: stageColor(link.stage) }} />
              {link.stage ? stageLabel(link.stage) : 'No proven stage'}
            </span>
          </div>
          {outside > 0 && (
            <div data-testid="link-tip-outside" className="mt-1 font-semibold text-danger">
              {outsideLinkSentence(outside)}
            </div>
          )}
          {link.fromDocuments && (
            <div className="mt-0.5 text-dim">
              An alert document of a finding shows this arrow. No investigation has these two ends.
            </div>
          )}
          {events.rules.length > 0 && (
            <ul data-testid="link-tip-rules" className="mt-1 space-y-0.5">
              {events.rules.slice(0, MAX_RULES).map((r) => (
                <li key={r.name} className="flex items-baseline gap-2 text-dim">
                  <span className="flex-none font-mono text-micro tabular-nums text-text-2">
                    {r.alerts.toLocaleString()}
                  </span>
                  <span className="min-w-0 break-words">{r.name}</span>
                </li>
              ))}
            </ul>
          )}
          {other && <div className="mt-1 text-dim">{other}</div>}
          {events.records !== null && <div className="mt-1 text-dim">{recordsSentence(events.records)}</div>}
        </>
      )}
      {window && (
        <div className="mt-1">
          <TipTime text={window} />
        </div>
      )}
    </>
  );
}

function NodeTip({ node, pairs }: { node: GraphNode; pairs: readonly CampaignPairEvents[] }) {
  if (!node.party) {
    return (
      <>
        <div className="font-semibold text-text">{nodeName(node)}</div>
        <div className="mt-1 break-words text-dim">{node.folded.map((p) => partyName(p)).join(', ')}</div>
      </>
    );
  }
  const p = node.party;
  // A server of an earlier release sends no events: the tip then counts the investigations.
  const count =
    pairs.length > 0 ? alertsWords(machineAlerts(pairs, p.machineKey)) : plural(p.memberRuns, 'investigation');
  return (
    <>
      <div className="font-semibold text-text">{partyName(p)}</div>
      <div className="mt-1 text-text-2">
        <span data-testid="node-tip-count" className="font-semibold text-text">
          {count}
        </span>
        {p.beyond ? ' beyond the first target' : ''}
      </div>
      {p.addresses.length > 0 && <div className="mt-0.5 break-all font-mono text-micro text-faint">{p.addresses.join(', ')}</div>}
      <div className="mt-1 text-dim">
        {p.hasAgent ? 'This machine has an agent.' : 'This machine has no agent. soc-ai cannot read processes or files on it.'}
      </div>
    </>
  );
}

export { FOLD_KEY };
