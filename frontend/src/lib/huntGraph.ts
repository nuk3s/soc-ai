// ---------------------------------------------------------------------------
// The host and finding map on the hunt page, as data.
//
// The question the map answers: how do the entities in the findings connect,
// and which link does a threat finding sit on. So a finding is a node, every
// host it names is a node, and a line joins the two. An address that only the
// title of a finding names is a node too, on a neutral line. A finding that names two
// hosts sits between them, on the link the analyst follows. A threat finding
// draws its lines in red, unless its verdict is false positive. A host that several findings name grows, and a line
// grows with the documents its finding cites.
//
// The force layout puts hosts that share findings close together. The map draws
// every host up to MAX_MAP_HOSTS and says when it drew fewer.
// ---------------------------------------------------------------------------

import { findingInvestigation } from './flowSteps';
import { entityHref, guessEntityType } from './entityPath';
import type { GraphEdgeView, GraphNodeView, GraphView, LegendItem } from './graphLayout';
import { wrapLabel } from './graphLayout';
import { isIpKey, isPrivateIp } from './ip';
import { sqrtScale } from './peerGraph';
import { SEVERITY } from './tokens';
import type { HuntFinding, Severity } from './types';

/** The most hosts the map draws. More than this would not read at any zoom. */
export const MAX_MAP_HOSTS = 150;

export const HUNT_COLOR = {
  gap: '#6b7484',
  // A threat finding with the verdict false positive. The light grey keeps it
  // apart from the dark grey of a visibility gap.
  falsePositive: 'rgb(var(--text-2))',
  // The observation wore '#6b87a8', the color of a low threat, so one color
  // carried two meanings on the hunt page (O8). A muted teal is on no ramp.
  observation: '#4f9d98',
  internal: '#7ba893',
  external: '#a78bfa',
  name: '#4b8bf5',
  unnamed: '#6b7484',
  threat: '#f04438',
  line: '#4a5869',
} as const;

const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const sevKey = (s: string | undefined): Severity => {
  const k = (s || 'info').toLowerCase();
  return (k in SEVERITY ? k : 'info') as Severity;
};
const sevRank = (s: string) => {
  const i = SEV_ORDER.indexOf(s);
  return i === -1 ? SEV_ORDER.length : i;
};

type Category = 'threat' | 'visibility_gap' | 'observation';
const category = (f: HuntFinding): Category =>
  f.category === 'visibility_gap' || f.category === 'observation' ? f.category : 'threat';
const CATEGORY_WORD: Record<Category, string> = {
  threat: 'threat',
  visibility_gap: 'visibility gap',
  observation: 'observation',
};

/** A threat finding whose investigation gave the verdict false positive. The map
 *  draws it in the neutral tone: it read "high · threat" with a red edge under
 *  a page that states "No threat confirmed" (dogfood 2026-12-27, HHC2-17). */
const isFalsePositive = (f: HuntFinding): boolean =>
  category(f) === 'threat' && findingInvestigation(f)?.verdict === 'false_positive';

const plural = (n: number, word: string) => `${n.toLocaleString()} ${word}${n === 1 ? '' : 's'}`;

type HostRole = 'internal' | 'external' | 'name';
function hostRole(h: string): HostRole {
  if (!isIpKey(h)) return 'name';
  return isPrivateIp(h) ? 'internal' : 'external';
}
const ROLE_WORD: Record<HostRole, string> = {
  internal: 'Internal address.',
  external: 'External address.',
  name: 'Host name.',
};

const words = (items: string[]): string =>
  items.length < 3 ? items.join(' and ') : `${items.slice(0, -1).join(', ')}, and ${items[items.length - 1]}`;

// A run of address characters with no word character, dot, colon or hyphen
// before it, so "ws-10.0.0.1" and "v10.0.0.1" start no address.
const IPV4_RE = /(?<![\w.:-])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\w|-\w|\/\d{1,3}(?![\d.]))/g;
const IPV6_RE = /(?<![\w.:-])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?!\.?\w|:\w|-\w|\/\d)/gi;

/** An IPv6 address with 8 groups, or with one "::". isIpKey is looser: it
 *  takes a time of day and a MAC address. */
function isWholeIpv6(text: string): boolean {
  const halves = text.split('::');
  if (halves.length > 2) return false;
  const groups = halves.flatMap((h) => (h ? h.split(':') : []));
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return false;
  return halves.length === 2 ? groups.length > 0 && groups.length < 8 : groups.length === 8;
}

/** The whole addresses that a finding title names, each once, in its order.
 *  A network such as 10.0.0.0/24, a version and a time are no address. */
export function titleAddresses(title: string): string[] {
  const found = [
    ...[...title.matchAll(IPV4_RE)].filter((m) => isIpKey(m[0])),
    ...[...title.matchAll(IPV6_RE)].filter((m) => isWholeIpv6(m[0])),
  ].sort((a, b) => a.index - b.index);
  return [...new Set(found.map((m) => m[0].toLowerCase()))];
}

/** The addresses of the title that the host list of the finding leaves out.
 *  The hunt asks the model for internal hosts only, so the list held no
 *  external address (HHC-12). */
export function extraTitleAddresses(f: HuntFinding): string[] {
  const listed = new Set(f.hosts.map((h) => h.trim().toLowerCase()));
  return titleAddresses(f.title || '').filter((a) => !listed.has(a));
}

export interface HuntMap {
  view: GraphView;
  /** Findings the map draws. */
  findings: number;
  /** Hosts the map draws. */
  hosts: number;
  /** Hosts the cap left off the map. */
  hostsCut: number;
  /** Drawn addresses that only a finding title names. They are no hosts of
   *  the hunt: huntHosts leaves them out, so no list marks one affected. */
  internalAddresses: number;
  externalAddresses: number;
  /** Such addresses that the cap left off the map. */
  addressesCut: number;
}

export interface HostStat {
  host: string;
  /** The findings that name the host. 0 for a host the report marked
   *  affected that no finding names. */
  count: number;
  /** The threat findings that name the host. */
  threats: number;
  worst: string;
}

/**
 * The hosts of a hunt: every host a finding names, then the hosts the report
 * marked affected that no finding names. The most named first.
 *
 * The one list behind the host panel of the hunt page and the map. The panel
 * read "Hosts named 12" from the report beside a map of 18 hosts from the
 * findings (dogfood 2026-11-17, AB3).
 */
export function huntHosts(findings: HuntFinding[], affectedHosts: string[] = []): HostStat[] {
  const stats = new Map<string, HostStat>();
  for (const f of findings) {
    const sev = sevKey(f.severity);
    for (const h of new Set(f.hosts)) {
      const s = stats.get(h) ?? { host: h, count: 0, threats: 0, worst: sev };
      s.count += 1;
      if (category(f) === 'threat') s.threats += 1;
      if (sevRank(sev) < sevRank(s.worst)) s.worst = sev;
      stats.set(h, s);
    }
  }
  for (const h of affectedHosts) {
    if (!stats.has(h)) stats.set(h, { host: h, count: 0, threats: 0, worst: 'info' });
  }
  return [...stats.values()].sort(
    (a, b) => b.count - a.count || b.threats - a.threats || a.host.localeCompare(b.host),
  );
}

/** The id of the card of finding `ordinal` (0-based) on the hunt page. A
 *  finding node of the map and "What waits on you" link to it, and the page
 *  scrolls there. */
export function findingCardId(ordinal: number): string {
  return `hunt-finding-${ordinal + 1}`;
}

export function findingNodeId(i: number): string {
  return `finding:${i}`;
}
export function hostNodeId(h: string): string {
  return `host:${h}`;
}

/** The map of a hunt. `ordinals` holds the number of each finding on its card,
 *  0-based: the page charts no failed query, so the list position and the
 *  card number can differ. Without it the list position answers. A finding
 *  node links to its card, and the page scrolls there. */
export function huntGraphView(
  findings: HuntFinding[],
  affectedHosts: string[] = [],
  ordinals?: readonly number[],
): HuntMap {
  const ranked = huntHosts(findings, affectedHosts);
  const drawn = ranked.slice(0, MAX_MAP_HOSTS);
  const hostsCut = ranked.length - drawn.length;
  // The findings whose title names an address that their host list leaves
  // out, by address, as card numbers. The key is the name on the host list
  // when the address is a host of the hunt.
  const hostNames = new Map(ranked.map((s) => [s.host.trim().toLowerCase(), s.host]));
  const titled = new Map<string, string[]>();
  const extras = findings.map((f, at) =>
    extraTitleAddresses(f).map((address) => {
      const name = hostNames.get(address) ?? address;
      titled.set(name, [...(titled.get(name) ?? []), `F${(ordinals?.[at] ?? at) + 1}`]);
      return name;
    }),
  );
  const added = [...titled.keys()].filter((a) => !hostNames.has(a.toLowerCase()));
  const addedDrawn = added.slice(0, MAX_MAP_HOSTS - drawn.length);
  const empty: HuntMap = {
    view: { nodes: [], edges: [], legend: [], layout: { mode: 'force' } },
    findings: findings.length,
    hosts: 0,
    hostsCut: 0,
    internalAddresses: 0,
    externalAddresses: 0,
    addressesCut: 0,
  };
  // No host and no address to map: HuntVisuals draws no map panel.
  if (drawn.length + addedDrawn.length === 0) return empty;
  const onMap = new Set([...drawn.map((s) => s.host), ...addedDrawn]);

  const maxCount = drawn.reduce((m, s) => Math.max(m, s.count), 0);

  const nodes: GraphNodeView[] = [];
  const edges: GraphEdgeView[] = [];
  // True when a line comes from the title of a finding alone.
  let fromTitle = false;
  // True when a neutral line goes to a host that the finding lists.
  let fromList = false;

  findings.forEach((f, at) => {
    // The number of the card, so the map and the cards read one F number.
    const i = ordinals?.[at] ?? at;
    const sev = sevKey(f.severity);
    const cat = category(f);
    const cleared = isFalsePositive(f);
    const threat = cat === 'threat' && !cleared;
    const color = cleared
      ? HUNT_COLOR.falsePositive
      : threat
        ? SEVERITY[sev].color
        : cat === 'visibility_gap'
          ? HUNT_COLOR.gap
          : HUNT_COLOR.observation;
    const hosts = [...new Set(f.hosts)];
    const extra = extras[at];
    nodes.push({
      id: findingNodeId(i),
      glyph: `F${i + 1}`,
      shape: 'square',
      size: 30,
      color,
      lines: [
        // The title is a sentence, so it reads in sans. The meta line is
        // data, in mono (round 3, H11). The meta line is dim: the node states
        // the severity in its color and the edge states the threat in red.
        // A red "medium · threat" under an amber node gave one finding two
        // colors (review 2026-12-06, hunt-w15).
        ...wrapLabel(f.title || `Finding ${i + 1}`, 28).map((text) => ({ text, tone: 'primary' as const, prose: true })),
        { text: `${sev} · ${cleared ? 'false positive' : CATEGORY_WORD[cat]}`, tone: 'secondary' as const },
      ],
      dim: ![...hosts, ...extra].some((h) => onMap.has(h)),
      href: `#${findingCardId(i)}`,
      tooltip: [
        `F${i + 1}: ${f.title}`,
        `${SEVERITY[sev].label} severity. Category: ${CATEGORY_WORD[cat]}.`,
        ...(cleared ? ['The verdict is false positive.'] : []),
        ...(hosts.length ? [`Names ${plural(hosts.length, 'host')}: ${hosts.join(', ')}.`] : []),
        ...(extra.length ? [`The title${hosts.length ? ' also' : ''} names ${words(extra)}.`] : []),
        ...(hosts.length + extra.length === 0 ? ['Names no host.'] : []),
        `Cites ${plural(f.citations.length, 'event')}.`,
        'Select it to go to its card.',
      ],
    });
    for (const h of hosts) {
      if (!onMap.has(h)) continue;
      if (!threat) fromList = true;
      edges.push({
        id: `${findingNodeId(i)}->${h}`,
        source: findingNodeId(i),
        target: hostNodeId(h),
        // A threat edge is 2 px in the danger tone, and every other edge 1 px
        // in the neutral tone. The width counted the cited documents, and a
        // threat edge of 5 px in full red was the loudest mark of the page
        // (round 3, H11). The hover still counts the documents.
        width: threat ? 2 : 1,
        color: threat ? HUNT_COLOR.threat : HUNT_COLOR.line,
        threat,
        arrows: 'none',
        tooltip: [
          `F${i + 1} names ${h}.`,
          `${SEVERITY[sev].label} ${CATEGORY_WORD[cat]}.${cleared ? ' The verdict is false positive.' : ''}`,
          `The finding cites ${plural(f.citations.length, 'event')}.`,
        ],
      });
    }
    // The title names the address, and the finding does not list it as a
    // host. So the line is neutral, also for a threat finding.
    for (const a of extra) {
      if (!onMap.has(a)) continue;
      fromTitle = true;
      edges.push({
        id: `${findingNodeId(i)}->${a}`,
        source: findingNodeId(i),
        target: hostNodeId(a),
        width: 1,
        color: HUNT_COLOR.line,
        threat: false,
        arrows: 'none',
        tooltip: [`The title of F${i + 1} names ${a}.`],
      });
    }
  });

  const titledLine = (names: string[]) =>
    names.length === 1 ? `in the title of ${names[0]}` : `in ${names.length} finding titles`;
  const titledTip = (names: string[]) =>
    names.length === 1
      ? `The title of ${names[0]} names this address.`
      : `The titles of ${words(names)} name this address.`;
  const addressNode = (host: string, names: string[], affected: boolean): GraphNodeView => ({
    id: hostNodeId(host),
    shape: 'circle',
    size: 18,
    color: HUNT_COLOR[hostRole(host)],
    lines: [
      { text: host, tone: 'primary' },
      { text: titledLine(names), tone: 'secondary' },
    ],
    href: entityHref(host, guessEntityType(host)),
    tooltip: [
      host,
      ROLE_WORD[hostRole(host)],
      ...(affected ? ['The hunt marked this host affected.'] : []),
      titledTip(names),
      'Select it to open its page.',
    ],
  });

  for (const s of drawn) {
    const role = hostRole(s.host);
    const named = s.count > 0;
    const inTitles = titled.get(s.host) ?? [];
    if (!named && inTitles.length > 0) {
      nodes.push(addressNode(s.host, inTitles, true));
      continue;
    }
    nodes.push({
      id: hostNodeId(s.host),
      shape: 'circle',
      size: named ? sqrtScale(s.count, maxCount, 18, 40) : 16,
      color: named ? HUNT_COLOR[role] : HUNT_COLOR.unnamed,
      dim: !named,
      lines: [
        { text: s.host, tone: 'primary' },
        { text: named ? plural(s.count, 'finding') : 'no finding names it', tone: 'secondary' },
      ],
      href: entityHref(s.host, guessEntityType(s.host)),
      tooltip: named
        ? [
            s.host,
            ROLE_WORD[role],
            `Named in ${plural(s.count, 'finding')}.`,
            ...(s.threats ? [`Named in ${plural(s.threats, 'threat finding')}.`] : []),
            `Highest severity: ${s.worst}.`,
            ...(inTitles.length ? [titledTip(inTitles)] : []),
            'Select it to open its page.',
          ]
        : [s.host, 'The hunt marked this host affected. No finding names it.', 'Select it to open its page.'],
    });
  }

  for (const a of addedDrawn) nodes.push(addressNode(a, titled.get(a) ?? [], false));

  const legend: LegendItem[] = [];
  const cats = new Set(findings.map(category));
  if (findings.some((f) => category(f) === 'threat' && !isFalsePositive(f))) {
    legend.push({ kind: 'node', label: 'threat finding · severity color', color: SEVERITY.high.color, shape: 'square' });
  }
  if (findings.some(isFalsePositive)) {
    legend.push({ kind: 'node', label: 'false positive finding', color: HUNT_COLOR.falsePositive, shape: 'square' });
  }
  if (cats.has('visibility_gap')) {
    legend.push({ kind: 'node', label: 'visibility gap', color: HUNT_COLOR.gap, shape: 'square' });
  }
  if (cats.has('observation')) {
    legend.push({ kind: 'node', label: 'observation', color: HUNT_COLOR.observation, shape: 'square' });
  }
  const unnamed = (s: HostStat) => s.count === 0 && !titled.has(s.host);
  const roles = new Set([...drawn.filter((s) => !unnamed(s)).map((s) => s.host), ...addedDrawn].map(hostRole));
  if (roles.has('internal')) legend.push({ kind: 'node', label: 'internal address', color: HUNT_COLOR.internal, shape: 'circle' });
  if (roles.has('external')) legend.push({ kind: 'node', label: 'external address', color: HUNT_COLOR.external, shape: 'circle' });
  if (roles.has('name')) legend.push({ kind: 'node', label: 'host name', color: HUNT_COLOR.name, shape: 'circle' });
  if (drawn.some(unnamed)) {
    legend.push({ kind: 'node', label: 'affected, no finding names it', color: HUNT_COLOR.unnamed, shape: 'circle' });
  }
  if (edges.some((e) => e.threat)) {
    legend.push({ kind: 'line', label: 'a threat finding lists this host', color: HUNT_COLOR.threat, width: 2 });
  }
  if (fromTitle) {
    // An observation or a visibility gap draws the same neutral line to a host
    // that it lists, so the entry is true for both lines.
    const label = fromList
      ? 'a finding lists this host, or its title names this address'
      : 'the title of a finding names this address';
    legend.push({ kind: 'line', label, color: HUNT_COLOR.line, width: 1 });
  }
  legend.push({ kind: 'note', label: 'Select a finding to go to its card' });
  legend.push({ kind: 'note', label: 'Host size: findings that name it' });

  return {
    view: { nodes, edges, legend, layout: { mode: 'force' } },
    findings: findings.length,
    hosts: drawn.length,
    hostsCut,
    internalAddresses: addedDrawn.filter((a) => hostRole(a) === 'internal').length,
    externalAddresses: addedDrawn.filter((a) => hostRole(a) === 'external').length,
    addressesCut: added.length - addedDrawn.length,
  };
}
