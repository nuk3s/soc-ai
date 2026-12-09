// ---------------------------------------------------------------------------
// The host and finding map on the hunt page, as data.
//
// The question the map answers: how do the entities in the findings connect,
// and which link does a threat finding sit on. So a finding is a node, every
// host it names is a node, and a line joins the two. A finding that names two
// hosts sits between them, on the link the analyst follows. A threat finding
// draws its lines in red. A host that several findings name grows, and a line
// grows with the documents its finding cites.
//
// The force layout puts hosts that share findings close together. The map draws
// every host up to MAX_MAP_HOSTS and says when it drew fewer.
// ---------------------------------------------------------------------------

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

export interface HuntMap {
  view: GraphView;
  /** Findings the map draws. */
  findings: number;
  /** Hosts the map draws. */
  hosts: number;
  /** Hosts the cap left off the map. */
  hostsCut: number;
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
  const empty: HuntMap = {
    view: { nodes: [], edges: [], legend: [], layout: { mode: 'force' } },
    findings: findings.length,
    hosts: 0,
    hostsCut: 0,
  };
  // No host to map: the panel says so in words.
  if (drawn.length === 0) return empty;
  const onMap = new Set(drawn.map((s) => s.host));

  const maxCount = drawn.reduce((m, s) => Math.max(m, s.count), 0);

  const nodes: GraphNodeView[] = [];
  const edges: GraphEdgeView[] = [];

  findings.forEach((f, at) => {
    // The number of the card, so the map and the cards read one F number.
    const i = ordinals?.[at] ?? at;
    const sev = sevKey(f.severity);
    const cat = category(f);
    const color =
      cat === 'threat' ? SEVERITY[sev].color : cat === 'visibility_gap' ? HUNT_COLOR.gap : HUNT_COLOR.observation;
    const hosts = [...new Set(f.hosts)];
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
        { text: `${sev} · ${CATEGORY_WORD[cat]}`, tone: 'secondary' as const },
      ],
      dim: !hosts.some((h) => onMap.has(h)),
      href: `#${findingCardId(i)}`,
      tooltip: [
        `F${i + 1}: ${f.title}`,
        `${SEVERITY[sev].label} severity. Category: ${CATEGORY_WORD[cat]}.`,
        hosts.length ? `Names ${plural(hosts.length, 'host')}: ${hosts.join(', ')}.` : 'Names no host.',
        `Cites ${plural(f.citations.length, 'document')}.`,
        'Select it to go to its card.',
      ],
    });
    for (const h of hosts) {
      if (!onMap.has(h)) continue;
      edges.push({
        id: `${findingNodeId(i)}->${h}`,
        source: findingNodeId(i),
        target: hostNodeId(h),
        // A threat edge is 2 px in the danger tone, and every other edge 1 px
        // in the neutral tone. The width counted the cited documents, and a
        // threat edge of 5 px in full red was the loudest mark of the page
        // (round 3, H11). The hover still counts the documents.
        width: cat === 'threat' ? 2 : 1,
        color: cat === 'threat' ? HUNT_COLOR.threat : HUNT_COLOR.line,
        threat: cat === 'threat',
        arrows: 'none',
        tooltip: [
          `F${i + 1} names ${h}.`,
          `${SEVERITY[sev].label} ${CATEGORY_WORD[cat]}.`,
          `The finding cites ${plural(f.citations.length, 'document')}.`,
        ],
      });
    }
  });

  for (const s of drawn) {
    const role = hostRole(s.host);
    const named = s.count > 0;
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
            `Worst severity: ${s.worst}.`,
            'Select it to open its page.',
          ]
        : [s.host, 'The hunt marked this host affected. No finding names it.', 'Select it to open its page.'],
    });
  }

  const legend: LegendItem[] = [];
  const cats = new Set(findings.map(category));
  if (cats.has('threat')) {
    legend.push({ kind: 'node', label: 'threat finding · severity color', color: SEVERITY.high.color, shape: 'square' });
  }
  if (cats.has('visibility_gap')) {
    legend.push({ kind: 'node', label: 'visibility gap', color: HUNT_COLOR.gap, shape: 'square' });
  }
  if (cats.has('observation')) {
    legend.push({ kind: 'node', label: 'observation', color: HUNT_COLOR.observation, shape: 'square' });
  }
  const roles = new Set(drawn.filter((s) => s.count > 0).map((s) => hostRole(s.host)));
  if (roles.has('internal')) legend.push({ kind: 'node', label: 'internal address', color: HUNT_COLOR.internal, shape: 'circle' });
  if (roles.has('external')) legend.push({ kind: 'node', label: 'external address', color: HUNT_COLOR.external, shape: 'circle' });
  if (roles.has('name')) legend.push({ kind: 'node', label: 'host name', color: HUNT_COLOR.name, shape: 'circle' });
  if (drawn.some((s) => s.count === 0)) {
    legend.push({ kind: 'node', label: 'affected, no finding names it', color: HUNT_COLOR.unnamed, shape: 'circle' });
  }
  if (edges.some((e) => e.threat)) {
    legend.push({ kind: 'line', label: 'a threat finding names this host', color: HUNT_COLOR.threat, width: 2 });
  }
  legend.push({ kind: 'note', label: 'Select a finding to go to its card' });
  legend.push({ kind: 'note', label: 'Host size: findings that name it' });

  return {
    view: { nodes, edges, legend, layout: { mode: 'force' } },
    findings: findings.length,
    hosts: drawn.length,
    hostsCut,
  };
}
