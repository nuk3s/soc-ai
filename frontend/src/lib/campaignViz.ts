import type {
  CampaignChange,
  CampaignEdge,
  CampaignEvents,
  CampaignMember,
  CampaignParty,
  CampaignRelatedSession,
  CampaignStage,
} from './api';

// ---------------------------------------------------------------------------
// The geometry and the colors of the two campaign charts. Pure: no DOM and no
// clock, so a test can state each rule.
// ---------------------------------------------------------------------------

/** The five stages, lowest first. */
export const STAGE_SEQUENCE: readonly CampaignStage[] = [
  'reconnaissance',
  'attempt',
  'access',
  'action',
  'movement',
];

/** The color of a stage: one hue, five steps, the highest stage the lightest.
 *  A stage is a position in a sequence, so the reader must see the order in
 *  the color. The lightness rises from step to step and the hue holds. Each
 *  step is 3 to 1 or more on the panel, the limit of a graphic: the darkest
 *  step was 2.4 to 1 (dogfood 1.6.3, WK-10, decision D-15). */
export const STAGE_COLOR: Record<CampaignStage, string> = {
  reconnaissance: '#905203',
  attempt: '#b46806',
  access: '#d88018',
  action: '#f79c40',
  movement: '#ffc38f',
};

/** The color of a mark with no proven stage. */
export const NO_STAGE_COLOR = '#5b6676';

/** The color of the count mark of the investigations outside the
 *  authorization of the campaign: the danger tone of the console (`--danger`).
 *  It adds no color to the palette. Its hue sits off the stage ramp, so the
 *  mark never reads as a stage. The arrow of the pair keeps its stage color. */
export const OUTSIDE_COLOR = '#f04438';
/** The neutral tone of the console (`--text-2`): the shield of a listed
 *  machine and the band of the period of an authorization. */
export const LISTED_COLOR = '#cdd5e0';

export function stageRank(stage: CampaignStage | null | undefined): number {
  return stage ? STAGE_SEQUENCE.indexOf(stage) : -1;
}

export function stageColor(stage: CampaignStage | null | undefined): string {
  return stage ? (STAGE_COLOR[stage] ?? NO_STAGE_COLOR) : NO_STAGE_COLOR;
}

/** The highest stage of a set of stages, or null. */
export function highestStage(stages: Iterable<CampaignStage | null | undefined>): CampaignStage | null {
  let best: CampaignStage | null = null;
  for (const s of stages) if (s && stageRank(s) > stageRank(best)) best = s;
  return best;
}

// ── The attack graph ───────────────────────────────────────────────────────

/** The most targets that one column draws. The rest fold into one node. */
export const MAX_COLUMN_NODES = 14;

export interface GraphNode {
  key: string;
  /** 0 actors, 1 targets, 2 targets beyond the first target. */
  column: 0 | 1 | 2;
  x: number;
  y: number;
  party: CampaignParty | null;
  /** The machines that this node stands for when it is the fold of a column. */
  folded: CampaignParty[];
  height: number;
}

export interface GraphLink {
  key: string;
  source: GraphNode;
  target: GraphNode;
  /** The true positive investigations of the arrow. */
  runs: number;
  /** The alert events of the confirmed rules between the two ends. Null when
   *  the server sends no count. */
  alerts: number | null;
  stage: CampaignStage | null;
  firstAt: string | null;
  lastAt: string | null;
  beyond: boolean;
  fromDocuments: boolean;
  /** The sessions between two machines on the ports that no alert of the campaign is on. */
  related: boolean;
  port: number | null;
  /** The ports of a related line, lowest first. */
  ports: number[];
  documents: number;
  width: number;
  path: string;
  /** The three corners of the arrow head, as an SVG points string. */
  head: string;
  labelX: number;
  labelY: number;
}

export interface GraphLayout {
  width: number;
  height: number;
  /** True in a narrow room: a machine box is narrower and as tall as its
   *  name needs, and the count of an arrow stands on two lines beside it. */
  compact: boolean;
  /** The width of each machine box. */
  nodeWidth: number;
  columns: { column: 0 | 1 | 2; x: number; count: number }[];
  nodes: GraphNode[];
  links: GraphLink[];
}

export const NODE_WIDTH = 196;
export const NODE_HEIGHT = 46;
const ROW_GAP = 14;
const TOP = 34;
const BOTTOM = 14;
export const FOLD_KEY = 'fold:';

// The narrow form. In a window of 390 px the graph has 308 px, and two boxes
// of 196 px left the target outside the panel (dogfood 1.6.3, CI-14).
const NARROW_NODE_WIDTH = 100;
/** The room between two boxes for a count such as "2 alerts" on two lines. */
export const NARROW_GAP = 48;
/** The room for "2 findings" on two lines. */
export const NARROW_GAP_FINDINGS = 62;
/** The height of a count on two lines. */
export const NARROW_LABEL_HEIGHT = 30;
/** The height of a count on one line, and its width at the most: "1,204 alerts". */
export const LABEL_HEIGHT = 20;
const LABEL_WIDTH = 92;
/** The free pixels between two counts. */
const LABEL_CLEAR = 2;
/** The free pixels between a machine box and a line that passes its column. */
const PASS_CLEAR = 5;
/** The most arrows that carry a count on the chart. More read as noise. */
export const MAX_LABELS = 8;
/** The height of the mark that counts the investigations beyond the authorization. */
export const OUTSIDE_MARK_HEIGHT = 18;
/** The room of that mark beside a count, in the wide form. */
const OUTSIDE_MARK_ROOM = 30;

/** The sizes of the arrows in the two forms. `gap` is the space between a head
 *  and its box, `most` is the width of the widest line, and the two bends are
 *  the room where the lines turn: the least room, and the room to ask for. */
const WIDE_ARROW = { gap: 5, most: 7, bend: 24, bendWish: 24 };
const NARROW_ARROW = { gap: 3, most: 4, bend: 12, bendWish: 28 };
const headSize = (width: number): number => 7 + width;

/** The border and the padding of a machine box, both sides. */
const NARROW_NODE_INSET = 18;
/** The row of the marks of a narrow box, with its gap and the padding. */
const NARROW_NODE_BASE = 42;
/** The line of the name and the line of the address, in pixels. */
const NAME_LINE = 17;
const ADDRESS_LINE = 14;

/** The width of a character of a name, at the most. */
function charWidth(c: string): number {
  if (/[.,:;'|il ]/.test(c)) return 4.5;
  if (/[mwMW@]/.test(c)) return 12.5;
  return /[A-Z]/.test(c) ? 9.5 : 8;
}

/** The parts of a machine name or an address. A line can break after each. */
export function nameParts(name: string): string[] {
  return name.match(/[^.:_\- ]*[.:_\- ]|[^.:_\- ]+$/g) ?? [name];
}

/** The lines that a name takes in `room` pixels. */
function linesOf(name: string, room: number, widthOf: (c: string) => number): number {
  let lines = 1;
  let x = 0;
  for (const part of nameParts(name)) {
    const width = [...part].reduce((n, c) => n + widthOf(c), 0);
    if (x > 0 && x + width > room) {
      lines += 1;
      x = 0;
    }
    if (width <= room) {
      x += width;
      continue;
    }
    // A part that is wider than the box breaks inside the word.
    for (const c of part) {
      if (x + widthOf(c) > room) {
        lines += 1;
        x = 0;
      }
      x += widthOf(c);
    }
  }
  return lines;
}

function narrowHeight(name: string, address: string | undefined, nodeWidth: number): number {
  const room = nodeWidth - NARROW_NODE_INSET;
  const second = address && address !== name ? linesOf(address, room, () => 7) : 0;
  return NARROW_NODE_BASE + linesOf(name, room, charWidth) * NAME_LINE + second * ADDRESS_LINE;
}

/** True when an investigation outside the authorization joins the two nodes
 *  of an arrow, in either direction. A folded node stands for each of its
 *  machines. */
export function linkOutside(
  link: Pick<GraphLink, 'source' | 'target' | 'related'>,
  outside: readonly { sourceKey: string | null; targetKey: string | null }[],
): boolean {
  if (link.related || outside.length === 0) return false;
  const keys = (n: GraphNode) => new Set(n.party ? [n.party.machineKey] : n.folded.map((p) => p.machineKey));
  const a = keys(link.source);
  const b = keys(link.target);
  return outside.some(
    (o) =>
      !!o.sourceKey &&
      !!o.targetKey &&
      ((a.has(o.sourceKey) && b.has(o.targetKey)) || (b.has(o.sourceKey) && a.has(o.targetKey))),
  );
}

/** The width of an arrow for its count: 1.5 px for a count of one, and `widest`
 *  for the largest arrow of the graph. The square root keeps one large arrow from
 *  making every other arrow a hairline. */
export function linkWidth(count: number, most: number, widest = WIDE_ARROW.most): number {
  if (count <= 0 || most <= 0) return 1.5;
  return 1.5 + (widest - 1.5) * Math.sqrt(Math.min(count, most) / most);
}

/** The sum of two counts that the server can leave out. */
function addCounts(a: number | null, b: number | null): number | null {
  return a === null && b === null ? null : (a ?? 0) + (b ?? 0);
}

function columnOf(party: CampaignParty): 0 | 1 | 2 {
  if (party.role === 'actor') return 0;
  return party.beyond ? 2 : 1;
}

/** One arrow or one related line between two nodes, before it has a place. */
interface Raw {
  source: GraphNode;
  target: GraphNode;
  runs: number;
  alerts: number | null;
  stage: CampaignStage | null;
  firstAt: string | null;
  lastAt: string | null;
  beyond: boolean;
  fromDocuments: boolean;
  related: boolean;
  port: number | null;
  ports: number[];
  documents: number;
}

/** A side of the gap between two columns. */
type Side = 'left' | 'right';

/** One end of a line: the node, and the gap and the side where the line meets it. */
interface LineEnd {
  node: GraphNode;
  gap: number;
  side: Side;
}

/** The way of one line. A `plain` line crosses one gap. A `long` line passes a
 *  column. A `loop` joins two machines of one column, and both of its ends
 *  are on one side of that column. */
interface Way {
  key: string;
  raw: Raw;
  shape: 'plain' | 'long' | 'loop';
  from: LineEnd;
  to: LineEnd;
  width: number;
  /** The height of the count and the count mark. 0 for a line with neither. */
  block: number;
  /** The height that the line takes at a node where it has no count. */
  line: number;
  /** The side of the middle column where a `long` line passes it. */
  pass?: 'above' | 'below';
}

const pairKey = (r: Raw): string => `${r.source.key}|${r.target.key}`;

function waysOf(r: Raw, lastGap: number): Pick<Way, 'shape' | 'from' | 'to'> {
  const [a, b] = [r.source.column, r.target.column];
  const end = (node: GraphNode, side: Side): LineEnd => ({
    node,
    side,
    gap: side === 'left' ? node.column : node.column - 1,
  });
  if (a === b) {
    const side = a <= lastGap ? 'left' : 'right';
    return { shape: 'loop', from: end(r.source, side), to: end(r.target, side) };
  }
  return {
    shape: Math.abs(a - b) > 1 ? 'long' : 'plain',
    from: end(r.source, a < b ? 'left' : 'right'),
    to: end(r.target, a < b ? 'right' : 'left'),
  };
}

/** Where each machine and each arrow of the graph sits.
 *
 *  Three columns: the actors, the targets, and the targets beyond the first
 *  target. A column orders its machines by the rows of the machines they
 *  connect to, so the arrows cross as little as the data allows.
 *
 *  A room too narrow for the wide boxes takes the narrow form. `narrowGap` is
 *  the room of a count there.
 *
 *  Each count stands on the line of its own arrow, and on no other line. The
 *  counts of a gap stand in one strip beside a column. Each line runs level
 *  through the strip, at its own height, and turns only outside the strip. A
 *  line that joins the first and the last column passes above or below the
 *  boxes of the middle column. It ran behind a box, and the count of another
 *  arrow stood on it (dogfood 1.6.3, CI-14, review 3). A machine box grows
 *  when its counts need more height. A free place for each count put it on the
 *  line of another arrow (dogfood 1.6.3, CI-14, review 2). */
export function layoutGraph(
  parties: readonly CampaignParty[],
  edges: readonly CampaignEdge[],
  sessions: readonly CampaignRelatedSession[],
  width: number,
  narrowGap: number = NARROW_GAP,
  /** The name that a box shows. The caller gives it: an import of the words
   *  of a campaign here adds 53 kB to the entry chunk. */
  nameOf: (party: CampaignParty) => string = (p) => p.name ?? p.machineKey,
  /** The investigations beyond the authorization. Their arrows have a mark. */
  outside: readonly { sourceKey: string | null; targetKey: string | null }[] = [],
): GraphLayout {
  const byColumn: CampaignParty[][] = [[], [], []];
  for (const p of parties) byColumn[columnOf(p)].push(p);
  const columnCount = byColumn[2].length > 0 ? 3 : 2;
  // The row of each actor decides the order of the targets, and so on.
  const order: Map<string, number> = new Map();
  byColumn[0].forEach((p, i) => order.set(p.machineKey, i));
  const neighbours = (key: string): number[] =>
    edges
      .filter((e) => e.target === key && order.has(e.source))
      .map((e) => order.get(e.source) as number);
  const stageInto = (key: string): number =>
    stageRank(highestStage(edges.filter((e) => e.target === key).map((e) => e.stage)));
  const acts = (key: string): boolean => edges.some((e) => e.source === key);
  for (const column of [1, 2] as const) {
    const scored = byColumn[column].map((p, i) => {
      const rows = neighbours(p.machineKey);
      const mean = rows.length > 0 ? rows.reduce((a, b) => a + b, 0) / rows.length : i;
      return { p, mean, i };
    });
    // In a row of equals, the machine where the campaign got furthest comes first.
    const rank = (a: (typeof scored)[number], b: (typeof scored)[number]): number =>
      stageInto(b.p.machineKey) - stageInto(a.p.machineKey) || b.p.memberRuns - a.p.memberRuns || a.i - b.i;
    if (scored.length > MAX_COLUMN_NODES) {
      // The fold takes the machines that matter least: a target that acts on
      // other hosts, a higher stage and more runs keep their own node.
      scored.sort((a, b) => Number(acts(b.p.machineKey)) - Number(acts(a.p.machineKey)) || rank(a, b));
      const kept = scored.slice(0, MAX_COLUMN_NODES - 1).sort((a, b) => a.mean - b.mean || rank(a, b));
      scored.splice(0, MAX_COLUMN_NODES - 1, ...kept);
    } else {
      scored.sort((a, b) => a.mean - b.mean || rank(a, b));
    }
    byColumn[column] = scored.map((s) => s.p);
    byColumn[column].forEach((p, i) => order.set(p.machineKey, i));
  }

  const nodes: GraphNode[] = [];
  const nodeOf: Map<string, GraphNode> = new Map();
  ([0, 1, 2] as const).forEach((column) => {
    const all = byColumn[column];
    const shown = all.length > MAX_COLUMN_NODES ? all.slice(0, MAX_COLUMN_NODES - 1) : all;
    const rest = all.slice(shown.length);
    shown.forEach((party) => {
      const node: GraphNode = { key: party.machineKey, column, x: 0, y: 0, party, folded: [], height: NODE_HEIGHT };
      nodes.push(node);
      nodeOf.set(party.machineKey, node);
    });
    if (rest.length > 0) {
      const node: GraphNode = {
        key: `${FOLD_KEY}${column}`,
        column,
        x: 0,
        y: 0,
        party: null,
        folded: rest,
        height: NODE_HEIGHT,
      };
      nodes.push(node);
      for (const p of rest) nodeOf.set(p.machineKey, node);
    }
  });
  // Arrows that end at one fold node merge into one arrow.
  const raw: Map<string, Raw> = new Map();
  const add = (key: string, next: Raw): void => {
    const held = raw.get(key);
    if (!held) {
      raw.set(key, next);
      return;
    }
    held.runs += next.runs;
    held.alerts = addCounts(held.alerts, next.alerts);
    held.documents += next.documents;
    for (const port of next.ports) if (!held.ports.includes(port)) held.ports.push(port);
    held.ports.sort((a, b) => a - b);
    held.stage = highestStage([held.stage, next.stage]);
    held.beyond = held.beyond || next.beyond;
    held.fromDocuments = held.fromDocuments && next.fromDocuments;
    if (next.firstAt && (!held.firstAt || next.firstAt < held.firstAt)) held.firstAt = next.firstAt;
    if (next.lastAt && (!held.lastAt || next.lastAt > held.lastAt)) held.lastAt = next.lastAt;
  };
  for (const e of edges) {
    const source = nodeOf.get(e.source);
    const target = nodeOf.get(e.target);
    if (!source || !target || source === target) continue;
    add(`run|${source.key}|${target.key}`, {
      source,
      target,
      runs: e.runs,
      // A server of an earlier release sends no alert count.
      alerts: typeof e.alerts === 'number' ? e.alerts : null,
      stage: e.stage,
      firstAt: e.firstAt,
      lastAt: e.lastAt,
      beyond: e.beyond,
      fromDocuments: e.fromDocuments,
      related: false,
      port: null,
      ports: [],
      documents: 0,
    });
  }
  for (const s of sessions) {
    const source = nodeOf.get(s.source.machineKey);
    const target = nodeOf.get(s.target.machineKey);
    if (!source || !target || source === target || s.port === null) continue;
    add(`session|${source.key}|${target.key}`, {
      source,
      target,
      runs: 0,
      alerts: null,
      stage: null,
      firstAt: s.firstAt,
      lastAt: s.lastAt,
      beyond: false,
      fromDocuments: false,
      related: true,
      port: s.port,
      ports: [s.port],
      documents: s.documents,
    });
  }

  // The width follows the alert events when one arrow of the graph has them,
  // else the investigations. An arrow with no alert event in a graph of
  // alerts is a hairline.
  const arrows = [...raw.values()].filter((r) => !r.related);
  const byAlerts = arrows.some((r) => (r.alerts ?? 0) > 0);
  const weight = (r: Raw): number => (byAlerts ? (r.alerts ?? 0) : r.runs);
  const most = Math.max(1, ...arrows.map(weight));
  const entries = [...raw.entries()].map(([key, r]) => ({ key, r }));
  // A related line has no place of its own when its two machines have an
  // arrow: it runs under that arrow.
  const runPairs = new Set(entries.filter((e) => !e.r.related).map((e) => pairKey(e.r)));
  const underArrow = new Set(entries.filter((e) => e.r.related && runPairs.has(pairKey(e.r))).map((e) => pairKey(e.r)));
  const labelled = arrows.length <= MAX_LABELS;
  const marked = new Set(arrows.filter((r) => linkOutside(r, outside)));
  const gapCount = columnCount - 1;

  /** The lines in one of the two forms, and the least room between two columns. */
  const formOf = (narrow: boolean) => {
    const form = narrow ? NARROW_ARROW : WIDE_ARROW;
    const headRoom = form.gap + headSize(form.most);
    // A line under an arrow is just below the widest arrow of the graph.
    const under = form.most / 2 + 4;
    const ways = entries
      .filter((e) => !e.r.related || !runPairs.has(pairKey(e.r)))
      .map(({ key, r }): Way => {
        const lineWidth = r.related ? 1.5 : linkWidth(weight(r), most, form.most);
        const mark = marked.has(r) ? OUTSIDE_MARK_HEIGHT : 0;
        const label = narrow ? NARROW_LABEL_HEIGHT + (mark > 0 ? mark + LABEL_CLEAR : 0) : LABEL_HEIGHT;
        return {
          key,
          raw: r,
          ...waysOf(r, gapCount - 1),
          width: lineWidth,
          block: r.related ? 0 : labelled ? label : mark,
          line: lineWidth + LABEL_CLEAR + (underArrow.has(pairKey(r)) ? 2 * under : 0),
        };
      });
    const countRoom = narrow ? narrowGap : LABEL_WIDTH + narrowGap - NARROW_GAP;
    const markRoom = marked.size === 0 ? 0 : narrow ? 0 : OUTSIDE_MARK_ROOM;
    const strip = labelled ? countRoom + markRoom : marked.size > 0 ? OUTSIDE_MARK_ROOM : 0;
    const gaps = Array.from({ length: gapCount }, (_, gap) => {
      const has = (side: Side, test: (w: Way) => boolean) =>
        ways.some((w) => test(w) && [w.from, w.to].some((e) => e.gap === gap && e.side === side));
      const headAt = (side: Side) =>
        ways.some((w) => !w.raw.related && w.to.gap === gap && w.to.side === side) ? headRoom : 0;
      // The count of a loop is beside its column. A long line turns in each
      // gap, on its way to its height past the middle column. Its count is
      // beside the last column.
      const passes = ways.some((w) => w.shape === 'long');
      const loops = (side: Side) => has(side, (w) => w.shape === 'loop');
      const sides: Record<Side, boolean> = {
        left: (passes && gap === 0) || loops('left'),
        right: (passes && gap === 1) || loops('right'),
      };
      const strips = Math.max(1, Number(sides.left) + Number(sides.right));
      const head = { left: headAt('left'), right: headAt('right') };
      return { sides, head, least: 2 + strips * strip + head.left + head.right };
    });
    return { form, under, ways, strip, countRoom, gaps, least: Math.max(...gaps.map((g) => g.least)) };
  };

  // One machine in each column gives level lines, which need no room to turn.
  const level =
    ([0, 1, 2] as const).every((column) => nodes.filter((n) => n.column === column).length <= 1) &&
    entries.every(({ r }) => Math.abs(r.source.column - r.target.column) === 1);
  const wide = formOf(false);
  const compact = width < NODE_WIDTH * columnCount + (wide.least + WIDE_ARROW.bend) * gapCount;
  const { form, under, ways, strip, countRoom, gaps, least } = compact ? formOf(true) : wide;
  const nodeWidth = compact
    ? Math.min(
        NODE_WIDTH,
        Math.max(
          NARROW_NODE_WIDTH,
          Math.floor((width - (least + (level ? 0 : form.bendWish)) * gapCount) / columnCount),
        ),
      )
    : NODE_WIDTH;
  const inner = Math.max(width, nodeWidth * columnCount + (least + (level ? 0 : form.bend)) * gapCount);
  // The title "Beyond the first target" takes two lines over a narrow box.
  const top = compact && columnCount === 3 ? 48 : TOP;
  const xOf = (column: number): number => (column * (inner - nodeWidth)) / gapCount;

  // The height of a box, then the place of each box in its column.
  for (const n of nodes) {
    n.x = xOf(n.column);
    // The fold node reads "12 more hosts".
    if (compact) n.height = narrowHeight(n.party ? nameOf(n.party) : '00 more hosts', n.party?.addresses[0], nodeWidth);
  }
  let height = 0;
  const byRows = (a: Way, b: Way): number =>
    a.from.node.y + a.to.node.y - (b.from.node.y + b.to.node.y) || a.key.localeCompare(b.key);
  /** The lines that pass the middle column on one side, from the top down. */
  const passing = (side: 'above' | 'below'): Way[] => ways.filter((w) => w.pass === side).sort(byRows);
  const roomOf = (side: 'above' | 'below'): number => {
    const lines = passing(side);
    return lines.length === 0 ? 0 : PASS_CLEAR + lines.reduce((n, w) => n + w.line, 0);
  };
  const stack = (): void => {
    const [above, below] = [roomOf('above'), roomOf('below')];
    const columns = ([0, 1, 2] as const).map((column) => nodes.filter((n) => n.column === column));
    const blockOf = (mine: readonly GraphNode[]): number =>
      mine.reduce((n, node) => n + node.height, 0) + Math.max(0, mine.length - 1) * ROW_GAP;
    const tallest = Math.max(blockOf(columns[0]), above + blockOf(columns[1]) + below, blockOf(columns[2]));
    height = top + tallest + BOTTOM;
    for (const mine of columns) {
      let y = top + (tallest - blockOf(mine)) / 2;
      if (mine === columns[1]) y = Math.min(Math.max(y, top + above), top + tallest - below - blockOf(mine));
      for (const n of mine) {
        n.y = y;
        y += n.height + ROW_GAP;
      }
    }
  };
  stack();

  // Each long line takes the side of the middle column that is nearer to its
  // two ends. In a row of equals, it takes the side with fewer lines.
  const long = ways.filter((w) => w.shape === 'long').sort(byRows);
  const center = (n: GraphNode): number => n.y + n.height / 2;
  const middleRow = top + (height - top - BOTTOM) / 2;
  const taken = { above: 0, below: 0 };
  for (const w of long) {
    const off = (center(w.from.node) + center(w.to.node)) / 2 - middleRow;
    w.pass = Math.abs(off) < 1 ? (taken.above <= taken.below ? 'above' : 'below') : off < 0 ? 'above' : 'below';
    taken[w.pass] += 1;
  }
  if (long.length > 0) stack();

  // The lines that meet one side of a node, in the order of the rows at their
  // other ends, so the lines of one node fan out and do not cross. A line that
  // passes above the middle column comes first, and one that passes below last.
  type Slot = { way: Way; end: LineEnd; other: LineEnd };
  const groups: Map<string, Slot[]> = new Map();
  for (const way of ways) {
    for (const [end, other] of [[way.from, way.to], [way.to, way.from]]) {
      const id = `${end.node.key}|${end.side}`;
      groups.set(id, [...(groups.get(id) ?? []), { way, end, other }]);
    }
  }
  for (const group of groups.values()) {
    const rank = (s: Slot): number => (s.way.pass === 'above' ? -1 : s.way.pass === 'below' ? 1 : 0);
    group.sort(
      (a, b) => rank(a) - rank(b) || a.other.node.y - b.other.node.y || a.way.key.localeCompare(b.way.key),
    );
  }

  // The side of each gap where the counts of the plain lines stand: the side
  // where the boxes grow least, then the side with the fewest lines on a node.
  const sideOf = gaps.map(({ sides }, gap): Side => {
    if (sides.left !== sides.right) return sides.left ? 'left' : 'right';
    const cost = (side: Side): [number, number] => {
      let [grow, most] = [0, 0];
      for (const group of groups.values()) {
        if (group[0].end.gap !== gap || group[0].end.side !== side) continue;
        const need = group.reduce((n, s) => n + (s.way.block > 0 ? s.way.block + LABEL_CLEAR : s.way.line), 0);
        grow += Math.max(0, need - group[0].end.node.height);
        most = Math.max(most, group.length);
      }
      return [grow, most];
    };
    const [l, r] = [cost('left'), cost('right')];
    return r[0] < l[0] || (r[0] === l[0] && r[1] < l[1]) ? 'right' : 'left';
  });
  /** The end of a line that has the count. */
  const countEnd = (way: Way): LineEnd => {
    if (way.shape === 'loop') return way.from;
    const [left, right] = way.from.side === 'left' ? [way.from, way.to] : [way.to, way.from];
    if (way.shape === 'long') return right;
    return sideOf[left.gap] === 'left' ? left : right;
  };
  const holdsCount = (s: Slot): boolean => s.way.block > 0 && countEnd(s.way) === s.end;
  // A line that passes the middle column is the first or the last line of a
  // node. The room beside it keeps it off the round corner of the box.
  const needOf = (s: Slot): number =>
    holdsCount(s) ? s.way.block + LABEL_CLEAR : s.way.line + (s.way.pass ? 2 * PASS_CLEAR : 0);
  for (const group of groups.values()) {
    if (!group.some(holdsCount)) continue;
    const node = group[0].end.node;
    node.height = Math.max(node.height, group.reduce((n, s) => n + needOf(s), 0));
  }
  stack();

  // The height of each line at each of its two ends.
  const yAt: Map<LineEnd, number> = new Map();
  const labelHeight = !labelled ? OUTSIDE_MARK_HEIGHT : compact ? NARROW_LABEL_HEIGHT : LABEL_HEIGHT;
  const counting = [...groups.values()].filter((g) => g.some(holdsCount));
  const rest = [...groups.values()].filter((g) => !g.some(holdsCount));
  for (const group of counting) {
    const node = group[0].end.node;
    const free = (node.height - group.reduce((n, s) => n + needOf(s), 0)) / (group.length + 1);
    let y = node.y + free;
    for (const s of group) {
      // The count is the upper part of its block, and the mark is under it.
      yAt.set(s.end, holdsCount(s) ? y + (LABEL_CLEAR + labelHeight) / 2 : y + needOf(s) / 2);
      y += needOf(s) + free;
    }
  }
  for (const group of rest) {
    const node = group[0].end.node;
    // A line runs level when the box is beside each of its other ends.
    const others = group.map((s) => yAt.get(s.other));
    const beside = others.every(
      (y, i) =>
        y !== undefined && y >= node.y + 8 && y <= node.y + node.height - 8 && (i === 0 || y > (others[i - 1] as number)),
    );
    const room = node.height - 10;
    group.forEach((s, i) =>
      yAt.set(s.end, beside ? (others[i] as number) : node.y + 5 + (room * (i + 1)) / (group.length + 1)),
    );
  }
  const heightAt = (end: LineEnd): number => yAt.get(end) as number;

  // The height of each long line past the middle column: the height of its
  // left end where that is free, else the nearest free height.
  const passAt: Map<Way, number> = new Map();
  const middleBoxes = nodes.filter((n) => n.column === 1);
  const place = (lines: readonly Way[], from: number, to: number): void => {
    let y = from;
    let left = lines.reduce((n, w) => n + w.line, 0);
    for (const w of lines) {
      const start = w.from.side === 'left' ? w.from : w.to;
      const at = Math.min(Math.max(heightAt(start), y + w.line / 2), to - left + w.line / 2);
      passAt.set(w, at);
      y = at + w.line / 2;
      left -= w.line;
    }
  };
  if (middleBoxes.length === 0) {
    for (const w of long) passAt.set(w, heightAt(w.from.side === 'left' ? w.from : w.to));
  } else if (long.length > 0) {
    const last = middleBoxes[middleBoxes.length - 1];
    place(passing('above'), top, middleBoxes[0].y - PASS_CLEAR);
    place(passing('below'), last.y + last.height + PASS_CLEAR, height - BOTTOM);
  }

  // The strip of the counts and the room where the lines turn, in each gap.
  const places = gaps.map(({ sides, head }, gap) => {
    const [x0, x1] = [xOf(gap) + nodeWidth, xOf(gap + 1)];
    const left = sides.left || sideOf[gap] === 'left';
    const right = sides.right || sideOf[gap] === 'right';
    const [from, to] = [x0 + head.left + 1, x1 - head.right - 1];
    const here = ways.filter((w) => w.from.gap === gap || w.to.gap === gap);
    // With each line level, the counts stand in the middle of the gap.
    const flat = here.every((w) => w.shape === 'plain' && Math.abs(heightAt(w.from) - heightAt(w.to)) < 0.5);
    return {
      strip: flat ? { left: (from + to - strip) / 2, right: (from + to - strip) / 2 } : { left: from, right: to - strip },
      turn: [left ? from + strip : from, right ? to - strip : to] as const,
    };
  });

  const wayOf = new Map(ways.map((w) => [pairKey(w.raw), w]));
  const links: GraphLink[] = entries.map(({ key, r }) => {
    const way = wayOf.get(pairKey(r)) as Way;
    const below = r.related && way.raw !== r;
    const lineWidth = below ? 1.5 : way.width;
    const drop = below ? under : 0;
    const size = r.related ? 0 : headSize(lineWidth);
    const [y0, y1] = [heightAt(way.from) + drop, heightAt(way.to) + drop];
    const x0 = way.from.side === 'left' ? r.source.x + nodeWidth : r.source.x;
    // The arrow stops short of the node, so its head shows. The head points
    // to the left at the right side of a box.
    const into = way.to.side === 'left' ? -1 : 1;
    const tip = (into < 0 ? r.target.x + nodeWidth : r.target.x) - into * form.gap;
    const x1 = tip - into * size * 0.7;
    const back = tip - into * size;
    /** The place where the line starts to turn in a gap, and the place where it ends. */
    const turnIn = (gap: number): readonly [number, number] => {
      const [t0, t1] = places[gap].turn;
      return way.from.side === 'left' ? [t0, t1] : [t1, t0];
    };
    const bend = ([p, q]: readonly [number, number], h0: number, h1: number): string =>
      `C ${(p + q) / 2} ${h0}, ${(p + q) / 2} ${h1}, ${q} ${h1}`;
    const [a, b] = turnIn(way.from.gap);
    // A loop leaves the strip, turns in the free part of the gap, and comes back.
    const out = a + Math.sign(b - a) * Math.min(80, Math.abs(b - a));
    let turn = bend([a, b], y0, y1);
    if (way.shape === 'loop') turn = `C ${out} ${y0}, ${out} ${y1}, ${a} ${y1}`;
    if (way.shape === 'long') {
      const pass = (passAt.get(way) as number) + drop;
      const next = turnIn(way.to.gap);
      turn = `${bend([a, b], y0, pass)} L ${next[0]} ${pass} ${bend(next, pass, y1)}`;
    }
    const count = countEnd(way);
    const stripX = places[count.gap].strip[count.side];
    return {
      key,
      ...r,
      width: lineWidth,
      path: `M ${x0} ${y0} L ${a} ${y0} ${turn} L ${x1} ${y1}`,
      head: r.related ? '' : `${tip},${y1} ${back},${y1 - size * 0.5} ${back},${y1 + size * 0.5}`,
      labelX: stripX + (labelled ? countRoom : strip) / 2,
      labelY: heightAt(count),
    };
  });
  // The related sessions draw first, under the arrows.
  links.sort((a, b) => Number(b.related) - Number(a.related) || a.key.localeCompare(b.key));
  return {
    width: inner,
    height,
    compact,
    nodeWidth,
    columns: ([0, 1, 2] as const)
      .filter((column) => column < columnCount)
      .map((column) => ({ column, x: xOf(column), count: byColumn[column].length })),
    nodes,
    links,
  };
}

// ── The timeline ───────────────────────────────────────────────────────────

/** One point of a lane: one bucket of alert events, or one investigation. */
export interface TimePoint {
  id: string;
  t: number;
  /** Where the point draws, when the exact time is known. `t` stays the
   *  middle of the bucket, so the span of a mark keeps the bucket. */
  at?: number;
  stage: CampaignStage | null;
  label: string;
  /** The events that the point stands for. One when absent. */
  count?: number;
}

export interface TimeCluster {
  key: string;
  x0: number;
  x1: number;
  t0: number;
  t1: number;
  points: TimePoint[];
  stage: CampaignStage | null;
  /** The sum of the counts of the points. */
  count: number;
}

/** The points of one lane as marks that do not overlap.
 *
 *  Two points closer than `gap` pixels join one mark: at the scale of
 *  nineteen days, the alerts of one evening are one mark with their sum. A
 *  closer scale splits it. `scale` maps a time in ms to a pixel. A mark draws
 *  at `at` of its points and spans their `t`. */
export function clusterPoints(
  points: readonly TimePoint[],
  scale: (t: number) => number,
  gap: number,
): TimeCluster[] {
  const sorted = [...points].sort((a, b) => a.t - b.t || a.id.localeCompare(b.id));
  const out: TimeCluster[] = [];
  for (const p of sorted) {
    const x = scale(p.at ?? p.t);
    const count = p.count ?? 1;
    const last = out[out.length - 1];
    if (last && x - last.x1 < gap) {
      last.x1 = x;
      last.t1 = p.t;
      last.points.push(p);
      last.stage = highestStage([last.stage, p.stage]);
      last.count += count;
    } else {
      out.push({ key: p.id, x0: x, x1: x, t0: p.t, t1: p.t, points: [p], stage: p.stage, count });
    }
  }
  return out;
}

/** Where the count of a mark draws: inside the mark, beside it, or nowhere
 *  for lack of room. `mark` is the height of a mark in pixels, which is also
 *  the round cap at each end. The rule of the drawing in CampaignTimeline. */
export function countPlace(
  clusters: readonly Pick<TimeCluster, 'x0' | 'x1' | 'count'>[],
  index: number,
  mark: number,
): 'inside' | 'beside' | null {
  const c = clusters[index];
  const text = c.count.toLocaleString();
  const w = c.x1 - c.x0 + mark;
  if (w >= text.length * 6.6 + 8) return 'inside';
  const next = clusters[index + 1];
  const room = next ? next.x0 - c.x1 - mark : Infinity;
  return room >= text.length * 6.2 + 10 ? 'beside' : null;
}

/** The marks of a lane with each count drawn. A mark of more than one
 *  alert whose count has room neither inside nor beside joins its nearest
 *  neighbor: the counts add and the mark spans both. The pass repeats until
 *  each such count draws, so the numbers on screen add to the total at each
 *  width. At 1440 px the marks of 3, 30 and 266 alerts drew a plain dot, and
 *  the numbers added to 601 of 903 (walk 3, objects-x7). A mark of one
 *  alert may stay a plain dot. The stage of a joined mark is the highest
 *  stage of its parts, and its span covers both, so its hover and its press
 *  state the span of both. */
export function joinForCounts(clusters: readonly TimeCluster[], mark: number): TimeCluster[] {
  const out = clusters.map((c) => ({ ...c, points: [...c.points] }));
  for (;;) {
    const i = out.findIndex((c, k) => c.count > 1 && countPlace(out, k, mark) === null);
    if (i < 0 || out.length < 2) return out;
    const before = i > 0 ? out[i].x0 - out[i - 1].x1 : Infinity;
    const after = i < out.length - 1 ? out[i + 1].x0 - out[i].x1 : Infinity;
    const a = before <= after ? i - 1 : i;
    const left = out[a];
    const right = out[a + 1];
    out.splice(a, 2, {
      key: left.key,
      x0: left.x0,
      x1: right.x1,
      t0: left.t0,
      t1: right.t1,
      points: [...left.points, ...right.points],
      stage: highestStage([left.stage, right.stage]),
      count: left.count + right.count,
    });
  }
}

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
/** The steps a time axis can take. */
export const TICK_STEPS: readonly number[] = [
  MINUTE,
  5 * MINUTE,
  15 * MINUTE,
  30 * MINUTE,
  HOUR,
  3 * HOUR,
  6 * HOUR,
  12 * HOUR,
  DAY,
  2 * DAY,
  7 * DAY,
  14 * DAY,
  28 * DAY,
];

/** The ticks of a time axis: at most `most` of them, on round UTC times.
 *
 *  A step fits when the round times it puts inside the period are no more
 *  than `most`. A period that starts on a round time holds one tick more than
 *  the span over the step, so the count is of the ticks themselves. A period
 *  longer than the largest step allows takes a multiple of that step. */
export function timeTicks(t0: number, t1: number, most = 8): { step: number; ticks: number[] } {
  const room = Math.max(1, Math.floor(most));
  const count = (s: number): number => Math.floor(t1 / s) - Math.ceil(t0 / s) + 1;
  let step = TICK_STEPS.find((s) => count(s) <= room);
  if (step === undefined) {
    const largest = TICK_STEPS[TICK_STEPS.length - 1];
    let k = Math.max(2, Math.floor((t1 - t0) / (largest * room)));
    while (count(largest * k) > room) k += 1;
    step = largest * k;
  }
  const ticks: number[] = [];
  for (let t = Math.ceil(t0 / step) * step; t <= t1; t += step) ticks.push(t);
  return { step, ticks };
}

function two(n: number): string {
  return n < 10 ? `0${n}` : String(n);
}

/** The label of a tick in UTC: the date for a step of a day and more, the date
 *  and the time at midnight, else the time. */
export function tickLabel(t: number, step: number): string {
  const d = new Date(t);
  const date = `${two(d.getUTCMonth() + 1)}-${two(d.getUTCDate())}`;
  const time = `${two(d.getUTCHours())}:${two(d.getUTCMinutes())}`;
  if (step >= DAY) return date;
  return time === '00:00' ? `${date} ${time}` : time;
}

/** The most width of one character of a tick label, in px. */
const TICK_CHAR = 7;

/** The middle of a tick label. A label near the right edge of the chart moves
 *  left, so the edge does not cut it. The label "12-23 00:00" is wider than
 *  the space right of the plot. */
export function tickLabelX(x: number, label: string, chartWidth: number): number {
  return Math.min(x, chartWidth - (label.length * TICK_CHAR) / 2);
}

/** The left gutter of a time chart of the campaign page: the lane names. */
export const TIMELINE_GUTTER = 148;
/** The space right of the plot of a time chart. */
export const TIMELINE_RIGHT = 20;
/** The least padding of a time axis on each side. */
const AXIS_PAD_MIN = 10 * MINUTE;

/** A time axis from `lo` to `hi` with room on each side: 3 percent of the
 *  period, and at least 10 minutes. The timeline and the hunt marks of the
 *  campaign page read the one rule. */
export function padDomain(lo: number, hi: number): [number, number] {
  const pad = Math.max((hi - lo) * 0.03, AXIS_PAD_MIN);
  return [lo - pad, hi + pad];
}

/** The changes that can start a campaign hunt: the formation, which the hunt
 *  of the seed lead answers, a higher stage, a new machine, a reopen by new
 *  activity and activity beyond an authorization. A reopen by an analyst and
 *  a revoke start no hunt. Oldest first. */
export function huntChanges(changes: readonly CampaignChange[]): CampaignChange[] {
  return changes
    .filter((c) => {
      if (Number.isNaN(Date.parse(c.at))) return false;
      // The close of a bulk press and the reopen of its Undo start no hunt.
      if (c.undone === true) return false;
      if (c.type === 'reopened')
        return c.detail?.cause !== 'analyst' && c.detail?.cause !== 'revoked' && c.detail?.cause !== 'undo';
      return c.type === 'formed' || c.type === 'stage' || c.type === 'party' || c.type === 'beyond';
    })
    .sort((a, b) => Date.parse(a.at) - Date.parse(b.at) || a.id - b.id);
}

/** One investigation of a lane, at its event time. */
export interface LaneInvestigation {
  runId: string;
  t: number;
  stage: CampaignStage | null;
  label: string;
  /** A finding or a lead of a hunt. */
  finding: boolean;
}

/** One lane of the timeline: one machine. */
export interface TimelineLane {
  key: string;
  party: CampaignParty | null;
  /** One point for each bucket with alert events. The point sits at the
   *  middle of its bucket and counts its alerts. A bucket with one alert and
   *  one alert investigation is one event, so its point draws at the time of
   *  the investigation (P-06): the mark stood up to half a bucket beside the
   *  stage mark of the same event. */
  points: TimePoint[];
  /** The highest stage of the alert investigations of the machine. */
  stage: CampaignStage | null;
  /** The investigations of the machine with an event time, oldest first. */
  investigations: LaneInvestigation[];
}

/** The length of one bucket of the timeline in ms. */
export function bucketMs(timeline: CampaignEvents['timeline'] | null | undefined): number {
  const seconds = timeline?.bucketSeconds;
  return typeof seconds === 'number' && seconds > 0 ? seconds * 1000 : 0;
}

/** The machine of the lane of an investigation. An alert on the answer of a
 *  server has the server as its source. It belongs to the lane of the actor. */
function laneKeyOf(m: CampaignMember): string | null {
  return m.direction === 'reverse' ? m.targetKey : m.sourceKey;
}

/** The lanes of the timeline: one for each machine with alert events in the
 *  buckets of `timeline`, the actors first, each in the order of its first
 *  event. A lane takes the investigations of its machine: the highest stage of
 *  the alerts gives the lane its stage, and the findings give a mark the stage
 *  they prove inside its span. A verdict that differs is in no lane. */
export function timelineLanes(
  timeline: CampaignEvents['timeline'] | null | undefined,
  members: readonly CampaignMember[],
  parties: readonly CampaignParty[],
): TimelineLane[] {
  const half = bucketMs(timeline) / 2;
  const partyOf = new Map(parties.map((p) => [p.machineKey, p]));
  const runsOf: Map<string, LaneInvestigation[]> = new Map();
  for (const m of members) {
    const key = laneKeyOf(m);
    if (m.verdictDiffers || !key || !m.eventAt) continue;
    const t = Date.parse(m.eventAt);
    if (Number.isNaN(t)) continue;
    const finding = m.kind === 'finding' || m.kind === 'lead';
    runsOf.set(key, [...(runsOf.get(key) ?? []), { runId: m.runId, t, stage: m.stage, label: m.label, finding }]);
  }
  const lanes: TimelineLane[] = [];
  for (const lane of timeline?.lanes ?? []) {
    const points: TimePoint[] = [];
    const alertTimes = (runsOf.get(lane.machineKey) ?? []).filter((r) => !r.finding).map((r) => r.t);
    for (const b of lane.buckets ?? []) {
      const at = Date.parse(b.at);
      if (Number.isNaN(at) || !(b.alerts > 0)) continue;
      const inside = b.alerts === 1 ? alertTimes.filter((t) => insideSpan(t, { from: at, to: at + 2 * half })) : [];
      points.push({
        id: `${lane.machineKey}|${b.at}`,
        t: at + half,
        ...(inside.length === 1 ? { at: inside[0] } : {}),
        stage: null,
        label: b.at,
        count: b.alerts,
      });
    }
    if (points.length === 0) continue;
    const investigations = [...(runsOf.get(lane.machineKey) ?? [])].sort(
      (a, b) => a.t - b.t || a.runId.localeCompare(b.runId),
    );
    lanes.push({
      key: lane.machineKey,
      party: partyOf.get(lane.machineKey) ?? null,
      points,
      stage: highestStage(investigations.filter((r) => !r.finding).map((r) => r.stage)),
      investigations,
    });
  }
  const rank = (key: string): number => (partyOf.get(key)?.role === 'actor' ? 0 : partyOf.has(key) ? 1 : 2);
  return lanes.sort(
    (a, b) =>
      rank(a.key) - rank(b.key) ||
      Math.min(...a.points.map((p) => p.t)) - Math.min(...b.points.map((p) => p.t)) ||
      a.key.localeCompare(b.key),
  );
}

/** The time span of a mark: from the start of its first bucket to the end of
 *  its last bucket. */
export function markSpan(cluster: Pick<TimeCluster, 't0' | 't1'>, bucket: number): { from: number; to: number } {
  return { from: cluster.t0 - bucket / 2, to: cluster.t1 + bucket / 2 };
}

/** True when `t` is inside the span. The end is open, so two spans that
 *  touch do not share a time. A span of one instant holds that instant. */
export function insideSpan(t: number, span: { from: number; to: number }): boolean {
  return t >= span.from && (t < span.to || t === span.from);
}

/** The investigations of a lane inside a span, oldest first. */
export function investigationsIn(lane: Pick<TimelineLane, 'investigations'>, span: { from: number; to: number }): LaneInvestigation[] {
  return lane.investigations.filter((r) => insideSpan(r.t, span));
}

/** The color stage of a mark: the highest of the stage of the lane and of
 *  each finding of the lane inside the span. Null with neither: the gray of
 *  no proven stage. */
export function markStage(
  lane: Pick<TimelineLane, 'stage' | 'investigations'>,
  span: { from: number; to: number },
): CampaignStage | null {
  return highestStage([
    lane.stage,
    ...investigationsIn(lane, span)
      .filter((r) => r.finding)
      .map((r) => r.stage),
  ]);
}
