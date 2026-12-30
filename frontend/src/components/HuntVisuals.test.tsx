// Pins the charts' non-hover path (DESIGN Q6): every chart panel exposes a
// 'View as table' <details> that re-renders the exact same series as a real
// semantic <table>. That table is the screen-reader / touch / no-pointer
// fallback for the hover tooltips, so its cell contents are the contract we
// guard here — not the recharts SVG (which never sizes under a headless DOM).
//
// happy-dom has no ResizeObserver; recharts' ResponsiveContainer needs one, so
// we install a no-op polyfill before rendering. The tables live OUTSIDE the
// ResponsiveContainer, so they render synchronously regardless of chart size.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeAll, describe, expect, it } from 'vitest';
import type { HuntChart, HuntFinding } from '../lib/types';
import { HuntVisuals, xIsOrdered } from './HuntVisuals';

beforeAll(() => {
  // recharts ResponsiveContainer observes size via ResizeObserver.
  (globalThis as unknown as { ResizeObserver: unknown }).ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
});

function finding(o: Partial<HuntFinding> = {}): HuntFinding {
  return { title: 'f', detail: '', severity: 'info', hosts: [], citations: [], ...o };
}

const FINDINGS: HuntFinding[] = [
  finding({ title: 'Beacon to C2', severity: 'high', category: 'threat', hosts: ['host-a', 'host-b'] }),
  finding({ title: 'No EDR coverage', severity: 'medium', category: 'visibility_gap', hosts: ['host-a'] }),
  finding({ title: 'DNS lookups', severity: 'low', category: 'observation', hosts: [] }),
];

/** Render the visuals and open the fold of the two bar charts, which is
 *  closed at first (design of 2026-11-24). */
function renderVisuals(charts: HuntChart[] = [], open = true) {
  const out = render(
    <MemoryRouter>
      <HuntVisuals findings={FINDINGS} charts={charts} />
    </MemoryRouter>,
  );
  if (open) fireEvent.click(screen.getByRole('button', { name: 'Counts by severity and by host', expanded: false }));
  return out;
}

describe('HuntVisuals — View as table (non-hover path)', () => {
  it('renders a table disclosure for each deterministic panel', () => {
    renderVisuals();
    // breakdown + host involvement + host–finding map
    expect(screen.getAllByText('View as table')).toHaveLength(3);
    // each disclosure holds a real semantic <table>
    expect(screen.getAllByRole('table').length).toBeGreaterThanOrEqual(3);
  });

  it('breakdown table carries the severity rows and the stack total', () => {
    renderVisuals();
    const table = screen
      .getByText('Findings breakdown by severity and category')
      .closest('table') as HTMLElement;
    // header includes the Total column the chart can only show on hover
    expect(within(table).getByText('Total')).toBeInTheDocument();
    // high row present (1 threat, total 1)
    const highRow = within(table).getByText('high').closest('tr') as HTMLElement;
    expect(highRow).toHaveTextContent('high');
    // medium is a visibility gap; low is an observation — both present as rows
    expect(within(table).getByText('medium')).toBeInTheDocument();
    expect(within(table).getByText('low')).toBeInTheDocument();
  });

  it('host table lists involvement counts and worst severity per host', () => {
    renderVisuals();
    const table = screen
      .getByText('Host involvement · findings per host')
      .closest('table') as HTMLElement;
    const rowA = within(table).getByText('host-a').closest('tr') as HTMLElement;
    // host-a is named by the high threat and the medium gap → 2 findings, worst high
    expect(within(rowA).getByText('2')).toBeInTheDocument();
    expect(within(rowA).getByText('high')).toBeInTheDocument();
    expect(within(table).getByText('host-b')).toBeInTheDocument();
  });

  it('host–finding map table names each finding and its hosts', () => {
    renderVisuals();
    const table = screen
      .getByText('Host and finding map · each finding and the hosts it names')
      .closest('table') as HTMLElement;
    expect(within(table).getByText('F1: Beacon to C2')).toBeInTheDocument();
    // a finding that names no host renders an em dash, not an empty cell
    const noHostRow = within(table).getByText('F3: DNS lookups').closest('tr') as HTMLElement;
    expect(within(noHostRow).getByText('No host')).toBeInTheDocument();
  });

  it('agent charts add their own x/y data table with labelled columns', () => {
    renderVisuals([
      {
        kind: 'bar',
        title: 'Beacon interval',
        xLabel: 'seconds since prior',
        yLabel: 'events',
        series: [
          { x: '30', y: 5 },
          { x: '60', y: 9 },
        ],
      },
    ]);
    // 3 deterministic + 1 agent chart
    expect(screen.getAllByText('View as table')).toHaveLength(4);
    const table = screen.getByText('Beacon interval · data table').closest('table') as HTMLElement;
    expect(within(table).getByText('seconds since prior')).toBeInTheDocument();
    expect(within(table).getByText('events')).toBeInTheDocument();
    expect(within(table).getByText('30')).toBeInTheDocument();
    expect(within(table).getByText('60')).toBeInTheDocument();
    expect(within(table).getByText('5')).toBeInTheDocument();
    expect(within(table).getByText('9')).toBeInTheDocument();
  });

  it('drops the lone axis name under a chart of names, and keeps it on an ordered axis', () => {
    renderVisuals([
      {
        kind: 'bar',
        title: 'Alert types',
        xLabel: 'Rule',
        yLabel: 'alerts',
        series: [
          { x: 'Nmap UA', y: 40 },
          { x: 'SMB lateral move', y: 276 },
        ],
      },
      {
        kind: 'bar',
        title: 'Beacon interval',
        xLabel: 'seconds since prior',
        yLabel: 'events',
        series: [
          { x: '30', y: 5 },
          { x: '60', y: 9 },
        ],
      },
    ]);
    // The name of the axis of names stands in the column head of the table only.
    expect(screen.getAllByText('Rule')).toHaveLength(1);
    expect(screen.getAllByText('Rule')[0].closest('table')).not.toBeNull();
    // NEGATIVE CONTROL: the ordered axis keeps its name under the chart.
    const ordered = screen.getAllByText('seconds since prior');
    expect(ordered).toHaveLength(2);
    expect(ordered.some((e) => e.closest('table') === null)).toBe(true);
  });

  it('host involvement header hints "top 8 of N" when more than 8 hosts are named', () => {
    const many: HuntFinding[] = Array.from({ length: 10 }, (_, i) =>
      finding({ title: `f${i}`, severity: 'medium', category: 'threat', hosts: [`host-${i}`] }),
    );
    render(
      <MemoryRouter>
        <HuntVisuals findings={many} />
      </MemoryRouter>,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Counts by severity and by host', expanded: false }));
    expect(screen.getByText('top 8 of 10')).toBeInTheDocument();
  });

  // O8 (browser walk 2026-11-23): a bar wears the color of the worst finding
  // that names the host, the color that finding wears on the breakdown.
  it('host involvement panel carries a legend explaining the bar color', () => {
    renderVisuals();
    expect(
      screen.getByText('The color of a bar is the color of the worst finding that names the host.'),
    ).toBeInTheDocument();
  });
});

describe('HuntVisuals: the order of the pictures', () => {
  it('puts the map first and the two bar charts in one closed fold', () => {
    renderVisuals([], false);
    const fold = screen.getByTestId('hunt-counts');
    expect(fold.dataset.open).toBe('false');
    expect(within(fold).getByText('Counts by severity and by host')).toBeInTheDocument();
    // hunt-f10: the fold says what it counts. The map counts the affected
    // hosts that no finding names too.
    expect(within(fold).getByTestId('hunt-counts-detail').textContent).toBe(
      '3 findings, 2 hosts that a finding names',
    );
    expect(screen.queryByText('Findings breakdown')).toBeNull();
    const map = screen.getByText('Host and finding map');
    expect(!!(map.compareDocumentPosition(fold) & Node.DOCUMENT_POSITION_FOLLOWING)).toBe(true);
    fireEvent.click(screen.getByRole('button', { name: 'Counts by severity and by host', expanded: false }));
    expect(screen.getByText('Findings breakdown')).toBeInTheDocument();
    expect(screen.getByText('Host involvement')).toBeInTheDocument();
  });

  it('numbers each finding as its card does', () => {
    render(
      <MemoryRouter>
        <HuntVisuals findings={FINDINGS} ordinals={[1, 2, 4]} />
      </MemoryRouter>,
    );
    const table = screen
      .getByText('Host and finding map · each finding and the hosts it names')
      .closest('table') as HTMLElement;
    expect(within(table).getByText('F2: Beacon to C2')).toBeInTheDocument();
    expect(within(table).getByText('F5: DNS lookups')).toBeInTheDocument();
  });
});

// O9: a hunt whose findings name no host drew a map panel that held only
// "No hosts to map".
describe('HuntVisuals: the map needs a host', () => {
  const NO_HOST = [finding({ title: 'DNS lookups', category: 'observation' })];
  const show = (props: { affectedHosts?: string[]; charts?: HuntChart[] } = {}) =>
    render(
      <MemoryRouter>
        <HuntVisuals findings={NO_HOST} {...props} />
      </MemoryRouter>,
    );

  it('draws no map when no finding names a host, and keeps a chart', () => {
    show({ charts: [{ kind: 'bar', title: 'Alert types', xLabel: 'Rule', yLabel: 'alerts', series: [{ x: 'a', y: 1 }] }] });
    expect(screen.queryByText('Host and finding map')).toBeNull();
    expect(screen.queryByText(/No hosts to map/)).toBeNull();
    expect(screen.getByText('Alert types')).toBeInTheDocument();
    expect(screen.getByTestId('hunt-counts')).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: one affected host draws the map', () => {
    show({ affectedHosts: ['host-a'] });
    expect(screen.getByText('Host and finding map')).toBeInTheDocument();
  });
});

// Review 2026-12-05, hunt-22: a bar series of destinations dropped every
// second label on a vertical axis. Categories read as horizontal bars.
describe('xIsOrdered', () => {
  it('keeps times and numbers on a vertical axis', () => {
    expect(xIsOrdered(['2026-11-24T10:00Z', '2026-11-24T11:00Z'])).toBe(true);
    expect(xIsOrdered([1, 2, '3', '4.5'])).toBe(true);
    expect(xIsOrdered(['10:00', '10:05:30'])).toBe(true);
  });
  it('reads addresses and names as categories', () => {
    expect(xIsOrdered(['ff02::2:134', '172.17.1.41:6379'])).toBe(false);
    expect(xIsOrdered(['10.1.10.254'])).toBe(false);
    expect(xIsOrdered(['web-1', 'db-2'])).toBe(false);
  });
});
