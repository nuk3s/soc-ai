// The legends of the two charts of a hunt list the marks in use, each mark of
// a chart has a legend entry, and one color has one meaning across the two
// charts (browser walk of the merged console, 2026-11-23, O8).
//
// Hunt 01M83JSAK8P96R38S372ZBVTQN: the legend of the Findings breakdown listed
// "threat · severity color", and the hunt had no threat finding. Its high and
// medium gaps were grey. Host involvement drew the same high gaps orange and
// an info observation grey, under the one legend line "bar color is the worst
// severity".
//
// happy-dom gives a chart no size, so ResponsiveContainer hands each chart a
// fixed size here and the bars render.
import { fireEvent, render, screen } from '@testing-library/react';
import { cloneElement, isValidElement, type ReactElement, type ReactNode } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { beforeAll, describe, expect, it, vi } from 'vitest';

vi.mock('recharts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('recharts')>();
  return {
    ...actual,
    ResponsiveContainer: ({ children }: { children: ReactNode }) =>
      isValidElement(children)
        ? cloneElement(children as ReactElement<{ width: number; height: number }>, { width: 520, height: 220 })
        : null,
  };
});

import type { HuntFinding } from '../lib/types';
import { HuntVisuals } from './HuntVisuals';

beforeAll(() => {
  (globalThis as unknown as { ResizeObserver: unknown }).ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
});

function finding(o: Partial<HuntFinding>): HuntFinding {
  return { title: 'f', detail: '', severity: 'info', hosts: [], citations: [], ...o };
}

/** The hunt of the walk: two high gaps and a medium gap, one info observation. */
const WALK: HuntFinding[] = [
  finding({ title: 'No external capture', severity: 'high', category: 'visibility_gap', hosts: ['10.20.30.5'] }),
  finding({ title: 'No ACK in the window', severity: 'high', category: 'visibility_gap', hosts: ['10.20.30.5'] }),
  finding({ title: 'No DNS log', severity: 'medium', category: 'visibility_gap', hosts: ['10.40.50.7'] }),
  finding({ title: 'Multicast only', severity: 'info', category: 'observation', hosts: ['192.0.2.101'] }),
];

/** A hunt with threats: a low threat and an observation side by side. */
const THREATS: HuntFinding[] = [
  finding({ title: 'Beacon', severity: 'high', category: 'threat', hosts: ['10.20.30.5'] }),
  finding({ title: 'Odd agent', severity: 'low', category: 'threat', hosts: ['10.40.50.7'] }),
  finding({ title: 'No EDR', severity: 'high', category: 'visibility_gap', hosts: ['10.20.30.5', '10.40.50.9'] }),
  finding({ title: 'Lookups', severity: 'low', category: 'observation', hosts: ['192.0.2.101'] }),
];

/** The fill of each bar of a chart, and the swatches and labels of its legend. */
function chart(name: 'breakdown' | 'hosts') {
  const legend = screen.getByTestId(`hunt-legend-${name}`);
  const wrapper = screen.getByLabelText(
    name === 'breakdown' ? 'Findings by severity and category' : 'Host involvement, findings per host, top 8 hosts',
  ).closest('.recharts-wrapper') as HTMLElement;
  const fills = new Set(
    [...wrapper.querySelectorAll('path.recharts-rectangle')].map((p) => (p.getAttribute('fill') ?? '').toLowerCase()),
  );
  const entries = [...legend.querySelectorAll('[data-swatch]')].map((e) => ({
    swatch: (e.getAttribute('data-swatch') ?? '').toLowerCase(),
    label: e.parentElement?.textContent ?? '',
  }));
  return { fills, entries, legend };
}

function mount(findings: HuntFinding[]) {
  const out = render(
    <MemoryRouter>
      <HuntVisuals findings={findings} />
    </MemoryRouter>,
  );
  // The two bar charts sit in one fold, closed at first.
  fireEvent.click(screen.getByRole('button', { name: 'Counts by severity and by host', expanded: false }));
  return out;
}

function checkPage() {
  const all = (['breakdown', 'hosts'] as const).map((name) => {
    const c = chart(name);
    expect(c.fills.size).toBeGreaterThan(0);
    // Each mark of the chart has an entry, and each entry has a mark.
    expect([name, new Set(c.entries.map((e) => e.swatch))]).toEqual([name, c.fills]);
    return c;
  });
  // One color has one meaning across the two charts, and one meaning one color.
  const meaning = new Map<string, string>();
  const colorOf = new Map<string, string>();
  for (const e of all.flatMap((c) => c.entries)) {
    expect([e.swatch, meaning.get(e.swatch) ?? e.label]).toEqual([e.swatch, e.label]);
    expect([e.label, colorOf.get(e.label) ?? e.swatch]).toEqual([e.label, e.swatch]);
    meaning.set(e.swatch, e.label);
    colorOf.set(e.label, e.swatch);
  }
  return all;
}

describe('the legends of the hunt charts', () => {
  it('lists only the marks of a hunt with no threat, with one meaning for each color', () => {
    mount(WALK);
    const [breakdown, hosts] = checkPage();
    expect(breakdown.legend).not.toHaveTextContent('threat');
    expect(hosts.legend).not.toHaveTextContent('threat');
    expect(hosts.entries.map((e) => e.label)).toEqual(['visibility gap', 'observation']);
    expect(hosts.legend).toHaveTextContent('The color of a bar is the color of the worst finding that names the host.');
  });

  it('keeps a low threat and an observation apart, and colors a host by its threat first', () => {
    mount(THREATS);
    const [breakdown, hosts] = checkPage();
    expect(breakdown.entries.map((e) => e.label)).toEqual([
      'threat · high',
      'threat · low',
      'visibility gap',
      'observation',
    ]);
    // NEGATIVE CONTROL: a host that a high threat and a high gap name keeps the
    // color of the threat, and the table keeps the worst severity.
    expect(hosts.entries.map((e) => e.label)).toEqual(['threat · high', 'threat · low', 'visibility gap', 'observation']);
    const row = screen.getByText('Host involvement · findings per host').closest('table') as HTMLElement;
    expect(row.querySelector('tbody tr')).toHaveTextContent('10.20.30.52high');
  });
});
