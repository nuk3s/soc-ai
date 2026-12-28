// How this flows: the chart behind every definition line.
//
// The owner asked for the flow to be visible from the page that holds it. The
// drawer renders the chart and prints one definition for each box under it, so
// a reader who cannot see the picture still gets the words. These tests pin the
// chart, its words, its alt text, the definition lines and the close.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';

import chartSvg from '../assets/hunting-flow.svg?raw';
import {
  DEFINE_CAMPAIGN,
  DEFINE_CAMPAIGN_DECISION,
  DEFINE_NEEDS_YOU,
  DEFINE_SCHEDULE,
  DEFINE_VERDICT,
} from '../lib/tooltips';
import { ShellProvider } from '../shell/ShellContext';
import { FLOW_ALT, FLOW_SCROLL_HINT, FLOW_SENTENCES, FlowLink, HowThisFlowsDrawer, flowChartSvg, loadFlowChart } from './HowThisFlows';
import { ShellFlowDrawer } from './ShellFlowDrawer';

const FLOW_CHART_SVG = flowChartSvg(chartSvg);

/** The words of the chart, as a reader sees them: the text of each text
 *  element, joined. */
const chartWords = [...chartSvg.matchAll(/<text[^>]*>([^<]*)<\/text>/g)]
  .map((m) => m[1].replace(/&amp;/g, '&'))
  .join(' ');

/** The words the chart and its lines never use. An investigation is no "run"
 *  and no "member", the network is no "estate", the user-facing word is
 *  "type", and the console has no "Agree" control. */
const BANNED = /\b(runs?|members?|estates?|kinds?|agree)\b/i;

const mount = (onClose = () => {}) =>
  render(
    <MemoryRouter>
      <ShellProvider>
        <HowThisFlowsDrawer open onClose={onClose} />
      </ShellProvider>
    </MemoryRouter>,
  );

describe('HowThisFlowsDrawer', () => {
  // F13 of the 1.6.2 panel: the verdict line named the held alerts with no exception.
  it('names the standing rule decision in the verdict line', () => {
    expect(DEFINE_VERDICT).toContain('standing rule decision');
  });

  it('names itself and renders the chart at the full width of the drawer', async () => {
    mount();
    // The drawer and the link read one name for one thing.
    expect(await screen.findByText('How this flows')).toBeTruthy();
    const chart = screen.getByTestId('hunting-flow-chart');
    // The chart text loads when the drawer opens (perf-r3).
    await waitFor(() => expect(chart.getAttribute('data-loaded')).toBe('true'));
    // Inline, so the chart draws in the face of the console (system-9).
    const svg = chart.querySelector('svg');
    expect(svg).toBeTruthy();
    expect(svg!.getAttribute('font-family')).toBe('IBM Plex Sans, sans-serif');
    expect(svg!.getAttribute('style')).toContain('width:100%');
    expect(svg!.hasAttribute('width')).toBe(false);
    expect(chart.className).toContain('w-full');
  });

  // Review shell-r2: the chart scaled down to the drawer, and at 1100 px its
  // text drew at about 8 px. It now keeps a floor width and scrolls sideways
  // below it, and its smallest text holds 11 px at that width.
  it('never draws its text below 11 px', async () => {
    const { FLOW_CHART_MIN_FONT, FLOW_CHART_MIN_PX } = await import('./HowThisFlows');
    mount();
    const chart = screen.getByTestId('hunting-flow-chart');
    expect(chart.className).toContain(`min-w-[${FLOW_CHART_MIN_PX}px]`);
    expect(screen.getByTestId('hunting-flow-scroll').className).toContain('overflow-x-auto');
    const sizes = Array.from(chartSvg.matchAll(/font-size="([\d.]+)"/g), (m) => Number(m[1]));
    expect(sizes.length).toBeGreaterThan(100);
    expect(Math.min(...sizes)).toBe(FLOW_CHART_MIN_FONT);
    expect((FLOW_CHART_MIN_FONT * FLOW_CHART_MIN_PX) / 1600).toBeGreaterThanOrEqual(11);
  });

  // Walk 3 (2026-12-06, decide-x7, hunt-x14): at 1100 px the chart is wider
  // than its box, the scroll bar is below the first screen, and the boxes at
  // the right read as cut. A sentence says that the chart scrolls sideways,
  // and the box takes the focus for the arrow keys.
  it('says that the chart scrolls sideways when the box is narrower than the chart', async () => {
    const sw = vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockReturnValue(1340);
    const cw = vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(1023);
    try {
      mount();
      expect((await screen.findByTestId('hunting-flow-scroll-hint')).textContent).toBe(FLOW_SCROLL_HINT);
      const box = screen.getByTestId('hunting-flow-scroll');
      expect(box.getAttribute('tabindex')).toBe('0');
      expect(box.getAttribute('role')).toBe('region');
    } finally {
      sw.mockRestore();
      cw.mockRestore();
    }
  });

  // NEGATIVE CONTROL: a box that holds the whole chart says nothing.
  it('says nothing when the box holds the whole chart', async () => {
    const sw = vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockReturnValue(1340);
    const cw = vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(1340);
    try {
      mount();
      await waitFor(() =>
        expect(screen.getByTestId('hunting-flow-chart').getAttribute('data-loaded')).toBe('true'),
      );
      expect(screen.queryByTestId('hunting-flow-scroll-hint')).toBeNull();
      expect(screen.getByTestId('hunting-flow-scroll').hasAttribute('tabindex')).toBe(false);
    } finally {
      sw.mockRestore();
      cw.mockRestore();
    }
  });

  // Walk 3 (2026-12-06, shell-x11): the drawer closed with a bordered Close
  // button, and each dialog closes with a quiet X.
  it('closes with a quiet X, as a dialog does', async () => {
    mount();
    const close = await screen.findByRole('button', { name: 'Close' });
    expect(close.textContent).toBe('');
    expect(close.querySelector('svg')).toBeTruthy();
  });

  it('prefixes the ids of the chart, so another inline SVG cannot take them', () => {
    const ids = [...FLOW_CHART_SVG.matchAll(/id="([^"]+)"/g)].map((m) => m[1]);
    expect(ids.length).toBeGreaterThan(0);
    for (const id of ids) expect(id.startsWith('hflow-')).toBe(true);
    const refs = [...FLOW_CHART_SVG.matchAll(/url\(#([^)]+)\)/g)].map((m) => m[1]);
    expect(refs.length).toBeGreaterThan(0);
    for (const ref of refs) expect(ids).toContain(ref);
    expect(FLOW_CHART_SVG).not.toMatch(/Inter/);
  });

  it('describes the chart for a reader who cannot see it', async () => {
    mount();
    const chart = await screen.findByRole('img', { name: FLOW_ALT });
    expect(chart.getAttribute('data-testid')).toBe('hunting-flow-chart');
    const alt = chart.getAttribute('aria-label') ?? '';
    for (const word of ['analytic', 'hit', 'lead', 'hunt', 'investigation', 'verdict', 'campaign', 'Needs you']) {
      expect(alt).toContain(word);
    }
  });

  it('prints each definition line under the chart, one item each, in the order of the chart', async () => {
    mount();
    const list = await screen.findByTestId('flow-definitions');
    const items = [...list.querySelectorAll('li')].map((li) => li.textContent);
    expect(items).toEqual([...FLOW_SENTENCES]);
    expect(items).toContain(DEFINE_CAMPAIGN);
    expect(items).toContain(DEFINE_NEEDS_YOU);
    // The schedule has its own line on the Hunts page. The chart has no box for it.
    expect(items).not.toContain(DEFINE_SCHEDULE);
  });

  it('draws the campaign and Needs you, and uses no banned word', () => {
    expect(chartWords).toContain('Campaign');
    // The switch has the name of the Settings page (T-11).
    expect(chartWords).toContain('automatic acknowledge');
    expect(chartWords).not.toMatch(/auto-acknowledge/i);
    expect(chartWords).toContain('Needs you');
    expect(chartWords).toContain('Your decision on a campaign');
    // The three decisions on a campaign, the case first (part C, 2026-11-16).
    expect(chartWords).toContain('Open one case: one Security Onion');
    expect(chartWords).toContain('Authorize:');
    expect(chartWords).toContain('Close with a reason:');
    expect(DEFINE_CAMPAIGN_DECISION).toContain('one Security Onion case for the whole campaign');
    for (const text of [chartWords, FLOW_ALT, ...FLOW_SENTENCES]) {
      expect(text).not.toMatch(BANNED);
    }
  });

  it('names no control that the console does not have', () => {
    // Negative control: the chart of 2026-10-07 offered "agree or override the
    // verdict". The console has Override and no Agree.
    expect(BANNED.test('agree or override the verdict')).toBe(true);
    expect(BANNED.test('the investigation run')).toBe(true);
    expect(chartWords).not.toMatch(/promot/i);
  });

  it('is wider than a detail drawer, because the chart is 1600 px', async () => {
    mount();
    const panel = await screen.findByRole('dialog');
    expect(panel.className).toContain('w-[1480px]');
  });

  it('closes on the Close button', async () => {
    const onClose = vi.fn();
    mount(onClose);
    fireEvent.click(await screen.findByRole('button', { name: 'Close' }));
    expect(onClose).toHaveBeenCalled();
  });
});

describe('FlowLink', () => {
  it('keeps the address of the page it is on and adds the parameter', () => {
    render(
      <MemoryRouter initialEntries={['/hunts?hits=unread']}>
        <FlowLink />
      </MemoryRouter>,
    );
    expect(screen.getByRole('link', { name: 'How this flows' }).getAttribute('href')).toBe(
      '/hunts?hits=unread&flow=1',
    );
  });

  // Review 2026-12-05, queue-18 and system-9: the link opens the chart over
  // the page that holds it, so Close returns there with its filters.
  it('keeps the address of any other page and adds the parameter', () => {
    render(
      <MemoryRouter initialEntries={['/needs-you?type=rule']}>
        <FlowLink />
      </MemoryRouter>,
    );
    expect(screen.getByRole('link', { name: 'How this flows' }).getAttribute('href')).toBe(
      '/needs-you?type=rule&flow=1',
    );
  });
});

function Address() {
  const { pathname, search } = useLocation();
  return <div data-testid="address">{pathname + search}</div>;
}

const shellAt = (at: string) =>
  render(
    <MemoryRouter initialEntries={[at]}>
      <ShellProvider>
        <Routes>
          <Route path="*" element={<FlowLink />} />
        </Routes>
        <ShellFlowDrawer />
        <Address />
      </ShellProvider>
    </MemoryRouter>,
  );

describe('ShellFlowDrawer', () => {
  it('opens over the page that holds the link and Close returns to it', async () => {
    shellAt('/needs-you?type=rule');
    expect(screen.queryByTestId('hunting-flow-chart')).toBeNull();
    fireEvent.click(screen.getByRole('link', { name: 'How this flows' }));
    expect(await screen.findByTestId('hunting-flow-chart')).toBeTruthy();
    expect(screen.getByTestId('address').textContent).toBe('/needs-you?type=rule&flow=1');
    fireEvent.click(screen.getByRole('button', { name: 'Close' }));
    expect(screen.queryByTestId('hunting-flow-chart')).toBeNull();
    expect(screen.getByTestId('address').textContent).toBe('/needs-you?type=rule');
  });

  it('stays off on the Hunts page, which mounts its own drawer', async () => {
    shellAt('/hunts?flow=1');
    // The drawer is a lazy part: give it the time to show.
    await act(async () => {
      await import('./HowThisFlows');
    });
    expect(screen.queryByTestId('hunting-flow-chart')).toBeNull();
    // Control: the same address on another page opens the shell drawer.
  });

  it('opens from the address on any other page', async () => {
    shellAt('/hosts?flow=1');
    expect(await screen.findByTestId('hunting-flow-chart')).toBeTruthy();
  });
});

// Review 2026-12-06, perf-r3. The chart text was a static import, and the
// shell mounts the drawer, so 18.6 KB of SVG sat in the entry chunk of every
// page. The text now loads when a drawer opens.
describe('the chart text', () => {
  it('is no static import of the module', async () => {
    const source = (await import('./HowThisFlows.tsx?raw')).default as string;
    expect(source).not.toMatch(/^import [^;]*hunting-flow\.svg/m);
    expect(source).toMatch(/import\('\.\.\/assets\/hunting-flow\.svg\?raw'\)/);
  });

  it('loads the same chart that the bundled file holds', async () => {
    expect(await loadFlowChart()).toBe(FLOW_CHART_SVG);
  });
});
