// The egress policy rows name a setting by its label and its section in
// Settings (dogfood 2026-10-19, R5 STE items 34 and 35). The panel renders the
// detail and the redaction through HelpText, so the section is a link.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { EgressPolicy } from '../lib/api';

const POLICY = vi.hoisted(
  (): EgressPolicy => ({
    zero_egress: true,
    gateway_host: 'litellm',
    gateway_local: true,
    destinations: [
      {
        id: 'analyst_cloud',
        label: 'Investigation model',
        enabled: false,
        redaction:
          'none. The model gateway gets the real identifiers. If the gateway routes to a cloud model, turn on "Redact internal identifiers for a cloud model" in Settings > Agent.',
        detail: 'soc-ai sends every investigation to the model m.',
        count_7d: null,
        always_on: true,
        via_gateway: true,
      },
      {
        id: 'update_check',
        label: 'Release check (GitHub)',
        enabled: false,
        redaction: 'none. soc-ai sends nothing about the deployment.',
        detail: 'An opt-in version check behind the Check for updates button in Settings > About.',
        count_7d: null,
      },
    ],
  }),
);

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getEgressPolicy: vi.fn(() => Promise.resolve(POLICY)),
}));

import { getEgressPolicy } from '../lib/api';
import type { EgressDestination } from '../lib/api';
import { EgressPolicyPanel } from './EgressPolicyPanel';

const dest = (over: Partial<EgressDestination>): EgressDestination => ({
  ...POLICY.destinations[1],
  ...over,
});
const MODEL_ROW = POLICY.destinations[0];

async function renderPolicy(over: Partial<EgressPolicy>) {
  vi.mocked(getEgressPolicy).mockResolvedValueOnce({ ...POLICY, ...over });
  render(
    <MemoryRouter>
      <EgressPolicyPanel />
    </MemoryRouter>,
  );
  return screen.findByTestId('egress-banner');
}

const stateOf = (id: string) => screen.getByTestId(`egress-state-${id}`).textContent;

describe('EgressPolicyPanel', () => {
  it('links the section a redaction row names', async () => {
    render(
      <MemoryRouter>
        <EgressPolicyPanel />
      </MemoryRouter>,
    );
    const link = await screen.findByRole('link', { name: 'Settings > Agent' });
    expect(link.getAttribute('href')).toBe('/config#agent');
  });

  it('links the section a detail line names', async () => {
    render(
      <MemoryRouter>
        <EgressPolicyPanel />
      </MemoryRouter>,
    );
    const link = await screen.findByRole('link', { name: 'Settings > About' });
    expect(link.getAttribute('href')).toBe('/config#about');
  });

  // Decision on F11 of the 1.6.2 panel. The banner said "Zero egress." in
  // green while the gateway got each investigation (review of item 7, R-03).
  it('says in a neutral tone that each optional destination is off, and what soc-ai cannot see', async () => {
    const banner = await renderPolicy({});
    expect(banner.querySelector('strong')?.textContent).toBe('Each optional destination is off.');
    expect(banner.textContent).toContain(
      'soc-ai sends each investigation to the gateway litellm on this network. ' +
        'soc-ai cannot see whether that gateway sends it to a cloud provider.',
    );
    expect(banner.textContent).not.toMatch(/zero egress|No data leaves/i);
    expect(banner.className).not.toContain('success');
    expect(banner.querySelector('svg')).toBeNull();
  });

  // Final review F15 and F20. The intro held an em dash inside a sentence, and
  // it said "every path" while the panel lists neither the quality eval nor
  // the feed refresh of docs/SAFETY_MODEL.md.
  it('names the paths that it leaves out and holds no dash in the intro', async () => {
    render(
      <MemoryRouter>
        <EgressPolicyPanel />
      </MemoryRouter>,
    );
    const intro = await screen.findByTestId('egress-intro');
    const text = intro.textContent ?? '';
    expect(text).not.toMatch(/[\u2013\u2014]/);
    expect(text).not.toContain('every path');
    expect(text).not.toContain('A count with no number');
    expect(text).toContain('The table lists 2 paths that can send data out of this network.');
    expect(text).toContain(
      'no row for the quality eval, the eval commands, the MCP client, the public certificate order ' +
        'and the feed refresh.',
    );
  });

  // F11 of the 1.6.2 panel. The model row read a green "off" and a dash while
  // the gateway got each investigation.
  it('reads "in use" on the model row, and "no count" with one sentence under the table', async () => {
    await renderPolicy({});
    expect(stateOf('analyst_cloud')).toBe('in use');
    expect(stateOf('update_check')).toBe('off');
    const counts = screen.getAllByText('no count');
    expect(counts).toHaveLength(2);
    expect(screen.queryByTestId('egress-count-reason-analyst_cloud')).toBeNull();
    expect(screen.getByTestId('egress-intro').textContent).toContain(
      'soc-ai does not count the calls of a row that says "no count".',
    );
  });

  it('gives the model row and the runbook row one answer for one gateway', async () => {
    const rag = dest({ id: 'rag_gateway', enabled: true, via_gateway: true });
    const banner = await renderPolicy({ zero_egress: false, destinations: [MODEL_ROW, rag] });
    expect(stateOf('analyst_cloud')).toBe('in use');
    expect(stateOf('rag_gateway')).toBe('in use');
    expect(banner.textContent).toContain('1 of 1 optional destinations');
    expect(banner.textContent).toContain('only if that gateway routes a model to a cloud provider');
    expect(banner.textContent).not.toContain('Data can leave this network');
  });

  it('states that both rows leave this network with an outside gateway', async () => {
    const model = { ...MODEL_ROW, enabled: true };
    const rag = dest({ id: 'rag_gateway', enabled: true, via_gateway: true });
    const banner = await renderPolicy({
      zero_egress: false,
      gateway_host: 'gateway.example.com',
      gateway_local: false,
      destinations: [model, rag],
    });
    expect(stateOf('analyst_cloud')).toBe('leaves this network');
    expect(stateOf('rag_gateway')).toBe('leaves this network');
    expect(banner.textContent).toContain('each investigation leaves the network');
  });

  it('counts only the optional destinations in the banner', async () => {
    const banner = await renderPolicy({
      zero_egress: false,
      destinations: [MODEL_ROW, dest({ id: 'oracle', enabled: true, count_7d: 2 }), dest({})],
    });
    expect(banner.textContent).toContain('1 of 2 optional destinations');
    expect(stateOf('oracle')).toBe('egress on');
    expect(banner.textContent).toContain('Data can leave this network');
  });

  it('explains a count above 0 on a destination that is off', async () => {
    await renderPolicy({ destinations: [MODEL_ROW, dest({ id: 'oracle', count_7d: 2 })] });
    expect(screen.getByTestId('egress-intro').textContent).toContain(
      'A count can include calls from before a destination went off.',
    );
  });
});
