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

import { EgressPolicyPanel } from './EgressPolicyPanel';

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

  it('states that the investigation model still gets each investigation', async () => {
    // Review of item 7, R-03: the green line said "No data leaves this
    // network" while the gateway got each investigation.
    render(
      <MemoryRouter>
        <EgressPolicyPanel />
      </MemoryRouter>,
    );
    const line = await screen.findByText(/Each optional destination below is off/);
    expect(line.textContent).toContain('litellm');
    expect(line.textContent).toContain('only if that gateway routes the model to a cloud provider');
    expect(line.textContent).not.toContain('No data leaves this network');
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
    expect(text).toContain(
      'A count with no number has one of two causes. The destination has no audit type of its own, ' +
        'or the audit index did not answer.',
    );
    expect(text).toContain('The table lists 2 paths that can send data out of this network.');
    expect(text).toContain('no row for the quality eval and the feed refresh');
  });
});
