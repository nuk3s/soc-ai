// Final review F18: the investigation of a hunt finding with no tool call of
// its own showed the chip "No tool call", with a hover that says to
// turn off Fast verdict. Fast verdict does not apply to a hunt finding, and
// the verdict rests on the evidence of the hunt. The chip now says so and
// links the hunt.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
}));

import { ShellProvider } from '../shell/ShellContext';
import { Investigation } from './Investigation';

const base = (over: Partial<Inv>): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'jump01 ran a remote command on fs01',
    kind: 'suricata',
    host: '10.20.0.50',
    ip: '10.20.0.20',
    verdict: 'true_positive',
    conf: 0.88,
    rationale: 'jump01 ran PsExec against fs01.',
    summary: [],
    status: 'complete',
    elapsedLabel: '3m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    meta: { toolCalls: 0 },
    ...over,
  }) as Inv;

const mount = (i: Inv) =>
  render(
    <ShellProvider>
      <MemoryRouter>
        <Investigation inv={i} layout="page" />
      </MemoryRouter>
    </ShellProvider>,
  );

describe('the chip of a verdict with no tool call', () => {
  it('names the evidence of the hunt for a hunt finding, and links the hunt', () => {
    mount(base({ kind: 'hunt', huntId: '01DEMOBGTHASR5P1N2MK4Z89AY' }));
    expect(screen.queryByText('No tool call')).toBeNull();
    const chip = screen.getByTestId('hunt-evidence-chip');
    expect(chip).toHaveTextContent('verdict from the evidence of the hunt');
    expect(chip.getAttribute('href')).toBe('/hunts/01DEMOBGTHASR5P1N2MK4Z89AY');
    expect(chip.getAttribute('title') ?? '').not.toContain('Fast verdict');
  });

  it('NEGATIVE CONTROL: an alert investigation keeps the chip of no tool call', () => {
    mount(base({}));
    expect(screen.getByText('No tool call')).toBeInTheDocument();
    expect(screen.queryByTestId('hunt-evidence-chip')).toBeNull();
  });

  // Panel 1.6.2, L4: the chip says "The model wrote this verdict" in its hover.
  it.each([
    ['an alert', {}],
    ['a hunt finding', { kind: 'hunt', huntId: '01DEMOBGTHASR5P1N2MK4Z89AY' }],
  ])('shows on no verdict that an analyst set, for %s', (_name, over) => {
    mount(
      base({
        ...over,
        resolution: { resolved_via: 'manual', resolved_by: 'analyst', resolved_at: '2026-12-01T00:00:00Z' },
      } as unknown as Partial<Inv>),
    );
    expect(screen.getByTestId('verdict-source')).toHaveTextContent('Analyst verdict');
    expect(screen.queryByText('No tool call')).toBeNull();
    expect(screen.queryByTestId('hunt-evidence-chip')).toBeNull();
  });
});
