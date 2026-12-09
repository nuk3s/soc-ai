// The head of Entity scope counts the links under it (review 2026-12-05,
// triage-f6). It counted the graph nodes, another set, and read "1 entities"
// above two links.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { EntityRef, GraphNode, Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
}));

import { Investigation } from './Investigation';

const ref = (value: string): EntityRef => ({ value, type: 'address', role: '', host_key: null, href: '' });
const node = (id: string): GraphNode => ({ id, label: id, kind: 'host' }) as GraphNode;

const inv = (over: Partial<Inv>): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'ET INFO Suspicious Beacon',
    kind: 'suricata',
    host: '192.0.2.10',
    ip: '198.51.100.7',
    verdict: 'needs_more_info',
    conf: 0.6,
    rationale: 'One login failure.',
    summary: [{ t: 'text', v: 'One login failure.' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [node('192.0.2.10')],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

const mount = (i: Inv) =>
  render(
    <MemoryRouter>
      <Investigation inv={i} layout="page" />
    </MemoryRouter>,
  );

describe('the count of Entity scope', () => {
  it('counts the links that the panel shows, not the graph nodes', () => {
    mount(inv({ entities: [ref('192.0.2.10'), ref('198.51.100.7')] }));
    expect(screen.getByTestId('entity-scope-count').textContent).toBe('2 entities');
    expect(screen.getByTestId('entity-scope-links').children).toHaveLength(2);
  });

  it('NEGATIVE CONTROL: one link reads the singular noun', () => {
    mount(inv({ entities: [ref('192.0.2.10')], nodes: [node('192.0.2.10'), node('198.51.100.7'), node('203.0.113.5')] }));
    expect(screen.getByTestId('entity-scope-count').textContent).toBe('1 entity');
  });
});
