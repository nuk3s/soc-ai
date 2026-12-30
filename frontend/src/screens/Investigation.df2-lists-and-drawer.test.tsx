// The block of an investigation in progress (AL-11), and the icon of the
// escalate on a settled verdict (X-16, second visual dogfood of 1.6.2).
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAckGroupScope: vi.fn(() => new Promise(() => {})),
}));

import { Investigation } from './Investigation';

const mount = (over: Partial<Inv>) =>
  render(
    <MemoryRouter>
      <Investigation
        inv={
          {
            id: 'INV-1', groupId: 'ev-1', name: 'GPL ICMP Large ICMP Packet', kind: 'suricata', host: '192.0.2.10',
            ip: '198.51.100.7', verdict: 'untriaged', conf: 0, rationale: '', summary: [], status: 'complete',
            elapsedLabel: '10s', actions: [], timeline: [], nodes: [], edges: [], seedChat: [], ...over,
          } as Inv
        }
        layout="drawer"
      />
    </MemoryRouter>,
  );

describe('the block of an investigation in progress (AL-11)', () => {
  it('shows the steps and no count of steps or tool calls', () => {
    const step = (id: string, title: string) => ({ id, group: 'Tool calls', title, time: '', detail: '' });
    mount({
      status: 'investigating',
      timeline: [step('e1', 'Event search: 4 matches'), step('e2', 'Cases: no results')] as Inv['timeline'],
    });
    const block = screen.getByTestId('running-block');
    expect(within(block).getByText('Cases: no results')).toBeTruthy();
    expect(within(block).getByTestId('running-now')).toBeTruthy();
    expect(block.textContent).not.toMatch(/tool calls|steps/i);
  });
});

describe('the escalate of a settled verdict (X-16)', () => {
  it('has the case icon of each other page, and no warning triangle', () => {
    mount({ verdict: 'false_positive', conf: 0.9, rationale: 'Vendor update traffic.' });
    const icon = screen.getByRole('button', { name: /^Escalate to case$/ }).querySelector('svg');
    expect(icon?.getAttribute('class')).toContain('lucide-briefcase');
    expect(icon?.getAttribute('class')).not.toContain('triangle');
  });
});
