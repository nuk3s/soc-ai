// Review round 3 of the triage lane (2026-12-06).
//
// T1: "Escalate to case" carried a check mark on the investigation page and
// in the drawer, and Needs you showed a briefcase for the same write. The
// card and Needs you read one map of icons.
// T3: an executed escalate kept the warning triangle beside its title, and
// the record was a bold green line. A done action shows a neutral done icon,
// and the record is the Receipt: who, what and when in UTC.
// T9: a locked card showed the scope line "Open one Security Onion case for
// this alert." A locked card states its reason and no scope.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { RecommendedAction } from '../lib/types';

vi.mock('../lib/api', () => ({
  getActionScope: vi.fn().mockResolvedValue(null),
}));

import { ActionCard, WRITE_ICON, writeIconOf } from './ActionCard';

const escalate: RecommendedAction = {
  id: 'a0',
  title: 'Escalate to case',
  tag: 'escalate',
  rationale: 'The payload confirms the exploit.',
};

function mount(action: RecommendedAction, over: Partial<Parameters<typeof ActionCard>[0]> = {}) {
  return render(
    <MemoryRouter>
      <ActionCard
        action={action}
        index={0}
        invId="INV-1"
        onExecute={vi.fn()}
        onDismiss={vi.fn()}
        onUndoDismiss={vi.fn()}
        {...over}
      />
    </MemoryRouter>,
  );
}

const card = () => screen.getByTestId('action-card-0');

describe('the icons of a write', () => {
  it('has one icon for each type of write', () => {
    expect(Object.keys(WRITE_ICON).sort()).toEqual(['ack', 'comment', 'escalate']);
  });

  // An action with no type, from an older server, kept the check mark. The
  // lookup in the map gave no icon, and the row of Needs you did not render.
  it('NEGATIVE CONTROL: a type that the console does not know reads as the check mark', () => {
    expect(writeIconOf(undefined)).toBe(WRITE_ICON.ack);
    expect(writeIconOf('other' as never)).toBe(WRITE_ICON.ack);
    expect(writeIconOf('escalate')).toBe(WRITE_ICON.escalate);
  });

  it('shows the briefcase of Needs you on the escalate button and beside the title', () => {
    mount(escalate);
    const button = screen.getByRole('button', { name: 'Escalate to case' });
    expect(button.querySelector('.lucide-briefcase')).not.toBeNull();
    expect(button.querySelector('.lucide-check')).toBeNull();
    // The title icon is the same icon, and no warning triangle.
    expect(card().querySelectorAll('.lucide-briefcase')).toHaveLength(2);
    expect(card().querySelector('.lucide-triangle')).toBeNull();
  });

  it('NEGATIVE CONTROL: an acknowledge keeps the check mark on both buttons', () => {
    mount({ id: 'a1', title: 'Acknowledge alert', tag: 'ack', rationale: 'Benign.' });
    const buttons = screen.getAllByRole('button', { name: /Acknowledge/ });
    expect(buttons).toHaveLength(2);
    for (const button of buttons) expect(button.querySelector('.lucide-check')).not.toBeNull();
    expect(card().querySelector('.lucide-briefcase')).toBeNull();
  });
});

describe('the receipt of a done write', () => {
  const done: RecommendedAction = {
    ...escalate,
    applied: true,
    appliedBy: 'alice',
    appliedAt: '2026-11-22T20:50:00Z',
  };

  it('shows a neutral done icon and the receipt in the neutral tone', () => {
    mount(done);
    expect(card().querySelector('.lucide-briefcase')).toBeNull();
    expect(card().querySelector('.lucide-triangle')).toBeNull();
    const icon = card().querySelector('.lucide-circle-check, .lucide-check-circle');
    expect(icon).not.toBeNull();
    expect(icon?.parentElement?.className).toContain('text-dim');
    const record = screen.getByTestId('action-record');
    expect(record).toHaveAttribute('role', 'note');
    expect(record).toHaveTextContent('alice executed this action.');
    expect(record).toHaveTextContent('2026-11-22 20:50 UTC');
    // No green and no bold line.
    expect(record.getAttribute('style')).toBeNull();
    expect(record.innerHTML).not.toMatch(/success|font-semibold|font-bold/);
    expect(record.textContent).not.toContain('✓');
  });

  // Seam X7: the receipt of a write from this tab read the clock on each
  // render, so its time moved with every read of the page.
  it('keeps the time of a write from this tab across renders', () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      vi.setSystemTime(new Date('2026-12-06T10:15:00Z'));
      const props = {
        action: escalate,
        index: 0,
        invId: 'INV-1',
        onExecute: vi.fn(),
        onDismiss: vi.fn(),
        onUndoDismiss: vi.fn(),
        executedBy: 'alice',
        decision: 'approved' as const,
      };
      const view = render(
        <MemoryRouter>
          <ActionCard {...props} />
        </MemoryRouter>,
      );
      const record = screen.getByTestId('action-record');
      expect(record).toHaveTextContent('alice executed this action.');
      expect(record).toHaveTextContent('2026-12-06 10:15 UTC');
      vi.setSystemTime(new Date('2026-12-06T11:40:00Z'));
      view.rerender(
        <MemoryRouter>
          <ActionCard {...props} message="read again" />
        </MemoryRouter>,
      );
      expect(screen.getByTestId('action-record')).toHaveTextContent('2026-12-06 10:15 UTC');
      // NEGATIVE CONTROL: the time of the read does not show.
      expect(screen.getByTestId('action-record')).not.toHaveTextContent('11:40');
    } finally {
      vi.useRealTimers();
    }
  });

  it('NEGATIVE CONTROL: a pending write keeps the icon of its write', () => {
    mount(escalate);
    expect(card().querySelector('.lucide-circle-check, .lucide-check-circle')).toBeNull();
    expect(screen.queryByTestId('action-record')).toBeNull();
  });
});

describe('a locked card', () => {
  const LOCKED = 'A newer investigation replaced this one. Act on the newer investigation.';

  it('states its reason and no scope line', () => {
    mount(escalate, { lockedReason: LOCKED });
    expect(screen.getByTestId('action-locked')).toHaveTextContent(LOCKED);
    expect(screen.queryByTestId('action-scope')).toBeNull();
    expect(card()).not.toHaveTextContent('Open one Security Onion case. soc-ai attaches the alerts of this rule on the same machines from the last 7 days.');
  });

  it('NEGATIVE CONTROL: an open card states its scope', () => {
    mount(escalate);
    expect(screen.getByTestId('action-scope')).toHaveTextContent('Open one Security Onion case. soc-ai attaches the alerts of this rule on the same machines from the last 7 days. The next step states the count.');
    expect(screen.queryByTestId('action-locked')).toBeNull();
  });
});
