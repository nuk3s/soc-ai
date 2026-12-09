// Walk 3 2026-12-06, decide-x12: the type and the urgency filters of
// Notifications were state only, so a reload dropped them. They live in the
// address now.
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getNotifications: vi.fn().mockResolvedValue([
    { id: 'hunt-done:H1', tone: 'warn', title: 'Hunt finished, 2 threat findings: sweep', when: '2m', href: '/hunts/H1' },
    { id: 'inv-done:I1', tone: 'danger', title: 'Verdict true_positive: ET MALWARE Z', when: '3m', href: '/investigation/I1' },
  ]),
  getNeedsYouCount: vi.fn().mockResolvedValue({
    leads_needing_decision: 0, unread_shadow_hits: 0, untriaged_groups: 0, needs_more_info: 0,
    pending_actions: 0, total: 0, unknown: [], alert_window: '7d', verdict_window: '30d', alert_floor: false,
  }),
}));

import { Notifications } from './Notifications';

function Where() {
  const { search } = useLocation();
  return <span data-testid="where">{search}</span>;
}

function mount(path = '/notifications') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Notifications />
      <Where />
    </MemoryRouter>,
  );
}

const titles = () => screen.getAllByTestId('notification-title').map((t) => t.textContent);

describe('the filters of Notifications in the address', () => {
  it('reads the type filter from the address', async () => {
    mount('/notifications?type=hunting');
    await screen.findAllByTestId('notification-title');
    expect(titles()).toEqual(['Hunt finished, 2 threat findings: sweep']);
  });

  it('writes the type filter to the address at a press', async () => {
    mount();
    await screen.findAllByTestId('notification-title');
    expect(titles()).toHaveLength(2);
    fireEvent.click(screen.getByRole('button', { name: /^Hunting/ }));
    expect(screen.getByTestId('where')).toHaveTextContent('?type=hunting');
    expect(titles()).toHaveLength(1);
  });

  it('NEGATIVE CONTROL: an unknown type in the address shows every row', async () => {
    mount('/notifications?type=nonsense');
    await screen.findAllByTestId('notification-title');
    expect(titles()).toHaveLength(2);
  });
});
