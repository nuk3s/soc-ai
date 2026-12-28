// Walk 3 2026-12-06, decide-x9: a failed read of the notifications showed
// "0 notifications." over "Could not load notifications", and the error was
// a box in a bordered panel.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { NO_NOTIFICATION_SENTENCE } from '../lib/notifications';
import { describe, expect, it, vi } from 'vitest';

const { read } = vi.hoisted(() => ({ read: { fail: true, empty: false } }));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getNotifications: vi.fn(() =>
    read.fail
      ? Promise.reject(new Error('500'))
      : read.empty
        ? Promise.resolve([])
        : Promise.resolve([{ id: 'hunt-done:H1', tone: 'warn', title: 'Hunt finished.', when: '2m', href: '/hunts/H1' }]),
  ),
  getNeedsYouCount: vi.fn().mockResolvedValue({
    leads_needing_decision: 0, unread_shadow_hits: 0, untriaged_groups: 0, needs_more_info: 0,
    pending_actions: 0, total: 0, unknown: [], alert_window: '7d', verdict_window: '30d', alert_floor: false,
  }),
}));

import { Notifications } from './Notifications';

function mount(path = '/notifications') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Notifications />
    </MemoryRouter>,
  );
}

describe('the failed read of the notifications', () => {
  it('states no count, and the error stands in place of the list panel', async () => {
    read.fail = true;
    const { container } = mount();
    await screen.findByText('Could not load notifications');
    expect(container).not.toHaveTextContent('0 notifications');
    expect(container.querySelector('[data-tour="notifications-list"]')).toBeNull();
    // No filter over the error: the chip said "All 0" (decide-y7).
    expect(container.querySelector('[data-tour="notifications-filters"]')).toBeNull();
  });

  it('NEGATIVE CONTROL: a good read states its count in the list panel', async () => {
    read.fail = false;
    const { container } = mount();
    await screen.findByText(/1 notification/);
    expect(container.querySelector('[data-tour="notifications-list"]')).not.toBeNull();
    expect(screen.queryByText('Could not load notifications')).toBeNull();
    expect(container.querySelector('[data-tour="notifications-filters"]')).not.toBeNull();
  });
});

// Walk 4 2026-12-07, decide-y7 and decide-y8: the empty page stated zero
// three times, and two filters stood over a list with nothing to filter.
describe('the empty list of the notifications', () => {
  it('states the empty list once with its window, and shows no filter', async () => {
    read.fail = false;
    read.empty = true;
    const { container } = mount();
    expect(await screen.findByText(NO_NOTIFICATION_SENTENCE)).toBeInTheDocument();
    expect(await screen.findByTestId('notifications-empty-read')).toHaveTextContent(/^Checked at \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC\.$/);
    expect(container).not.toHaveTextContent('0 notifications');
    expect(container.querySelector('[data-tour="notifications-filters"]')).toBeNull();
    read.empty = false;
  });

  it('NEGATIVE CONTROL: an empty list under a filter keeps the filter', async () => {
    read.fail = false;
    read.empty = true;
    const { container } = mount('/notifications?type=hunting');
    await screen.findByTestId('notifications-empty-read');
    expect(container.querySelector('[data-tour="notifications-filters"]')).not.toBeNull();
    read.empty = false;
  });
});
