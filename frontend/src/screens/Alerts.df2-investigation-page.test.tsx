// X-05: a cluster did not answer the read of an acknowledge. The row of the
// alert group then shows no green "Acknowledged", and the message says why.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../lib/api')>();
  return {
    ...orig,
    getAlerts: vi.fn(),
    getMe: vi.fn(),
    getAlertGroupEvents: vi.fn(),
    getInvestigation: vi.fn(() => new Promise(() => {})),
    getInvestigations: vi.fn(),
    getRepresentative: vi.fn(),
    ackGroup: vi.fn(),
    getAutoTriageStatus: vi.fn(),
    getWorkspaces: vi.fn(),
    getNotifications: vi.fn(),
    getHealth: vi.fn(),
    listSavedViews: vi.fn(),
  };
});

import * as api from '../lib/api';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';
import { queueOf } from '../test/alertQueue';
import { flushEffects } from '../test/flushEffects';
import { Alerts } from './Alerts';

const GROUP: AlertGroup = {
  id: 'es-1',
  name: 'ET SCAN Example sweep',
  kind: 'suricata',
  sev: 'high',
  count: 5,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  inherited: false,
  events: [],
};
const PARTIAL = 'soc-ai did not read every alert of this alert group. Some alerts can still be open.';

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(api.getAlerts).mockResolvedValue(queueOf([GROUP]));
  vi.mocked(api.getAlertGroupEvents).mockResolvedValue([]);
  vi.mocked(api.getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(api.getInvestigations).mockResolvedValue([]);
  vi.mocked(api.getRepresentative).mockResolvedValue({ alert_id: 'rep', reason: 'x' } as never);
  vi.mocked(api.getAutoTriageStatus).mockResolvedValue({ active: false, total: 0, hunted: 0, skipped: 0, failed: 0 } as never);
  vi.mocked(api.getWorkspaces).mockResolvedValue([]);
  vi.mocked(api.getNotifications).mockResolvedValue([]);
  vi.mocked(api.getHealth).mockResolvedValue({ es: { ok: true, detail: '' }, llm: { ok: true, detail: '' } } as never);
  vi.mocked(api.listSavedViews).mockResolvedValue([]);
});

async function press(read_incomplete: boolean) {
  vi.mocked(api.ackGroup).mockResolvedValue({
    acked: 5,
    failed: 0,
    total: 5,
    capped: false,
    already_acked: 0,
    remaining: 0,
    read_incomplete,
  });
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={['/alerts']}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
  await screen.findByText(GROUP.name);
  flushEffects();
  await act(async () => {
    fireEvent.keyDown(window, { key: 'j' });
  });
  // The next read of the list stays open, so only the answer sets the mark.
  vi.mocked(api.getAlerts).mockReturnValue(new Promise(() => {}));
  await act(async () => {
    fireEvent.keyDown(window, { key: 'a' });
  });
  await waitFor(() => expect(screen.getByTestId('group-ack-mark')).not.toHaveAttribute('data-state', 'pending'));
  return screen.getByTestId('group-ack-mark');
}

it('shows an amber mark and the reason after an incomplete read', async () => {
  const mark = await press(true);
  expect(mark).toHaveAttribute('data-state', 'partial');
  expect(mark.textContent).toBe('Acknowledged 5. Some can still be open.');
  expect(mark.title).toContain(PARTIAL);
  expect(await screen.findByText(new RegExp(PARTIAL))).toBeInTheDocument();
});

it('NEGATIVE CONTROL: a whole read keeps the green "Acknowledged"', async () => {
  const mark = await press(false);
  expect(mark).toHaveAttribute('data-state', 'done');
  expect(mark.textContent).toBe('Acknowledged');
  expect(screen.queryByText(new RegExp(PARTIAL))).toBeNull();
});
