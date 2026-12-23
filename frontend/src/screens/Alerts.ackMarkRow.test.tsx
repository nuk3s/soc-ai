// The mark of a row after a capped Acknowledge. The mark kept the count left
// of its press, and it said "806 left" on a row with 797 open alerts.
// Alerts.ackMarkLeft.test.ts holds the count. This test holds the call of it in
// the row.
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

import {
  ackGroup,
  getAlertGroupEvents,
  getAlerts,
  getAutoTriageStatus,
  getHealth,
  getInvestigations,
  getMe,
  getNotifications,
  getRepresentative,
  getWorkspaces,
  listSavedViews,
} from '../lib/api';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';
import { queueOf } from '../test/alertQueue';
import { flushEffects } from '../test/flushEffects';
import { Alerts } from './Alerts';

const group = (count: number): AlertGroup => ({
  id: 'es-1',
  name: 'Ingress Tool Transfer via CURL',
  kind: 'suricata',
  sev: 'high',
  count,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  inherited: false,
  events: [],
});

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlerts).mockResolvedValue(queueOf([group(1005)]));
  vi.mocked(getAlertGroupEvents).mockResolvedValue([]);
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(getInvestigations).mockResolvedValue([]);
  vi.mocked(getRepresentative).mockResolvedValue({ alert_id: 'rep', reason: 'x' } as never);
  vi.mocked(getAutoTriageStatus).mockResolvedValue({ active: false, total: 0, hunted: 0, skipped: 0, failed: 0 } as never);
  vi.mocked(getWorkspaces).mockResolvedValue([]);
  vi.mocked(getNotifications).mockResolvedValue([]);
  vi.mocked(getHealth).mockResolvedValue({ es: { ok: true, detail: '' }, llm: { ok: true, detail: '' } } as never);
  vi.mocked(listSavedViews).mockResolvedValue([]);
});

it('lowers the count left on the mark with the open count of the row', async () => {
  vi.mocked(ackGroup).mockResolvedValue({
    acked: 199,
    failed: 0,
    total: 199,
    capped: true,
    already_acked: 0,
    remaining: 806,
  } as never);
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={['/alerts']}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
  await screen.findByText(group(1).name);
  flushEffects();
  await act(async () => {
    fireEvent.keyDown(window, { key: 'j' });
  });
  // The next read of the list finds 797 open alerts in the group.
  vi.mocked(getAlerts).mockResolvedValue(queueOf([group(797)]));
  await act(async () => {
    fireEvent.keyDown(window, { key: 'a' });
  });
  await waitFor(() => expect(ackGroup).toHaveBeenCalled());
  expect(await screen.findByText('Acknowledged 199. 797 left.')).toBeInTheDocument();
  expect(screen.queryByText('Acknowledged 199. 806 left.')).toBeNull();
});
