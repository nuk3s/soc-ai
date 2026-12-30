// The controls beside each other in the toolbar of Alerts are 32 px tall at
// weight 500 (review 2026-12-06, shell-y4). The sort direction was 26 px, the
// density 27 px, and the sort select 29 px at weight 600.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { ToastProvider } from '../lib/toast';
import { beforeEach, describe, expect, it, vi } from 'vitest';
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
    startHunt: vi.fn(),
    ackGroup: vi.fn(),
    ackEvents: vi.fn(),
    escalateGroup: vi.fn(),
    assignAlert: vi.fn(),
    startAutoTriage: vi.fn(),
    getAutoTriageStatus: vi.fn(),
    stopAutoTriage: vi.fn(),
    getWorkspaces: vi.fn(),
    getNotifications: vi.fn(),
    getHealth: vi.fn(),
    listSavedViews: vi.fn(),
    signOut: vi.fn(),
  };
});
vi.mock('../lib/notifications', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/notifications')>()),
  getDismissed: () => new Set<string>(),
  dismissNotification: vi.fn(),
  dismissMany: vi.fn(),
  formatNotificationTitle: (t: string) => t,
}));

import {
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
import { queueOf } from '../test/alertQueue';
import { flushEffects } from '../test/flushEffects';
import { Alerts } from './Alerts';
import { ShellProvider } from '../shell/ShellContext';
import { openViewMenu } from '../test/viewMenu';

const GROUP: AlertGroup = {
  id: 'es-1',
  name: 'Ingress Tool Transfer via CURL',
  kind: 'suricata',
  sev: 'high',
  count: 16,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  inherited: false,
  events: [],
};

const ROWS: AlertGroup[] = [
  { ...GROUP, id: 'es-1', name: 'Row one' },
  { ...GROUP, id: 'es-2', name: 'Row two', invId: 'inv-2' },
  { ...GROUP, id: 'es-3', name: 'Row three' },
];

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlerts).mockResolvedValue(queueOf(ROWS));
  vi.mocked(getAlertGroupEvents).mockResolvedValue([]);
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(getInvestigations).mockResolvedValue([]);
  vi.mocked(getRepresentative).mockResolvedValue({ alert_id: 'rep', reason: 'x' } as never);
  vi.mocked(getAutoTriageStatus).mockResolvedValue({
    active: false,
    total: 0,
    hunted: 0,
    skipped: 0,
    failed: 0,
  } as never);
  vi.mocked(getWorkspaces).mockResolvedValue([]);
  vi.mocked(getNotifications).mockResolvedValue([]);
  vi.mocked(getHealth).mockResolvedValue({
    es: { ok: true, detail: '' },
    llm: { ok: true, detail: '' },
  } as never);
  vi.mocked(listSavedViews).mockResolvedValue([]);
});

describe('the toolbar controls of Alerts', () => {
  it('draws the toggle, the density, the sort and its direction at 32 px and weight 500', async () => {
    render(
      <ToastProvider>
        <MemoryRouter initialEntries={['/alerts']}>
          <ShellProvider>
            <Alerts />
          </ShellProvider>
        </MemoryRouter>
      </ToastProvider>,
    );
    await screen.findByTestId('alert-row-es-1');
    flushEffects();
    openViewMenu();
    for (const el of [
      screen.getByRole('button', { name: 'View' }),
      screen.getByTestId('alerts-density'),
      screen.getByTestId('alerts-sort'),
      screen.getByTestId('alerts-sort-dir'),
      screen.getByRole('button', { name: 'Hide acknowledged' }),
    ]) {
      expect(el.className).toMatch(/\bh-8\b/);
      expect(el.className).not.toMatch(/h-\[2\dpx\]|\bh-7\b|font-semibold/);
    }
    expect(screen.getByTestId('alerts-sort').className).toContain('font-medium');
  });
});
