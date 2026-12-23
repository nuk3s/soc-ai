// The demo opens Alerts and Investigations at 30 days and states it once
// (outside review 2, A5). The server marks the page of the demo with
// <meta name="soc-ai-demo">, so the first render knows it. The screens
// widened in an effect after the probe before, so each list sent a read of
// 24 hours first and showed no note.
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AlertGroup, InvestigationList } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../lib/api')>();
  return {
    ...orig,
    getAlerts: vi.fn(),
    getAlertsEmptyReason: vi.fn(),
    getMe: vi.fn(),
    getAlertGroupEvents: vi.fn(),
    getInvestigation: vi.fn(() => new Promise(() => {})),
    getRepresentative: vi.fn(),
    startHunt: vi.fn(),
    ackGroup: vi.fn(),
    escalateGroup: vi.fn(),
    assignAlert: vi.fn(),
    startAutoTriage: vi.fn(),
    getAutoTriageStatus: vi.fn(),
    stopAutoTriage: vi.fn(),
    listSavedViews: vi.fn(),
    getGridGaps: vi.fn(),
    listInvestigations: vi.fn(),
  };
});

import {
  getAlerts,
  getAlertsEmptyReason,
  getAutoTriageStatus,
  getGridGaps,
  getMe,
  listInvestigations,
  listSavedViews,
} from '../lib/api';
import { DEMO_WINDOW_NOTE, DemoProvider } from '../lib/demo';
import { ShellProvider } from '../shell/ShellContext';
import { queueOf } from '../test/alertQueue';
import { Alerts } from './Alerts';
import { Investigations } from './Investigations';

const DAY_MS = 24 * 3600 * 1000;

const group: AlertGroup = {
  id: 'es-1',
  name: 'ET SCAN Test Detection',
  kind: 'suricata',
  sev: 'high',
  count: 3,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  inherited: false,
  events: [],
};

const emptyList: InvestigationList = {
  rows: [],
  total: 0,
  running: 0,
  truePositives: 0,
  totalAll: 0,
  active: false,
  limit: 50,
  offset: 0,
};

const markPage = () => {
  const meta = document.createElement('meta');
  meta.name = 'soc-ai-demo';
  meta.content = 'true';
  document.head.appendChild(meta);
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlerts).mockResolvedValue(queueOf([group]));
  vi.mocked(getAlertsEmptyReason).mockResolvedValue({ reason: 'quiet', hint: '' } as never);
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(getAutoTriageStatus).mockResolvedValue({
    active: false,
    total: 0,
    hunted: 0,
    skipped: 0,
    failed: 0,
  } as never);
  vi.mocked(listSavedViews).mockResolvedValue([]);
  vi.mocked(getGridGaps).mockImplementation(async (window) => ({
    since: window.since,
    until: window.until ?? new Date().toISOString(),
    gaps: [],
  }));
  vi.mocked(listInvestigations).mockResolvedValue(emptyList);
});

afterEach(() => {
  document.head.querySelectorAll('meta[name="soc-ai-demo"]').forEach((m) => m.remove());
});

const mountAlerts = (path: string, demo: boolean) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <DemoProvider demo={demo}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </DemoProvider>
    </MemoryRouter>,
  );

const mountInvestigations = (path: string, demo: boolean) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <DemoProvider demo={demo}>
        <Investigations />
      </DemoProvider>
    </MemoryRouter>,
  );

const alertRanges = () => vi.mocked(getAlerts).mock.calls.map((c) => c[0]?.range);

/** The span in days of each list read that named a start. */
const investigationSpans = () =>
  vi
    .mocked(listInvestigations)
    .mock.calls.map((c) => c[0]?.since)
    .filter((s): s is string => typeof s === 'string')
    .map((s) => (Date.now() - Date.parse(s)) / DAY_MS);

describe('the demo window of Alerts', () => {
  it('reads 30 days from the first read and states it once', async () => {
    markPage();
    mountAlerts('/alerts', true);
    await screen.findByText('ET SCAN Test Detection');
    expect(alertRanges()[0]).toBe('30d');
    expect(alertRanges()).not.toContain('24h');
    expect(screen.getAllByTestId('demo-window-note')).toHaveLength(1);
    expect(screen.getByTestId('demo-window-note').textContent).toBe(DEMO_WINDOW_NOTE);
  });

  it('keeps a window that the link names, with no note', async () => {
    markPage();
    mountAlerts('/alerts?range=7d', true);
    await screen.findByText('ET SCAN Test Detection');
    expect(alertRanges()[0]).toBe('7d');
    expect(screen.queryByTestId('demo-window-note')).toBeNull();
  });

  it('NEGATIVE CONTROL: a live page opens at 24 hours with no note', async () => {
    mountAlerts('/alerts', false);
    await screen.findByText('ET SCAN Test Detection');
    expect(alertRanges()[0]).toBe('24h');
    expect(screen.queryByTestId('demo-window-note')).toBeNull();
  });
});

describe('the demo window of Investigations', () => {
  it('reads 30 days from the first read and states it once', async () => {
    markPage();
    mountInvestigations('/investigations', true);
    await waitFor(() => expect(screen.getByTestId('demo-window-note')).toBeTruthy());
    const spans = investigationSpans();
    expect(spans.length).toBeGreaterThan(0);
    expect(spans.every((d) => d > 29 && d < 31)).toBe(true);
    expect(screen.getAllByTestId('demo-window-note')).toHaveLength(1);
  });

  it('keeps a window that the link names, with no note', async () => {
    markPage();
    mountInvestigations('/investigations?range=7d', true);
    await waitFor(() => expect(listInvestigations).toHaveBeenCalled());
    expect(investigationSpans().every((d) => d > 6 && d < 8)).toBe(true);
    expect(screen.queryByTestId('demo-window-note')).toBeNull();
  });

  it('NEGATIVE CONTROL: a live page sends no read of 30 days and shows no note', async () => {
    mountInvestigations('/investigations', false);
    await waitFor(() => expect(listInvestigations).toHaveBeenCalled());
    expect(investigationSpans().some((d) => d > 29)).toBe(false);
    expect(screen.queryByTestId('demo-window-note')).toBeNull();
  });
});
