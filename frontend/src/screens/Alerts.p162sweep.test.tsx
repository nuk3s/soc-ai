// The words of the sweep band (visual dogfood of 1.6.2, AL-11 and WK-09). The
// band said "A Bulk Investigate or Auto-Investigate batch is in progress on
// critical, high, medium, low, unknown" and counted tool calls.
//
// The status of a selection held the severities of the settings, and the server
// does not read them for a selection. The band said "on critical and high
// alerts" while it investigated one Low alert (review 1 of the lane). The status
// of a selection now holds no severity (tests/test_p162_ret_late_sweep_band.py),
// so the band also names the severities of a sweep that the page found.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AutoTriageStatus } from '../lib/api';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getMe: vi.fn(),
  getAutoTriageStatus: vi.fn(),
  startAutoTriage: vi.fn(),
  listSavedViews: vi.fn(),
}));

import { getAlerts, getAutoTriageStatus, getMe, listSavedViews, startAutoTriage } from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { ShellProvider } from '../shell/ShellContext';
import { Alerts, bulkInvestigateSummary } from './Alerts';
import alertsSource from './Alerts.tsx?raw';

const status = (over: Partial<AutoTriageStatus>): AutoTriageStatus =>
  ({ active: true, total: 8, hunted: 6, skipped: 52, failed: 0, tool_calls: 27, current: 'ET DNS Query', severities: [], ...over }) as AutoTriageStatus;

const LOW = {
  id: 'g1', name: 'ET INFO Test Session', kind: 'suricata', sev: 'low', count: 1, verdict: 'untriaged',
  conf: null, latest: '2m ago', inherited: false, events: [],
} as unknown as AlertGroup;

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlerts).mockResolvedValue(queueOf([LOW]));
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(listSavedViews).mockResolvedValue([]);
});

/** Who started the sweep on the band: the header button of this page, the
 *  selection bar of this page, or another place. */
type Start = 'header' | 'selection' | 'found';

async function band(over: Partial<AutoTriageStatus>, start: Start = 'found', answer: Partial<AutoTriageStatus> = {}) {
  const idle = status({ active: false, finished_at: '2026-12-25T10:00:00+00:00' });
  vi.mocked(getAutoTriageStatus).mockResolvedValue(start === 'found' ? status(over) : idle);
  vi.mocked(startAutoTriage).mockResolvedValue(status({ ...over, ...answer }));
  render(
    <MemoryRouter initialEntries={['/alerts']}>
      <ShellProvider>
        <Alerts />
      </ShellProvider>
    </MemoryRouter>,
  );
  await screen.findByText(LOW.name);
  const bulk = () => screen.getAllByRole('button', { name: /Bulk Investigate/ });
  if (start === 'header') {
    fireEvent.click(bulk()[0]);
    fireEvent.click(screen.getByRole('button', { name: 'Start the sweep' }));
  } else if (start === 'selection') {
    fireEvent.click(screen.getByTitle('Select all'));
    fireEvent.click(bulk()[bulk().length - 1]);
    expect(startAutoTriage).toHaveBeenCalledWith({ alertIds: ['g1'] });
  }
  const line = await screen.findByTestId('bulk-investigate-progress');
  await waitFor(() => expect(screen.getByTestId('bulk-investigate-band').textContent).toContain('investigated'));
  return { head: line.textContent, all: screen.getByTestId('bulk-investigate-band').textContent ?? '' };
}

const OWN = 'A sweep of Alerts for the last 24 hours is in progress';

describe('the band of a sweep (AL-11)', () => {
  it.each([
    [['critical', 'high', 'medium', 'low', 'unknown'], `${OWN}.`],
    [[], `${OWN}.`],
    [['critical'], `${OWN} on critical alerts.`],
    [['critical', 'high'], `${OWN} on critical and high alerts.`],
    [['critical', 'high', 'medium'], `${OWN} on critical, high, and medium alerts.`],
    // The floor "Medium and up" also reads the alerts with no severity.
    [
      ['critical', 'high', 'medium', 'unknown'],
      `${OWN} on critical, high, and medium alerts and on alerts with no severity.`,
    ],
  ])('names the severities of a part of the alerts on the header sweep: %j', async (severities, head) => {
    expect((await band({ severities }, 'header')).head).toBe(head);
  });

  const FLOOR = { total: 1, hunted: 0, skipped: 0, severities: ['critical', 'high', 'unknown'] };
  const FOUND = 'A sweep of Alerts is in progress on critical and high alerts and on alerts with no severity.';

  it('names no severity for a selection', async () => {
    const { head, all } = await band({ ...FLOOR, severities: [] }, 'selection');
    expect(head).toBe('soc-ai investigates the selected alerts.');
    expect(all).toContain('0 of 1 alert investigated');
  });

  it('names the severities of a sweep that the page found, with no window', async () => {
    expect((await band(FLOOR)).head).toBe(FOUND);
  });

  it('names no severity for a selection that the page found', async () => {
    expect((await band({ ...FLOOR, severities: [] })).head).toBe('A sweep of Alerts is in progress.');
  });

  it.each(['header', 'selection'] as const)(
    'names no window for the sweep of another person after a press on the %s',
    async (start) => {
      expect((await band(FLOOR, start, { note: 'already running' })).head).toBe(FOUND);
    },
  );

  it('labels the rule of now, and counts no tool call', async () => {
    const { all } = await band({});
    expect(all).toContain('6 of 8 alerts investigated · 52 skipped · now: ET DNS Query');
    expect(all).not.toContain('tool call');
  });

  it('names a sweep in its result', () => {
    expect(bulkInvestigateSummary(status({ active: false, total: 5, hunted: 5, skipped: 0 }), null)).toMatch(
      /^The sweep investigated 5 alerts\./,
    );
  });

  it('leaves the word "batch" in no text of the page (WK-09)', () => {
    const code = alertsSource.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
    const texts = code.match(/'(?:[^'\\\n]|\\.)*'|`[^`]*`/g) ?? [];
    expect(texts.length).toBeGreaterThan(500);
    // `batch.length` in a text is a variable of the code, and the reader sees its count.
    const seen = texts.map((t) => t.replace(/\bbatch\.length\b/g, ''));
    expect(seen.filter((t) => /\bbatch\b/i.test(t) && /\s/.test(t))).toEqual([]);
  });
});
