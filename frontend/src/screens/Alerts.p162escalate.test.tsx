// The escalate question of Alerts (visual dogfood of 1.6.2, AL-04 and AL-30).
// It was one paragraph of eleven sentences in a red box. It named the
// mechanism, and it did not say that the selection held groups with a false
// positive verdict or with no verdict.
import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getMe: vi.fn(),
  getAlertGroupEvents: vi.fn(),
  escalateGroup: vi.fn(),
  getAutoTriageStatus: vi.fn(),
  listSavedViews: vi.fn(),
}));

import { escalateGroup, getAlertGroupEvents, getAlerts, getAutoTriageStatus, getMe, listSavedViews } from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { flushEffects } from '../test/flushEffects';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';
import { Alerts, ESCALATE_CAP, escalateConfirmText, pressPlan } from './Alerts';

const mk = (name: string, over: Partial<AlertGroup> = {}): AlertGroup => ({
  id: `es-${name}`,
  name,
  kind: 'suricata',
  sev: 'high',
  count: 1,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  latestTs: new Date().toISOString(),
  inherited: false,
  events: [],
  ackedCount: 0,
  escalatedCount: 0,
  ...over,
});
const campaign = (id: number, title: string) => ({ id, title, status: 'open', differs: false, decision: null }) as never;
const text = (groups: AlertGroup[], writeWindow?: string) =>
  escalateConfirmText(groups, pressPlan(groups, groups, ESCALATE_CAP), writeWindow);

const FP = mk('Rule fp', { verdict: 'false_positive', conf: 0.9 });
const TP = mk('Rule tp', { verdict: 'true_positive', conf: 0.9 });
const NONE = mk('Rule none');
const CAPPED = mk('Rule capped', { count: 576, verdict: 'true_positive', conf: 0.9 });

describe('the lines of the escalate question (AL-04)', () => {
  it('states one fact on each line for many alert groups', () => {
    const groups = [
      CAPPED,
      FP,
      NONE,
      mk('Rule c', { campaign: campaign(1, 'devbox against mainsrv'), count: 2, verdict: 'true_positive' }),
      mk('Rule d', { campaign: campaign(2, 'ws-01 against web01'), count: 2, verdict: 'true_positive' }),
    ];
    const { lines, details } = text(groups);
    expect(lines).toEqual([
      'Open one Security Onion case for each pair of machines and attach at most 31 of the 582 alerts of 5 alert groups.',
      'At most 551 alerts stay for another press.',
      '1 of the alert groups has a false positive verdict. 1 has no verdict.',
      '2 campaigns hold alerts of these alert groups. soc-ai opens no case for those alerts.',
    ]);
    expect(lines.join(' ')).not.toMatch(/500|devbox|detection/);
    expect(details).toEqual([
      'One press takes at most 25 alerts of each alert group. Press Escalate again for the other alerts.',
      'soc-ai looks for an earlier case of each pair on the newest 500 alerts of the rule. It also looks at its cases of the last 30 days. When the case is open, the alerts go on it.',
    ]);
  });

  it('counts the verdicts that ask for a second look', () => {
    const verdictLine = (groups: AlertGroup[]) => text(groups).lines.find((l) => /verdict/.test(l));
    expect(verdictLine([FP, FP, NONE, NONE, TP].map((g, i) => ({ ...g, name: `R${i}` })))).toBe(
      '2 of the alert groups have a false positive verdict. 2 have no verdict.',
    );
    expect(verdictLine([NONE, TP])).toBe('1 of the alert groups has no verdict.');
    expect(verdictLine([FP])).toBe('This alert group has a false positive verdict.');
    expect(verdictLine([NONE])).toBe('This alert group has no verdict.');
    // NEGATIVE CONTROL: true positives need no such line, and the question of
    // the drawer stands beside the verdict of its investigation.
    expect(verdictLine([TP, { ...TP, name: 'R2' }])).toBeUndefined();
    expect(text([NONE], 'the last 24 hours').lines.join(' ')).not.toContain('verdict');
  });

  it('names the campaign of one alert group', () => {
    const held = mk('Rule c', { campaign: campaign(1, 'devbox against mainsrv'), count: 2, verdict: 'true_positive' });
    expect(text([held]).lines).toContain(
      'The campaign devbox against mainsrv holds alerts of this alert group. soc-ai opens no case for them.',
    );
    expect(text([held]).details.join(' ')).not.toContain('campaign');
  });

  it('keeps the cap in view when no count of the alerts is known', () => {
    expect(escalateConfirmText([NONE], null)).toEqual({
      lines: [
        'Open one Security Onion case for each pair of machines and attach the alerts of Rule none.',
        'One press takes at most 25 alerts.',
      ],
      details: [
        'soc-ai looks for an earlier case of each pair on the newest 500 alerts of the rule. It also looks at its cases of the last 30 days. When the case is open, the alerts go on it.',
      ],
    });
  });

  it('states the alerts for another press with their exact count when the grid knows it', () => {
    expect(text([CAPPED]).lines).toContain('551 alerts stay for another press.');
    expect(text([{ ...CAPPED, count: 26 }]).lines).toContain('1 alert stays for another press.');
  });
});

describe('the box of the escalate question (AL-30)', () => {
  const groups = [mk('Rule c', { campaign: campaign(7, 'devbox against mainsrv'), count: 30, verdict: 'true_positive' }), FP];
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getAlerts).mockResolvedValue(queueOf(groups));
    vi.mocked(getAlertGroupEvents).mockResolvedValue([]);
    vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
    vi.mocked(getAutoTriageStatus).mockResolvedValue({ active: false, total: 0, hunted: 0, skipped: 0, failed: 0 } as never);
    vi.mocked(listSavedViews).mockResolvedValue([]);
  });

  async function open() {
    render(
      <ToastProvider>
        <MemoryRouter initialEntries={['/alerts']}>
          <ShellProvider>
            <Alerts />
          </ShellProvider>
        </MemoryRouter>
      </ToastProvider>,
    );
    await screen.findAllByText('Rule c');
    flushEffects();
    fireEvent.click(screen.getAllByTitle('Select all')[0]);
    fireEvent.click(await screen.findByRole('button', { name: 'Escalate to cases' }));
    return screen.findByTestId('escalate-confirm');
  }

  it('has the title of its button, and the plain text of the acknowledge question', async () => {
    const box = await open();
    expect(within(box).getByText('Escalate to cases')).toBeTruthy();
    expect(box.textContent).not.toContain('Escalate to Security Onion');
    expect(box.innerHTML).not.toMatch(/240, ?68, ?56|252, ?165, ?165|fca5a5/i);
    expect(box.querySelector('svg.text-warn')).toBeTruthy();
    // The last line of the text states the write.
    const lines = [...box.querySelectorAll('[data-testid="escalate-confirm-line"]')].map((l) => l.textContent);
    expect(lines.length).toBeGreaterThan(3);
    expect(lines[lines.length - 1]).toBe(
      'This writes to Security Onion. soc-ai has no undo for this write. Change it in Security Onion.',
    );
  });

  it('keeps the mechanism and the campaign links in a fold that a key can open', async () => {
    const box = await open();
    expect(box.textContent).not.toContain('newest 500 alerts');
    expect(within(box).queryByRole('link', { name: /Open campaign 7/ })).toBeNull();
    const fold = within(box).getByRole('button', { name: 'Details' });
    expect(fold).toHaveAttribute('aria-expanded', 'false');
    await act(async () => fireEvent.click(fold));
    expect(fold).toHaveAttribute('aria-expanded', 'true');
    expect(box.textContent).toContain('newest 500 alerts');
    expect(within(box).getByRole('link', { name: /Open campaign 7/ })).toBeTruthy();
    expect(box.textContent).toContain('devbox against mainsrv');
    expect(escalateGroup).not.toHaveBeenCalled();
  });

  it('shows the campaign link at once when the press opens no case', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([{ ...groups[0], count: 1 }]));
    const box = await open();
    expect(within(box).getByRole('link', { name: /Open campaign 7/ })).toBeTruthy();
    expect(within(box).queryByRole('button', { name: 'Details' })).toBeNull();
    expect(box.querySelector('svg.text-warn')).toBeNull();
    expect(box.textContent).not.toContain('no undo');
  });
});
