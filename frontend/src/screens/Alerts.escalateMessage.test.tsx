// What the strip says after a group escalate.
//
// It used to read "Escalated 1 of 1 event in <group> to a case · 17 events
// already escalated, not opening a second case". Measured on the range, that
// sentence was false in both directions at once: none of the seventeen had a
// case, so no second case was withheld from any of them, and the one alert that
// really did get a second case was reported as a clean escalate.
//
// Three things the operator now has to be able to tell apart: cases opened,
// cases withheld because one already exists, and alerts skipped because
// Security Onion had already acknowledged them.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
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
  escalateGroup,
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
import { Alerts, ESCALATE_CAP, escalateConfirmText, pressPlan } from './Alerts';
import { ShellProvider } from '../shell/ShellContext';

const GROUP: AlertGroup = {
  id: 'es-1',
  name: 'Execution via Interactive Secondary Logon',
  kind: 'suricata',
  sev: 'high',
  count: 18,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  inherited: false,
  events: [],
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlerts).mockResolvedValue(queueOf([GROUP]));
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

async function pressEscalate() {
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
  // The key listener of the row render attaches in an effect. Run it, or `j`
  // reaches the listener of the empty list and does nothing. A loaded runner
  // failed here.
  flushEffects();
  await act(async () => {
    fireEvent.keyDown(window, { key: 'j' });
  });
  await act(async () => {
    fireEvent.keyDown(window, { key: 'e' });
  });
  // Every escalate asks first (dogfood 2026-10-06, investigation S2).
  fireEvent.click(
    within(await screen.findByTestId('escalate-confirm')).getByRole('button', { name: /^Open/ }),
  );
  await waitFor(() => expect(escalateGroup).toHaveBeenCalled());
}

describe('the escalate strip', () => {
  it('does not claim a duplicate was prevented where no case existed', async () => {
    // The first press on the live group: one case opened, seventeen alerts
    // skipped as acknowledged, and no case withheld from anything.
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 1,
      failed: 0,
      total: 1,
      capped: false,
      already_escalated: 0,
      already_acked: 17,
      unresolved: 0,
      remaining: 0,
    } as never);

    await pressEscalate();

    const strip = await screen.findByText(/soc-ai opened 1 case/);
    expect(strip.textContent).toMatch(/17 alerts of .* are already acknowledged\./);
    expect(strip.textContent).not.toMatch(/already on a case/);
  });

  it('says which alerts a second case was withheld from', async () => {
    // The second press: nothing to do, and the reason is a case that exists.
    // It read "Opened no cases for X" and named no case (dogfood 2026-10-19,
    // R2-D15). It now names what is already done and that it opened nothing.
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 0,
      failed: 0,
      total: 0,
      capped: false,
      already_escalated: 1,
      already_acked: 17,
      unresolved: 0,
      remaining: 0,
    } as never);

    await pressEscalate();

    const strip = await screen.findByText(/soc-ai opened no case/);
    expect(strip.textContent).toMatch(/1 alert of .* is already on a case\./);
    expect(strip.textContent).toMatch(/17 alerts of .* are already acknowledged\./);
    expect(strip.textContent).not.toMatch(/press again/i);
  });

  it('names alerts whose earlier escalate never came back', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 2,
      failed: 0,
      total: 2,
      capped: false,
      already_escalated: 0,
      already_acked: 0,
      unresolved: 1,
      remaining: 0,
    } as never);

    await pressEscalate();

    const strip = await screen.findByText(/soc-ai opened 2 cases/);
    expect(strip.textContent).toMatch(
      /1 alert of .* has an earlier escalate with an unknown outcome\. soc-ai left it alone\./,
    );
  });

  it('reports failures and what is left', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 23,
      failed: 2,
      total: 25,
      capped: true,
      already_escalated: 0,
      already_acked: 0,
      unresolved: 0,
      remaining: 40,
    } as never);

    await pressEscalate();

    const strip = await screen.findByText(/soc-ai opened 23 cases/);
    expect(strip.textContent).toMatch(/The escalation of 2 alerts failed\. Press Escalate to try again\./);
    expect(strip.textContent).toMatch(/40 alerts left\. Press again to continue\.$/);
    expect(strip.textContent).not.toContain(' · ');
  });

  it('names the cases Security Onion created and attached nothing to', async () => {
    // The alert had rolled off the grid by the time the write ran, so Security
    // Onion made the case, matched no document, and attached nothing. The alert
    // is on no case and the case is empty, and only the operator can close or
    // reuse it, so it has to be named.
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 0,
      failed: 1,
      total: 1,
      capped: false,
      already_escalated: 0,
      already_acked: 0,
      unresolved: 0,
      empty_cases: ['case-9f3'],
      remaining: 0,
    } as never);

    await pressEscalate();

    const strip = await screen.findByText(/soc-ai opened no case for/);
    expect(strip.textContent).toMatch(
      /Security Onion opened the case case-9f3 with no alert on it\. The empty case stays in Security Onion\./,
    );
  });

  it('says nothing extra when the group escalated cleanly', async () => {
    vi.mocked(escalateGroup).mockResolvedValue({
      escalated: 5,
      failed: 0,
      total: 5,
      capped: false,
      already_escalated: 0,
      already_acked: 0,
      unresolved: 0,
      remaining: 0,
    } as never);

    await pressEscalate();

    const strip = await screen.findByText(/soc-ai opened 5 cases/);
    expect(strip.textContent).not.toMatch(/already/);
    expect(strip.textContent).not.toMatch(/left/);
    expect(strip.textContent).not.toMatch(/failed/);
    expect(strip.textContent).not.toMatch(/no alert on/);
  });
});

// Dogfood 2026-10-06, investigation S2: the list's Escalate opened one case per
// alert on the first key press. It now asks first and names the count.
describe('the escalate confirm', () => {
  it('names the count of alerts and writes nothing before the confirm', async () => {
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
    await act(async () => {
      fireEvent.keyDown(window, { key: 'e' });
    });
    const dialog = await screen.findByTestId('escalate-confirm');
    expect(dialog.textContent).toContain(
      `Open one Security Onion case for each pair of machines and attach the 18 alerts of ${GROUP.name}.`,
    );
    expect(within(dialog).getByRole('button', { name: 'Open cases for 18 alerts' })).toBeTruthy();
    // RU3f: no route closes a case, and the form says so.
    expect(dialog.textContent).toContain('soc-ai has no undo for this write. Change it in Security Onion.');
    expect(escalateGroup).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByTestId('escalate-confirm')).toBeNull();
    expect(escalateGroup).not.toHaveBeenCalled();
  });

  it('names the campaign that keeps its alerts from a case', () => {
    const campaign = { id: 3, title: 'devbox against mainsrv', status: 'open', differs: false, decision: null } as never;
    const text = (g: AlertGroup) => escalateConfirmText([g], pressPlan([g], [g], ESCALATE_CAP)).lines.join(' ');
    expect(text({ ...GROUP, campaign })).toContain(
      'The campaign devbox against mainsrv holds alerts of this alert group. soc-ai opens no case for them.',
    );
    // NEGATIVE CONTROL: a campaign that does not hold the investigation, and none.
    expect(text({ ...GROUP, campaign: { ...(campaign as object), differs: true } as never })).not.toContain('campaign');
    expect(text(GROUP)).not.toContain('campaign');
  });

  it('states no count when a group is not on the page', () => {
    expect(pressPlan([{ name: 'X', kind: 'suricata' }], [GROUP], ESCALATE_CAP)).toBeNull();
    expect(pressPlan([{ name: GROUP.name, kind: GROUP.kind }], [GROUP], ESCALATE_CAP)?.press).toBe(18);
    expect(escalateConfirmText([{ name: 'X', kind: 'suricata' }], null).lines).toEqual([
      'Open one Security Onion case for each pair of machines and attach the alerts of X.',
      'One press takes at most 25 alerts.',
    ]);
  });
});
