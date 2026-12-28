// What the row says about work already done — and about work it cannot see.
//
// The green check chip is drawn from a count the server derives from an
// Elasticsearch filter aggregation. On Elastic Defend's endpoint alert index
// that aggregation cannot reach `event.acknowledged`, so it answers 0 for a
// group an analyst cleared this morning exactly as it does for one nobody has
// opened. The server now sends `null` for those groups instead of 0.
//
// A `?? 0` on the way in would turn that null straight back into the lie. These
// tests hold the three renderings apart: a number, nothing, and a chip that
// says the question has no answer here.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { ToastProvider } from '../lib/toast';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AlertGroup } from '../lib/types';
import { forbiddenWords } from '../test/analystWords';
import { LINK } from '../test/campaign';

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
    getAutoTriageStatus: vi.fn(),
    getWorkspaces: vi.fn(),
    getNotifications: vi.fn(),
    getHealth: vi.fn(),
    listSavedViews: vi.fn(),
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
import { Alerts, GroupPeek } from './Alerts';
import { ShellProvider } from '../shell/ShellContext';
import { queueOf } from '../test/alertQueue';

const GROUP: AlertGroup = {
  id: 'es-1',
  name: 'Malicious Behavior Detection Alert',
  kind: 'alert',
  sev: 'high',
  count: 16,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  inherited: false,
  events: [],
};

beforeEach(() => {
  vi.clearAllMocks();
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

async function showGroup(group: AlertGroup) {
  vi.mocked(getAlerts).mockResolvedValue(queueOf([group]));
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={['/alerts']}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
  await screen.findByText(group.name);
}

describe('the handled-count chips', () => {
  it('shows the number when the grid can count', async () => {
    await showGroup({ ...GROUP, ackedCount: 3, escalatedCount: 1 });
    expect(screen.getByTitle(/^3 acknowledged\. soc-ai has no record of a person for them\./)).toBeTruthy();
    expect(screen.getByTitle('1 alert is on a case')).toBeTruthy();
  });

  it('shows nothing when the grid counted zero', async () => {
    await showGroup({ ...GROUP, ackedCount: 0, escalatedCount: 0 });
    expect(screen.queryByTitle(/^\d+ acknowledged/)).toBeNull();
    expect(screen.queryByTestId('counts-unknown')).toBeNull();
  });

  it('says the counts are unknown in one chip, with the reason', async () => {
    // null, not 0: the row must not read as untouched. One "uncounted" chip
    // replaces the two "?" chips (dogfood 2026-10-06, first hour C7).
    await showGroup({ ...GROUP, ackedCount: null, escalatedCount: null });
    const chip = screen.getByTestId('counts-unknown');
    expect(chip.textContent).toBe('uncounted');
    expect(chip.getAttribute('title')).toMatch(/cannot search the flags/);
    expect(screen.queryByText('?')).toBeNull();
    // And it must not have invented a number.
    expect(screen.queryByTitle(/^0 acknowledged/)).toBeNull();
  });

  it('control: a counted row has no "uncounted" chip', async () => {
    await showGroup({ ...GROUP, ackedCount: 3, escalatedCount: 0 });
    expect(screen.queryByTestId('counts-unknown')).toBeNull();
  });
});

// The campaign is the unit of work (owner, 2026-11-14). A group whose verdict
// investigation is in a campaign carries the campaign chip in its tags.
describe('the campaign chip of a group', () => {
  it('links the group to the campaign of its verdict investigation', async () => {
    await showGroup({ ...GROUP, verdict: 'true_positive', campaign: LINK });
    const chip = screen.getByTestId('alert-campaign-es-1');
    expect(chip).toHaveAttribute('href', '/campaigns/7');
    expect(chip).toHaveAccessibleName(/^Campaign 7 · \w+: actor-a against web-1\./);
    expect(forbiddenWords(screen.getByTestId('alert-tags-es-1'))).toEqual([]);
  });

  it('control: a group in no campaign has no chip', async () => {
    await showGroup({ ...GROUP, campaign: null });
    expect(screen.queryByTestId('alert-campaign-es-1')).toBeNull();
  });
});

// Panel 1.6.2, F6: the row counted the acknowledged alerts and named no person,
// and a deleted investigation left "Untriaged" with no word of the delete.
describe('the people behind the state of a row', () => {
  const tags = () => screen.getByTestId('alert-tags-es-1').textContent;
  const caseOf = (id: string, escalatedBy?: string | null) => ({ id, url: `https://so.example.test/#/case/${id}`, escalatedBy });

  it('names the person of the last press, and claims no more of the count', async () => {
    await showGroup({ ...GROUP, ackedCount: 3, escalatedCount: 0, ackedBy: 'admin' });
    expect(tags()).toContain('3 acknowledged, last press in soc-ai by admin');
    // The words wrap in the column. A long name breaks and is never cut.
    expect(screen.getByText('3 acknowledged, last press in soc-ai by admin').className).not.toContain('whitespace-nowrap');
    // An automatic acknowledge adds to the count and names nobody.
    expect(screen.getByTitle(/The count also holds the automatic acknowledges/)).toBeTruthy();
  });

  it('names who opened the case, and the link names it too', async () => {
    await showGroup({
      ...GROUP,
      ackedCount: 0,
      escalatedCount: 2,
      cases: [caseOf('case-7', 'token:ci'), caseOf('case-8', 'token:ci')],
      casesComplete: true,
    });
    const link = screen.getByRole('link', { name: /Open case case-7 in Security Onion/ });
    expect(link.textContent).toBe('2 on a case, opened by API token ci');
    expect(link).toHaveAccessibleName(/API token ci opened cases case-7, case-8\./);
  });

  it('names each person when two opened the cases', async () => {
    await showGroup({
      ...GROUP,
      ackedCount: 0,
      escalatedCount: 2,
      cases: [caseOf('case-7', 'analyst1'), caseOf('case-8', 'analyst2')],
      casesComplete: true,
    });
    expect(tags()).toContain('2 on a case, opened by analyst1, analyst2');
  });

  it('NEGATIVE CONTROL: names nobody on the row when a case has no record or the list is partial', async () => {
    await showGroup({
      ...GROUP,
      ackedCount: 3,
      escalatedCount: 5,
      ackedBy: null,
      cases: [caseOf('case-7', 'analyst1')],
      casesComplete: false,
    });
    expect(tags()).toContain('3 acknowledged');
    expect(tags()).not.toMatch(/ by /);
    // The hover still says what is on record.
    expect(screen.getByRole('link', { name: /analyst1 opened case case-7\./ })).toBeTruthy();
  });

  it('says who deleted the investigation, beside Untriaged', async () => {
    await showGroup({ ...GROUP, deletedBy: 'admin' });
    const row = screen.getByTestId('alert-row-es-1');
    expect(row.textContent).toContain('Untriaged');
    expect(within(row).getByTestId('alert-deleted-es-1')).toHaveTextContent('admin deleted the investigation');
  });

  it('says it in the drawer too, where "has not investigated" was false', async () => {
    render(
      <MemoryRouter>
        <GroupPeek g={{ ...GROUP, deletedBy: 'admin' }} pending={false} onInvestigate={vi.fn()} />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('group-peek-answer').textContent).toBe('admin deleted the investigation of this alert group.');
  });

  it.each([{ invId: 'inv-2', verdict: 'false_positive' as const }, { triaging: true }])(
    'NEGATIVE CONTROL: a new investigation ends the mark: %o',
    async (over) => {
      await showGroup({ ...GROUP, deletedBy: 'admin', ...over });
      expect(screen.queryByTestId('alert-deleted-es-1')).toBeNull();
    },
  );
});
