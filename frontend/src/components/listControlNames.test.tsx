// Panel of 1.6.2, M16: the lists outside screens/rowActionNames.test.tsx. A
// control names its row, so no two rows give one name to a button.
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../shell/Session', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../shell/Session')>()),
  useSession: () => ({ me: { username: 'me', role: 'admin', status: '' } }),
}));
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getMe: vi.fn().mockResolvedValue({ username: 'me', role: 'admin', status: '' }),
  getAnalyticHits: vi.fn(),
  getAnalytics: vi.fn(),
  getHuntCatalog: vi.fn().mockRejectedValue(new Error('not read')),
  getAnalytic: vi.fn().mockResolvedValue({}),
  getStrandedEscalations: vi.fn(),
  getAuthorizedActivity: vi.fn(),
}));

import {
  getAnalytics,
  getAnalyticHits,
  getStrandedEscalations,
  getAuthorizedActivity,
  type AnalyticHit,
  type IdentifierRow,
} from '../lib/api';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';
import { AnalyticHits } from './AnalyticHits';
import { AnalyticsPanel } from './AnalyticsPanel';
import { AuthorizedActivityCards } from './AuthorizedActivityCards';
import { EscalationLedgerPanel } from './EscalationLedgerPanel';
import { ManagedList } from './ManagedList';

const mount = (element: React.ReactElement) =>
  render(
    <MemoryRouter>
      <ToastProvider>
        <ShellProvider>{element}</ShellProvider>
      </ToastProvider>
    </MemoryRouter>,
  );
const names = (root: HTMLElement = document.body) =>
  within(root).getAllByRole('button').map((el) => el.getAttribute('aria-label') ?? el.textContent?.trim() ?? '');
const repeated = (list: string[]) => [...new Set(list.filter((n, i) => list.indexOf(n) !== i))];
const pressAll = (name: RegExp) => {
  for (const b of screen.getAllByRole('button', { name })) fireEvent.click(b);
};

afterEach(cleanup);

describe('the names of the buttons of a list row', () => {
  it('names the analytic and the hit', async () => {
    const hit = (id: number, over: object = {}) =>
      ({
        id,
        analytic_id: `spec-${id % 2}`,
        analytic_title: `Example analytic ${id % 2}`,
        analytic_status: id % 2 ? 'live' : 'shadow',
        analytic_exists: true,
        tier: 'shipped',
        entity_kind: 'host',
        entity_key: `192.0.2.${id}`,
        summary: 'An example summary.',
        document_count: 1,
        occurrences: 1,
        born_at: '2026-12-01T10:00:00+00:00',
        first_seen_at: '2026-12-01T09:00:00+00:00',
        lead_id: null,
        recorded_in_shadow: id % 2 === 0,
        read: false,
        receipts: { matched_ids: [`doc-${id}`], matched_fields: [], dry_run: null, overlap: [], baseline: null, complete: true, missing: [] },
        state: 'hit',
        missing: [],
        ...over,
      }) as unknown as AnalyticHit;
    vi.mocked(getAnalyticHits).mockResolvedValue({
      hits: [1, 2, 3, 4].map((id) => hit(id)),
      counts: { all: 4, unread: 2, live: 2, shadow: 2 },
    } as never);
    mount(<AnalyticHits />);
    await screen.findByTestId('analytic-hit-4');
    pressAll(/^Mark benign/);
    pressAll(/^Approve analytic/);
    const all = names();
    expect(repeated(all)).toEqual([]);
    expect(all).toContain('Hunt this entity: Example analytic 1, 192.0.2.1, first seen 2026-12-01 09:00:00 UTC');
    expect(all.filter((n) => n.startsWith('Mark benign: '))).toHaveLength(2);
    expect(all.filter((n) => n.startsWith('Confirm benign: '))).toHaveLength(2);
    expect(all.filter((n) => n.startsWith('Mark read: '))).toHaveLength(2);
    expect(all).toContain('Approve analytic: Example analytic 0');
  });

  it('names the analytic on each action of the Analytics table, and on its form', async () => {
    const analytic = (id: number, status: string) => ({
      id: `spec-${id}`,
      title: `Example analytic ${id}`,
      tier: 'shipped',
      status,
      evaluator: 'match',
      scope_kind: 'host',
      level: 'high',
      origin: null,
      status_reason: null,
      observations_7d: 0,
      hits_7d: 0,
      leads_7d: 0,
      hunted_7d: 0,
      dismissed_7d: 0,
      shadow_hits_7d: 0,
      unread_shadow_hits: 0,
    });
    const states = ['candidate', 'shadow', 'live', 'retired'];
    vi.mocked(getAnalytics).mockResolvedValue({
      analytics: states.flatMap((s, i) => [analytic(2 * i, s), analytic(2 * i + 1, s)]),
      counts: { candidate: 2, shadow: 2, live: 2, retired: 2 },
    } as never);
    mount(<AnalyticsPanel />);
    await screen.findByTestId('analytic-spec-3');
    expect(repeated(names())).toEqual([]);
    expect(names()).toContain('Retire: Example analytic 4');
    pressAll(/^Reject: /);
    pressAll(/^Hunt with this: /);
    expect(repeated(names())).toEqual([]);
    expect(names()).toContain('Confirm: Example analytic 2');
    expect(names()).toContain('Start the hunt: Example analytic 4');
    expect(names().filter((n) => n.startsWith('Cancel: '))).toHaveLength(4);
  });

  it('names the value on a list of Settings', () => {
    const row = (id: number, source: string) =>
      ({ id, value: `host-${id}.example.internal`, source, state: 'active', evidence: null, mutable: true }) as IdentifierRow;
    mount(
      <ManagedList
        title="Bare hostnames"
        rows={[row(1, 'manual'), row(2, 'manual'), row(3, 'detected'), row(4, 'detected')]}
        onAdd={vi.fn()}
        onSetActive={vi.fn()}
        onRemove={vi.fn()}
        onDismiss={vi.fn()}
      />,
    );
    expect(repeated(names())).toEqual([]);
    expect(names()).toContain('Remove: host-1.example.internal');
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss: host-3.example.internal' }));
    expect(names()).toContain('Confirm: host-3.example.internal');
    expect(names()).toContain('Cancel: host-3.example.internal');
  });

  it('names the record on the cards of authorized activity', async () => {
    const record = (id: number, starts_at: string) => ({
      id,
      label: 'php2shell test',
      note: null,
      state: 'active',
      sources: [],
      target: { address: '192.0.2.20', name: null, machine_key: null, identity: 'address' },
      rule_names: ['ET EXAMPLE Beacon'],
      rule_class: 'exploit_attempt',
      starts_at,
      expires_at: '2099-01-01T00:00:00+00:00',
      created_at: starts_at,
      created_by: 'casey',
      revoked_at: null,
      revoked_by: null,
      revoke_reason: null,
      source_investigation_id: 'INV-1',
      runs_since_decision: 0,
      earlier_runs: 0,
      runs_total: 0,
      last_match_at: null,
      runs_href: '/investigations',
    });
    vi.mocked(getAuthorizedActivity).mockResolvedValue({
      rows: [record(1, '2026-11-13T10:00:00+00:00'), record(2, '2026-11-14T10:00:00+00:00')],
      active: 2,
    } as never);
    mount(<AuthorizedActivityCards />);
    await screen.findByTestId('authorized-card-2');
    expect(repeated(names())).toEqual([]);
    pressAll(/^Revoke: /);
    expect(repeated(names())).toEqual([]);
    expect(names()).toContain('Confirm revoke: php2shell test, from 2026-11-13 10:00 UTC');
    expect(names().filter((n) => n.startsWith('Cancel: php2shell test, '))).toHaveLength(2);
  });

  it('names the alert on the check of an escalation with no answer', async () => {
    const claim = (alert_id: string) => ({
      alert_id,
      rule_name: 'ET EXAMPLE Beacon',
      host: '192.0.2.10',
      claimed_at: '2026-12-01T10:00:00+00:00',
      escalated_by: 'casey',
      note: null,
    });
    vi.mocked(getStrandedEscalations).mockResolvedValue({ claims: [claim('ev-1'), claim('ev-2')], total: 2 } as never);
    mount(<EscalationLedgerPanel />);
    await screen.findAllByTestId('stranded-claim');
    expect(names()).toContain('Check Security Onion now: ET EXAMPLE Beacon, 192.0.2.10, alert ev-1');
    expect(repeated(names())).toEqual([]);
  });
});
