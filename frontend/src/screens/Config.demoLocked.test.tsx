// The hosted demo refuses admin-gated reads (403 `demo_mode`) — a security fix:
// the public demo used to answer the full user table and which secrets are set
// to anyone. The screen's job is to render that refusal as POLICY, not as an
// incident: it is the first thing a demo visitor who clicks Config ever sees,
// and the alarm-red "Could not load this view" card read as breakage (it broke
// the public browser smoke exactly that way — Check fitness never rendered,
// because the whole pane was an error card).
//
// The control matters as much as the fix: a REAL failed load must keep the
// alarm card. A demo notice shown for every 403 would hide genuine outages
// behind friendly copy — the inverse mistake, and this codebase's most-shipped
// one.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('./AgentToolsPanel', () => ({ AgentToolsPanel: () => null }));
vi.mock('./ApiKeysPanel', () => ({ ApiKeysPanel: () => null }));
vi.mock('./DataSourcesPanel', () => ({ DataSourcesPanel: () => null }));
vi.mock('./EgressPolicyPanel', () => ({ EgressPolicyPanel: () => null }));
vi.mock('./NotificationsPanel', () => ({ NotificationsPanel: () => null }));
vi.mock('./RedactionPreviewPanel', () => ({ RedactionPreviewPanel: () => null }));
vi.mock('./DetectionTuningPanel', () => ({ DetectionTuningPanel: () => null }));
vi.mock('./MaintenancePanel', () => ({ MaintenancePanel: () => null }));
vi.mock('./RunbooksPanel', () => ({ RunbooksPanel: () => null }));
vi.mock('./AboutPanel', () => ({ AboutPanel: () => <div data-testid="about-panel" /> }));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getConfig: vi.fn(),
  listUsers: vi.fn().mockResolvedValue({ users: [] }),
  listDangerSettings: vi.fn().mockResolvedValue([]),
  getGatewayModels: vi.fn().mockResolvedValue({ ok: true, models: [] }),
  getInternalIdentifiers: vi.fn().mockResolvedValue({
    groups: [],
    last_scan: { running: false, last_scan: null, last_summary: null, note: null },
  }),
}));

import { ApiError, getConfig } from '../lib/api';
import { Config } from './Config';

const mount = (at = '/config') =>
  render(
    <MemoryRouter initialEntries={[at]}>
      <Config />
    </MemoryRouter>,
  );

beforeEach(() => vi.clearAllMocks());

describe('Config under the demo read lock', () => {
  it('renders the refusal as policy, not as an outage', async () => {
    vi.mocked(getConfig).mockRejectedValue(
      new ApiError('The demo is read-only. The admin config is off.', 403, 'demo_mode'),
    );
    mount();

    expect(await screen.findByText('Read-only demo')).toBeTruthy();
    // Both halves, because each alone is satisfiable by the wrong render:
    // the calm notice present, AND the alarm card absent.
    expect(screen.queryByText(/Could not load this view/)).toBeNull();
  });

  it('keeps the alarm card for a real failed load', async () => {
    // The control: a plain outage must never wear the friendly copy of a
    // refusal. A 403 with another reason is an alarm too: the discriminator is
    // the REASON, not the status, per the ApiError contract.
    for (const e of [new ApiError('The server failed.', 500), new ApiError('Forbidden.', 403, 'other_reason')]) {
      vi.mocked(getConfig).mockRejectedValue(e);
      const { unmount } = mount();
      expect(await screen.findByText(/Could not load this view/)).toBeTruthy();
      expect(screen.queryByText('Read-only demo')).toBeNull();
      expect(screen.queryByText('Only an admin can open Settings.')).toBeNull();
      unmount();
    }
  });
});

// Item O11 of the panel on 1.6.2: an analyst got "Could not load this view",
// with the reason behind "Details". A role refusal is a policy, too.
describe('Config for a role that is not admin', () => {
  beforeEach(() => {
    vi.mocked(getConfig).mockRejectedValue(new ApiError('Only an admin can read this.', 403, 'admin_required'));
  });

  it('says who can open Settings, and shows About below', async () => {
    mount();
    expect(await screen.findByText('Only an admin can open Settings.')).toBeTruthy();
    expect(screen.getByText('Ask an admin to read or change a setting.')).toBeTruthy();
    expect(screen.getByTestId('about-panel')).toBeTruthy();
    expect(screen.queryByText(/Could not load this view/)).toBeNull();
    expect(screen.queryByRole('button', { name: /Retry|Details/ })).toBeNull();
  });

  it('shows only About at the address of the version line', async () => {
    mount('/config#about');
    expect(await screen.findByTestId('about-panel')).toBeTruthy();
    expect(screen.queryByText('Only an admin can open Settings.')).toBeNull();
    expect(screen.queryByText(/Could not load this view/)).toBeNull();
  });
});
