// F39 — three admin write paths (reset password, mint token, revoke token) call
// their mutation with no `.catch()`, unlike every sibling mutation in this file
// (createUser, setUserRole, toggleUserDisabled all surface the failure onto
// userError/tokenMsg). A rejected request left the banner silent and logged an
// unhandled rejection instead. The screen renders a dozen always-mounted child
// panels (AgentTools, ApiKeys, DataSources, …); they're stubbed out here since
// this test only cares about the Users / API tokens sections Config.tsx itself
// owns, and each stub keeps the test hermetic (no api mocking needed for panels
// this bug doesn't touch).
import { act, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';

vi.mock('./AgentToolsPanel', () => ({ AgentToolsPanel: () => null }));
// ApiKeysPanel and DetectionTuningPanel render a marker div (instead of null,
// like their sibling stubs) so the placement test below can assert their DOM
// position relative to the server-driven settings groups around them.
vi.mock('./ApiKeysPanel', () => ({ ApiKeysPanel: () => <div data-testid="panel-api-keys" /> }));
vi.mock('./DataSourcesPanel', () => ({ DataSourcesPanel: () => null }));
vi.mock('./TlsPanel', () => ({ TlsPanel: () => null }));
vi.mock('./EgressPolicyPanel', () => ({ EgressPolicyPanel: () => null }));
vi.mock('./NotificationsPanel', () => ({ NotificationsPanel: () => null }));
vi.mock('./RedactionPreviewPanel', () => ({ RedactionPreviewPanel: () => null }));
vi.mock('./DetectionTuningPanel', () => ({ DetectionTuningPanel: () => <div data-testid="panel-detection-tuning" /> }));
vi.mock('./MaintenancePanel', () => ({ MaintenancePanel: () => null }));
vi.mock('./RunbooksPanel', () => ({ RunbooksPanel: () => null }));

const USER = vi.hoisted(() => ({
  id: 1,
  username: 'analyst1',
  role: 'analyst',
  disabled: false,
  status: '',
}));

const TOKEN = vi.hoisted(() => ({
  id: 7,
  name: 'console',
  prefix: 'sk-abcd',
  created: '2026-01-01',
  used: 'never',
}));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getConfig: vi.fn().mockResolvedValue({ groups: [], tokens: [TOKEN], users: [], dangerHost: '' }),
  listUsers: vi.fn().mockResolvedValue({ users: [USER] }),
  listDangerSettings: vi.fn().mockResolvedValue([]),
  getGatewayModels: vi.fn().mockResolvedValue({ ok: true, models: [] }),
  getInternalIdentifiers: vi.fn().mockResolvedValue({ groups: [], last_scan: { running: false, last_scan: null, last_summary: null, note: null } }),
  resetUserPassword: vi.fn().mockResolvedValue({ ok: true, password: 'temp-pw' }),
  mintToken: vi.fn().mockResolvedValue('minted-token-value'),
  revokeToken: vi.fn().mockResolvedValue({ ok: true }),
}));

import { Config } from './Config';
import { getConfig, mintToken, resetUserPassword, revokeToken } from '../lib/api';
import { flushEffects } from '../test/flushEffects';

describe('Config admin write paths surface a failure instead of failing silently (F39)', () => {
  it('shows an error on the users strip when resetUserPassword rejects', async () => {
    vi.mocked(resetUserPassword).mockRejectedValueOnce(new Error('reset failed'));
    render(
      <MemoryRouter initialEntries={[{ pathname: '/config', hash: '#users' }]}>
        <Config />
      </MemoryRouter>,
    );
    const resetBtn = await screen.findByText('Reset password');
    fireEvent.click(resetBtn);
    fireEvent.click(await screen.findByRole('button', { name: 'Reset the password' }));
    await screen.findByText('reset failed');
  });

  it('shows an error on the API tokens banner when mintToken rejects', async () => {
    vi.mocked(mintToken).mockRejectedValueOnce(new Error('mint failed'));
    render(
      <MemoryRouter initialEntries={[{ pathname: '/config', hash: '#api-tokens' }]}>
        <Config />
      </MemoryRouter>,
    );
    fireEvent.change(await screen.findByLabelText('Token name'), { target: { value: 'siem-export' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create token' }));
    await screen.findByText('mint failed');
  });

  it('shows an error on the API tokens banner when revokeToken rejects', async () => {
    vi.mocked(revokeToken).mockRejectedValueOnce(new Error('revoke failed'));
    render(
      <MemoryRouter initialEntries={[{ pathname: '/config', hash: '#api-tokens' }]}>
        <Config />
      </MemoryRouter>,
    );
    const revokeBtn = await screen.findByText('Revoke');
    fireEvent.click(revokeBtn);
    fireEvent.click(await screen.findByRole('button', { name: 'Revoke the token' }));
    await screen.findByText('revoke failed');
  });
});

// F69 — the reset-password banner shows a plaintext credential with only a
// manual ✕ dismiss, unlike the sibling mint-token banner (same file, ~30s
// auto-clear "so the secret doesn't linger on screen until reload"). An admin
// who resets a password and steps away leaves it on an unattended screen.
describe('reset-password banner auto-dismiss (F69)', () => {
  it('clears the plaintext password banner after 30s, like the mint-token banner', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      render(
      <MemoryRouter initialEntries={[{ pathname: '/config', hash: '#users' }]}>
        <Config />
      </MemoryRouter>,
    );
      const resetBtn = await screen.findByText('Reset password');
      fireEvent.click(resetBtn);
      fireEvent.click(await screen.findByRole('button', { name: 'Reset the password' }));
      await screen.findByText('temp-pw');
      // The 30 s timer starts in an effect of the banner render. Run that
      // effect before the clock moves, and let act render what the timer does.
      flushEffects();
      await act(() => vi.advanceTimersByTimeAsync(30000));

      expect(screen.queryByText('temp-pw')).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });
});

// Dogfood #2 — the Config page grouped controls by "kind of control" (settings
// group vs. standalone panel) instead of "feature the control belongs to": the
// API-keys panel (write-only provider secrets) rendered two sections after the
// "Online enrichment" toggle that gates them, with an unrelated "Detection
// tuning" panel sandwiched in between. Config.tsx's PANELS layout builder now
// gives the api-keys entry `placement: { afterGroup: 'Online enrichment' }` so
// it splices in immediately under that toggle — same fix already used for the
// Notifications webhook panel. Detection tuning falls out to last in the
// parent as a side effect (it has no placement, so it's appended after
// whatever's already there once api-keys stops taking that slot).
describe('Data & Enrichment panel placement (dogfood #2)', () => {
  it('lists API keys directly under Online enrichment, ahead of Detection tuning, in the nav', async () => {
    vi.mocked(getConfig).mockResolvedValueOnce({
      groups: [
        { title: 'Web research', parent: 'Data & Enrichment', items: [] },
        { title: 'Online enrichment', parent: 'Data & Enrichment', items: [] },
      ],
      tokens: [TOKEN],
      users: [],
      dangerHost: '',
    });
    render(
      <MemoryRouter>
        <Config />
      </MemoryRouter>,
    );

    // Master-detail: sections render one at a time, so placement ORDER now
    // lives in the nav (the master). Assert the nav lists the sections in the
    // placed order — same regression, new home.
    const nav = (await screen.findAllByRole('navigation'))[0];
    await screen.findAllByText('Online enrichment');
    const labels = [...nav.querySelectorAll('a')].map((a) => a.textContent?.trim());
    const at = (label: string) => labels.indexOf(label);
    expect(at('Web research')).toBeGreaterThan(-1);
    expect(at('Online enrichment')).toBeGreaterThan(at('Web research'));
    expect(at('API keys')).toBe(at('Online enrichment') + 1);
    expect(at('Detection tuning')).toBeGreaterThan(at('API keys'));
  });
});

// F13 of the 1.6.2 panel: the note said that auto-acknowledge never acts on a
// critical alert. A standing rule decision lifts that hold for its rule.
describe('the note under auto-acknowledge (F13)', () => {
  it('names the standing rule decision and does not say never', async () => {
    const row = (key: string, type: string, value: unknown) => ({
      key, label: key, help: '', source: 'db', apply: 'hot-apply', type, value, day1: true,
    });
    vi.mocked(getConfig).mockResolvedValueOnce({
      groups: [
        {
          title: 'Triage automation',
          items: [
            row('auto_ack_fp_enabled', 'toggle', true),
            row('auto_triage_schedule_enabled', 'toggle', true),
            row('auto_triage_min_severity', 'text', 'high'),
          ],
        },
      ],
      tokens: [],
      users: [],
      dangerHost: '',
    } as never);
    render(
      <MemoryRouter initialEntries={[{ pathname: '/config', hash: '#triage-automation' }]}>
        <Config />
      </MemoryRouter>,
    );
    const note = await screen.findByTestId('auto-ack-note');
    expect(note.textContent).toContain('A standing rule decision lifts this hold for one rule.');
    expect(note.textContent).not.toContain('never acts');
    // SS-13: the switch has one name on each page.
    expect(note.textContent).toContain(
      'The automatic acknowledge acts only on a false positive that soc-ai investigates.',
    );
    expect(note.textContent).not.toContain('Auto-acknowledge');
    // Control of SS-33: the note keeps the advice about a backlog.
    expect(note.textContent).toContain('Run Auto-Investigate to clear a backlog.');
  });
});

// SS-13: with the switch off, which is the default, the note above does not
// show. The threshold row then has its own line, and it kept the old name.
describe('the threshold row with the automatic acknowledge off (SS-13)', () => {
  it('names the switch as its label does, and has no line when the switch is on', async () => {
    const row = (key: string, label: string, over: Record<string, unknown>) => ({
      key, label, help: '', source: 'default', apply: 'hot-apply', ...over,
    });
    vi.mocked(getConfig).mockResolvedValueOnce({
      groups: [
        {
          title: 'Triage automation',
          items: [
            row('auto_ack_fp_enabled', 'Automatic acknowledge of false positives', {
              type: 'toggle', value: false, day1: true,
            }),
            row('auto_ack_fp_threshold', 'Confidence threshold of the automatic acknowledge', {
              type: 'number', value: 0.7, day1: false,
            }),
          ],
        },
      ],
      tokens: [],
      users: [],
      dangerHost: '',
    } as never);
    render(
      <MemoryRouter initialEntries={[{ pathname: '/config', hash: '#triage-automation' }]}>
        <Config />
      </MemoryRouter>,
    );
    fireEvent.click(await screen.findByRole('button', { name: /Advanced/ }));
    const threshold = await screen.findByTestId('control-auto_ack_fp_threshold');
    const section = document.getElementById('triage-automation')!;
    expect(section).toContainElement(threshold);
    expect(section.textContent).not.toMatch(/auto-?\s?ack(nowledge)?\b/i);
    expect(threshold).toHaveTextContent('This value applies if the automatic acknowledge is on.');

    fireEvent.click(screen.getByRole('switch', { name: 'Automatic acknowledge of false positives' }));
    expect(threshold).not.toHaveTextContent('This value applies');
  });
});
