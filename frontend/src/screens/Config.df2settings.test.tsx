// The Settings repairs of the second visual dogfood of 1.6.2, lane settings:
// SS-28, SS-29, SS2-06, SS2-07 and SS2-09.
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('./AgentToolsPanel', () => ({ AgentToolsPanel: () => null }));
vi.mock('./ApiKeysPanel', () => ({ ApiKeysPanel: () => null }));
vi.mock('./DataSourcesPanel', () => ({ DataSourcesPanel: () => null }));
vi.mock('./TlsPanel', () => ({ TlsPanel: () => null }));
vi.mock('./EgressPolicyPanel', () => ({ EgressPolicyPanel: () => null }));
vi.mock('./NotificationsPanel', () => ({ NotificationsPanel: () => null }));
vi.mock('./RedactionPreviewPanel', () => ({ RedactionPreviewPanel: () => null }));
vi.mock('./DetectionTuningPanel', () => ({ DetectionTuningPanel: () => null }));
vi.mock('./MaintenancePanel', () => ({ MaintenancePanel: () => null }));
vi.mock('./RunbooksPanel', () => ({ RunbooksPanel: () => null }));
vi.mock('./AboutPanel', () => ({ AboutPanel: () => null }));

const setting = (key: string, label: string) => ({
  key, label, help: '', source: 'default', apply: 'hot-apply', type: 'text', value: 'a', day1: true,
});

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getConfig: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'admin', role: 'admin', status: '', signed_in: true }),
  listUsers: vi.fn().mockResolvedValue({
    users: [
      { id: 1, username: 'admin', role: 'admin', disabled: false, status: '' },
      { id: 2, username: 'jordan', role: 'analyst', disabled: false, status: '' },
    ],
  }),
  setUserRole: vi.fn().mockResolvedValue({ ok: true }),
  createUser: vi.fn().mockResolvedValue({ ok: true }),
  listDangerSettings: vi.fn().mockResolvedValue([
    { key: 'so_host', label: 'Security Onion base URL', type: 'text', isSet: true, source: 'env', hot: false, value: 'https://so.example.test', required: true },
  ]),
  getGatewayModels: vi.fn().mockResolvedValue({ ok: true, models: [] }),
  getModelFitness: vi.fn().mockResolvedValue({ grade: 'pass', model: 'm', legs: [], detail: 'ok' }),
  getModelBattery: vi.fn().mockResolvedValue({
    running: false, model: 'm', current_config: null, completed: 0, total: 4, result: null, stored_at: null,
  }),
  getInternalIdentifiers: vi.fn().mockResolvedValue({
    groups: [], last_scan: { running: false, last_scan: null, last_summary: null, note: null },
  }),
  getAgentTools: vi.fn().mockResolvedValue({ tools: [] }),
  getDataSources: vi.fn().mockResolvedValue({ sources: [] }),
  getApiKeys: vi.fn().mockResolvedValue([]),
}));

import { flushEffects } from '../test/flushEffects';
import { Config } from './Config';
import { createUser, getConfig, setUserRole } from '../lib/api';

function renderAt(hash: string) {
  return render(
    <MemoryRouter initialEntries={[{ pathname: '/config', hash }]}>
      <Config />
    </MemoryRouter>,
  );
}

const follows = (a: Node, b: Node) =>
  !!(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  vi.mocked(setUserRole).mockClear();
  vi.mocked(getConfig).mockReset().mockResolvedValue({
    groups: [
      { title: 'Agent', parent: 'Models & Reasoning', items: [setting('analyst_model', 'Investigation model')] },
      { title: 'Triage automation', parent: 'Triage & Workflow', items: [setting('auto_ack', 'Automatic acknowledge')] },
    ],
    tokens: [], users: [], dangerHost: '',
  } as never);
});
afterEach(cleanup);

describe('the fold arrow (SS-28)', () => {
  it.each([
    ['users', 'Users'],
    ['api-tokens', 'API tokens'],
    ['internal-identifiers', 'Internal identifiers'],
    ['diagnostics', 'Diagnostics'],
    ['danger-zone', 'Connections'],
    ['agent', 'Agent'],
  ])('stands before the title of the section %s, in one button', async (id, title) => {
    renderAt(`#${id}`);
    const section = await waitFor(() => {
      const el = document.getElementById(id);
      expect(el).not.toBeNull();
      return el!;
    });
    const fold = within(section).getAllByRole('button').find((b) => b.hasAttribute('aria-expanded'))!;
    expect(fold).toHaveAttribute('aria-expanded', 'true');
    const arrow = section.querySelector('svg.lucide-chevron-right')!;
    const words = document.createTreeWalker(fold, NodeFilter.SHOW_TEXT).nextNode()!;
    expect(fold.contains(arrow)).toBe(true);
    expect(words.textContent).toBe(title);
    expect(follows(arrow, words)).toBe(true);
    // The page unfolds the section of the address in an effect after the load.
    flushEffects();
    fireEvent.click(fold);
    await waitFor(() => expect(fold).toHaveAttribute('aria-expanded', 'false'));
  });
});

describe('the user rows (SS-29)', () => {
  it('draws the two role lists as the lists of the console', async () => {
    renderAt('#users');
    expect(await screen.findByLabelText('Role of jordan')).toHaveClass('appearance-none');
    const role = screen.getByLabelText('Role of the new user');
    expect(role).toHaveClass('appearance-none');
    fireEvent.change(role, { target: { value: 'admin' } });
    expect(role).toHaveValue('admin');
    fireEvent.click(screen.getByRole('button', { name: 'Create user' }));
    expect(createUser).toHaveBeenCalledWith('', '', 'admin');
  });

  it('gives Reset password the look of Disable, and keeps the red button of the question', async () => {
    renderAt('#users');
    const list = await screen.findByLabelText('Role of jordan');
    const row = list.closest('.border-b') as HTMLElement;
    const reset = within(row).getByRole('button', { name: 'Reset password' });
    expect(reset.className).toBe(within(row).getByRole('button', { name: 'Disable' }).className);
    fireEvent.click(reset);
    const ask = screen.getByTestId('reset-confirm');
    expect(within(ask).getByRole('button', { name: 'Reset the password' }).className).toContain('danger');
  });

  it('keeps the old role and gives the focus back after a refused answer', async () => {
    renderAt('#users');
    const list = await screen.findByLabelText('Role of jordan');
    fireEvent.change(list, { target: { value: 'admin' } });
    fireEvent.click(within(screen.getByTestId('admin-confirm')).getByRole('button', { name: 'Cancel' }));
    expect(list).toHaveValue('analyst');
    expect(list).toHaveFocus();
    expect(setUserRole).not.toHaveBeenCalled();
  });
});

describe('the search of Settings', () => {
  const marked = () => document.querySelectorAll('[data-tour="settings-sections"] [aria-current]');
  const search = (value: string) =>
    fireEvent.change(screen.getAllByLabelText('Search settings')[0], { target: { value } });

  it('marks no section while it shows results (SS2-06)', async () => {
    renderAt('#agent');
    await screen.findByText('Investigation model');
    expect(marked()).toHaveLength(1);
    search('acknowledge');
    await screen.findByTestId('search-result-auto_ack');
    expect(marked()).toHaveLength(0);
    search('');
    await waitFor(() => expect(marked()).toHaveLength(1));
  });

  it('writes a group as the section list does (SS2-07)', async () => {
    renderAt('#agent');
    await screen.findByText('Investigation model');
    search('acknowledge');
    expect(await screen.findByTestId('search-result-auto_ack')).toHaveTextContent(
      'Triage & workflow / Triage automation',
    );
  });
});

describe('the fields of a Connections edit (SS2-09)', () => {
  it('shows the focus in the accent, not in the red of a fault', async () => {
    renderAt('#danger-zone');
    fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
    for (const field of [screen.getByLabelText('Value'), screen.getByLabelText('Type so_host to confirm')]) {
      expect(field.className).not.toContain('danger');
      expect(field).toHaveClass('focus:border-accent');
    }
  });
});
