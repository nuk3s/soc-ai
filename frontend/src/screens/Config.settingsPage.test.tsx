// The Settings page repairs of the 1.6.2 dogfood, lane settings-page: SS-09,
// SS-10, SS-11, SS-25, SS-29, SS-30, SS-32, obs-3 and obs-6.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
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

/** The server's values. A test changes them to model a save landing. */
const SERVER = vi.hoisted(() => ({ prefix: 'old-prefix', interval: 61 }));

const setting = (key: string, label: string, over: Record<string, unknown> = {}) => ({
  key, label, help: '', source: 'default', apply: 'hot-apply', type: 'text', value: '', day1: true, ...over,
});

const groups = () => [
  {
    title: 'Agent',
    parent: 'Models & Reasoning',
    items: [setting('analyst_model', 'Investigation model', { value: 'analyst-model-x' })],
  },
  {
    title: 'Oracle',
    parent: 'Models & Reasoning',
    items: [setting('oracle_enabled', 'Oracle enabled', { type: 'toggle', value: false, day1: false })],
  },
  {
    title: 'Queries',
    parent: 'Data & Enrichment',
    items: [
      setting('webui_alerts_query', 'Alerts query of the console (OQL)', { value: 'tags:alert OR event.kind:alert' }),
      setting('case_prefix', 'Case prefix', {
        source: 'db', base_source: 'default', base_value: '', value: SERVER.prefix,
      }),
      setting('sweep_interval_minutes', 'Sweep interval', { type: 'number', value: SERVER.interval }),
    ],
  },
  {
    title: 'Behavioural profiles',
    parent: 'Hunting',
    items: [
      setting('profile_estate_rare_hosts', 'Rare on the network below this many hosts', { type: 'number', value: 3 }),
      setting('profile_estate_common_share', 'Common on the network above this share of hosts', { type: 'number', value: 0.2 }),
      setting('estate_model_enabled', 'Fit the network model', { type: 'toggle', value: true }),
      setting('profile_min_days', 'Profile days', { type: 'number', value: 7 }),
    ],
  },
];

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getConfig: vi.fn(),
  getMe: vi.fn(),
  listUsers: vi.fn(),
  setUserRole: vi.fn(),
  setSetting: vi.fn(),
  clearSetting: vi.fn(),
  listDangerSettings: vi.fn(),
  saveDangerSetting: vi.fn(),
  getGatewayModels: vi.fn().mockResolvedValue({ ok: true, models: [] }),
  getModelFitness: vi.fn().mockResolvedValue({ grade: 'pass', model: 'analyst-model-x', legs: [], detail: 'ok' }),
  getModelBattery: vi.fn().mockResolvedValue({
    running: false, model: 'analyst-model-x', current_config: null, completed: 0, total: 4, result: null, stored_at: null,
  }),
  getInternalIdentifiers: vi.fn().mockResolvedValue({
    groups: [], last_scan: { running: false, last_scan: null, last_summary: null, note: null },
  }),
  getAgentTools: vi.fn().mockResolvedValue({ tools: [] }),
  getDataSources: vi.fn().mockResolvedValue({ sources: [] }),
  getApiKeys: vi.fn().mockResolvedValue([]),
}));

import { Config } from './Config';
import { clearSetting, getConfig, getMe, listDangerSettings, listUsers, saveDangerSetting, setSetting, setUserRole } from '../lib/api';

const DRAFT = 'soc-ai:config:draft';
const signIn = (username: string) =>
  vi.mocked(getMe).mockResolvedValue({ username, role: 'admin', status: '', signed_in: true });

function renderAt(hash: string) {
  return render(
    <MemoryRouter initialEntries={[{ pathname: '/config', hash }]}>
      <Config />
    </MemoryRouter>,
  );
}

const row = (key: string) => document.querySelector<HTMLElement>(`[data-setting-key="${key}"]`);
const input = (key: string) => row(key)?.querySelector('input') as HTMLInputElement;

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  SERVER.prefix = 'old-prefix';
  SERVER.interval = 61;
  signIn('admin');
  vi.mocked(getConfig).mockReset().mockImplementation(() =>
    Promise.resolve({ groups: groups(), tokens: [], users: [], dangerHost: '' } as never));
  vi.mocked(listUsers).mockReset().mockResolvedValue({
    users: [
      { id: 1, username: 'admin', role: 'admin', disabled: false, status: '' },
      { id: 2, username: 'jordan', role: 'analyst', disabled: false, status: '' },
    ],
  });
  vi.mocked(setUserRole).mockReset().mockResolvedValue({ ok: true } as never);
  vi.mocked(setSetting).mockReset().mockResolvedValue({ restart_required: false } as never);
  vi.mocked(saveDangerSetting).mockReset().mockResolvedValue({ restart_required: true } as never);
  vi.mocked(listDangerSettings).mockReset().mockResolvedValue([
    { key: 'so_host', label: 'Security Onion base URL', type: 'text', isSet: true, source: 'env', hot: false, value: 'https://so.example.test', required: true },
    { key: 'so_password', label: 'Security Onion password', type: 'secret', isSet: true, source: 'env', hot: false, required: true },
  ]);
});

describe('a section with no day-1 setting (SS-25)', () => {
  it('shows its rows with no Advanced line, also with an old stored fold', async () => {
    localStorage.setItem('soc-ai:config:collapsed', JSON.stringify({ 'Oracle:advanced': true }));
    renderAt('#oracle');
    expect(await screen.findByRole('switch', { name: 'Oracle enabled' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Advanced/ })).toBeNull();
  });
});

describe('the form of a new API token (SS-11)', () => {
  it('has a label on screen and a short placeholder', async () => {
    renderAt('#api-tokens');
    const label = await screen.findByText('Token name');
    expect(label.tagName).toBe('LABEL');
    const field = screen.getByLabelText('Token name');
    expect(field).toHaveAttribute('placeholder', 'siem-export');
    expect(field).not.toHaveAttribute('aria-label');
  });
});

describe('the model actions and the saved value (SS-32)', () => {
  it('gives the two battery actions the border of the other buttons', async () => {
    renderAt('#agent');
    for (const name of ['Run the model battery', 'Check fitness and run the battery'])
      expect(await screen.findByRole('button', { name })).toHaveAttribute('data-variant', 'secondary');
  });

  it('shows no badge beside "Saved in the console.", and keeps the badge of another origin', async () => {
    renderAt('#queries');
    expect(await screen.findByTestId('origin-case_prefix')).toHaveTextContent('Saved in the console.');
    expect(within(row('case_prefix')!).queryByTestId('source-badge')).toBeNull();
    expect(within(row('webui_alerts_query')!).getByTestId('source-badge')).toHaveTextContent('default');
    expect(screen.getByTestId('settings-header')).toHaveTextContent('Each row names the origin of its value.');
  });
});

describe('the keys that hold the retired word (SS-09)', () => {
  const KEYS = ['profile_estate_rare_hosts', 'profile_estate_common_share', 'estate_model_enabled'];

  it('shows no key in the three rows, and still shows the key of another row', async () => {
    renderAt('#behavioural-profiles');
    await screen.findByText('Fit the network model');
    for (const key of KEYS) expect(row(key)).not.toHaveTextContent(key);
    expect(row('profile_min_days')).toHaveTextContent('profile_min_days');
  });

  it('finds the row by the old key and prints the label only', async () => {
    renderAt('#behavioural-profiles');
    await screen.findByText('Fit the network model');
    const box = screen.getAllByLabelText('Search settings')[0];
    for (const key of KEYS) {
      fireEvent.change(box, { target: { value: key } });
      expect(await screen.findByTestId(`search-result-${key}`)).not.toHaveTextContent(key);
    }
    fireEvent.change(box, { target: { value: 'profile_min_days' } });
    expect(await screen.findByTestId('search-result-profile_min_days')).toHaveTextContent('profile_min_days');
  });
});

describe('the alerts query (SS-10)', () => {
  it('has the whole width of its row', async () => {
    renderAt('#queries');
    const control = await screen.findByTestId('control-webui_alerts_query');
    expect(control).toHaveClass('w-full');
    expect(input('webui_alerts_query')).toHaveClass('w-full');
    // Another text field keeps its width.
    expect(input('case_prefix')).toHaveClass('w-[200px]');
  });
});

describe('Users (SS-29)', () => {
  it('asks before a user becomes an admin', async () => {
    renderAt('#users');
    const role = await screen.findByLabelText('Role of jordan');
    fireEvent.change(role, { target: { value: 'admin' } });
    const confirm = screen.getByTestId('admin-confirm');
    expect(confirm).toHaveTextContent('Make jordan an admin? An admin can change each setting and each user.');
    expect(setUserRole).not.toHaveBeenCalled();
    // The focus goes to the button that writes nothing.
    expect(within(confirm).getByRole('button', { name: 'Cancel' })).toHaveFocus();

    fireEvent.click(within(confirm).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByTestId('admin-confirm')).toBeNull();
    expect(role).toHaveValue('analyst');
    expect(role).toHaveFocus();
    expect(setUserRole).not.toHaveBeenCalled();

    fireEvent.change(role, { target: { value: 'admin' } });
    fireEvent.click(screen.getByRole('button', { name: 'Make admin' }));
    await waitFor(() => expect(setUserRole).toHaveBeenCalledWith(2, 'admin'));
    expect(screen.queryByTestId('admin-confirm')).toBeNull();
  });

  it('NEGATIVE CONTROL: a change to analyst applies at once', async () => {
    renderAt('#users');
    fireEvent.change(await screen.findByLabelText('Role of admin'), { target: { value: 'analyst' } });
    expect(setUserRole).toHaveBeenCalledWith(1, 'analyst');
  });

  it('labels the fields of a new user and states the password rule', async () => {
    renderAt('#users');
    expect((await screen.findByText('Username')).tagName).toBe('LABEL');
    expect(screen.getByText('Password').tagName).toBe('LABEL');
    expect(screen.getByLabelText('Username')).not.toHaveAttribute('placeholder');
    expect(screen.getByLabelText('Password')).toHaveAccessibleDescription('Use a password of at least 8 characters.');
  });
});

const edit = (key: string) => within(row(key)!).getByRole('button', { name: 'Edit' });

describe('the fields of a Connections edit (SS-30)', () => {
  it('has an empty confirm field, and two fields with a clear border', async () => {
    renderAt('#danger-zone');
    await screen.findByTestId('conn-value-so_host');
    fireEvent.click(edit('so_host'));
    const confirm = screen.getByLabelText('Type so_host to confirm');
    expect(confirm).not.toHaveAttribute('placeholder');
    expect(confirm).toHaveClass('border-border-input');
    expect(screen.getByLabelText('Value')).toHaveClass('border-border-input');
  });
});

describe('the focus of a Connections edit (obs-6)', () => {
  it('moves the focus into the form and back to Edit', async () => {
    renderAt('#danger-zone');
    await screen.findByTestId('conn-value-so_host');
    fireEvent.click(edit('so_host'));
    expect(screen.getByLabelText('Value')).toHaveFocus();
    // Another row takes the form.
    fireEvent.click(edit('so_password'));
    expect(screen.getByLabelText('New value. soc-ai never shows it again.')).toHaveFocus();
    screen.getByRole('button', { name: 'Cancel' }).focus();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(edit('so_password')).toHaveFocus();
  });

  const save = async () => {
    renderAt('#danger-zone');
    await screen.findByTestId('conn-value-so_host');
    fireEvent.click(edit('so_host'));
    fireEvent.change(screen.getByLabelText('Type so_host to confirm'), { target: { value: 'so_host' } });
    let land: () => void = () => {};
    vi.mocked(saveDangerSetting).mockReturnValue(
      new Promise((r) => { land = () => r({ restart_required: true } as never); }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    return land;
  };

  it('gives the focus to Edit after a save', async () => {
    const land = await save();
    (document.activeElement as HTMLElement).blur();
    land();
    await waitFor(() => expect(edit('so_host')).toHaveFocus());
  });

  it('takes the focus from no other control after a late save', async () => {
    const land = await save();
    const box = screen.getAllByLabelText('Search settings')[0];
    box.focus();
    land();
    await waitFor(() => expect(edit('so_host')).toBeInTheDocument());
    expect(box).toHaveFocus();
  });
});

describe('the kept draft of Settings (obs-3)', () => {
  const stageBoth = async () => {
    const view = renderAt('#queries');
    await waitFor(() => expect(input('case_prefix')).toBeTruthy());
    fireEvent.change(input('case_prefix'), { target: { value: 'new-prefix' } });
    fireEvent.change(input('sweep_interval_minutes'), { target: { value: '30' } });
    await waitFor(() => expect(sessionStorage.getItem(DRAFT)).toContain('new-prefix'));
    return view;
  };

  it('restores the edits of the same user after the page closed', async () => {
    (await stageBoth()).unmount();
    renderAt('#queries');
    expect(await screen.findByTestId('chip-case_prefix')).toBeInTheDocument();
    expect(screen.getByTestId('chip-sweep_interval_minutes')).toBeInTheDocument();
    expect(input('case_prefix').value).toBe('new-prefix');
    expect(input('sweep_interval_minutes').value).toBe('30');
    expect(setSetting).not.toHaveBeenCalled();
  });

  it('gives another user no edit, and removes the edits of the first user', async () => {
    (await stageBoth()).unmount();
    signIn('jordan');
    renderAt('#queries');
    await waitFor(() => expect(sessionStorage.getItem(DRAFT)).toBeNull());
    expect(input('case_prefix').value).toBe('old-prefix');
    expect(screen.queryByTestId('apply-bar')).toBeNull();
  });

  it('omits an unknown key and a value that the server has now', async () => {
    (await stageBoth()).unmount();
    SERVER.prefix = 'new-prefix';
    const kept = JSON.parse(sessionStorage.getItem(DRAFT)!);
    kept.staged.gone_setting = 'x';
    sessionStorage.setItem(DRAFT, JSON.stringify(kept));
    renderAt('#queries');
    expect(await screen.findByTestId('chip-sweep_interval_minutes')).toBeInTheDocument();
    expect(screen.queryByTestId('chip-case_prefix')).toBeNull();
    expect(screen.queryByTestId('chip-gone_setting')).toBeNull();
  });

  it('reads a damaged record as no edit', async () => {
    sessionStorage.setItem(DRAFT, '{"user":"admin","staged":');
    renderAt('#queries');
    await waitFor(() => expect(input('case_prefix').value).toBe('old-prefix'));
    expect(screen.queryByTestId('apply-bar')).toBeNull();
  });

  it('removes one edit with its chip, and each edit with Discard', async () => {
    await stageBoth();
    fireEvent.click(screen.getByRole('button', { name: 'Discard Case prefix' }));
    await waitFor(() => expect(sessionStorage.getItem(DRAFT)).not.toContain('new-prefix'));
    expect(sessionStorage.getItem(DRAFT)).toContain('sweep_interval_minutes');
    fireEvent.click(screen.getByRole('button', { name: 'Discard' }));
    await waitFor(() => expect(sessionStorage.getItem(DRAFT)).toBeNull());
  });

  it('removes the applied edits and keeps a refused one', async () => {
    await stageBoth();
    vi.mocked(setSetting).mockImplementation(async (key: string) => {
      if (key === 'case_prefix') throw new Error('The value is not valid.');
      return { restart_required: false } as never;
    });
    fireEvent.click(screen.getByRole('button', { name: /Apply changes/ }));
    await screen.findByText('The value is not valid.');
    await waitFor(() => expect(sessionStorage.getItem(DRAFT)).not.toContain('sweep_interval_minutes'));
    expect(sessionStorage.getItem(DRAFT)).toContain('new-prefix');
  });

  it('removes an applied edit also when the page closed before the answer', async () => {
    const view = await stageBoth();
    let land: () => void = () => {};
    vi.mocked(setSetting).mockReturnValue(
      new Promise((r) => { land = () => r({ restart_required: false } as never); }));
    fireEvent.click(screen.getByRole('button', { name: /Apply changes/ }));
    view.unmount();
    expect(sessionStorage.getItem(DRAFT)).toContain('new-prefix');
    land();
    await waitFor(() => expect(sessionStorage.getItem(DRAFT)).toBeNull());
  });

  /** Apply is open: `land` gives the answer, and the server then has the values. */
  let land: () => void = () => {};
  // An Apply outlives its page, so a failed test must not leave one open.
  afterEach(() => land());
  const applyWithOpenAnswer = async (refused: string[] = []) => {
    const view = await stageBoth();
    const gate = new Promise<void>((r) => { land = r; });
    vi.mocked(setSetting).mockImplementation(async (key: string, value) => {
      await gate;
      if (refused.includes(key)) throw new Error('The value is not valid.');
      if (key === 'case_prefix') SERVER.prefix = String(value);
      if (key === 'sweep_interval_minutes') SERVER.interval = Number(value);
      return { restart_required: false } as never;
    });
    fireEvent.click(screen.getByRole('button', { name: /Apply changes/ }));
    return view;
  };

  it('gives the answer of an open Apply to the page that opened after it', async () => {
    const view = await applyWithOpenAnswer();
    view.unmount();
    renderAt('#queries');
    expect(await screen.findByTestId('chip-case_prefix')).toBeInTheDocument();
    // The same edits cannot go out a second time, and Discard waits too.
    await waitFor(() => expect(screen.getByRole('button', { name: 'Discard' })).toBeDisabled());
    expect(screen.getByRole('button', { name: /Apply changes/ })).toBeDisabled();
    land();
    expect(await screen.findByText(/Applied 2 changes/)).toBeInTheDocument();
    expect(screen.queryByTestId('chip-case_prefix')).toBeNull();
    // The field shows the value of the server, read again after the answer.
    await waitFor(() => expect(row('case_prefix')).toHaveTextContent('Saved in the console.'));
    await waitFor(() => expect(getConfig).toHaveBeenCalledTimes(3));
    await waitFor(() => expect(input('case_prefix').value).toBe('new-prefix'));
    expect(input('sweep_interval_minutes').value).toBe('30');
    expect(sessionStorage.getItem(DRAFT)).toBeNull();
    expect(setSetting).toHaveBeenCalledTimes(2);
  });

  it('shows a refused edit of an open Apply on the page that opened after it', async () => {
    const view = await applyWithOpenAnswer(['case_prefix']);
    view.unmount();
    renderAt('#queries');
    await screen.findByTestId('chip-case_prefix');
    expect(sessionStorage.getItem(DRAFT)).toContain('sweep_interval_minutes');
    land();
    expect(await screen.findByText('The value is not valid.')).toBeInTheDocument();
    expect(screen.getByTestId('chip-case_prefix')).toBeInTheDocument();
    expect(screen.queryByTestId('chip-sweep_interval_minutes')).toBeNull();
    await waitFor(() => expect(input('sweep_interval_minutes').value).toBe('30'));
    expect(input('case_prefix').value).toBe('new-prefix');
    // An effect after the render writes the kept draft.
    await waitFor(() => expect(sessionStorage.getItem(DRAFT)).not.toContain('sweep_interval_minutes'));
    expect(sessionStorage.getItem(DRAFT)).toContain('new-prefix');
  });

  it('reads the settings again when the answer came before the first read of the new page', async () => {
    const view = await applyWithOpenAnswer();
    view.unmount();
    // The server read the old values, and its answer is slow.
    const old = { groups: groups(), tokens: [], users: [], dangerHost: '' } as never;
    let read: () => void = () => {};
    vi.mocked(getConfig).mockReturnValueOnce(new Promise((r) => { read = () => r(old); }));
    renderAt('#queries');
    await waitFor(() => expect(getConfig).toHaveBeenCalledTimes(2));
    land();
    await waitFor(() => expect(sessionStorage.getItem(DRAFT)).toBeNull());
    read();
    await waitFor(() => expect(input('case_prefix')).toBeTruthy());
    await waitFor(() => expect(input('case_prefix').value).toBe('new-prefix'));
    expect(screen.queryByTestId('chip-case_prefix')).toBeNull();
  });

  it('gives another user the new values and not the answer, and keeps the edits of that user', async () => {
    const view = await applyWithOpenAnswer();
    view.unmount();
    signIn('jordan');
    renderAt('#queries');
    await waitFor(() => expect(sessionStorage.getItem(DRAFT)).toBeNull());
    fireEvent.change(input('sweep_interval_minutes'), { target: { value: '45' } });
    await waitFor(() => expect(sessionStorage.getItem(DRAFT)).toContain('jordan'));
    land();
    await waitFor(() => expect(input('case_prefix').value).toBe('new-prefix'));
    expect(screen.queryByText(/Applied/)).toBeNull();
    expect(screen.getByTestId('chip-sweep_interval_minutes')).toBeInTheDocument();
    expect(sessionStorage.getItem(DRAFT)).toContain('45');
  });

  it('keeps an edit that a person made during an open Apply', async () => {
    await applyWithOpenAnswer();
    fireEvent.change(input('case_prefix'), { target: { value: 'newest-prefix' } });
    land();
    await waitFor(() => expect(screen.queryByTestId('chip-sweep_interval_minutes')).toBeNull());
    expect(screen.getByTestId('chip-case_prefix')).toBeInTheDocument();
    await waitFor(() => expect(sessionStorage.getItem(DRAFT)).toContain('newest-prefix'));
    expect(input('case_prefix').value).toBe('newest-prefix');
  });

  // A return to the old value is an edit too: the server got the new value.
  const goBack = () => fireEvent.change(input('case_prefix'), { target: { value: 'old-prefix' } });

  it('keeps a return to the old value that a person made during an open Apply', async () => {
    await applyWithOpenAnswer();
    goBack();
    expect(screen.getByTestId('chip-case_prefix')).toBeInTheDocument();
    land();
    await waitFor(() => expect(row('case_prefix')).toHaveTextContent('Saved in the console.'));
    await waitFor(() => expect(getConfig).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByTestId('chip-sweep_interval_minutes')).toBeNull());
    expect(screen.getByTestId('chip-case_prefix')).toBeInTheDocument();
    expect(input('case_prefix').value).toBe('old-prefix');
    expect(sessionStorage.getItem(DRAFT)).toContain('old-prefix');
    // The next Apply sends the old value.
    await waitFor(() => expect(screen.getByRole('button', { name: /Apply changes/ })).toBeEnabled());
    fireEvent.click(screen.getByRole('button', { name: /Apply changes/ }));
    await waitFor(() => expect(vi.mocked(setSetting).mock.lastCall).toEqual(['case_prefix', 'old-prefix']));
  });

  it('drops a return to the old value when the server refused the new one', async () => {
    await applyWithOpenAnswer(['case_prefix']);
    goBack();
    land();
    await waitFor(() => expect(screen.queryByTestId('chip-case_prefix')).toBeNull());
    await waitFor(() => expect(sessionStorage.getItem(DRAFT)).toBeNull());
    expect(input('case_prefix').value).toBe('old-prefix');
  });

  it.each([
    ['before the answer', false],
    ['after the answer', true],
  ])('keeps a return to the old value for the page that reads the settings %s', async (_when, late) => {
    const view = await applyWithOpenAnswer();
    goBack();
    await waitFor(() => expect(sessionStorage.getItem(DRAFT)).toContain('old-prefix'));
    view.unmount();
    let read: () => void = () => {};
    if (late) {
      const old = { groups: groups(), tokens: [], users: [], dangerHost: '' } as never;
      vi.mocked(getConfig).mockReturnValueOnce(new Promise((r) => { read = () => r(old); }));
    }
    renderAt('#queries');
    if (late) {
      land();
      await waitFor(() => expect(sessionStorage.getItem(DRAFT)).not.toContain('sweep_interval'));
      read();
    }
    expect(await screen.findByTestId('chip-case_prefix')).toBeInTheDocument();
    land();
    await waitFor(() => expect(getConfig).toHaveBeenCalledTimes(3));
    await waitFor(() => expect(screen.queryByTestId('chip-sweep_interval_minutes')).toBeNull());
    expect(screen.getByTestId('chip-case_prefix')).toBeInTheDocument();
    expect(input('case_prefix').value).toBe('old-prefix');
    expect(sessionStorage.getItem(DRAFT)).toContain('old-prefix');
  });

  it('drops the kept return to the old value when the server refused the new one', async () => {
    const view = await applyWithOpenAnswer(['case_prefix']);
    goBack();
    await waitFor(() => expect(sessionStorage.getItem(DRAFT)).toContain('old-prefix'));
    view.unmount();
    land();
    await waitFor(() => expect(sessionStorage.getItem(DRAFT)).toBeNull());
  });

  /** The next read of the settings waits. `read` gives it the values of the server. */
  const holdRead = () => {
    let give: () => void = () => {};
    vi.mocked(getConfig).mockReturnValueOnce(new Promise((r) => {
      give = () => r({ groups: groups(), tokens: [], users: [], dangerHost: '' } as never);
    }));
    return () => give();
  };

  it('keeps a return to the old value that a person made before the read after the answer', async () => {
    await applyWithOpenAnswer();
    const read = holdRead();
    land();
    expect(await screen.findByText(/Applied 2 changes/)).toBeInTheDocument();
    await waitFor(() => expect(getConfig).toHaveBeenCalledTimes(2));
    goBack();
    expect(screen.getByTestId('chip-case_prefix')).toBeInTheDocument();
    read();
    await waitFor(() => expect(screen.getByTestId('chip-case_prefix')).toHaveAttribute('title', 'new-prefix → old-prefix'));
    expect(input('case_prefix').value).toBe('old-prefix');
    expect(screen.getByTestId('chip-case_prefix')).toBeInTheDocument();
    // After the read, the value of the server is no edit again.
    fireEvent.change(input('case_prefix'), { target: { value: 'new-prefix' } });
    await waitFor(() => expect(screen.queryByTestId('chip-case_prefix')).toBeNull());
  });

  it('reads the saved value as no edit before the read after the answer', async () => {
    await applyWithOpenAnswer();
    const read = holdRead();
    land();
    await screen.findByText(/Applied 2 changes/);
    goBack();
    fireEvent.change(input('case_prefix'), { target: { value: 'new-prefix' } });
    expect(screen.queryByTestId('chip-case_prefix')).toBeNull();
    read();
    await waitFor(() => expect(row('case_prefix')).toHaveTextContent('Saved in the console.'));
    expect(input('case_prefix').value).toBe('new-prefix');
  });

  it('keeps the return to the old value when the server refuses it before that read', async () => {
    await applyWithOpenAnswer();
    const read = holdRead();
    land();
    await screen.findByText(/Applied 2 changes/);
    goBack();
    vi.mocked(setSetting).mockRejectedValue(new Error('The value is not valid.'));
    fireEvent.click(screen.getByRole('button', { name: /Apply changes/ }));
    expect(await screen.findByText('The value is not valid.')).toBeInTheDocument();
    expect(screen.getByTestId('chip-case_prefix')).toBeInTheDocument();
    read();
    await waitFor(() => expect(input('sweep_interval_minutes').value).toBe('30'));
    expect(input('case_prefix').value).toBe('old-prefix');
    expect(screen.getByTestId('chip-case_prefix')).toBeInTheDocument();
  });

  it('keeps the old value that a person typed after "Use the default" and before the read', async () => {
    renderAt('#queries');
    await waitFor(() => expect(input('case_prefix')).toBeTruthy());
    vi.mocked(clearSetting).mockImplementation(async () => {
      SERVER.prefix = 'default-prefix';
      return { restart_required: false } as never;
    });
    const read = holdRead();
    fireEvent.click(within(row('case_prefix')!).getByRole('button', { name: 'Use the default' }));
    await waitFor(() => expect(getConfig).toHaveBeenCalledTimes(2));
    fireEvent.change(input('case_prefix'), { target: { value: 'old-prefi' } });
    goBack();
    expect(screen.getByTestId('chip-case_prefix')).toBeInTheDocument();
    read();
    await waitFor(() => expect(screen.getByTestId('chip-case_prefix')).toHaveAttribute('title', 'default-prefix → old-prefix'));
    expect(input('case_prefix').value).toBe('old-prefix');
  });

  it.each([
    ['keeps', 'the default came', false],
    ['drops', 'the server refused the default', true],
  ])('%s the old value that a person typed during an open "Use the default" when %s', async (_verb, _when, refused) => {
    renderAt('#queries');
    await waitFor(() => expect(input('case_prefix')).toBeTruthy());
    let answer: () => void = () => {};
    vi.mocked(clearSetting).mockReturnValue(new Promise((done, fail) => {
      answer = () => (refused ? fail(new Error('The store did not answer.')) : done({ restart_required: false } as never));
    }));
    fireEvent.click(within(row('case_prefix')!).getByRole('button', { name: 'Use the default' }));
    fireEvent.change(input('case_prefix'), { target: { value: 'old-prefi' } });
    goBack();
    if (!refused) SERVER.prefix = 'default-prefix';
    answer();
    if (refused) {
      expect(await screen.findByText('The store did not answer.')).toBeInTheDocument();
      expect(screen.queryByTestId('chip-case_prefix')).toBeNull();
    } else {
      await waitFor(() => expect(getConfig).toHaveBeenCalledTimes(2));
      // The chip names the value of the server, so the read landed.
      await waitFor(() => expect(screen.getByTestId('chip-case_prefix')).toHaveAttribute('title', 'default-prefix → old-prefix'));
    }
    expect(input('case_prefix').value).toBe('old-prefix');
  });

  it('NEGATIVE CONTROL: with no open Apply, a return to the old value is no edit', async () => {
    await stageBoth();
    goBack();
    await waitFor(() => expect(screen.queryByTestId('chip-case_prefix')).toBeNull());
    expect(sessionStorage.getItem(DRAFT)).not.toContain('case_prefix');
  });

  it('shows the saved value of one edit when the server refused another', async () => {
    await applyWithOpenAnswer(['case_prefix']);
    land();
    await screen.findByText('The value is not valid.');
    await waitFor(() => expect(getConfig).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(input('sweep_interval_minutes').value).toBe('30'));
    expect(input('case_prefix').value).toBe('new-prefix');
    expect(screen.getByText('The value is not valid.')).toBeInTheDocument();
  });

  it('removes the kept edit of a row that returned to its default after the page closed', async () => {
    const view = await stageBoth();
    let land: () => void = () => {};
    vi.mocked(clearSetting).mockReturnValue(
      new Promise((r) => { land = () => r({ restart_required: false } as never); }));
    fireEvent.click(within(row('case_prefix')!).getByRole('button', { name: 'Use the default' }));
    view.unmount();
    land();
    await waitFor(() => expect(sessionStorage.getItem(DRAFT)).not.toContain('new-prefix'));
    expect(sessionStorage.getItem(DRAFT)).toContain('sweep_interval_minutes');
  });

  it('never stores a Connections field', async () => {
    await stageBoth();
    fireEvent.click(screen.getAllByText('Connections')[0]);
    await screen.findByTestId('conn-value-so_host');
    fireEvent.click(within(row('so_password')!).getByRole('button', { name: 'Edit' }));
    fireEvent.change(screen.getByLabelText('New value. soc-ai never shows it again.'), { target: { value: 'changeme' } });
    expect(JSON.stringify({ ...sessionStorage })).not.toContain('changeme');
    expect(JSON.stringify({ ...localStorage })).not.toContain('changeme');
  });
});
