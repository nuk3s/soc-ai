// The host page chat (task #65), now the console's one Ask soc-ai panel on
// the host scope (owner, 2026-10-07). What these pin:
//
//   * the top bar's button reads "Ask soc-ai about this host" on a loaded
//     host page and opens the panel, whose header counts the shared thread;
//   * the scope line names the host by the name a human uses (the resolved
//     hostname) and only falls back to the address when nothing named it;
//   * sending goes through the host endpoints with the page's ip;
//   * a transport failure renders the honest error bubble, not a hang;
//   * the hunt-proposal card is the SHARED HuntProposalCard — it renders, it
//     never starts a hunt on its own, and confirming it launches and opens the
//     live hunt.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ChatThread } from '../lib/api';
import type { Dossier, DossierField, DossierFieldName } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getDossier: vi.fn(),
  resolveMachine: vi.fn(),
  getMachine: vi.fn(),
  getHostActivity: vi.fn(),
  getMe: vi.fn(),
  // The role datalist's vocabulary GET; resolves empty here (not under test),
  // so the declare editor falls back to ROLE_VOCABULARY.
  getDossierSummary: vi.fn().mockResolvedValue({}),
  getHostChat: vi.fn(),
  postHostChat: vi.fn(),
  clearHostChat: vi.fn(),
  startHuntConsole: vi.fn(),
}));

import {
  ApiError,
  clearHostChat,
  getDossier,
  getHostActivity,
  getHostChat,
  getMe,
  postHostChat,
  resolveMachine,
  startHuntConsole,
} from '../lib/api';
import { HostDetail } from './HostDetail';
import { WithChat } from '../test/chatHarness';

// The page resolves an address to its machine first. These tests are about
// the dock on the page of one address, so no machine holds it.
beforeEach(() => {
  vi.mocked(resolveMachine)
    .mockReset()
    .mockRejectedValue(new ApiError('No machine holds this value.', 404, 'no_host'));
});

// TEST-NET-1 (RFC 5737) — never a lab address; the leak gate reads tests too.
const IP = '192.0.2.10';

const FIELD_NAMES: DossierFieldName[] = [
  'hostname',
  'mac',
  'os_family',
  'os_detail',
  'role',
  'services_offered',
  'management_plane',
  'domain_membership',
  'is_static_addressed',
  'activity_profile',
  'criticality',
  'policy_notes',
];

function field(name: DossierFieldName, over: Partial<DossierField> = {}): DossierField {
  return {
    field: name,
    value: null,
    value_json: null,
    source: null,
    confidence: 0,
    strength: 'none',
    reason: 'no_signal',
    overridden: false,
    conflict_kind: null,
    evidence: {},
    observed_at: null,
    first_seen: null,
    last_run_at: null,
    retracted_at: null,
    operator_actor: null,
    operator_note: null,
    operator_set_at: null,
    inferred_value: null,
    inferred_value_json: null,
    inferred_confidence: null,
    inferred_source: null,
    conflict: null,
    ...over,
  };
}

function dossier(
  patch: Partial<Record<DossierFieldName, Partial<DossierField>>> = {},
  over: Partial<Dossier> = {},
): Dossier {
  const fields = FIELD_NAMES.map((name) => field(name, patch[name] ?? {}));
  return {
    ip: IP,
    found: true,
    fields,
    first_seen: '2026-07-01T08:00:00Z',
    last_seen: '2026-08-07T09:00:00Z',
    last_built_at: '2026-08-07T06:00:00Z',
    last_observed_at: '2026-08-07T09:00:00Z',
    event_count: 3662,
    identity_rebound_at: null,
    build_error: null,
    override_count: 0,
    conflict_count: 0,
    reporting: false,
    ...over,
  };
}

/** A host the sweep has named — the scope label should say "web-01". */
const named = () =>
  dossier({
    hostname: {
      value: 'web-01',
      source: 'hostlog',
      confidence: 0.95,
      strength: 'strong',
      reason: null,
    },
  });

type Msg = ChatThread['messages'][number];

const thread = (messages: Msg[], over: Partial<ChatThread> = {}): ChatThread => ({
  messages,
  pending: false,
  ...over,
});

const proposed = (objective: string, why: string): Msg => ({
  role: 'assistant',
  text: 'Nothing alarming in the last hour.',
  messageId: 7,
  kind: 'hunt_proposal',
  applied: false,
  proposal: { objective, why },
});

function Here() {
  const loc = useLocation();
  return <div data-testid="here">{loc.pathname}</div>;
}

const mount = (url = `/hosts/${IP}`) =>
  render(
    <MemoryRouter initialEntries={[url]}>
      <WithChat>
        <Routes>
          <Route path="/hosts/:key" element={<HostDetail />} />
          <Route path="*" element={null} />
        </Routes>
        <Here />
      </WithChat>
    </MemoryRouter>,
  );

const openDock = async () => {
  fireEvent.click(await screen.findByRole('button', { name: 'Ask soc-ai about this host' }));
  return screen.findByPlaceholderText(/ask about this host/i);
};

const send = (text: string) => {
  fireEvent.change(screen.getByPlaceholderText(/ask about this host/i), {
    target: { value: text },
  });
  fireEvent.click(screen.getByLabelText('Send'));
};

beforeEach(() => {
  sessionStorage.clear(); // the chat draft persists per subject
  vi.clearAllMocks();
  vi.mocked(getDossier).mockResolvedValue(named());
  vi.mocked(getHostActivity).mockResolvedValue({
    peers: [],
    volume: [],
    users: null,
    alerts_7d: 0,
    latest_investigation: null,
    peers_truncated: false,
    users_truncated: false,
  });
  vi.mocked(getMe).mockResolvedValue({ username: 'root', role: 'admin', status: '' });
  vi.mocked(getHostChat).mockResolvedValue(thread([]));
  vi.mocked(postHostChat).mockResolvedValue(thread([]));
  vi.mocked(clearHostChat).mockResolvedValue(thread([]));
  vi.mocked(startHuntConsole).mockResolvedValue({ hunt_id: 'H-1' });
});

describe('the host scope: opening from the host page', () => {
  it('names the host in the top bar button on a loaded host page', async () => {
    mount();
    expect(await screen.findByRole('button', { name: 'Ask soc-ai about this host' })).toBeTruthy();
    // Negative control: the floating launcher of the old dock is gone.
    expect(screen.queryByRole('button', { name: /chat about this host/i })).toBeNull();
  });

  it('counts the existing shared thread in the panel header', async () => {
    // The thread is per-HOST, so a colleague's conversation about this box is
    // this conversation — the label says there is one to read.
    vi.mocked(getHostChat).mockResolvedValue(
      thread([
        { role: 'user', text: 'what is this host?' },
        { role: 'assistant', text: 'A web server.' },
      ]),
    );
    mount();
    await openDock();
    // The count reads the whole word (review 2026-12-06, round 4).
    expect(await screen.findByText('2 messages')).toBeTruthy();
    expect(screen.queryByText(/\bmsgs?\b/)).toBeNull();
  });

  it('opens the panel scoped to the resolved hostname', async () => {
    mount();
    await openDock();
    expect(screen.getByRole('heading', { name: 'Ask soc-ai' })).toBeTruthy();
    expect(screen.getByTestId('ask-scope-title').textContent).toBe('This host');
    // The scope line, not the hero, which also says "web-01".
    expect(screen.getByTestId('ask-scope-name').textContent).toBe('web-01');
  });

  it('falls back to the address when nothing has named the host', async () => {
    vi.mocked(getDossier).mockResolvedValue(dossier());
    mount();
    await openDock();
    // The scope line names the address when nothing named the host.
    expect(screen.getByTestId('ask-scope-name').textContent).toBe(IP);
  });

  it('offers no host scope when the segment names no machine', async () => {
    mount('/hosts/not-a-host');
    await screen.findByTestId('host-unknown-name');
    expect(screen.queryByRole('button', { name: 'Ask soc-ai about this host' })).toBeNull();
    // Control: the page has no object, so the button opens the general thread.
    expect(screen.getByRole('button', { name: 'Ask soc-ai' })).toBeTruthy();
  });
});

describe('the host scope: the send flow', () => {
  it('sends through the host endpoints with the page ip and renders the reply', async () => {
    vi.mocked(postHostChat).mockResolvedValue(
      thread([
        { role: 'user', text: 'who has it talked to today?' },
        { role: 'assistant', text: 'Three peers, all internal.' },
      ]),
    );
    mount();
    await openDock();
    send('who has it talked to today?');

    expect(await screen.findByText('Three peers, all internal.')).toBeTruthy();
    expect(vi.mocked(postHostChat).mock.calls[0]).toEqual([IP, 'who has it talked to today?']);
  });

  it('renders the honest error bubble when the transport fails, not a hang', async () => {
    vi.mocked(postHostChat).mockRejectedValue(new Error('boom'));
    mount();
    await openDock();
    send('what is this host?');

    expect(await screen.findByText(/could not reach the server/i)).toBeTruthy();
  });

  it('clears only after asking, and re-reads the thread', async () => {
    vi.mocked(getHostChat).mockResolvedValue(
      thread([{ role: 'assistant', text: 'A web server.' }]),
    );
    mount();
    await openDock();
    await screen.findByText('A web server.');

    vi.mocked(getHostChat).mockResolvedValue(thread([]));
    fireEvent.click(screen.getByRole('button', { name: /clear conversation/i }));
    fireEvent.click(screen.getByRole('button', { name: /clear conversation/i }));

    await waitFor(() => expect(clearHostChat).toHaveBeenCalledWith(IP));
    expect(await screen.findByText(/answers from its dossier/i)).toBeTruthy();
  });
});

describe('the host scope: the shared hunt-proposal card', () => {
  it('renders the proposal beside the prose and never starts it alone', async () => {
    vi.mocked(getHostChat).mockResolvedValue(
      thread([proposed(`Sweep zeek.conn for every peer of ${IP} over 7d`, 'a week needs a sweep')]),
    );
    mount();
    await openDock();

    expect(
      await screen.findByText(`Sweep zeek.conn for every peer of ${IP} over 7d`),
    ).toBeTruthy();
    expect(screen.getByText('a week needs a sweep')).toBeTruthy();
    // The prose half of the reply survives alongside the card.
    expect(screen.getByText('Nothing alarming in the last hour.')).toBeTruthy();
    expect(startHuntConsole).not.toHaveBeenCalled();
  });

  it('starts the hunt on confirm and opens it', async () => {
    vi.mocked(getHostChat).mockResolvedValue(
      thread([proposed('Sweep zeek.conn over 7d', 'why')]),
    );
    mount();
    await openDock();
    fireEvent.click(await screen.findByRole('button', { name: /start.*hunt/i }));

    expect(startHuntConsole).toHaveBeenCalledWith('Sweep zeek.conn over 7d');
    await waitFor(() => expect(screen.getByTestId('here').textContent).toBe('/hunts/H-1'));
  });

  it('keeps the analyst on the host page when the hunt will not start', async () => {
    vi.mocked(getHostChat).mockResolvedValue(
      thread([proposed('Sweep zeek.conn over 7d', 'why')]),
    );
    vi.mocked(startHuntConsole).mockRejectedValue(new Error('hunts are disabled'));
    mount();
    await openDock();
    fireEvent.click(await screen.findByRole('button', { name: /start.*hunt/i }));

    expect(await screen.findByText(/hunts are disabled/)).toBeTruthy();
    expect(screen.getByTestId('here').textContent).toBe(`/hosts/${IP}`);
  });
});
