// Final review F14, walker D3: the palette read the admin config on each
// open with no role check. The demo and a signed-in analyst got 403 on GET
// /api/v1/config, and the browser logged the refused read on the first Ctrl K
// of a demo visit. The read now goes for the role admin only.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, getConfig, getMe } from '../lib/api';
import { CommandPalette } from './CommandPalette';
import { SessionProvider } from './Session';
import { ShellProvider } from './ShellContext';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAbout: vi.fn(() => Promise.resolve({ version: '1.6.0' })),
  getAlerts: vi.fn(() => Promise.resolve({ groups: [], truncated: false, other_docs: 0 })),
  getCampaigns: vi.fn(() => Promise.resolve({ rows: [], total: 0, stale: false })),
  getLeads: vi.fn(() => Promise.resolve([])),
  getInvestigations: vi.fn(() => Promise.resolve([])),
  getConfig: vi.fn(() => Promise.resolve({ groups: [], tokens: [], users: [], dangerHost: '' })),
  getMe: vi.fn(),
  listMachines: vi.fn(() => Promise.resolve({ rows: [], total: 0, limit: 8, offset: 0 })),
  searchEntityIndex: vi.fn(() => Promise.resolve({ q: '', hits: [] })),
  signOut: vi.fn(),
}));

async function openPalette() {
  render(
    <MemoryRouter>
      <SessionProvider>
        <ShellProvider>
          <CommandPalette />
        </ShellProvider>
      </SessionProvider>
    </MemoryRouter>,
  );
  fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
  await screen.findByRole('combobox');
  await act(async () => {
    await new Promise((r) => setTimeout(r, 0));
  });
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe('CommandPalette: the read of the admin config', () => {
  it.each(['demo', 'analyst'])('sends no config read for the role %s', async (role) => {
    vi.mocked(getMe).mockResolvedValue({ username: 'casey', role } as never);
    await openPalette();
    expect(getConfig).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: reads the config for an admin, so the settings search works', async () => {
    vi.mocked(getMe).mockResolvedValue({ username: 'casey', role: 'admin' } as never);
    await openPalette();
    expect(getConfig).toHaveBeenCalledTimes(1);
  });
});

// Item O11 of the panel on 1.6.2: the palette sent an analyst to a page that
// refuses the read.
describe('CommandPalette: the Settings entry', () => {
  const entry = (label: string) => screen.queryByRole('option', { name: new RegExp(`^${label}`) });

  it('is absent for an analyst, who keeps About soc-ai and Status', async () => {
    vi.mocked(getMe).mockResolvedValue({ username: 'casey', role: 'analyst' } as never);
    await openPalette();
    expect(entry('About soc-ai')).not.toBeNull();
    expect(entry('Status')).not.toBeNull();
    // The entry leaves when /me answers.
    await waitFor(() => expect(entry('Settings')).toBeNull());
  });

  it.each(['admin', 'demo'])('NEGATIVE CONTROL: shows for the role %s', async (role) => {
    vi.mocked(getMe).mockResolvedValue({ username: 'casey', role } as never);
    await openPalette();
    expect(entry('Settings')).not.toBeNull();
  });

  it('NEGATIVE CONTROL: shows when the /me read fails', async () => {
    vi.mocked(getMe).mockRejectedValue(new ApiError('The server failed.', 500));
    await openPalette();
    expect(entry('Settings')).not.toBeNull();
  });
});
