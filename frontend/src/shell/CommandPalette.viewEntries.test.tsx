// "Alerts: Mine" (the entry "My queue" until walk 3, shell-x9) must land on the Alerts screen's Mine preset. That screen's view
// chips are 'mine' | 'inreview' | 'critical' | 'decision' | 'all' and a ?view=
// outside that set is dropped, so a palette entry that sends anything else
// opens the whole list under a label that promised the analyst their own.
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { CommandPalette } from './CommandPalette';
import { ShellProvider } from './ShellContext';

// Stub useNavigate so the target the entry navigates to is assertable.
const navigateMock = vi.fn();
vi.mock('react-router-dom', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-router-dom')>();
  return { ...actual, useNavigate: () => navigateMock };
});

vi.mock('../lib/api', () => ({
  getAbout: vi.fn(() => Promise.resolve({ version: '1.6.0' })),
  getAlerts: vi.fn(() => Promise.resolve({ groups: [], truncated: false, other_docs: 0 })),
  getCampaigns: vi.fn(() => Promise.resolve({ rows: [], total: 0, stale: false })),
  getLeads: vi.fn(() => Promise.resolve([])),
  getInvestigations: vi.fn(() => Promise.resolve([])),
  getConfig: vi.fn(() => Promise.resolve({ groups: [], tokens: [], users: [], dangerHost: '' })),
  listMachines: vi.fn(() => Promise.resolve({ rows: [], total: 0, limit: 8, offset: 0, sort: 'last_seen', dir: 'desc' })),
  searchEntityIndex: vi.fn(() => Promise.resolve({ q: '', hits: [] })),
  signOut: vi.fn(),
}));

async function openPalette() {
  render(
    <MemoryRouter>
      <ShellProvider>
        <CommandPalette />
      </ShellProvider>
    </MemoryRouter>,
  );
  // The global ⌘K/Ctrl-K listener is armed even while the palette is closed.
  fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
  await screen.findByRole('combobox');
}

describe('CommandPalette view entries', () => {
  beforeEach(() => navigateMock.mockClear());

  it('"Alerts: Mine" opens the Alerts screen on its Mine preset', async () => {
    await openPalette();
    fireEvent.click(screen.getByRole('option', { name: /Alerts: Mine\s+View/ }));
    expect(navigateMock).toHaveBeenCalledWith('/alerts?view=mine');
  });

  // NY4. The palette reaches the one list of every decision.
  it('"Needs you" opens the Needs you page', async () => {
    await openPalette();
    fireEvent.click(screen.getByRole('option', { name: /^Needs you/ }));
    expect(navigateMock).toHaveBeenCalledWith('/needs-you');
  });

  // OW5. One term for the decisions that wait: the palette holds "Needs you"
  // and no "Needs decision".
  it('holds one term for the decisions that wait', async () => {
    await openPalette();
    expect(screen.getAllByRole('option', { name: /^Needs you/ })).toHaveLength(1);
    expect(screen.queryByRole('option', { name: /Needs decision/ })).toBeNull();
    // NEGATIVE CONTROL: the other views of the Alerts screen stay.
    expect(screen.getByRole('option', { name: /Critical alerts\s+View/ })).toBeTruthy();
  });
});
