// The About panel surfaces the running version + repo/license, and — only when
// an admin has opted in — a manual "check for updates" button that reaches
// GitHub. When the check is off the panel says so and shows no button (no
// outbound call is possible), which is the privacy-preserving default.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { AboutInfo } from '../lib/types';

const STATE = vi.hoisted(() => ({
  about: {
    version: '1.2.5',
    repo_url: 'https://github.com/nuk3s/soc-ai',
    license: 'Apache-2.0',
    update_check_enabled: true,
  } as AboutInfo,
  update: {
    enabled: true,
    ok: true,
    current_version: '1.2.5',
    latest_version: '1.2.5',
    update_available: false,
    detail: 'up to date',
  },
}));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAbout: vi.fn(() => Promise.resolve(STATE.about)),
  checkForUpdates: vi.fn(() => Promise.resolve(STATE.update)),
  getMe: vi.fn(),
}));

import { ApiError, checkForUpdates, getMe } from '../lib/api';
import { SessionProvider } from '../shell/Session';
import { AboutPanel } from './AboutPanel';

describe('AboutPanel', () => {
  it('shows the running version, license, and a repo link', async () => {
    STATE.about = {
      version: '1.2.5',
      repo_url: 'https://github.com/nuk3s/soc-ai',
      license: 'Apache-2.0',
      update_check_enabled: false,
    };
    render(<AboutPanel />);
    expect(await screen.findByText(/1\.2\.5/)).toBeTruthy();
    expect(screen.getByText(/Apache-2\.0/)).toBeTruthy();
    const link = screen.getByRole('link', { name: /github/i }) as HTMLAnchorElement;
    expect(link.href).toContain('github.com/nuk3s/soc-ai');
  });

  it('shows the commit of the running build when the backend names one', async () => {
    // Range dogfood C7: the range ran unreleased main as 1.5.2 and named no commit.
    const sha = 'c0fb789d1234567890abcdef1234567890abcdef';
    STATE.about = {
      version: '1.5.2',
      commit: sha,
      repo_url: 'https://github.com/nuk3s/soc-ai',
      license: 'Apache-2.0',
      update_check_enabled: false,
    };
    render(<AboutPanel />);
    // The whole commit shows. A 12-character cut hid the rest (owner, 2026-10-07).
    const chip = await screen.findByText(`commit ${sha}`);
    expect(chip.getAttribute('title')).toBe(sha);
  });

  it('shows no commit chip when the build recorded none', async () => {
    for (const commit of [null, undefined]) {
      STATE.about = {
        version: '1.5.2',
        commit,
        repo_url: 'https://github.com/nuk3s/soc-ai',
        license: 'Apache-2.0',
        update_check_enabled: false,
      };
      const { unmount } = render(<AboutPanel />);
      await screen.findByText(/1\.5\.2/);
      expect(screen.queryByText(/^commit /)).toBeNull();
      unmount();
    }
  });

  it('hides the update-check button when the check is disabled', async () => {
    STATE.about = {
      version: '1.2.5',
      repo_url: 'https://github.com/nuk3s/soc-ai',
      license: 'Apache-2.0',
      update_check_enabled: false,
    };
    render(<AboutPanel />);
    await screen.findByText(/1\.2\.5/);
    expect(screen.queryByRole('button', { name: /check for updates/i })).toBeNull();
    // R5-D20 (dogfood 2026-10-19): "makes no outbound calls" was false. Only
    // the call to GitHub is off.
    expect(screen.getByText(/soc-ai makes no call to GitHub/)).toBeTruthy();
    expect(screen.queryByText(/no outbound calls/i)).toBeNull();
  });

  it('links the Updates section of Settings when the check is off', async () => {
    STATE.about = {
      version: '1.2.5',
      repo_url: 'https://github.com/nuk3s/soc-ai',
      license: 'Apache-2.0',
      update_check_enabled: false,
    };
    render(
      <MemoryRouter>
        <AboutPanel />
      </MemoryRouter>,
    );
    const link = await screen.findByRole('link', { name: 'Settings > Updates' });
    expect(link.getAttribute('href')).toBe('/config#updates');
  });

  it('refetches /about when refreshKey changes, so a live toggle takes effect', async () => {
    STATE.about = {
      version: '1.2.5',
      repo_url: 'https://github.com/nuk3s/soc-ai',
      license: 'Apache-2.0',
      update_check_enabled: false,
    };
    const { rerender } = render(<AboutPanel refreshKey={0} />);
    await screen.findByText(/soc-ai makes no call to GitHub/);
    expect(screen.queryByRole('button', { name: /check for updates/i })).toBeNull();
    // Admin enables the hot toggle and clicks Apply → Config bumps its nonce →
    // refreshKey changes → the panel refetches and the button appears live.
    STATE.about = { ...STATE.about, update_check_enabled: true };
    rerender(<AboutPanel refreshKey={1} />);
    expect(await screen.findByRole('button', { name: /check for updates/i })).toBeTruthy();
  });

  it('checks GitHub and reports an available update when enabled', async () => {
    STATE.about = {
      version: '1.2.5',
      repo_url: 'https://github.com/nuk3s/soc-ai',
      license: 'Apache-2.0',
      update_check_enabled: true,
    };
    STATE.update = {
      enabled: true,
      ok: true,
      current_version: '1.2.5',
      latest_version: '9.9.9',
      update_available: true,
      detail: 'update available: 9.9.9',
    };
    render(<AboutPanel />);
    const btn = await screen.findByRole('button', { name: /check for updates/i });
    fireEvent.click(btn);
    expect(checkForUpdates).toHaveBeenCalled();
    expect(await screen.findByText(/update available: 9\.9\.9/)).toBeTruthy();
  });
});

// Item O11 of the panel on 1.6.2: an analyst can read About, and the server
// takes the update check from an admin only.
describe('AboutPanel for a role', () => {
  const about = (update_check_enabled: boolean): AboutInfo => ({
    version: '1.2.5',
    repo_url: 'https://github.com/nuk3s/soc-ai',
    license: 'Apache-2.0',
    update_check_enabled,
  });
  const mount = () =>
    render(
      <MemoryRouter>
        <SessionProvider>
          <AboutPanel />
        </SessionProvider>
      </MemoryRouter>,
    );
  // The panel and the session read apart, so each test waits for both.
  const settle = async () => {
    await screen.findByText(/1\.2\.5/);
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0));
    });
  };

  it('shows no update check to an analyst', async () => {
    STATE.about = about(true);
    vi.mocked(getMe).mockResolvedValue({ username: 'casey', role: 'analyst' } as never);
    mount();
    await settle();
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Check for updates' })).toBeNull());
    expect(screen.getByRole('link', { name: /Releases/ })).toBeTruthy();
  });

  it('gives an analyst no link to a Settings section when the check is off', async () => {
    STATE.about = about(false);
    vi.mocked(getMe).mockResolvedValue({ username: 'casey', role: 'analyst' } as never);
    mount();
    await settle();
    expect(await screen.findByText('Update checks are off. soc-ai makes no call to GitHub.')).toBeTruthy();
    expect(screen.queryByRole('link', { name: /Settings/ })).toBeNull();
  });

  it.each(['admin', 'demo'])('NEGATIVE CONTROL: keeps the button for the role %s', async (role) => {
    STATE.about = about(true);
    vi.mocked(getMe).mockResolvedValue({ username: 'casey', role } as never);
    mount();
    await settle();
    expect(screen.getByRole('button', { name: 'Check for updates' })).toBeTruthy();
  });

  it('NEGATIVE CONTROL: keeps the button when the /me read fails', async () => {
    STATE.about = about(true);
    vi.mocked(getMe).mockRejectedValue(new ApiError('The server failed.', 500));
    mount();
    await settle();
    expect(screen.getByRole('button', { name: 'Check for updates' })).toBeTruthy();
  });

  it('NEGATIVE CONTROL: keeps the link to the Updates section for an admin', async () => {
    STATE.about = about(false);
    vi.mocked(getMe).mockResolvedValue({ username: 'casey', role: 'admin' } as never);
    mount();
    await settle();
    expect(screen.getByRole('link', { name: 'Settings > Updates' })).toBeTruthy();
  });
});
