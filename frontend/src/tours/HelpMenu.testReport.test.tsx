// "Copy test report" in the Help menu: the press copies the text and states it.
// With no clipboard, a box shows the text for a copy by hand.
import { act, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAbout: vi.fn(() => Promise.resolve({ version: '1.6.1', commit: 'c0fb789d' })),
  getMe: vi.fn(() => Promise.resolve({ username: 'jdoe', role: 'analyst', status: '', signed_in: true })),
  getChangedSettings: vi.fn(() => Promise.resolve(['oracle_enabled'])),
}));

import { getAbout, getChangedSettings, getMe } from '../lib/api';
import { clearLastError, noteFailedCall } from '../lib/lastError';
import { ShellProvider } from '../shell/ShellContext';
import { HelpMenu } from './HelpMenu';

function stubClipboard(clipboard: unknown) {
  Object.defineProperty(navigator, 'clipboard', { value: clipboard, configurable: true });
}

function openMenu() {
  render(
    <MemoryRouter initialEntries={['/hosts/fileserver?range=24h']}>
      <ShellProvider>
        <HelpMenu />
      </ShellProvider>
    </MemoryRouter>,
  );
  fireEvent.click(screen.getByRole('button', { name: 'Help' }));
  return screen.getByRole('menuitem', { name: 'Copy test report' });
}

beforeEach(clearLastError);
afterEach(() => {
  Reflect.deleteProperty(navigator, 'clipboard');
  vi.useRealTimers();
});

describe('Copy test report', () => {
  it('copies the facts and states it on the item', async () => {
    const writeText = vi.fn((_text: string) => Promise.resolve());
    stubClipboard({ writeText });
    noteFailedCall('GET', '/hosts/fileserver', 504, 'grid_timeout');
    fireEvent.click(openMenu());
    expect(await screen.findByRole('menuitem', { name: 'Copied' })).toBeInTheDocument();
    const text = writeText.mock.calls[0][0];
    expect(text).toContain('Version: 1.6.1\nCommit: c0fb789d\nPage: /hosts/{key}\nQuery keys: range\n');
    expect(text).toContain('Role: analyst\nChanged settings: oracle_enabled\n');
    expect(text).toContain('Last error: 504 grid_timeout, GET /api/v1/hosts/{key}, ');
    expect(text).not.toMatch(/fileserver|jdoe|24h/);
  });

  it('shows the text in a box when the browser refuses the clipboard', async () => {
    stubClipboard({ writeText: () => Promise.reject(new Error('denied')) });
    fireEvent.click(openMenu());
    const box = await screen.findByRole<HTMLTextAreaElement>('textbox', { name: 'Text of the test report' });
    expect(box.value).toContain('Version: 1.6.1');
    expect(box.selectionEnd - box.selectionStart).toBe(box.value.length);
    expect(screen.queryByRole('menu')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Close the test report' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('shows the box when the browser has no clipboard', async () => {
    stubClipboard(undefined);
    fireEvent.click(openMenu());
    expect(await screen.findByRole('dialog', { name: 'Test report' })).toBeInTheDocument();
  });

  it('copies in a bounded time when the API does not answer', async () => {
    // Load the script of the report first: the fake clock does not drive an import.
    await import('../lib/testReport');
    vi.useFakeTimers();
    const writeText = vi.fn((_text: string) => Promise.resolve());
    stubClipboard({ writeText });
    noteFailedCall('GET', '/alerts', 502, 'grid_down');
    vi.mocked(getAbout).mockImplementation(() => new Promise(() => undefined));
    vi.mocked(getMe).mockImplementationOnce(() => Promise.reject(new Error('down')));
    vi.mocked(getChangedSettings).mockImplementationOnce(() => Promise.reject(new Error('down')));
    fireEvent.click(openMenu());
    await act(() => vi.advanceTimersByTimeAsync(3000));
    const text = writeText.mock.calls[0][0];
    expect(text).toContain('Version: not available\nCommit: not available\n');
    expect(text).toContain('Changed settings: not available\nLast error: 502 grid_down, GET /api/v1/alerts, ');
  });

  it('waits from the press, so a slow answer before the press is in the text', async () => {
    await import('../lib/testReport');
    vi.useFakeTimers();
    const writeText = vi.fn((_text: string) => Promise.resolve());
    stubClipboard({ writeText });
    vi.mocked(getChangedSettings).mockImplementationOnce(
      () => new Promise((resolve) => window.setTimeout(() => resolve(['oracle_enabled']), 6000)),
    );
    const item = openMenu();
    await act(() => vi.advanceTimersByTimeAsync(7000));
    fireEvent.click(item);
    await act(() => vi.advanceTimersByTimeAsync(3000));
    expect(writeText.mock.calls[0][0]).toContain('Changed settings: oracle_enabled\n');
  });
});
