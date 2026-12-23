// The last error of "Copy test report", with the real reads of api.ts. The
// report states the error of the tester, and never a failed read of its own.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getInvestigation, getMyTours, invalidateSessionProbes } from '../lib/api';
import { clearLastError, lastError } from '../lib/lastError';
import { ShellProvider } from '../shell/ShellContext';
import { HelpMenu } from './HelpMenu';

const writeText = vi.fn((_text: string) => Promise.resolve());

/** The API is down: each read fails, and the investigation is not there. */
function stubApi() {
  const calls: string[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL) => {
      const path = String(input);
      calls.push(path);
      return path.includes('/investigations/')
        ? new Response(JSON.stringify({ detail: { reason: 'not_found', hint: 'none' } }), { status: 404 })
        : new Response('{}', { status: 500 });
    }),
  );
  return calls;
}

function mount() {
  render(
    <MemoryRouter initialEntries={['/alerts']}>
      <ShellProvider>
        <HelpMenu />
      </ShellProvider>
    </MemoryRouter>,
  );
}

const toggle = () => fireEvent.click(screen.getByRole('button', { name: 'Help' }));

/** Press the item, and return the last-error line of the copied text. */
async function pressed(copies: number): Promise<string> {
  fireEvent.click(screen.getByRole('menuitem', { name: 'Copy test report' }));
  await waitFor(() => expect(writeText).toHaveBeenCalledTimes(copies));
  return /^Last error: .*$/m.exec(writeText.mock.calls[copies - 1][0])![0];
}

beforeEach(() => {
  clearLastError();
  invalidateSessionProbes();
  writeText.mockClear();
  Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
});
afterEach(() => void Reflect.deleteProperty(navigator, 'clipboard'));

describe('the last error of the test report', () => {
  it('stays the error of the tester when the reads of the report fail', async () => {
    const calls = stubApi();
    await expect(getInvestigation('x')).rejects.toThrow();
    mount();
    for (const copies of [1, 2]) {
      toggle();
      expect(await pressed(copies)).toMatch(/^Last error: 404 not_found, GET \/api\/v1\/investigations\/\{inv_id\}, /);
      toggle();
    }
    // The three reads of the report did fail.
    for (const path of ['/about', '/me', '/about/changed-settings']) expect(calls).toContain(`/api/v1${path}`);
  });

  it('is a call that failed between the opening of the menu and the press', async () => {
    stubApi();
    mount();
    toggle();
    await expect(getInvestigation('x')).rejects.toThrow();
    expect(await pressed(1)).toMatch(/^Last error: 404 not_found, GET \/api\/v1\/investigations\/\{inv_id\}, /);
  });

  it('is not the read of the tour state, which the menu starts', async () => {
    stubApi();
    await expect(getMyTours()).rejects.toThrow();
    expect(lastError()).toBeNull();
  });
});
