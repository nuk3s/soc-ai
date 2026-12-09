// Review 2026-12-05, F1: the toast region docked at the bottom right, over
// the Send button of the open Ask soc-ai panel, for 6 s or, for a danger
// toast, until the analyst closed it. The open panel now moves the toast to
// its left.
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Health } from '../lib/api';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHealth: vi.fn(),
  getGeneralChat: vi.fn(),
  postGeneralChat: vi.fn(),
}));

import { getGeneralChat, getHealth } from '../lib/api';
import { resetSharedHealth } from '../lib/chatReadiness';
import { ToastProvider, useToast } from '../lib/toast';
import { WithChat } from '../test/chatHarness';

const up = { ok: true, detail: 'ok' };

beforeEach(() => {
  sessionStorage.clear();
  vi.clearAllMocks();
  resetSharedHealth();
  vi.mocked(getGeneralChat).mockResolvedValue({ messages: [], pending: false });
  vi.mocked(getHealth).mockResolvedValue({ es: up, llm: up, so: up } as Health);
});

function Push() {
  const { toast } = useToast();
  return (
    <button type="button" onClick={() => toast({ message: 'Escalate failed.', tone: 'danger' })}>
      push
    </button>
  );
}

describe('the toast and the Ask panel', () => {
  it('docks at the left of the open panel, clear of Send', async () => {
    render(
      <MemoryRouter initialEntries={['/dashboard']}>
        <ToastProvider>
          <WithChat>
            <Push />
          </WithChat>
        </ToastProvider>
      </MemoryRouter>,
    );
    fireEvent.click(screen.getByText('push'));
    // NEGATIVE CONTROL: with the panel closed, the toast is at the corner.
    let region = screen.getByRole('region', { name: 'Notifications' });
    expect(region.hasAttribute('data-beside-ask')).toBe(false);

    fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai' }));
    await screen.findByLabelText('Send');
    region = screen.getByRole('region', { name: 'Notifications' });
    expect(region.hasAttribute('data-beside-ask')).toBe(true);
    // The right offset is the width of the panel plus the gutter.
    expect(region.className).toContain('right-[calc(440px+1rem)]');

    // The toast goes back to the corner when the panel closes.
    fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai' }));
    region = screen.getByRole('region', { name: 'Notifications' });
    expect(region.hasAttribute('data-beside-ask')).toBe(false);
  });
});
