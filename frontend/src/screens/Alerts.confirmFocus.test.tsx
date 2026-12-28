// The focus of the escalate box and of the key sheet on Alerts (panel 1.6.2,
// M4). Both declare aria-modal, and neither took the focus. Tab from the box
// went to the page behind it, or to the drawer under it.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AlertGroup, Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAlerts: vi.fn(),
  getMe: vi.fn(),
  getAlertGroupEvents: vi.fn(),
  getInvestigation: vi.fn(),
  escalateGroup: vi.fn(),
  getAutoTriageStatus: vi.fn(),
  listSavedViews: vi.fn(),
}));

import {
  escalateGroup,
  getAlertGroupEvents,
  getAlerts,
  getAutoTriageStatus,
  getInvestigation,
  getMe,
  listSavedViews,
} from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { flushEffects } from '../test/flushEffects';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';
import { Alerts } from './Alerts';

const GROUP: AlertGroup = {
  id: 'es-1',
  name: 'ET SCAN Test Detection A',
  kind: 'suricata',
  sev: 'high',
  count: 2,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  latestTs: new Date().toISOString(),
  inherited: false,
  events: [],
  ackedCount: 0,
  escalatedCount: 1,
  cases: [{ id: 'case-7', url: 'https://so.example.test/#/case/case-7' }],
  casesComplete: true,
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlerts).mockResolvedValue(queueOf([GROUP]));
  vi.mocked(getAlertGroupEvents).mockResolvedValue([]);
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(getAutoTriageStatus).mockResolvedValue({ active: false, total: 0, hunted: 0, skipped: 0, failed: 0 } as never);
  vi.mocked(listSavedViews).mockResolvedValue([]);
});

async function mount(path = '/alerts') {
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={[path]}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
  await screen.findAllByText(GROUP.name);
  flushEffects();
}

/** A key on the element with the focus, as in a browser. Returns false when a
 *  handler took the key. */
async function key(k: string, init: KeyboardEventInit = {}): Promise<boolean> {
  let left = true;
  await act(async () => {
    left = fireEvent.keyDown(document.activeElement ?? document.body, { key: k, ...init });
  });
  flushEffects();
  return left;
}
const box = () => screen.getByTestId('escalate-confirm');

describe('the escalate box', () => {
  it('takes the focus on Cancel, keeps Tab inside, and gives the focus back to the row', async () => {
    await mount();
    await key('j');
    const row = document.activeElement;
    expect(row?.getAttribute('data-group-key')).toBe(`suricata:${GROUP.name}`);
    await key('e');
    const cancel = within(box()).getByRole('button', { name: 'Cancel' });
    const write = within(box()).getByRole('button', { name: 'Open 1 case' });
    const link = within(box()).getByRole('link', { name: 'Open case case-7 in Security Onion' });
    expect(cancel).toHaveFocus();
    // The browser moves Tab between the controls of the box. The box takes the
    // key at its two ends only, and the link to the case is one of its controls.
    expect(await key('Tab')).toBe(true);
    write.focus();
    expect(await key('Tab')).toBe(false);
    expect(link).toHaveFocus();
    expect(await key('Tab', { shiftKey: true })).toBe(false);
    expect(write).toHaveFocus();
    await key('Escape');
    expect(screen.queryByTestId('escalate-confirm')).toBeNull();
    expect(row).toHaveFocus();
    expect(escalateGroup).not.toHaveBeenCalled();
  });

  it('holds Tab over an open drawer, and Escape keeps the drawer', async () => {
    vi.mocked(getAlerts).mockResolvedValue(
      queueOf([{ ...GROUP, invId: 'inv-1', verdict: 'true_positive', conf: 0.9 }]),
    );
    vi.mocked(getInvestigation).mockResolvedValue({
      id: 'inv-1',
      groupId: 'es-1',
      name: GROUP.name,
      kind: 'suricata',
      host: '192.0.2.1',
      ip: '198.51.100.7',
      verdict: 'true_positive',
      conf: 0.9,
      rationale: '',
      summary: [],
      status: 'complete',
      elapsedLabel: '10s',
      actions: [{ id: 'a0', title: 'Escalate to case', tag: 'escalate', rationale: 'r' }],
      timeline: [],
      nodes: [],
      edges: [],
      seedChat: [],
    } as unknown as Inv);
    await mount('/alerts?drawer=inv-1');
    const opener = await screen.findByTestId('drawer-escalate');
    // The drawer takes the focus one task after it opens.
    await waitFor(() => expect(screen.getByRole('dialog').contains(document.activeElement)).toBe(true));
    opener.focus();
    fireEvent.click(opener);
    flushEffects();
    const buttons = await waitFor(() => within(box()).getAllByRole('button'));
    expect(within(box()).getByRole('button', { name: 'Cancel' })).toHaveFocus();
    const last = buttons[buttons.length - 1];
    last.focus();
    expect(await key('Tab')).toBe(false);
    expect(box().contains(document.activeElement)).toBe(true);
    await key('Escape');
    expect(screen.queryByTestId('escalate-confirm')).toBeNull();
    expect(screen.getByRole('dialog')).toBeTruthy();
    expect(opener).toHaveFocus();
  });
});

describe('the key sheet', () => {
  it('takes the focus, keeps Tab inside, and gives the focus back to the row', async () => {
    await mount();
    await key('j');
    const row = document.activeElement;
    await key('?');
    const sheet = screen.getByRole('dialog', { name: 'Keyboard shortcuts' });
    const close = within(sheet).getByRole('button', { name: 'Close' });
    await waitFor(() => expect(close).toHaveFocus());
    expect(await key('Tab')).toBe(false);
    expect(sheet.contains(document.activeElement)).toBe(true);
    await key('Escape');
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(row).toHaveFocus();
    // The row keys act again at once.
    await key('x');
    expect(screen.getByRole('checkbox', { name: `Select ${GROUP.name}` })).toBeChecked();
  });
});
