// Review 2026-12-06, shell-r2: a modal dialog stops the keys of the page
// under it. The row keys of Needs you fired under five dialogs that did not
// count into the modal stack of the shell. A key on the body of the dialog
// pressed the Dismiss of the highlighted row.
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import React, { useState } from 'react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou, queueActiveKey } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getNeedsYouItems: vi.fn(),
    getNeedsYouCount: vi.fn(),
    dismissAction: vi.fn(),
    getDismissScope: vi.fn(),
    getCampaignCloseScope: vi.fn(),
    closeCampaign: vi.fn(),
    getCampaignCaseScope: vi.fn(() => new Promise(() => {})),
    getCampaignAuthorizeDraft: vi.fn(() => new Promise(() => {})),
    getAuthorizedDraft: vi.fn(() => new Promise(() => {})),
    getMe: vi.fn(() => new Promise(() => {})),
  };
});
import {
  closeCampaign,
  dismissAction,
  getCampaignCloseScope,
  getDismissScope,
  getNeedsYouCount,
  getNeedsYouItems,
  type NeedsYouItem,
} from '../lib/api';
import { ToastProvider } from '../lib/toast';
import { ShellProvider, useShell } from '../shell/ShellContext';
import { CloseCampaignDialog } from '../components/campaign/CloseCampaignDialog';
import { OpenCaseDialog } from '../components/campaign/OpenCaseDialog';
import { AuthorizeCampaignDialog } from '../components/campaign/AuthorizeCampaignDialog';
import { AuthorizedActivityDialog } from '../components/AuthorizedActivityDialog';
import { CAMPAIGN_CLOSED, CAMPAIGN_WAITS } from '../test/campaign';
import { flushEffects } from '../test/flushEffects';
import { onRow } from '../test/rowNames';

/** The key d on a true positive row opens the confirm of the Dismiss (review
 *  2 B5). The test confirms it. */
async function confirmKeyDismiss() {
  const confirm = await screen.findByRole('button', { name: onRow('Confirm dismiss') });
  await waitFor(() => expect(confirm).toBeEnabled());
  fireEvent.click(confirm);
}

const TP: NeedsYouItem = {
  type: 'investigation',
  id: 'run-tp',
  title: 'ET EXPLOIT Example Upload Request',
  detail: 'The verdict is a true positive.',
  since: '2026-08-12T09:00:00Z',
  href: '/investigation/run-tp',
  stage: null,
  verdict: 'true_positive',
  canCloseNoVerdict: false,
  part: 'threat',
  ageGroup: 'older',
  actions: [
    {
      investigationId: 'run-tp',
      index: 0,
      actionId: 'a0',
      type: 'escalate',
      label: 'Escalate to case',
      writes: 'Opens a case in Security Onion.',
      target: 'ET EXPLOIT Example Upload Request',
      targetType: 'alert',
      alertCount: 1,
      alertCountFromScope: false,
      executable: true,
      reason: null,
    },
  ],
};
const TP2: NeedsYouItem = { ...TP, id: 'run-tp2', href: '/investigation/run-tp2', title: 'ET EXPLOIT Second' };

/** Needs you with a campaign dialog over it, as a page with a dialog. */
function PageWithDialog() {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>
        Open the dialog
      </button>
      <NeedsYou />
      <CloseCampaignDialog campaign={CAMPAIGN_WAITS} open={open} onClose={() => setOpen(false)} onClosed={() => {}} />
    </>
  );
}

function mount() {
  return render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ShellProvider>
        <ToastProvider>
          <Routes>
            <Route path="/needs-you" element={<PageWithDialog />} />
            <Route path="/investigation/:id" element={<p>investigation page</p>} />
          </Routes>
        </ToastProvider>
      </ShellProvider>
    </MemoryRouter>,
  );
}

const press = (key: string, target: Element | Window = window) => act(() => void fireEvent.keyDown(target, { key }));

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP, TP2], total: 2 });
  vi.mocked(getDismissScope).mockResolvedValue({ leaves: ['run-tp'] });
  vi.mocked(dismissAction).mockResolvedValue({ dismissed: true, by: 'analyst', at: '2026-11-23T08:37:00Z' } as never);
  vi.mocked(getCampaignCloseScope).mockResolvedValue({ alerts: 0, rules: 0, capped: false });
  vi.mocked(closeCampaign).mockResolvedValue(CAMPAIGN_CLOSED);
});

afterEach(() => {
  cleanup();
  vi.mocked(getNeedsYouItems).mockReset();
  vi.mocked(getNeedsYouCount).mockReset();
  vi.mocked(dismissAction).mockReset();
  vi.mocked(getDismissScope).mockReset();
  vi.mocked(getCampaignCloseScope).mockReset();
  vi.mocked(closeCampaign).mockReset();
});

describe('a dialog over Needs you', () => {
  it('stops the row keys while it is open, and Enter submits only the dialog', async () => {
    const user = userEvent.setup();
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    flushEffects();
    press('j');
    expect(rows[0]).toHaveAttribute('data-active', 'true');

    fireEvent.click(screen.getByRole('button', { name: 'Open the dialog' }));
    const dialog = await screen.findByRole('dialog', { name: 'Close the campaign' });
    flushEffects();
    // The dialog moves the focus in on a timer, and on a slow runner the
    // timer fired before the keys. The focus of the dialog then took the
    // highlight of the row (CI 4233). Wait for the focus, so each runner
    // reads the page with the focus in the dialog. The stored highlight
    // changes in the focus event itself, so it shows a lost highlight before
    // the render of the row does.
    await waitFor(() => expect(dialog).toContainElement(document.activeElement as HTMLElement));
    expect(sessionStorage.getItem(queueActiveKey(''))).toBe('investigation:run-tp');
    expect(rows[0]).toHaveAttribute('data-active', 'true');

    // In the text field of the dialog.
    const note = dialog.querySelector('textarea') as HTMLTextAreaElement;
    for (const key of ['d', 'e', 'j', 'Enter']) press(key, note);
    // On no control: a click on the text of the dialog leaves focus on the
    // body. Before the fix, d here pressed the Dismiss of the row.
    for (const key of ['d', 'e', 'j', 'Enter']) press(key);
    expect(dismissAction).not.toHaveBeenCalled();
    expect(rows[0]).toHaveAttribute('data-active', 'true');
    expect(rows[1]).not.toHaveAttribute('data-active');
    expect(screen.queryByText('investigation page')).toBeNull();

    // Enter on the submit of the dialog submits the dialog and opens no row.
    await user.click(screen.getByRole('radio', { name: /false positive/i }));
    const submit = screen.getByRole('button', { name: 'Close the campaign' });
    submit.focus();
    await user.keyboard('{Enter}');
    await waitFor(() => expect(closeCampaign).toHaveBeenCalledTimes(1));
    expect(dismissAction).not.toHaveBeenCalled();
    expect(screen.queryByText('investigation page')).toBeNull();
  });

  it('NEGATIVE CONTROL: the row keys work again after the dialog closes', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    flushEffects();
    fireEvent.click(screen.getByRole('button', { name: 'Open the dialog' }));
    await screen.findByRole('dialog', { name: 'Close the campaign' });
    flushEffects();
    press('j');
    expect(rows[0]).not.toHaveAttribute('data-active');

    press('Escape');
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    flushEffects();
    press('j');
    expect(rows[0]).toHaveAttribute('data-active', 'true');
    press('d');
    await confirmKeyDismiss();
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-tp', 0));
  });
});

/** The modal count of the shell, on the page. */
function Count() {
  return <output data-testid="modal-count">{useShell().modalCount}</output>;
}

describe('the campaign and authorization dialogs count into the modal stack', () => {
  const cases: [string, () => React.ReactElement][] = [
    ['close', () => <CloseCampaignDialog campaign={CAMPAIGN_WAITS} open onClose={() => {}} onClosed={() => {}} />],
    ['case', () => <OpenCaseDialog campaign={CAMPAIGN_WAITS} open onClose={() => {}} onOpened={() => {}} />],
    ['authorize', () => <AuthorizeCampaignDialog campaign={CAMPAIGN_WAITS} open onClose={() => {}} onAuthorized={() => {}} />],
    ['authorized', () => <AuthorizedActivityDialog invId="run-tp" open onClose={() => {}} onSaved={() => {}} />],
  ];
  it.each(cases)('the %s dialog', async (_name, Dialog) => {
    render(
      <MemoryRouter>
        <ShellProvider>
          <Count />
          <Dialog />
        </ShellProvider>
      </MemoryRouter>,
    );
    await waitFor(() => expect(screen.getByTestId('modal-count').textContent).toBe('1'));
  });
});
