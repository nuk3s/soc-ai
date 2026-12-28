// Each guard of an action, and which one it is. `actionsClosed` guards an action
// that the demo with private copies runs, and `demoBlocked` guards an action
// that each demo refuses. The table fails when a guard moves, so each new one
// is a decision. The renders below show the two guards at work.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const api = vi.hoisted(() => ({
  closeWithNoVerdict: vi.fn(),
  dismissAction: vi.fn(),
  executeAction: vi.fn(),
  getActionScope: vi.fn(),
  getDismissScope: vi.fn(),
  getMe: vi.fn(),
  muteRule: vi.fn(),
}));
vi.mock('./api', async (importOriginal) => ({ ...(await importOriginal<typeof import('./api')>()), ...api }));

import { CloseNoVerdict } from '../components/CloseNoVerdict';
import { RuleMute } from '../components/rule/RuleMute';
import { WaitingActionLine } from '../components/WaitingActions';
import { INTRO_CARD_TEXT } from '../tours/content';
import { IntroCard } from '../tours/IntroCard';
import { ApiError } from './api';
import { adminRead, sendUnlessDemo } from './adminRead';
import { DEMO_ACTION_NOTE, DEMO_CLOSED_NOTE, DEMO_DISMISS_NOTE, DemoProvider } from './demo';
import { NO_COPY, setDemoCopy } from './demoCopy';
import { DEMO_CASE_NOTE } from './demoWords';
import { ToastProvider } from './toast';
import type { InvestigationRow } from './types';
import { anyRow } from '../test/rowNames';

const SOURCES = import.meta.glob<string>(['../**/*.tsx', '../**/*.ts', '!../**/*.test.*', '!./demo.tsx'], {
  query: '?raw',
  import: 'default',
  eager: true,
});
const count = (guard: string) =>
  Object.fromEntries(
    Object.entries(SOURCES)
      .map(([path, text]) => [path.replace(/^\.\.\//, ''), text.split(`${guard}(`).length - 1] as const)
      .filter(([, n]) => n > 0),
  );

const open = () => setDemoCopy({ mode: 'open', copy: 'active', endsAt: null });
beforeEach(() => {
  Object.values(api).forEach((f) => f.mockReset());
  api.getActionScope.mockResolvedValue(null);
  api.getDismissScope.mockResolvedValue({ stays: true });
});
afterEach(() => {
  cleanup();
  setDemoCopy(NO_COPY);
});

describe('the table of the guards', () => {
  it('holds each action that the demo with copies runs', () => {
    expect(count('actionsClosed')).toEqual({
      'components/ActionCard.tsx': 1,
      'components/AuthorizedActivityCards.tsx': 1,
      'components/CloseNoVerdict.tsx': 2,
      'components/LeadsStrip.tsx': 2,
      'components/MarkHandled.tsx': 3,
      'components/NotificationDismissControls.tsx': 1,
      'components/WaitingActions.tsx': 3,
      'components/campaign/CloseCampaignDialog.tsx': 1,
      'components/campaign/DecisionBar.tsx': 4,
      'components/campaign/OpenCaseDialog.tsx': 1,
      'components/campaign/RowWrite.tsx': 1,
      'components/queue/BulkPressFold.tsx': 1,
      'components/rule/RuleDecisionBar.tsx': 2,
      'screens/Alerts.tsx': 7,
      'screens/CampaignDetail.tsx': 1,
      'screens/Investigation.tsx': 5,
      'screens/Investigations.tsx': 1,
      'screens/NeedsYou.tsx': 3,
      'screens/Notifications.tsx': 1,
      'shell/Topbar.tsx': 1,
    });
  });

  it('holds each action that both demos refuse', () => {
    expect(count('demoBlocked')).toEqual({
      'components/AuthorizedActivityDialog.tsx': 2,
      'components/LeadsStrip.tsx': 1,
      'components/campaign/AuthorizeCampaignDialog.tsx': 4,
      'components/rule/RuleMute.tsx': 1,
      'components/status/OperatorPanels.tsx': 1,
      'screens/Config.tsx': 16,
      'screens/Hosts.tsx': 3,
      'screens/Hunts.tsx': 3,
      'screens/Investigations.tsx': 2,
    });
  });
});

const row = {
  id: 'r1',
  title: 'Test rule',
  waitingActions: [
    {
      id: 'a0',
      index: 0,
      type: 'escalate',
      label: 'Escalate to case',
      target: 'Test rule',
      targetType: 'alert',
      rationale: 'A plain reason.',
      executable: true,
      reason: null,
    },
  ],
} as unknown as InvestigationRow;

function mountLine() {
  render(
    <MemoryRouter>
      <ToastProvider>
        <DemoProvider demo>
          <WaitingActionLine row={row} action={row.waitingActions![0]} onDone={() => {}} onRestored={() => {}} />
        </DemoProvider>
      </ToastProvider>
    </MemoryRouter>,
  );
}

describe('an open action', () => {
  it('sends the Dismiss in a copy, and shows the note of before with no copies', async () => {
    api.dismissAction.mockResolvedValue({ dismissed: true });
    mountLine();
    fireEvent.click(screen.getByRole('button', { name: /^Dismiss/ }));
    const confirm = screen.queryByRole('button', { name: anyRow('Confirm dismiss') });
    if (confirm) await waitFor(() => expect(confirm).toBeEnabled());
    if (confirm) fireEvent.click(confirm);
    expect(await screen.findByText(DEMO_DISMISS_NOTE)).toBeInTheDocument();
    expect(api.dismissAction).not.toHaveBeenCalled();
    cleanup();

    open();
    mountLine();
    fireEvent.click(screen.getByRole('button', { name: /^Dismiss/ }));
    const again = screen.queryByRole('button', { name: anyRow('Confirm dismiss') });
    if (again) await waitFor(() => expect(again).toBeEnabled());
    if (again) fireEvent.click(again);
    await waitFor(() => expect(api.dismissAction).toHaveBeenCalledWith('r1', 0));
    expect(screen.queryByText(DEMO_DISMISS_NOTE)).toBeNull();
  });

  it('names the sample case after an Escalate', async () => {
    open();
    api.executeAction.mockResolvedValue({ status: 'executed', title: '', detail: 'soc-ai created case 7.', error: null });
    mountLine();
    fireEvent.click(screen.getByRole('button', { name: /Escalate/ }));
    fireEvent.click(within_confirm());
    expect(await screen.findByText(`soc-ai created case 7. ${DEMO_CASE_NOTE}`)).toBeInTheDocument();
  });

  it('shows the hint of the server in the neutral tone when a limit stops it', async () => {
    const hint = 'The demo stops here, because your copy is at its limit. Reset your copy to continue.';
    api.closeWithNoVerdict.mockRejectedValue(new ApiError(hint, 429, 'demo_limit'));
    open();
    render(
      <DemoProvider demo>
        <CloseNoVerdict invId="r1" onDone={() => {}} testId="close" />
      </DemoProvider>,
    );
    fireEvent.click(screen.getByTestId('close'));
    fireEvent.change(screen.getByRole('textbox'), { target: { value: 'A plain reason' } });
    fireEvent.click(screen.getAllByRole('button').find((b) => /Close/.test(b.textContent ?? ''))!);
    expect(await screen.findByTestId('demo-refusal')).toHaveTextContent(hint);
    expect(api.closeWithNoVerdict).toHaveBeenCalledWith('r1', 'A plain reason');
  });
});

/** The write button of the open confirm. */
function within_confirm(): HTMLElement {
  const box = screen.getByTestId('waiting-action-confirm');
  return [...box.querySelectorAll('button')].find((b) => b.textContent !== 'Cancel')!;
}

describe('a closed action', () => {
  it.each([
    ['with no copies', false, DEMO_ACTION_NOTE],
    ['with copies', true, DEMO_CLOSED_NOTE],
  ])('sends nothing %s', (_name, copies, note) => {
    if (copies) open();
    render(
      <DemoProvider demo>
        <RuleMute
          detail={{ ruleName: 'Test rule', mute: null } as unknown as Parameters<typeof RuleMute>[0]['detail']}
          onRefresh={() => {}}
        />
      </DemoProvider>,
    );
    fireEvent.click(screen.getByRole('button'));
    expect(screen.getByTestId('demo-refusal')).toHaveTextContent(note);
    expect(api.muteRule).not.toHaveBeenCalled();
  });
});

describe('the requests of a page load', () => {
  it('send a preview for a press in a copy, and none for a page load', async () => {
    api.getMe.mockResolvedValue({ role: 'demo' });
    const send = vi.fn(async () => 'answer');
    await expect(sendUnlessDemo(send)).rejects.toMatchObject({ reason: 'demo_mode', message: 'The demo is read-only.' });
    open();
    await expect(sendUnlessDemo(send, true)).rejects.toMatchObject({ reason: 'demo_mode' });
    expect(send).not.toHaveBeenCalled();
    await expect(sendUnlessDemo(send)).resolves.toBe('answer');
  });

  it('send no admin read, with the words of each demo', async () => {
    api.getMe.mockResolvedValue({ role: 'demo' });
    const read = vi.fn(async () => 'answer');
    await expect(adminRead(read)).rejects.toThrow('The demo is read-only. The admin config is off.');
    open();
    await expect(adminRead(read)).rejects.toThrow('The demo does not show the admin settings.');
    expect(read).not.toHaveBeenCalled();
  });
});

describe('the first-visit card', () => {
  it.each([
    ['with no copies', false, INTRO_CARD_TEXT.demo],
    ['with copies', true, INTRO_CARD_TEXT.demoCopies],
  ])('has the sentence of the demo %s', (_name, copies, sentence) => {
    if (copies) open();
    render(<IntroCard demo onExample={() => {}} onClose={() => {}} />);
    expect(screen.getByTestId('intro-card-demo')).toHaveTextContent(sentence);
  });
});
