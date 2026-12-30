// The row keys of Needs you (finding queue-17). Pressing "j" did nothing,
// and the help said "The Alerts page adds row shortcuts.".
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { Link, MemoryRouter, Route, Routes, useNavigate } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MAIN_CONTENT_ID } from '../shell/AppShell';
import { NeedsYou, NEEDS_YOU_KEY_NOTE } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getNeedsYouItems: vi.fn(),
    getNeedsYouCount: vi.fn(),
    closeWithNoVerdict: vi.fn(),
    getInvestigation: vi.fn(),
    dismissAction: vi.fn(),
    getDismissScope: vi.fn(),
    restoreAction: vi.fn(),
  };
});
import {
  dismissAction,
  getDismissScope,
  getNeedsYouCount,
  getNeedsYouItems,
  restoreAction,
  type NeedsYouItem,
} from '../lib/api';
import { ToastProvider } from '../lib/toast';
import { ShellProvider } from '../shell/ShellContext';
import { ShortcutSheet } from '../shell/ShortcutSheet';
import { flushEffects } from '../test/flushEffects';
import { onRow } from '../test/rowNames';

/** The key d on a true positive row opens the confirm of the Dismiss (review
 *  2 B5). The test confirms it. */
async function confirmKeyDismiss() {
  const confirm = await screen.findByRole('button', { name: onRow('Confirm dismiss') });
  await waitFor(() => expect(confirm).toBeEnabled());
  fireEvent.click(confirm);
}

/** A "needs more info" verdict that the row can close. */
const NMI: NeedsYouItem = {
  type: 'investigation',
  id: 'run-nmi',
  title: 'ET POLICY SSH session',
  detail: 'The verdict needs more info.',
  since: '2026-08-12T09:00:00Z',
  href: '/investigation/run-nmi',
  stage: null,
  verdict: 'needs_more_info',
  canCloseNoVerdict: true,
  part: 'threat',
  ageGroup: 'older',
};

/** A true positive with one action that the row can execute. */
const TP: NeedsYouItem = {
  ...NMI,
  id: 'run-tp',
  title: 'ET EXPLOIT Example Upload Request',
  href: '/investigation/run-tp',
  verdict: 'true_positive',
  canCloseNoVerdict: false,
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


function mount() {
  return render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ShellProvider>
        <ToastProvider>
          <Routes>
            <Route path="/needs-you" element={<NeedsYou />} />
            <Route path="/investigation/:id" element={<p>investigation page</p>} />
          </Routes>
          <ShortcutSheet />
        </ToastProvider>
      </ShellProvider>
    </MemoryRouter>,
  );
}

const press = (key: string, target: Element | Window = window) => act(() => void fireEvent.keyDown(target, { key }));

beforeEach(() => {
  // The page stores the highlight in the session for Back.
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP, NMI], total: 2 });
  vi.mocked(getDismissScope).mockResolvedValue({ leaves: ['run-tp'] });
  vi.mocked(dismissAction).mockResolvedValue({ dismissed: true, by: 'analyst', at: '2026-11-23T08:37:00Z' } as never);
});

afterEach(() => {
  cleanup();
  vi.mocked(getNeedsYouItems).mockReset();
  vi.mocked(getNeedsYouCount).mockReset();
  vi.mocked(dismissAction).mockReset();
  vi.mocked(getDismissScope).mockReset();
  vi.mocked(restoreAction).mockReset();
});

describe('the row keys of Needs you', () => {
  it('moves the highlight with j and k, and presses the decision of the row', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    expect(rows[0]).toHaveAttribute('data-active', 'true');
    press('j');
    expect(rows[1]).toHaveAttribute('data-active', 'true');
    expect(rows[0]).not.toHaveAttribute('data-active');
    press('k');
    expect(rows[0]).toHaveAttribute('data-active', 'true');
    // d presses the Dismiss of the first waiting action of the row.
    press('d');
    await confirmKeyDismiss();
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-tp', 0));
  });

  // The first press puts the Dismiss off, so a repeat took the next action of
  // the row (final review, keys 2).
  it('takes one action for a held key d', async () => {
    const two = [0, 1].map((index) => ({ ...TP.actions![0], index, actionId: `a${index}` }));
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [{ ...TP, verdict: 'needs_more_info', actions: two }],
      total: 1,
    });
    vi.mocked(dismissAction).mockReturnValue(new Promise(() => {}));
    mount();
    await screen.findAllByTestId('needs-you-item');
    press('j');
    press('d');
    await waitFor(() => expect(dismissAction).toHaveBeenCalledTimes(1));
    for (let i = 0; i < 3; i += 1) act(() => void fireEvent.keyDown(window, { key: 'd', repeat: true }));
    await flushEffects();
    expect(vi.mocked(dismissAction).mock.calls).toEqual([['run-tp', 0]]);
  });

  it('NEGATIVE CONTROL: a held j moves on each repeat', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    act(() => void fireEvent.keyDown(window, { key: 'j', repeat: true }));
    expect(rows[1]).toHaveAttribute('data-active', 'true');
  });

  it('opens the highlighted item with Enter', async () => {
    mount();
    await screen.findAllByTestId('needs-you-item');
    press('j');
    press('Enter');
    expect(await screen.findByText('investigation page')).toBeInTheDocument();
  });

  // The skip link puts the focus on the main region, and Enter did nothing there.
  it('opens the highlighted item with Enter from the main region of the page', async () => {
    mount();
    await screen.findAllByTestId('needs-you-item');
    press('j');
    const main = document.body.appendChild(document.createElement('main'));
    main.id = MAIN_CONTENT_ID;
    act(() => void fireEvent.keyDown(main, { key: 'Enter' }));
    main.remove();
    expect(await screen.findByText('investigation page')).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: Enter in another region of the page opens nothing', async () => {
    mount();
    await screen.findAllByTestId('needs-you-item');
    press('j');
    const other = document.body.appendChild(document.createElement('section'));
    act(() => void fireEvent.keyDown(other, { key: 'Enter' }));
    other.remove();
    expect(screen.queryByText('investigation page')).toBeNull();
  });

  it('lists the row keys in the shell sheet on "?", the one help surface', async () => {
    mount();
    await screen.findAllByTestId('needs-you-item');
    press('?');
    const sheet = await screen.findByRole('dialog', { name: 'Keyboard shortcuts' });
    expect(within(screen.getByTestId('keys-page')).getByText('Mark the highlighted investigation as handled')).toBeTruthy();
    expect(sheet).toHaveTextContent('Open the command palette to search');
    expect(sheet).toHaveTextContent('Escalate asks a confirm first.');
    // One sheet, not two.
    expect(screen.getAllByRole('dialog', { name: 'Keyboard shortcuts' })).toHaveLength(1);
    // The sheet opens in a later task, outside act. The page listens for the
    // row keys again in an effect of that render, and on a loaded runner the
    // effect can run after the sheet is on screen (L-Q2).
    flushEffects();
    // The sheet holds the keys: no row key moves the highlight behind it.
    press('j');
    expect(screen.getAllByTestId('needs-you-item')[0]).not.toHaveAttribute('data-active');
    press('Escape');
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Keyboard shortcuts' })).toBeNull());
  });

  it('NEGATIVE CONTROL: a key in a field writes nothing, and a decision key needs a highlight', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('d');
    expect(dismissAction).not.toHaveBeenCalled();
    press('j');
    fireEvent.click(within(rows[1]).getByRole('button', { name: /^Close with no verdict: / }));
    const reason = within(rows[1]).getByLabelText('Reason');
    press('d', reason);
    expect(dismissAction).not.toHaveBeenCalled();
  });

  // Panel 1.6.2, M6: the test above sends the key to the field by hand. An
  // analyst types where the focus is, and the form opened with no focus.
  it.each(['o', 'd', 'ga', 'e', 'h'])('the letters "%s" of a reason do nothing on the page', async (keys) => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    press('j');
    fireEvent.click(within(rows[1]).getByRole('button', { name: /^Close with no verdict: / }));
    [...keys].forEach((k) => press(k, document.activeElement!));
    expect(within(screen.getAllByTestId('needs-you-item')[1]).getByLabelText('Reason')).toHaveFocus();
    expect(dismissAction).not.toHaveBeenCalled();
    expect(screen.queryByText('investigation page')).toBeNull();
  });
});

/** A lead: the row holds no decision button, only the link to the lead. */
const LEAD: NeedsYouItem = {
  type: 'lead',
  id: '11',
  title: 'Lead 11 on 192.0.2.40',
  detail: 'Observations: beacon.',
  since: '2026-08-12T08:00:00Z',
  href: '/leads/11',
  stage: null,
  action: { label: 'Decide on the lead', writes: 'The lead page holds the decisions.' },
  part: 'threat',
  ageGroup: 'older',
};

// Review 2026-12-06, decide-f2: h and d on a lead row did nothing and gave
// no sign. decide-f11: the sheet had no key to undo a decision.
describe('a row key with no step, and the undo key', () => {
  it('states one polite line on the row when the key finds no step', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP, LEAD], total: 2 });
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    press('j');
    expect(rows[1]).toHaveAttribute('data-active', 'true');
    press('h');
    const note = within(rows[1]).getByRole('status');
    expect(note).toHaveTextContent('The key h marks an investigation as handled. Open the lead to decide.');
    // The next key clears the line.
    press('k');
    expect(within(rows[1]).queryByRole('status')).toBeNull();
    expect(within(rows[0]).getByRole('status')).toHaveTextContent('');
  });

  it('NEGATIVE CONTROL: a key that finds its step presses it and states no line', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    press('d');
    await confirmKeyDismiss();
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-tp', 0));
    expect(within(rows[0]).getByRole('status')).toHaveTextContent('');
  });

  it('presses the undo of the receipt of the highlighted row with u', async () => {
    vi.mocked(restoreAction).mockResolvedValue({ dismissed: false, by: 'analyst', at: '2026-11-23T08:38:00Z' } as never);
    // The read after the Dismiss leaves the item out: the row holds the receipt.
    vi.mocked(getNeedsYouItems).mockResolvedValueOnce({ items: [TP, NMI], total: 2 }).mockResolvedValue({ items: [NMI], total: 1 });
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    // NEGATIVE CONTROL: before a decision the row holds no undo.
    press('u');
    expect(restoreAction).not.toHaveBeenCalled();
    expect(within(rows[0]).getByRole('status')).toHaveTextContent('This item holds no decision to undo.');
    press('d');
    await confirmKeyDismiss();
    const receipt = await within(rows[0]).findByTestId('needs-you-item-dismissed');
    expect(within(receipt).getByRole('button', { name: onRow('Undo the dismissal') })).toHaveAttribute(
      'title',
      'The key u presses this undo on the highlighted item.',
    );
    press('u');
    await waitFor(() => expect(restoreAction).toHaveBeenCalledWith('run-tp', 0));
  });

  it('lists u on the shell sheet', async () => {
    mount();
    await screen.findAllByTestId('needs-you-item');
    press('?');
    await screen.findByRole('dialog', { name: 'Keyboard shortcuts' });
    expect(within(screen.getByTestId('keys-page')).getByText('Undo the decision of the highlighted item')).toBeTruthy();
  });
});

// Code review 2026-12-06, queue-r1: Enter on a control of the page opened the
// highlighted row. Enter on "Open the case" in the confirm of an escalate
// opened the investigation and wrote no case.
// Walk 3 2026-12-06, decide-x14: after the key h the undo of the receipt
// stood on the lower edge of the screen. A decision key scrolls its row
// clear of the edge, and the row has a lower scroll margin.
describe('the row of a decision key stays clear of the lower edge', () => {
  it('scrolls the highlighted row into view after a decision key', async () => {
    const scroll = vi.fn();
    const before = Element.prototype.scrollIntoView;
    Element.prototype.scrollIntoView = scroll;
    try {
      mount();
      const rows = await screen.findAllByTestId('needs-you-item');
      expect(rows[0].className).toContain('scroll-mb-12');
      press('j');
      scroll.mockClear();
      press('d');
      await confirmKeyDismiss();
      await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-tp', 0));
      await waitFor(() => expect(scroll).toHaveBeenCalledWith({ block: 'nearest' }));
      // The question of the row scrolls first (WK2-07), and then the row.
      expect(scroll.mock.contexts).toContain(rows[0]);
    } finally {
      Element.prototype.scrollIntoView = before;
    }
  });

  it('NEGATIVE CONTROL: a key with no step scrolls nothing', async () => {
    const scroll = vi.fn();
    const before = Element.prototype.scrollIntoView;
    Element.prototype.scrollIntoView = scroll;
    try {
      vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP, LEAD], total: 2 });
      mount();
      await screen.findAllByTestId('needs-you-item');
      press('j');
      press('j');
      scroll.mockClear();
      press('h');
      await new Promise((r) => requestAnimationFrame(() => r(null)));
      expect(scroll).not.toHaveBeenCalled();
    } finally {
      Element.prototype.scrollIntoView = before;
    }
  });
});

describe('a key on a control belongs to the control', () => {
  it('leaves Enter on a button of the confirm to the button', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    press('e');
    const confirm = await within(rows[0]).findByTestId('waiting-action-confirm');
    const write = within(confirm).getAllByRole('button')[0];
    // fireEvent returns false when a handler called preventDefault: the
    // browser then stops the click of the button.
    let free = false;
    act(() => {
      free = fireEvent.keyDown(write, { key: 'Enter' });
    });
    expect(free).toBe(true);
    expect(screen.queryByText('investigation page')).toBeNull();
    // Enter on Cancel is the press of Cancel too.
    act(() => {
      free = fireEvent.keyDown(within(confirm).getByRole('button', { name: onRow('Cancel') }), { key: 'Enter' });
    });
    expect(free).toBe(true);
    expect(screen.queryByText('investigation page')).toBeNull();
  });

  it('NEGATIVE CONTROL: Enter on the highlighted row itself opens the item', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    press('Enter', rows[0]);
    expect(await screen.findByText('investigation page')).toBeInTheDocument();
  });

  it('ignores a letter key on a control outside the highlighted row', async () => {
    mount();
    await screen.findAllByTestId('needs-you-item');
    press('j');
    const outside = document.createElement('button');
    document.body.appendChild(outside);
    try {
      press('d', outside);
      expect(dismissAction).not.toHaveBeenCalled();
    } finally {
      outside.remove();
    }
  });
});

// Code review 2026-12-06, queue-r3: h and d wrote to the highlighted row while
// the analyst worked elsewhere, for example with the bell open.
describe('the highlight follows the press and the focus', () => {
  it('clears the highlight when the focus leaves the rows', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    expect(rows[0]).toHaveAttribute('data-active', 'true');
    const bell = document.createElement('button');
    document.body.appendChild(bell);
    try {
      act(() => bell.focus());
      expect(rows[0]).not.toHaveAttribute('data-active');
      press('d');
      expect(dismissAction).not.toHaveBeenCalled();
    } finally {
      bell.remove();
    }
  });

  it('NEGATIVE CONTROL: a press on a row moves the highlight to that row, and its keys act', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    press('j');
    expect(rows[1]).toHaveAttribute('data-active', 'true');
    act(() => void fireEvent.pointerDown(rows[0]));
    expect(rows[0]).toHaveAttribute('data-active', 'true');
    press('d');
    await confirmKeyDismiss();
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-tp', 0));
  });

  // Skeptic round 4, queue-r3: a press on plain page space cleared the
  // highlight, and the next j went back to the first row and scrolled up.
  it('keeps the highlight after a press on plain page space', async () => {
    const { container } = mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    expect(rows[0]).toHaveAttribute('data-active', 'true');
    act(() => void fireEvent.pointerDown(container.firstElementChild ?? container));
    expect(rows[0]).toHaveAttribute('data-active', 'true');
    press('j');
    expect(rows[1]).toHaveAttribute('data-active', 'true');
  });

  it('NEGATIVE CONTROL: a press on a control outside the rows clears the highlight', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    const bell = document.createElement('button');
    document.body.appendChild(bell);
    try {
      act(() => void fireEvent.pointerDown(bell));
      expect(rows[0]).not.toHaveAttribute('data-active');
    } finally {
      bell.remove();
    }
  });
});

// Skeptic round 4: the arrow keys and j in the Help menu or the bell panel
// moved the focus out of the open menu and onto a row.
describe('a move key inside a menu or a dialog outside the rows', () => {
  function openMenu(role: string, handlesArrows: boolean) {
    const menu = document.createElement('div');
    menu.setAttribute('role', role);
    const item = document.createElement('button');
    item.textContent = 'Tour this page';
    menu.appendChild(item);
    if (handlesArrows) menu.addEventListener('keydown', (e) => e.key === 'ArrowDown' && e.preventDefault());
    document.body.appendChild(menu);
    act(() => item.focus());
    return { menu, item };
  }

  it('leaves the focus in the Help menu on ArrowDown', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    const { menu, item } = openMenu('menu', false);
    try {
      press('ArrowDown', item);
      press('j', item);
      expect(document.activeElement).toBe(item);
      rows.forEach((row) => expect(row).not.toHaveAttribute('data-active'));
    } finally {
      menu.remove();
    }
  });

  it('leaves the focus in the bell panel on ArrowDown', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    const { menu, item } = openMenu('dialog', false);
    try {
      press('ArrowDown', item);
      expect(document.activeElement).toBe(item);
      rows.forEach((row) => expect(row).not.toHaveAttribute('data-active'));
    } finally {
      menu.remove();
    }
  });

  it('ignores a key that a control already handled', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    const outside = document.createElement('div');
    outside.tabIndex = 0;
    outside.addEventListener('keydown', (e) => e.preventDefault());
    document.body.appendChild(outside);
    try {
      act(() => outside.focus());
      press('j', outside);
      rows.forEach((row) => expect(row).not.toHaveAttribute('data-active'));
    } finally {
      outside.remove();
    }
  });

  it('NEGATIVE CONTROL: ArrowDown from a plain button outside any menu moves to the first row', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    const { menu, item } = openMenu('group', false);
    try {
      press('ArrowDown', item);
      expect(rows[0]).toHaveAttribute('data-active', 'true');
    } finally {
      menu.remove();
    }
  });
});

/** The investigation page of the Back test: a Back and a fresh link. */
function InvestigationStub() {
  const navigate = useNavigate();
  return (
    <>
      <p>investigation page</p>
      <button type="button" onClick={() => navigate(-1)}>
        Back
      </button>
      <Link to="/needs-you">Needs you</Link>
      <Link to="/needs-you" state={{ back: true }}>
        Back link
      </Link>
    </>
  );
}

function mountWithBack() {
  return render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ShellProvider>
        <ToastProvider>
          <Routes>
            <Route path="/needs-you" element={<NeedsYou />} />
            <Route path="/investigation/:id" element={<InvestigationStub />} />
          </Routes>
        </ToastProvider>
      </ShellProvider>
    </MemoryRouter>,
  );
}

// Walk 2 2026-12-06, decide-w2: Back restored the scroll place and no
// highlight, and the next j went to the first row.
describe('the highlight on Back', () => {
  beforeEach(() => sessionStorage.clear());

  it('puts the highlight back on Back', async () => {
    mountWithBack();
    await screen.findAllByTestId('needs-you-item');
    press('j');
    press('j');
    press('Enter');
    fireEvent.click(await screen.findByRole('button', { name: 'Back' }));
    await waitFor(() => expect(screen.getAllByTestId('needs-you-item')[1]).toHaveAttribute('data-active', 'true'));
    // The next j moves on from that row and does not start at the top.
    press('k');
    expect(screen.getAllByTestId('needs-you-item')[0]).toHaveAttribute('data-active', 'true');
  });

  // Release 1.6.1: the back link of an investigation page carries the state
  // { back: true }. The list put the scroll place back and no highlight.
  it('puts the highlight back after the back link of a page', async () => {
    mountWithBack();
    await screen.findAllByTestId('needs-you-item');
    press('j');
    press('j');
    press('Enter');
    fireEvent.click(await screen.findByRole('link', { name: 'Back link' }));
    await waitFor(() => expect(screen.getAllByTestId('needs-you-item')[1]).toHaveAttribute('data-active', 'true'));
  });

  it('NEGATIVE CONTROL: a fresh open from a link starts with no highlight', async () => {
    mountWithBack();
    await screen.findAllByTestId('needs-you-item');
    press('j');
    press('j');
    press('Enter');
    fireEvent.click(await screen.findByRole('link', { name: 'Needs you' }));
    const rows = await screen.findAllByTestId('needs-you-item');
    await act(async () => {
      await Promise.resolve();
    });
    for (const row of rows) expect(row).not.toHaveAttribute('data-active');
  });

  it('NEGATIVE CONTROL: a stored row that the list no longer holds is ignored', async () => {
    mountWithBack();
    await screen.findAllByTestId('needs-you-item');
    press('j');
    press('j');
    press('Enter');
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP], total: 1 });
    fireEvent.click(await screen.findByRole('button', { name: 'Back' }));
    const rows = await screen.findAllByTestId('needs-you-item');
    expect(rows).toHaveLength(1);
    await act(async () => {
      await Promise.resolve();
    });
    expect(rows[0]).not.toHaveAttribute('data-active');
  });
});

// Review 2 B5: the key d dismissed the escalation of a true positive at
// once, with no confirm. The key now opens the confirm of the investigation
// page on a true positive row. Each other verdict keeps the one key.
describe('the key d on a true positive row', () => {
  it('opens the confirm first, and the confirm dismisses', async () => {
    // The list follows the write: a read after it leaves out the row.
    vi.mocked(dismissAction).mockImplementation(async () => {
      vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [NMI], total: 1 });
      return { dismissed: true, by: 'analyst', at: '2026-11-23T08:37:00Z' } as never;
    });
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    expect(rows[0]).toHaveAttribute('data-active', 'true');
    press('d');
    const confirm = await within(rows[0]).findByTestId('waiting-action-confirm');
    expect(confirm).toHaveTextContent(
      'This investigation is a true positive. The press dismisses this recommended action.',
    );
    expect(dismissAction).not.toHaveBeenCalled();
    await confirmKeyDismiss();
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-tp', 0));
    // The receipt states that the true positive stays and no case opens.
    // The row keeps it after the read that leaves out the row.
    await waitFor(() => expect(rows[0]).toHaveAttribute('data-held', 'true'));
    const receipt = within(rows[0]).getByTestId('needs-you-item-dismissed');
    expect(receipt).toHaveTextContent('The true positive verdict stays, and no case opens.');
  });

  it('a press of the Dismiss button asks first too, as the key does (panel of 1.6.2, M1)', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    fireEvent.click(within(rows[0]).getByRole('button', { name: /^Dismiss: / }));
    expect(await within(rows[0]).findByTestId('waiting-action-confirm')).toBeInTheDocument();
    expect(dismissAction).not.toHaveBeenCalled();
    await confirmKeyDismiss();
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-tp', 0));
  });

  it('NEGATIVE CONTROL: the key d on another verdict dismisses at once', async () => {
    const other: NeedsYouItem = {
      ...TP,
      id: 'run-fp',
      verdict: 'false_positive',
      href: '/investigation/run-fp',
      actions: [{ ...TP.actions![0], investigationId: 'run-fp', type: 'ack', label: 'Acknowledge' }],
    };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [other], total: 1 });
    vi.mocked(getDismissScope).mockResolvedValue({ leaves: ['run-fp'] });
    mount();
    await screen.findAllByTestId('needs-you-item');
    press('j');
    press('d');
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-fp', 0));
    expect(screen.queryByTestId('waiting-action-confirm')).toBeNull();
  });
});

// Review 1 of the row Dismiss: the note said that d writes at once on an
// investigation, and then that d asks first on a true positive.
it('states in the key note which investigations ask before d writes', () => {
  expect(NEEDS_YOU_KEY_NOTE).not.toContain('h and d write at once');
  expect(NEEDS_YOU_KEY_NOTE).toContain(
    'On an investigation, h writes at once. On a true positive, d asks a confirm first. On each other investigation, d writes at once.',
  );
});

// Dogfood 2026-12-25, widths-themes-keys:obs-10: d, then Escape, put the focus
// on Dismiss, and the key o then did nothing. Enter belongs to the control. A
// letter key acts on a control inside the highlighted row.
describe('the key o on a control of the highlighted row', () => {
  /** j, d and Escape on the true positive: the focus is on its Dismiss. */
  async function onDismiss() {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    press('d');
    const cancel = await within(rows[0]).findByRole('button', { name: onRow('Cancel') });
    await waitFor(() => expect(cancel).toHaveFocus());
    press('Escape', cancel);
    const dismiss = within(rows[0]).getByRole('button', { name: onRow('Dismiss') });
    await waitFor(() => expect(dismiss).toHaveFocus());
    return { rows, dismiss };
  }

  it('opens the item with the focus on Dismiss', async () => {
    const { dismiss } = await onDismiss();
    press('o', dismiss);
    expect(await screen.findByText('investigation page')).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: Enter on Dismiss stays with the button', async () => {
    const { dismiss } = await onDismiss();
    press('Enter', dismiss);
    expect(screen.queryByText('investigation page')).toBeNull();
  });

  it('NEGATIVE CONTROL: o on a control outside the highlighted row does nothing', async () => {
    const { rows } = await onDismiss();
    // The event alone: a real focus would move the highlight to that row.
    press('o', within(rows[1]).getByRole('button', { name: onRow('Close with no verdict') }));
    expect(screen.queryByText('investigation page')).toBeNull();
  });

  it('NEGATIVE CONTROL: o inside an open confirm does not leave the page', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    press('d');
    const cancel = await within(rows[0]).findByRole('button', { name: onRow('Cancel') });
    press('o', cancel);
    expect(screen.queryByText('investigation page')).toBeNull();
    expect(cancel).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: o inside the open form of a close keeps the reason', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    press('j');
    fireEvent.click(within(rows[1]).getByRole('button', { name: onRow('Close with no verdict') }));
    const field = within(rows[1]).getByLabelText('Reason');
    fireEvent.change(field, { target: { value: 'Old wo' } });
    press('o', within(rows[1]).getByRole('button', { name: onRow('Cancel') }));
    expect(screen.queryByText('investigation page')).toBeNull();
    expect(field).toHaveValue('Old wo');
  });

  // Review 1 of the lane, finding 2: the guard looked only in the form
  // around the focus, and the key o dropped the reason.
  it.each([
    ['on another control of the row', (row: HTMLElement) => within(row).getByTestId('needs-you-item-expand')],
    ['on the row itself', (row: HTMLElement) => row],
  ])('NEGATIVE CONTROL: o with the focus %s keeps the reason of an open form', async (_name, focus) => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    press('j');
    press('j');
    fireEvent.click(within(rows[1]).getByRole('button', { name: onRow('Close with no verdict') }));
    const field = within(rows[1]).getByLabelText('Reason');
    fireEvent.change(field, { target: { value: 'Old wo' } });
    press('o', focus(rows[1]));
    expect(screen.queryByText('investigation page')).toBeNull();
    expect(field).toHaveValue('Old wo');
  });
});
