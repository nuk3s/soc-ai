// The first-visit card: it shows once, in place of the automatic tours, and its
// one button does what it says (review 2, finding 6, G1).
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation, useNavigate } from 'react-router-dom';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getMe: vi.fn(),
  getMyTours: vi.fn(),
  putMyTours: vi.fn(),
}));

import { getMe, getMyTours, putMyTours } from '../lib/api';
import { DemoProvider, type DemoStatus } from '../lib/demo';
import { ToastProvider } from '../lib/toast';
import { MAIN_CONTENT_ID } from '../shell/AppShell';
import { SessionProvider } from '../shell/Session';
import { ShellProvider, useShell } from '../shell/ShellContext';
import type { WaitOptions } from './anchors';
import { HelpMenu } from './HelpMenu';
import {
  ALERTS_TOUR,
  DEMO_EXAMPLE_PATH,
  HOSTS_TOUR,
  INTRO_CARD_LINK,
  INTRO_CARD_TEXT,
  WELCOME_TOUR,
} from './content';
import { INTRO_CARD, OFF_KEY, STATE_KEY } from './state';
import { allowTourAutoStartInTests, resetTourAutoStartForTests } from './testing';
import { TourProvider, preloadTours } from './TourProvider';
import type { Tour, ToursState } from './types';

const FAST: WaitOptions = { pollMs: 5, settleMs: 0, maxMs: 60 };

const SIGNED_IN = { username: 'admin', role: 'admin', status: '', signed_in: true };
const AUTH_OFF = { username: 'anonymous', role: 'admin', status: '', signed_in: false };

function Anchors({ tour }: { tour: Tour }) {
  return (
    <>
      {tour.steps.map((s) => (
        <div key={s.anchor} data-tour={s.anchor}>
          {s.anchor}
        </div>
      ))}
    </>
  );
}

function Go({ to }: { to: string }) {
  const navigate = useNavigate();
  return (
    <button type="button" onClick={() => navigate(to)}>
      go {to}
    </button>
  );
}

/** The focus contract of the command palette: its field takes the focus. */
function Palette() {
  const { paletteOpen, openPalette, closePalette } = useShell();
  return (
    <>
      <button type="button" onClick={openPalette}>
        open palette
      </button>
      <button type="button" onClick={closePalette}>
        close palette
      </button>
      {paletteOpen && <input aria-label="palette field" autoFocus />}
    </>
  );
}

function Where() {
  return <div data-testid="where">{useLocation().pathname}</div>;
}

/** A shell with the welcome anchors and a main region, over two pages. */
function tree(path: string, demo: DemoStatus) {
  return (
    <MemoryRouter initialEntries={[path]}>
      <DemoProvider demo={demo}>
        <ShellProvider>
          <ToastProvider>
            <SessionProvider>
              <TourProvider wait={FAST}>
                <div>
                  {WELCOME_TOUR.steps
                    .filter((s) => s.scope !== 'page')
                    .map((s) => (
                      <div key={s.anchor} data-tour={s.anchor}>
                        {s.anchor}
                      </div>
                    ))}
                  <Go to="/hosts" />
                  <Where />
                  <Palette />
                  <HelpMenu />
                </div>
                <main id={MAIN_CONTENT_ID} tabIndex={-1}>
                  <Routes>
                    <Route path="/alerts" element={<Anchors tour={ALERTS_TOUR} />} />
                    <Route path="/hosts" element={<Anchors tour={HOSTS_TOUR} />} />
                  </Routes>
                </main>
              </TourProvider>
            </SessionProvider>
          </ToastProvider>
        </ShellProvider>
      </DemoProvider>
    </MemoryRouter>
  );
}
const mount = (path = '/alerts', demo: DemoStatus = false) => render(tree(path, demo));

const settle = () =>
  act(async () => {
    await new Promise((r) => setTimeout(r, 120));
  });
const introCard = () => screen.queryByTestId('intro-card');
const tourCard = () => screen.queryByTestId('tour-card');
const lastPut = (): ToursState => {
  const calls = vi.mocked(putMyTours).mock.calls;
  return calls[calls.length - 1][0];
};
const CARD = { [INTRO_CARD.id]: INTRO_CARD.version };

beforeAll(() => preloadTours());

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  allowTourAutoStartInTests();
  vi.mocked(getMe).mockResolvedValue(SIGNED_IN);
  vi.mocked(getMyTours).mockResolvedValue({ off: false, seen: {} });
  vi.mocked(putMyTours).mockImplementation(async (s) => s);
});

afterEach(() => {
  cleanup();
  resetTourAutoStartForTests();
  vi.clearAllMocks();
});

describe('first-visit card', () => {
  it('shows on the first visit as a modal dialog with the focus on it, and no tour starts under it', async () => {
    mount('/alerts');
    await settle();
    const card = introCard();
    expect(card).not.toBeNull();
    expect(card).toHaveAttribute('role', 'dialog');
    expect(card).toHaveAttribute('aria-modal', 'true');
    expect(document.getElementById(card!.getAttribute('aria-labelledby')!)?.textContent).toBe(INTRO_CARD_TEXT.title);
    for (const s of INTRO_CARD_TEXT.sentences) expect(card).toHaveTextContent(s);
    // The focus moves one tick after the card shows.
    await waitFor(() => expect(document.activeElement).toBe(card));
    // One button outside the demo: it closes the card.
    expect(within(card!).getAllByRole('button').map((b) => b.textContent)).toEqual([INTRO_CARD_TEXT.close]);
    // No tour starts while the card shows.
    await settle();
    await settle();
    expect(tourCard()).toBeNull();
    expect(putMyTours).not.toHaveBeenCalled();
  });

  // Walk 2026-12-22, card-2: a phone has no Escape key, and the one button of
  // the demo opens another page. A tap on the dim closes the card there.
  it.each([
    ['the demo', true],
    ['the console', false],
  ])('a press on the dim closes the card of %s and stays on the page', async (_name, demo) => {
    mount('/alerts', demo);
    await settle();
    const dim = screen.getByTestId('intro-card-dim');
    // A press on the card, and a drag from the card to the dim, close nothing.
    fireEvent.mouseDown(introCard()!);
    fireEvent.click(introCard()!);
    fireEvent.mouseDown(introCard()!);
    fireEvent.click(dim);
    expect(introCard()).not.toBeNull();
    fireEvent.mouseDown(dim);
    fireEvent.click(dim);
    await settle();
    expect(introCard()).toBeNull();
    expect(tourCard()).toBeNull();
    expect(screen.getByTestId('where')).toHaveTextContent('/alerts');
    expect(document.activeElement?.id).toBe(MAIN_CONTENT_ID);
    const seen = demo ? JSON.parse(localStorage.getItem(STATE_KEY)!).seen : lastPut().seen;
    expect(seen).toEqual(CARD);
  });

  it('shows again from the Help menu, also to an operator who saw it, and writes nothing', async () => {
    vi.mocked(getMyTours).mockResolvedValue({ off: false, seen: CARD });
    mount('/alerts');
    await settle();
    expect(introCard()).toBeNull();
    const help = screen.getByRole('button', { name: 'Help' });
    fireEvent.click(help);
    fireEvent.click(screen.getByRole('menuitem', { name: 'About soc-ai' }));
    await settle();
    expect(within(introCard()!).getAllByRole('button').map((b) => b.textContent)).toEqual([INTRO_CARD_TEXT.close]);
    fireEvent.click(screen.getByRole('button', { name: INTRO_CARD_TEXT.close }));
    await settle();
    expect(introCard()).toBeNull();
    expect(document.activeElement).toBe(help);
    expect(putMyTours).not.toHaveBeenCalled();
  });

  it('does not show on the second visit', async () => {
    vi.mocked(getMe).mockResolvedValue(AUTH_OFF);
    const first = mount('/alerts');
    await settle();
    fireEvent.click(screen.getByRole('button', { name: INTRO_CARD_TEXT.close }));
    await settle();
    expect(JSON.parse(localStorage.getItem(STATE_KEY)!).seen[INTRO_CARD.id]).toBe(INTRO_CARD.version);
    first.unmount();
    mount('/alerts');
    await settle();
    expect(introCard()).toBeNull();
  });

  it('"Close" closes the card and records it, the focus goes to the page, and no tour starts', async () => {
    mount('/alerts');
    await settle();
    fireEvent.click(screen.getByRole('button', { name: INTRO_CARD_TEXT.close }));
    await settle();
    await settle();
    expect(introCard()).toBeNull();
    expect(tourCard()).toBeNull();
    expect(lastPut().seen).toEqual(CARD);
    expect(document.activeElement?.id).toBe(MAIN_CONTENT_ID);
    // The first visit to the next page starts no tour.
    fireEvent.click(screen.getByRole('button', { name: 'go /hosts' }));
    await settle();
    await settle();
    expect(screen.getByTestId('where')).toHaveTextContent('/hosts');
    expect(tourCard()).toBeNull();
    expect(introCard()).toBeNull();
  });

  it('Escape closes the card the way "Close" does', async () => {
    mount('/alerts');
    await settle();
    act(() => {
      fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
    });
    await settle();
    await settle();
    expect(introCard()).toBeNull();
    expect(tourCard()).toBeNull();
    expect(lastPut().seen).toEqual(CARD);
    expect(document.activeElement?.id).toBe(MAIN_CONTENT_ID);
  });

  it('states the demo sentence in the demo only', async () => {
    const plain = mount('/alerts');
    await settle();
    expect(introCard()).not.toBeNull();
    expect(introCard()).not.toHaveTextContent(INTRO_CARD_TEXT.demo);
    expect(screen.queryByTestId('intro-card-demo')).toBeNull();
    plain.unmount();
    vi.mocked(getMe).mockResolvedValue(AUTH_OFF);
    mount('/alerts', true);
    await settle();
    expect(screen.getByTestId('intro-card-demo')).toHaveTextContent(INTRO_CARD_TEXT.demo);
  });

  // The hosted demo can answer late on a cold start. The card showed "Close"
  // and then changed to "See an example attack" under the pointer.
  it.each([
    ['the demo', true, INTRO_CARD_TEXT.example, 0],
    ['no demo', false, INTRO_CARD_TEXT.close, 1],
  ])('waits until the server answers, then opens in the form of %s', async (_name, answer, button, reads) => {
    const view = mount('/alerts', null);
    await settle();
    await settle();
    expect(introCard()).toBeNull();
    expect(getMyTours).not.toHaveBeenCalled();
    view.rerender(tree('/alerts', answer));
    await settle();
    expect(within(introCard()!).getAllByRole('button').map((b) => b.textContent)).toEqual([button]);
    expect(getMyTours).toHaveBeenCalledTimes(reads);
    expect(putMyTours).not.toHaveBeenCalled();
  });

  it('links the automatic writes to the safety model on the docs site, in a new tab', async () => {
    mount('/alerts');
    await settle();
    const link = within(introCard()!).getByRole('link', { name: INTRO_CARD_LINK.text });
    expect(link).toHaveAttribute(
      'href',
      'https://nuk3s.github.io/soc-ai/SAFETY_MODEL/#unattended-writes-and-egress',
    );
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    // The link closes nothing: the card stays for the button.
    fireEvent.click(link);
    expect(introCard()).not.toBeNull();
  });

  it('in the demo, the one button closes the card, records it and opens the example attack', async () => {
    mount('/alerts', true);
    await settle();
    const buttons = within(introCard()!).getAllByRole('button');
    expect(buttons.map((b) => b.textContent)).toEqual([INTRO_CARD_TEXT.example]);
    fireEvent.click(buttons[0]);
    await settle();
    expect(introCard()).toBeNull();
    expect(screen.getByTestId('where')).toHaveTextContent(DEMO_EXAMPLE_PATH);
    // The demo keeps the state in the browser.
    expect(JSON.parse(localStorage.getItem(STATE_KEY)!).seen[INTRO_CARD.id]).toBe(INTRO_CARD.version);
    expect(document.activeElement?.id).toBe(MAIN_CONTENT_ID);
    expect(tourCard()).toBeNull();
  });

  it('in the demo, Escape closes the card and stays on the page', async () => {
    mount('/alerts', true);
    await settle();
    act(() => {
      fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
    });
    await settle();
    expect(introCard()).toBeNull();
    expect(screen.getByTestId('where')).toHaveTextContent('/alerts');
  });

  it('keeps Tab and Shift+Tab inside the card, also from the card itself', async () => {
    mount('/alerts');
    await settle();
    const card = introCard()!;
    const link = within(card).getByRole('link');
    const button = within(card).getByRole('button');
    // The focus moves one tick after the card shows.
    await waitFor(() => expect(document.activeElement).toBe(card));
    // Shift+Tab from the card left the dialog for the page behind it.
    fireEvent.keyDown(card, { key: 'Tab', shiftKey: true });
    expect(document.activeElement).toBe(button);
    fireEvent.keyDown(button, { key: 'Tab' });
    expect(document.activeElement).toBe(link);
    fireEvent.keyDown(link, { key: 'Tab', shiftKey: true });
    expect(document.activeElement).toBe(button);
  });

  it('draws no focus ring on its frame, which is no tab stop', async () => {
    mount('/alerts');
    await settle();
    const card = introCard()!;
    expect(card).toHaveAttribute('tabindex', '-1');
    expect(card.className).not.toMatch(/focus-visible:ring/);
    expect(card.className).toContain('outline-none');
    // The controls of the card hide no outline, so the ring of the page shows on them.
    expect(within(card).getByRole('link').className).not.toContain('outline-none');
  });

  // Walk 2026-12-22, card-1: the key c opened Ask soc-ai under the dim.
  it('stops each shortcut of the console while it is open, and none after', async () => {
    const heard: string[] = [];
    const onKey = (e: KeyboardEvent) => heard.push(e.key);
    window.addEventListener('keydown', onKey);
    document.addEventListener('keydown', onKey, true);
    try {
      mount('/alerts');
      await settle();
      const card = introCard()!;
      const shortcuts = [{ key: 'c' }, { key: '/' }, { key: '?' }, { key: 'g' }, { key: 'j' }, { key: 'k', ctrlKey: true }];
      for (const k of shortcuts) {
        fireEvent.keyDown(card, k);
        fireEvent.keyDown(document.body, k);
      }
      expect(heard).toEqual([]);
      // The browser keeps its keys: the card stops the listeners alone.
      expect(fireEvent.keyDown(card, { key: 'Enter' })).toBe(true);
      expect(heard).toEqual([]);
      fireEvent.keyDown(card, { key: 'Escape' });
      await settle();
      expect(introCard()).toBeNull();
      heard.length = 0;
      fireEvent.keyDown(document.body, { key: 'c' });
      expect(heard).toEqual(['c', 'c']);
    } finally {
      window.removeEventListener('keydown', onKey);
      document.removeEventListener('keydown', onKey, true);
    }
  });

  it('waits for a command palette that opened before it', async () => {
    mount('/alerts');
    fireEvent.click(screen.getByRole('button', { name: 'open palette' }));
    await settle();
    expect(introCard()).toBeNull();
    expect(document.activeElement).toBe(screen.getByLabelText('palette field'));
    fireEvent.click(screen.getByRole('button', { name: 'close palette' }));
    await settle();
    expect(document.activeElement).toBe(introCard());
  });

  // An operator who saw the card of an earlier build, the welcome tour or the
  // tour of one page knows the console. The card does not come back.
  it.each([
    ['the card of an earlier build', CARD],
    ['that card and the welcome tour', { ...CARD, welcome: 1 }],
    ['the welcome tour', { welcome: 1 }],
    ['the tour of one page', { alerts: 1 }],
  ])('does not show to an operator who saw %s, and no tour starts', async (_name, seen) => {
    vi.mocked(getMyTours).mockResolvedValue({ off: false, seen });
    mount('/alerts');
    await settle();
    await settle();
    expect(introCard()).toBeNull();
    expect(tourCard()).toBeNull();
    expect(putMyTours).not.toHaveBeenCalled();
  });

  it('does not show when the tours are off, when the read fails, or in an automated browser', async () => {
    vi.mocked(getMyTours).mockResolvedValue({ off: true, seen: {} });
    const off = mount('/alerts');
    await settle();
    expect(introCard()).toBeNull();
    off.unmount();

    vi.mocked(getMyTours).mockRejectedValue(new Error('down'));
    const failed = mount('/alerts');
    await settle();
    expect(introCard()).toBeNull();
    failed.unmount();

    vi.mocked(getMyTours).mockResolvedValue({ off: false, seen: {} });
    localStorage.setItem(OFF_KEY, '1');
    mount('/alerts');
    await settle();
    expect(introCard()).toBeNull();
    expect(tourCard()).toBeNull();
  });
});
