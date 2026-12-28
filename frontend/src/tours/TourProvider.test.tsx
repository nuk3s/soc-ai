// The tours open from the "?" menu only. Where the state goes, and the menu.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useNavigate } from 'react-router-dom';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getMe: vi.fn(),
  getMyTours: vi.fn(),
  putMyTours: vi.fn(),
}));

import { ApiError, getMe, getMyTours, putMyTours } from '../lib/api';
import { ToastProvider } from '../lib/toast';
import { SessionProvider } from '../shell/Session';
import { ShellProvider, useShell } from '../shell/ShellContext';
import type { WaitOptions } from './anchors';
import { ALERTS_TOUR, HOSTS_TOUR, SETTINGS_TOUR, WELCOME_TOUR } from './content';
import { HelpMenu } from './HelpMenu';
import { INTRO_CARD, OFF_KEY, STATE_KEY } from './state';
import { allowTourAutoStartInTests, resetTourAutoStartForTests } from './testing';
import { TourProvider, preloadTours } from './TourProvider';
import type { Tour, ToursState } from './types';

const FAST: WaitOptions = { pollMs: 5, settleMs: 0, maxMs: 60 };

const SIGNED_IN = { username: 'admin', role: 'admin', status: '', signed_in: true };
const AUTH_OFF = { username: 'anonymous', role: 'admin', status: '', signed_in: false };

/** Every anchor of a tour, as plain elements. */
function Anchors({ tour, skip = [] }: { tour: Tour; skip?: string[] }) {
  return (
    <>
      {tour.steps
        .filter((s) => !skip.includes(s.anchor))
        .map((s) => (
          <div key={s.anchor} data-tour={s.anchor}>
            {s.anchor}
          </div>
        ))}
    </>
  );
}

function ShortcutsFlag() {
  const { shortcutsOpen } = useShell();
  return shortcutsOpen ? <div data-testid="shortcuts-open" /> : null;
}

function Go({ to }: { to: string }) {
  const navigate = useNavigate();
  return (
    <button type="button" onClick={() => navigate(to)}>
      go {to}
    </button>
  );
}

/** A shell with the welcome anchors and the real "?" menu, over two pages. */
function mount(path = '/alerts', opts: { welcomeSkip?: string[] } = {}) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <ShellProvider>
        <ToastProvider>
          <SessionProvider>
            <TourProvider wait={FAST}>
              <div>
                {WELCOME_TOUR.steps
                  .filter((s) => s.scope !== 'page' && s.anchor !== 'help')
                  .filter((s) => !(opts.welcomeSkip ?? []).includes(s.anchor))
                  .map((s) => (
                    <div key={s.anchor} data-tour={s.anchor}>
                      {s.anchor}
                    </div>
                  ))}
                <HelpMenu />
                <Go to="/alerts" />
                <Go to="/hosts" />
                <Go to="/nowhere" />
                <ShortcutsFlag />
              </div>
              <Routes>
                <Route path="/alerts" element={<Anchors tour={ALERTS_TOUR} />} />
                <Route path="/hosts" element={<Anchors tour={HOSTS_TOUR} />} />
                <Route path="*" element={<div>no tour here</div>} />
              </Routes>
            </TourProvider>
          </SessionProvider>
        </ToastProvider>
      </ShellProvider>
    </MemoryRouter>,
  );
}

const settle = () => act(async () => { await new Promise((r) => setTimeout(r, 120)); });
const card = () => screen.queryByRole('dialog');
const cardTitle = () => card()?.getAttribute('aria-labelledby') && document.getElementById(card()!.getAttribute('aria-labelledby')!)?.textContent;
const lastPut = (): ToursState => {
  const calls = vi.mocked(putMyTours).mock.calls;
  return calls[calls.length - 1][0];
};

/** Press Next until the tour ends with Done. */
async function finish() {
  for (let i = 0; i < 10; i++) {
    const done = screen.queryByRole('button', { name: 'Done' });
    if (done) {
      fireEvent.click(done);
      break;
    }
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
  }
  await settle();
}

// The text and the overlay of the tours load on first need (review 1, C4).
// The tests load them once, so a tour shows in the same tick as before.
beforeAll(() => preloadTours());

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  vi.mocked(getMe).mockResolvedValue(SIGNED_IN);
  vi.mocked(getMyTours).mockResolvedValue({ off: false, seen: {} });
  vi.mocked(putMyTours).mockImplementation(async (s) => s);
});

afterEach(() => {
  cleanup();
  resetTourAutoStartForTests();
  vi.clearAllMocks();
});

// The store of an operator who closed the first-visit card (IntroCard.test.tsx).
const CARD = { [INTRO_CARD.id]: INTRO_CARD.version };

/** Open a tour from the "?" menu. */
async function openFromMenu(name: 'Tour this page' | 'Tour soc-ai from the start') {
  fireEvent.click(screen.getByRole('button', { name: 'Help' }));
  fireEvent.click(screen.getByRole('menuitem', { name }));
  await settle();
}

const escape = async () => {
  act(() => {
    fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
  });
  await settle();
};

// At 390 px the welcome tour has no step for the sidebar, and at each width it
// holds the page time filter. The hint names no part of the console.
it('describes the welcome tour in words that are true at each width', async () => {
  mount('/alerts');
  fireEvent.click(screen.getByRole('button', { name: 'Help' }));
  const item = screen.getByRole('menuitem', { name: 'Tour soc-ai from the start' });
  expect(item).toHaveAccessibleDescription('The welcome tour of the main controls.');
});

describe('no tour starts by itself', () => {
  beforeEach(() => {
    allowTourAutoStartInTests();
    vi.mocked(getMyTours).mockResolvedValue({ off: false, seen: { ...CARD } });
    localStorage.setItem(STATE_KEY, JSON.stringify({ off: false, seen: CARD }));
  });

  it.each([
    ['the operator saw the card only', { ...CARD }],
    ['the operator saw the welcome tour', { welcome: WELCOME_TOUR.version }],
    ['the stored version of the page tour is lower', { welcome: WELCOME_TOUR.version, alerts: ALERTS_TOUR.version - 1 }],
  ])('starts none on the first visit to a page when %s', async (_name, seen) => {
    vi.mocked(getMyTours).mockResolvedValue({ off: false, seen });
    mount('/alerts');
    await settle();
    // The state was read, so a tour had its chance to start.
    expect(getMyTours).toHaveBeenCalledTimes(1);
    expect(card()).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'go /hosts' }));
    await settle();
    expect(card()).toBeNull();
    expect(putMyTours).not.toHaveBeenCalled();
  });

  it('starts no page tour after the welcome tour ends', async () => {
    mount('/alerts');
    await settle();
    await openFromMenu('Tour soc-ai from the start');
    expect(cardTitle()).toBe(WELCOME_TOUR.steps[0].title);
    await finish();
    expect(lastPut().seen).toEqual({ ...CARD, welcome: WELCOME_TOUR.version });
    await settle();
    expect(card()).toBeNull();
  });

  it('offers no control that turns the tours off or on', async () => {
    vi.mocked(getMyTours).mockResolvedValue({ off: true, seen: {} });
    mount('/alerts');
    await settle();
    fireEvent.click(screen.getByRole('button', { name: 'Help' }));
    await settle();
    expect(screen.getByRole('menuitem', { name: 'Tour this page' })).toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: /Turn o/ })).toBeNull();
    fireEvent.click(screen.getByRole('menuitem', { name: 'Tour this page' }));
    await settle();
    expect(cardTitle()).toBe(ALERTS_TOUR.steps[0].title);
    expect(screen.queryByRole('button', { name: /Turn off/ })).toBeNull();
  });
});

describe('a tour from the "?" menu', () => {
  beforeEach(() => {
    allowTourAutoStartInTests();
    vi.mocked(getMyTours).mockResolvedValue({ off: false, seen: { ...CARD } });
    localStorage.setItem(STATE_KEY, JSON.stringify({ off: false, seen: CARD }));
  });

  // The menu turns the item off on a page with no control of its tour. The
  // message is for controls that leave after the menu looked.
  it('says so when no anchor of the tour is on the page, and marks nothing', async () => {
    mount('/hosts');
    await settle();
    fireEvent.click(screen.getByRole('button', { name: 'Help' }));
    const item = screen.getByRole('menuitem', { name: 'Tour this page' });
    document.querySelectorAll('[data-tour]').forEach((el) => {
      if (HOSTS_TOUR.steps.some((s) => s.anchor === el.getAttribute('data-tour'))) el.removeAttribute('data-tour');
    });
    fireEvent.click(item);
    await settle();
    expect(card()).toBeNull();
    expect(screen.getByText(/The tour found nothing to show on this page/)).toBeInTheDocument();
    expect(putMyTours).not.toHaveBeenCalled();
  });

  it('ends a page tour on a route change and marks nothing', async () => {
    mount('/alerts');
    await settle();
    await openFromMenu('Tour this page');
    expect(cardTitle()).toBe(ALERTS_TOUR.steps[0].title);
    // The overlay blocks page clicks; a route change can still come from the
    // history, a key or a link outside the page. Navigate under the overlay.
    fireEvent.click(screen.getByRole('button', { name: 'go /nowhere' }));
    await settle();
    expect(card()).toBeNull();
    expect(putMyTours).not.toHaveBeenCalled();
  });

  it('keeps the welcome tour on a route change while its step is in the shell', async () => {
    mount('/alerts');
    await settle();
    await openFromMenu('Tour soc-ai from the start');
    expect(cardTitle()).toBe(WELCOME_TOUR.steps[0].title);
    fireEvent.click(screen.getByRole('button', { name: 'go /hosts' }));
    await settle();
    expect(cardTitle()).toBe(WELCOME_TOUR.steps[0].title);
  });

  it('keeps the state in the browser with authentication off', async () => {
    vi.mocked(getMe).mockResolvedValue(AUTH_OFF);
    mount('/alerts');
    await settle();
    await openFromMenu('Tour soc-ai from the start');
    await escape();
    expect(getMyTours).not.toHaveBeenCalled();
    expect(putMyTours).not.toHaveBeenCalled();
    expect(JSON.parse(localStorage.getItem(STATE_KEY)!)).toEqual({ off: false, seen: { ...CARD, welcome: 1 } });
  });

  it('falls back to the browser when the server has no user for the request', async () => {
    vi.mocked(getMe).mockRejectedValue(new Error('down'));
    vi.mocked(getMyTours).mockRejectedValue(new ApiError('no session', 401, 'no_session'));
    mount('/alerts');
    await settle();
    await openFromMenu('Tour this page');
    await escape();
    expect(putMyTours).not.toHaveBeenCalled();
    expect(JSON.parse(localStorage.getItem(STATE_KEY)!).seen).toEqual({ ...CARD, alerts: ALERTS_TOUR.version });
  });

  it('writes nothing when the state read fails for another reason', async () => {
    vi.mocked(getMyTours).mockRejectedValue(new ApiError('down', 503));
    mount('/alerts');
    await settle();
    expect(card()).toBeNull();
    await openFromMenu('Tour this page');
    expect(cardTitle()).toBe(ALERTS_TOUR.steps[0].title);
    await escape();
    expect(putMyTours).not.toHaveBeenCalled();
  });
});

describe('an automated browser', () => {
  // The operator saw nothing, so the first-visit card is due.
  beforeEach(() => allowTourAutoStartInTests());

  it('NEGATIVE CONTROL: shows the first-visit card with no switch', async () => {
    mount('/alerts');
    await settle();
    expect(screen.getByTestId('intro-card')).toBeInTheDocument();
  });

  it.each([
    ['navigator.webdriver', () => Object.defineProperty(navigator, 'webdriver', { configurable: true, get: () => true })],
    ['the localStorage switch', () => localStorage.setItem(OFF_KEY, '1')],
  ])('sees no card under %s, and the "?" menu still opens a tour', async (_name, block) => {
    block();
    mount('/alerts');
    await settle();
    expect(card()).toBeNull();
    // An automated browser that never opens the menu sends no request.
    expect(getMyTours).not.toHaveBeenCalled();
    await openFromMenu('Tour this page');
    expect(cardTitle()).toBe(ALERTS_TOUR.steps[0].title);
  });

  it('sees no card for ?tour=off, and the tab keeps the switch', async () => {
    window.history.pushState({}, '', '/app/alerts?tour=off');
    try {
      mount('/alerts');
      await settle();
      expect(card()).toBeNull();
    } finally {
      window.history.pushState({}, '', '/');
    }
    cleanup();
    // The URL lost the switch; the tab kept it.
    mount('/alerts');
    await settle();
    expect(card()).toBeNull();
  });
});

describe('under vitest without the helper', () => {
  it('starts nothing by itself and reads nothing', async () => {
    mount('/alerts');
    await settle();
    expect(card()).toBeNull();
    expect(getMyTours).not.toHaveBeenCalled();
  });
});

describe('the "?" menu', () => {
  it('is a menu button with arrow keys, Escape and focus return', async () => {
    mount('/alerts');
    await settle();
    const button = screen.getByRole('button', { name: 'Help' });
    expect(button).toHaveAttribute('aria-haspopup', 'menu');
    expect(button).toHaveAttribute('data-tour', 'help');
    fireEvent.click(button);
    const menu = screen.getByRole('menu', { name: 'Help' });
    expect(button).toHaveAttribute('aria-expanded', 'true');
    const items = within(menu).getAllByRole('menuitem');
    expect(items.map((i) => i.getAttribute('aria-labelledby') ? document.getElementById(i.getAttribute('aria-labelledby')!)?.textContent : i.textContent)).toEqual([
      'Tour this page',
      'Tour soc-ai from the start',
      'About soc-ai',
      'Keyboard shortcuts',
      'Glossary',
      'Open the guide on the docs site',
      'Release notes',
      'Copy test report',
    ]);
    await waitFor(() => expect(items[0]).toHaveFocus());
    fireEvent.keyDown(menu, { key: 'ArrowDown' });
    expect(items[1]).toHaveFocus();
    fireEvent.keyDown(menu, { key: 'ArrowUp' });
    fireEvent.keyDown(menu, { key: 'ArrowUp' });
    expect(items[7]).toHaveFocus();
    fireEvent.keyDown(menu, { key: 'Home' });
    expect(items[0]).toHaveFocus();
    fireEvent.keyDown(menu, { key: 'End' });
    expect(items[7]).toHaveFocus();
    fireEvent.keyDown(menu, { key: 'Escape' });
    expect(screen.queryByRole('menu')).toBeNull();
    expect(button).toHaveFocus();
    // ArrowDown on the button opens the menu too.
    fireEvent.keyDown(button, { key: 'ArrowDown' });
    expect(screen.getByRole('menu')).toBeInTheDocument();
  });

  it('opens the guide in a new tab and the shortcut sheet', async () => {
    mount('/alerts');
    fireEvent.click(screen.getByRole('button', { name: 'Help' }));
    const guide = screen.getByRole('menuitem', { name: 'Open the guide on the docs site' });
    expect(guide.getAttribute('href')).toBe('https://nuk3s.github.io/soc-ai/WEBUI_GUIDE/');
    expect(guide.getAttribute('target')).toBe('_blank');
    // L4: the release notes are their own entry. The guide link opened the
    // 1.5.0 release note on a 1.6.0 console (review 2026-11-12).
    const notes = screen.getByRole('menuitem', { name: 'Release notes' });
    expect(notes.getAttribute('target')).toBe('_blank');
    expect(notes.getAttribute('href')).toMatch(/^https:\/\/nuk3s\.github\.io\/soc-ai\/(releases\/\d+\.\d+\.\d+\/|project\/changelog\/)$/);
    fireEvent.click(screen.getByRole('menuitem', { name: 'Keyboard shortcuts' }));
    expect(screen.getByTestId('shortcuts-open')).toBeInTheDocument();
    expect(screen.queryByRole('menu')).toBeNull();
  });

  it('turns off Tour this page on a page with no tour', async () => {
    mount('/nowhere');
    fireEvent.click(screen.getByRole('button', { name: 'Help' }));
    const item = screen.getByRole('menuitem', { name: 'Tour this page' });
    expect(item).toHaveAttribute('aria-disabled', 'true');
    expect(item).toHaveAccessibleDescription('This page has no tour.');
    fireEvent.click(item);
    await settle();
    expect(card()).toBeNull();
  });

  // Walk 2026-12-22, card-3: Settings of the demo shows no control of its
  // tour. The item was on, and a press gave a message and no tour.
  it('turns off Tour this page while the page shows no control of its tour', async () => {
    mount('/config');
    fireEvent.click(screen.getByRole('button', { name: 'Help' }));
    const item = screen.getByRole('menuitem', { name: 'Tour this page' });
    expect(item).toHaveAttribute('aria-disabled', 'true');
    expect(item).toHaveAccessibleDescription('The page does not show the controls of its tour.');
    fireEvent.click(item);
    await settle();
    expect(card()).toBeNull();
    // The page loads its controls while the menu is open: the item comes on.
    const late = document.createElement('div');
    late.setAttribute('data-tour', SETTINGS_TOUR.steps[0].anchor);
    document.body.appendChild(late);
    try {
      await waitFor(() => expect(item).not.toHaveAttribute('aria-disabled'));
      expect(item).not.toHaveAccessibleDescription();
      fireEvent.click(item);
      await settle();
      expect(cardTitle()).toBe(SETTINGS_TOUR.steps[0].title);
    } finally {
      late.remove();
    }
  });

  it('opens the tour of the page and returns the focus to the button on close', async () => {
    mount('/hosts');
    const button = screen.getByRole('button', { name: 'Help' });
    button.focus();
    fireEvent.click(button);
    fireEvent.click(screen.getByRole('menuitem', { name: 'Tour this page' }));
    await settle();
    expect(cardTitle()).toBe(HOSTS_TOUR.steps[0].title);
    act(() => {
      fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
    });
    await settle();
    expect(button).toHaveFocus();
    expect(lastPut().seen.hosts).toBe(HOSTS_TOUR.version);
  });

  it('tours soc-ai from the start: the welcome tour only, and the page tours keep their state', async () => {
    // The owner decided on 2026-10-22: "from the start" replays the welcome
    // tour. It does not reset the page tours and does not clear the opt-out.
    vi.mocked(getMyTours).mockResolvedValue({
      off: true,
      seen: { welcome: WELCOME_TOUR.version, alerts: ALERTS_TOUR.version, hosts: HOSTS_TOUR.version },
    });
    mount('/alerts');
    fireEvent.click(screen.getByRole('button', { name: 'Help' }));
    fireEvent.click(screen.getByRole('menuitem', { name: 'Tour soc-ai from the start' }));
    await settle();
    expect(cardTitle()).toBe(WELCOME_TOUR.steps[0].title);
    for (const call of vi.mocked(putMyTours).mock.calls) {
      expect(call[0].off).toBe(true);
      expect(call[0].seen.alerts).toBe(ALERTS_TOUR.version);
      expect(call[0].seen.hosts).toBe(HOSTS_TOUR.version);
    }
    fireEvent.keyDown(document, { key: 'Escape' });
    await settle();
    const calls = vi.mocked(putMyTours).mock.calls;
    const last = calls.length ? calls[calls.length - 1][0] : undefined;
    expect(last?.off ?? true).toBe(true);
    expect(last?.seen.alerts ?? ALERTS_TOUR.version).toBe(ALERTS_TOUR.version);
    expect(last?.seen.hosts ?? HOSTS_TOUR.version).toBe(HOSTS_TOUR.version);
  });

  it('skips a welcome step whose anchor is missing', async () => {
    mount('/alerts', { welcomeSkip: ['nav'] });
    fireEvent.click(screen.getByRole('button', { name: 'Help' }));
    fireEvent.click(screen.getByRole('menuitem', { name: 'Tour soc-ai from the start' }));
    await settle();
    expect(cardTitle()).toBe(WELCOME_TOUR.steps[1].title);
  });
});
