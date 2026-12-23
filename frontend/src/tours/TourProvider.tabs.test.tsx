// The tour of a tab (design refresh review, R13 and R41).
//
// The Hunt Console renders one tab at a time, and the tab is in the address.
// One tour for the page skipped the steps of the other tabs, and its end
// marked the tour seen. Each tab now has its own tour, and the provider picks
// the tour of the tab on screen.
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getMe: vi.fn(),
  getMyTours: vi.fn(),
  putMyTours: vi.fn(),
}));

import { getMe, getMyTours, putMyTours } from '../lib/api';
import { ToastProvider } from '../lib/toast';
import { SessionProvider } from '../shell/Session';
import { ShellProvider } from '../shell/ShellContext';
import type { WaitOptions } from './anchors';
import { HUNTS_TAB_ANALYTICS_TOUR, HUNTS_TAB_HUNTS_TOUR, HUNTS_TOUR, WELCOME_TOUR } from './content';
import { HelpMenu } from './HelpMenu';
import { allowTourAutoStartInTests, resetTourAutoStartForTests } from './testing';
import { TourProvider, preloadTours } from './TourProvider';
import type { ToursState } from './types';

const FAST: WaitOptions = { pollMs: 5, settleMs: 0, maxMs: 60 };

/** The anchors of the Hunt Console: the header on each tab, and the panel of
 *  the tab in the address. */
function HuntConsole() {
  const tab = new URLSearchParams(useLocation().search).get('tab') ?? 'leads';
  const anchors = ['hunts-header', 'time-filter', 'hunts-tabs'];
  if (tab === 'leads') anchors.push('hunts-leads');
  if (tab === 'hunts') anchors.push('grid-gap', 'hunts-list');
  if (tab === 'analytics') anchors.push('hunts-hits');
  return (
    <>
      {anchors.map((a) => (
        <div key={a} data-tour={a}>
          {a}
        </div>
      ))}
    </>
  );
}

function mount(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <ShellProvider>
        <ToastProvider>
          <SessionProvider>
            <TourProvider wait={FAST}>
              <HelpMenu />
              <Routes>
                <Route path="/hunts" element={<HuntConsole />} />
              </Routes>
            </TourProvider>
          </SessionProvider>
        </ToastProvider>
      </ShellProvider>
    </MemoryRouter>,
  );
}

const settle = () =>
  act(async () => {
    await new Promise((r) => setTimeout(r, 120));
  });
const card = () => screen.queryByRole('dialog');
const cardTitle = () => {
  const id = card()?.getAttribute('aria-labelledby');
  return id ? document.getElementById(id)?.textContent : undefined;
};
const lastPut = (): ToursState => {
  const calls = vi.mocked(putMyTours).mock.calls;
  return calls[calls.length - 1][0];
};

/** Press Next until the tour ends with Done, and count the steps shown. */
async function finish(): Promise<number> {
  let shown = 1;
  for (let i = 0; i < 10; i++) {
    const done = screen.queryByRole('button', { name: 'Done' });
    if (done) {
      fireEvent.click(done);
      break;
    }
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    shown += 1;
  }
  await settle();
  return shown;
}

// The text and the overlay of the tours load on first need (review 1, C4).
// The tests load them once, so a tour shows in the same tick as before.
beforeAll(() => preloadTours());

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  vi.mocked(getMe).mockResolvedValue({ username: 'admin', role: 'admin', status: '', signed_in: true });
  vi.mocked(putMyTours).mockImplementation(async (s) => s);
});

afterEach(() => {
  cleanup();
  resetTourAutoStartForTests();
  vi.clearAllMocks();
});

/** Open the tour of the page from the "?" menu, the one way to open it. */
async function openPageTour() {
  fireEvent.click(screen.getByRole('button', { name: 'Help' }));
  fireEvent.click(screen.getByRole('menuitem', { name: /Tour this page/ }));
  await settle();
}

describe('the tour of a tab', () => {
  beforeEach(() => {
    allowTourAutoStartInTests();
    vi.mocked(getMyTours).mockResolvedValue({ off: false, seen: { welcome: WELCOME_TOUR.version } });
  });

  it.each([
    ['/hunts', HUNTS_TOUR],
    ['/hunts?tab=hunts', HUNTS_TAB_HUNTS_TOUR],
    ['/hunts?tab=analytics', HUNTS_TAB_ANALYTICS_TOUR],
  ] as const)('opens the tour of %s and shows each of its steps', async (path, tour) => {
    mount(path);
    await settle();
    // No tour starts by itself on the first visit to a tab.
    expect(card()).toBeNull();
    await openPageTour();
    expect(cardTitle()).toBe(tour.steps[0].title);
    expect(await finish()).toBe(tour.steps.length);
    expect(lastPut().seen[tour.id]).toBe(tour.version);
  });
});
