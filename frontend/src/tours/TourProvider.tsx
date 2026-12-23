import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { ApiError, getMyTours, putMyTours } from '../lib/api';
import { useDemo, useDemoKnown } from '../lib/demo';
import { useToast } from '../lib/toast';
import { useSession } from '../shell/Session';
import { useOptionalShell } from '../shell/ShellContext';
import { type WaitOptions, waitForAnchors } from './anchors';
import { autoStartBlock } from './autoStart';
import { INTRO_CARD, defaultState, markSeen, readBrowserState, sanitizeState, sawNothing, writeBrowserState } from './state';
import type { TourEnd } from './TourOverlay';
import type { Tour, ToursState, TourStep } from './types';

// ---------------------------------------------------------------------------
// The tours of the console: how one opens, where the state lives, and the one
// overlay on screen. The first-visit card is here too.
//
// Triggers
// - No tour starts by itself. The "?" menu opens the tour of the page and the
//   welcome tour. Never two tours at once.
// - A route change ends a page tour and marks nothing. The welcome tour keeps
//   running while its step is in the shell.
// - The first-visit card (IntroCard.tsx) shows once, in place of the
//   automatic tours. It shows to an operator with an empty `seen` map: a
//   record of the card or of any tour keeps it away. Its close marks the card
//   seen. In the demo, its one button also opens the example campaign. The
//   "?" menu shows the card again.
// - autoStartBlock() (autoStart.ts) keeps automated browsers free of the
//   card. The "?" menu still opens a tour there.
//
// The state
// - A signed-in user: GET/PUT /api/v1/me/tours, read on first need. An
//   automated browser that never opens the menu sends no request.
// - Authentication off, the demo, or a 401 from the route: localStorage.
// - A read that fails for another reason: the state is unknown for this
//   visit, so the card does not show and nothing is written.
// ---------------------------------------------------------------------------

export type TourStore = 'server' | 'browser' | 'memory';

// The text of the tours and the overlay load on first need, so they stay out
// of the entry chunk (review 1, C4, src/lib/entryBudget.ts). The first need
// is the check for the first-visit card, or the "?" menu.
type TourContent = typeof import('./content');
type OverlayComponent = (typeof import('./TourOverlay'))['TourOverlay'];
let contentLoad: Promise<TourContent> | null = null;
let loadedContent: TourContent | null = null;
let overlayLoad: Promise<OverlayComponent> | null = null;
let loadedOverlay: OverlayComponent | null = null;
type CardComponent = (typeof import('./IntroCard'))['IntroCard'];
let cardLoad: Promise<CardComponent> | null = null;
let loadedCard: CardComponent | null = null;
/** The text of the tours, loaded once. */
export function loadTourContent(): Promise<TourContent> {
  contentLoad ??= import('./content').then((m) => (loadedContent = m));
  return contentLoad;
}
/** The overlay of a tour, loaded once. */
function loadTourOverlay(): Promise<OverlayComponent> {
  overlayLoad ??= import('./TourOverlay').then((m) => (loadedOverlay = m.TourOverlay));
  return overlayLoad;
}
/** The first-visit card, loaded once. */
function loadIntroCard(): Promise<CardComponent> {
  cardLoad ??= import('./IntroCard').then((m) => (loadedCard = m.IntroCard));
  return cardLoad;
}
/** Load the text, the overlay and the card now. A test calls it, so a tour shows in
 *  the same tick as before the split. */
export function preloadTours(): Promise<void> {
  return Promise.all([loadTourContent(), loadTourOverlay(), loadIntroCard()]).then(() => undefined);
}
/** The id of the welcome tour (content.ts WELCOME_TOUR.id). The route rule
 *  reads it before the text loads. */
export const WELCOME_TOUR_ID = 'welcome';

interface Running {
  tour: Tour;
  /** The path the tour started on. */
  path: string;
  /** Where the focus goes on close. */
  returnFocus: HTMLElement | null;
}

export interface ToursApi {
  /** Null until the state is read. */
  state: ToursState | null;
  store: TourStore | null;
  /** The tour on screen, or null. */
  running: Tour | null;
  /** The tour of the current page, or undefined. */
  pageTour: Tour | undefined;
  /** Read the state now, when it is not read yet. */
  ensureLoaded: () => void;
  /** Open the tour of the current page. */
  startPageTour: (returnFocus?: HTMLElement | null) => void;
  /** Open the welcome tour. */
  startFromBeginning: (returnFocus?: HTMLElement | null) => void;
  /** Show the first-visit card again. */
  showIntroCard: (returnFocus?: HTMLElement | null) => void;
}

const Ctx = createContext<ToursApi | null>(null);

/** The tours, or null outside a TourProvider. */
export function useTours(): ToursApi | null {
  return useContext(Ctx);
}

/** How long a tour waits for its anchors. The menu opens a tour, so the page
 *  is already on screen. */
export const DEFAULT_WAIT: WaitOptions = { pollMs: 100, settleMs: 0, maxMs: 1500 };

function isAuthFailure(err: unknown): boolean {
  return err instanceof ApiError && (err.status === 401 || err.status === 403);
}

const MARKS_SEEN: ReadonlySet<TourEnd> = new Set(['done', 'skipped', 'closed']);

export function TourProvider({
  children,
  wait = DEFAULT_WAIT,
}: {
  children: ReactNode;
  wait?: WaitOptions;
}) {
  const { pathname, search } = useLocation();
  const navigate = useNavigate();
  const session = useSession();
  const demo = useDemo();
  const demoKnown = useDemoKnown();
  const shell = useOptionalShell();
  const { toast } = useToast();

  const [state, setState] = useState<ToursState | null>(null);
  const [store, setStore] = useState<TourStore | null>(null);
  const [running, setRunning] = useState<Running | null>(null);

  const stateRef = useRef(state);
  stateRef.current = state;
  const storeRef = useRef(store);
  storeRef.current = store;
  const runningRef = useRef(running);
  runningRef.current = running;
  const pathRef = useRef(pathname);
  pathRef.current = pathname;
  // The tab of a page with tabs is in the address. Each tab has its own tour.
  const searchRef = useRef(search);
  searchRef.current = search;
  const stepRef = useRef<TourStep | null>(null);
  const loading = useRef<Promise<void> | null>(null);
  const writes = useRef<Promise<unknown>>(Promise.resolve());
  // The tour that waits for its anchors.
  const pending = useRef<{ cancel: () => void } | null>(null);

  const [content, setContent] = useState<TourContent | null>(() => loadedContent);
  const [Overlay, setOverlay] = useState<OverlayComponent | null>(() => loadedOverlay);
  const [Card, setCard] = useState<CardComponent | null>(() => loadedCard);
  const pageTour = content?.pageTourFor(pathname, search);

  // The state is read on first need: the first-visit card, the menu, or the
  // end of a tour. A need before /me answers waits for it.
  const [wanted, setWanted] = useState(false);
  const ensureLoaded = useCallback(() => setWanted(true), []);
  const loaded = useRef<{ promise: Promise<void>; resolve: () => void } | null>(null);
  if (!loaded.current) {
    let resolve: () => void = () => {};
    const promise = new Promise<void>((r) => {
      resolve = r;
    });
    loaded.current = { promise, resolve };
  }

  // The text of the tours loads with the first need of the state.
  useEffect(() => {
    if (!wanted) return;
    let alive = true;
    void loadTourContent().then((c) => {
      if (alive) setContent(c);
    });
    void loadTourOverlay().then((o) => {
      if (alive) setOverlay(() => o);
    });
    void loadIntroCard().then((c) => {
      if (alive) setCard(() => c);
    });
    return () => {
      alive = false;
    };
  }, [wanted]);

  useEffect(() => {
    // The demo keeps the state in the browser, so the read waits for the answer.
    if (!wanted || !demoKnown || loading.current || session.status !== 'ready') return;
    const done = (where: TourStore, value: ToursState) => {
      storeRef.current = where;
      stateRef.current = value;
      setStore(where);
      setState(value);
      loaded.current?.resolve();
    };
    loading.current = (async () => {
      if (demo || session.me?.signed_in === false) {
        done('browser', readBrowserState());
        return;
      }
      try {
        done('server', sanitizeState(await getMyTours()));
      } catch (err) {
        if (isAuthFailure(err)) {
          done('browser', readBrowserState());
          return;
        }
        // Unknown for this visit. Tours open from the menu, and nothing is
        // written over a state the read could not fetch.
        done('memory', defaultState());
      }
    })();
  }, [wanted, session.status, session.me, demo, demoKnown]);

  /** Run once the state is read and the text of the tours is loaded. */
  const afterLoad = useCallback(
    (fn: (c: TourContent) => void) => {
      ensureLoaded();
      // With the text in hand, one step after the state read, as before the
      // split.
      const ready = loadedContent;
      if (ready) void loaded.current?.promise.then(() => fn(ready));
      else void Promise.all([loaded.current?.promise, loadTourContent()]).then(([, c]) => fn(c));
    },
    [ensureLoaded],
  );

  const commit = useCallback((next: ToursState) => {
    setState(next);
    stateRef.current = next;
    if (storeRef.current === 'browser') {
      writeBrowserState(next);
    } else if (storeRef.current === 'server') {
      const op = () => putMyTours(next);
      const run = writes.current.then(op, op);
      writes.current = run.catch(() => undefined);
    }
  }, []);

  /** Open a tour on purpose. A tour with no anchor on the page says so. */
  const openNow = useCallback(
    (tour: Tour, returnFocus: HTMLElement | null) => {
      const path = pathRef.current;
      setRunning(null);
      const w = waitForAnchors(tour, wait);
      pending.current?.cancel();
      pending.current = w;
      void w.done.then((ok) => {
        pending.current = null;
        if (pathRef.current !== path) return;
        if (ok) setRunning({ tour, path, returnFocus });
        else
          toast({
            message: 'The tour found nothing to show on this page. Try again when the page has loaded.',
            tone: 'info',
          });
      });
    },
    [wait, toast],
  );

  const startPageTour = useCallback(
    (returnFocus: HTMLElement | null = null) => {
      ensureLoaded();
      void loadTourContent().then((c) => {
        const tour = c.pageTourFor(pathRef.current, searchRef.current);
        if (tour) openNow(tour, returnFocus);
      });
    },
    [ensureLoaded, openNow],
  );

  // "Tour soc-ai from the start" replays the welcome tour only. The page tours
  // keep their seen state (owner decision 2026-10-22).
  const startFromBeginning = useCallback(
    (returnFocus: HTMLElement | null = null) => {
      afterLoad((c) => {
        openNow(c.WELCOME_TOUR, returnFocus);
      });
    },
    [afterLoad, openNow],
  );

  const onEnd = useCallback(
    (how: TourEnd) => {
      const cur = runningRef.current;
      setRunning(null);
      runningRef.current = null;
      stepRef.current = null;
      if (!cur) return;
      if (!MARKS_SEEN.has(how)) return;
      // A tour opened from the menu can end before the first read lands.
      afterLoad(() => {
        const base = stateRef.current ?? defaultState();
        const next = markSeen(base, cur.tour);
        if (next !== base) commit(next);
      });
    },
    [afterLoad, commit],
  );

  const onStep = useCallback((step: TourStep) => {
    stepRef.current = step;
  }, []);

  // The first-visit card: once, in place of the automatic tours. An operator
  // who turned the tours off in an earlier release does not get it. The state
  // read waits for the demo answer, so the card opens in its final form.
  const cardDue =
    !running &&
    session.status === 'ready' &&
    !!state &&
    !!content &&
    !state.off &&
    store !== 'memory' &&
    sawNothing(state) &&
    !autoStartBlock();

  // "About soc-ai" in the "?" menu shows the card again, also to an operator
  // who saw it. The press waits for the state read, so the card has its final
  // form for the demo.
  const [asked, setAsked] = useState<{ returnFocus: HTMLElement | null } | null>(null);
  const showIntroCard = useCallback(
    (returnFocus: HTMLElement | null = null) => afterLoad(() => setAsked({ returnFocus })),
    [afterLoad],
  );

  const closeCard = useCallback(() => {
    setAsked(null);
    const base = stateRef.current ?? defaultState();
    const next = markSeen(base, INTRO_CARD);
    if (next !== base) commit(next);
  }, [commit]);
  // A palette that opened before the card keeps the keyboard. The card shows
  // when the palette closes. The open card stops the keys of the palette.
  const showCard = (cardDue || asked !== null) && Card !== null && !shell?.paletteOpen;
  const openExample = useCallback(() => {
    closeCard();
    if (loadedContent) navigate(loadedContent.DEMO_EXAMPLE_PATH);
  }, [closeCard, navigate]);

  // Route changes: a page tour ends and marks nothing. The welcome tour keeps
  // running while its step is in the shell.
  useEffect(() => {
    const cur = runningRef.current;
    if (cur && cur.path !== pathname) {
      const isWelcome = cur.tour.id === WELCOME_TOUR_ID;
      const scope = stepRef.current?.scope ?? (isWelcome ? 'shell' : 'page');
      if (!isWelcome || scope === 'page') onEnd('interrupted');
      else setRunning({ ...cur, path: pathname });
    }
  }, [pathname, onEnd]);

  // Count a running tour into the shell's modal stack, so page key layers
  // disarm, and nothing else starts by itself over it.
  const pushModal = shell?.pushModal;
  const popModal = shell?.popModal;
  const isRunning = running !== null;
  useEffect(() => {
    if (!isRunning || !pushModal || !popModal) return;
    pushModal();
    return () => popModal();
  }, [isRunning, pushModal, popModal]);

  // The first-visit card needs the state. An automated browser reads nothing
  // until it opens the menu.
  useEffect(() => {
    if (session.status === 'ready' && !autoStartBlock()) ensureLoaded();
  }, [session.status, ensureLoaded]);

  // A wait still running when the provider unmounts.
  useEffect(() => () => pending.current?.cancel(), []);

  const value = useMemo<ToursApi>(
    () => ({
      state,
      store,
      running: running?.tour ?? null,
      pageTour,
      ensureLoaded,
      startPageTour,
      startFromBeginning,
      showIntroCard,
    }),
    [state, store, running, pageTour, ensureLoaded, startPageTour, startFromBeginning, showIntroCard],
  );

  return (
    <Ctx.Provider value={value}>
      {children}
      {showCard && <Card demo={demo} onExample={openExample} onClose={closeCard} returnFocus={asked?.returnFocus} />}
      {running && Overlay && (
        <Overlay
          key={`${running.tour.id}`}
          tour={running.tour}
          onEnd={onEnd}
          onStep={onStep}
          returnFocus={running.returnFocus}
        />
      )}
    </Ctx.Provider>
  );
}
