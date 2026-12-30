// Shared vitest setup (wired via `test.setupFiles` in vite.config.ts).
//
// - jest-dom's /vitest entry registers the DOM matchers on vitest's `expect`
//   AND module-augments vitest's Assertion type, so `toBeInTheDocument()` etc.
//   typecheck everywhere (this file is inside tsconfig.app.json's `src`
//   include, which is what makes the augmentation program-wide).
// - Explicit RTL cleanup: we run with `globals: false` (explicit imports keep
//   test files honest), and RTL only auto-registers its afterEach cleanup when
//   test globals exist — so without this, mounted trees leak across tests.
import '@testing-library/jest-dom/vitest';
import { cleanup, configure } from '@testing-library/react';
import { setImmediate as nodeSetImmediate } from 'node:timers';
import { isMainThread } from 'node:worker_threads';
import { afterEach, beforeEach, vi } from 'vitest';

// Held at load, so a fake clock or the loaded mode does not replace it.
const turnOfTheLoop = nodeSetImmediate;

// The zone at the start of the file, for the check in afterEach.
const zoneAtStart = process.env.TZ;

// The console runs React Router 7 with `useTransitions={false}` (src/main.tsx),
// so a location update is synchronous as it was in React Router 6. Every
// MemoryRouter of the tests gets the same setting, so a test sees the router
// that the console runs. A test file that mocks react-router-dom itself and
// spreads importOriginal gets the plain MemoryRouter.
vi.mock('react-router-dom', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-router-dom')>();
  const { createElement } = await import('react');
  function MemoryRouter(props: Parameters<typeof actual.MemoryRouter>[0]) {
    return createElement(actual.MemoryRouter, { useTransitions: false, ...props });
  }
  return { ...actual, MemoryRouter };
});

// findBy*/waitFor default to 1000ms, which a loaded run can miss on a single
// state hop. 5s is the working bound; it MUST stay below vite.config.ts's
// testTimeout (15s) with margin. When the two were equal the runner killed the
// test at the instant the wait expired, so every failure read as a bare "Test
// timed out" with no assertion — the gap is what turns a miss into a readable
// "unable to find element", which is how the flake below was finally diagnosed
// instead of guessed at. Raising this further does NOT help: the real cause was
// worker starvation, so vite.config.ts bounds the workers of `npm test`.
configure({ asyncUtilTimeout: 5000 });

// Default fetch for every test: reject, loudly and instantly. Spread-
// importOriginal api mock factories keep the REAL implementation for any
// function they omit, so a screen that calls an omitted function fetches
// against ::1:3000 for real — a latency race that only fails under load
// (the Dashboard.generalChat flake, da26d74). This guard turns that class
// of gap into a deterministic, named failure. Registered here (setupFiles
// hooks run first), so a test file's own `vi.stubGlobal('fetch', ...)` in
// its beforeEach still wins.
beforeEach(() => {
  vi.stubGlobal(
    'fetch',
    (input: RequestInfo | URL, init?: RequestInit) =>
      Promise.reject(
        new Error(
          `Unmocked network call in test: ${init?.method ?? 'GET'} ${String(input)} — ` +
            'add the api function to your vi.mock("../lib/api") factory ' +
            'or vi.stubGlobal("fetch", ...) in this suite.',
        ),
      ),
  );
});

afterEach(async () => {
  cleanup();
  vi.unstubAllGlobals();
  // A read that a component starts after its test ended, such as the scope
  // read of an ack row or a page read in a later microtask, met the real
  // fetch of happy-dom. The run then printed "ECONNREFUSED 127.0.0.1:3000"
  // (round 2 integration, point 4). Between two tests the fetch refuses at
  // once, with no network call. The next beforeEach stubs it again.
  vi.stubGlobal('fetch', () => Promise.reject(new Error('A read after the end of a test.')));
  // The receipts of Needs you last for the browser session
  // (lib/sessionReceipts.ts). One test file is one session, so a receipt of
  // one test showed in the fold of the next test. A test file that runs in
  // node has no storage.
  if (typeof sessionStorage !== 'undefined') {
    for (let i = sessionStorage.length - 1; i >= 0; i--) {
      const k = sessionStorage.key(i);
      if (k?.startsWith('soc-ai.needsYou.decided.')) sessionStorage.removeItem(k);
    }
  }
  // A write of process.env.TZ changes no clock in a worker thread, so a test of
  // a zone would pass there and prove nothing.
  if (!isMainThread && process.env.TZ !== zoneAtStart) {
    throw new Error(
      'This test set process.env.TZ in a worker thread, where it has no effect. ' +
        'Write it in the test file itself: src/test/filesThatSetTheZone.ts then runs the file in a process.',
    );
  }
  // One turn of the event loop. vitest awaits only microtasks between two
  // synchronous tests, so the worker of a file with many of them never read
  // the runner's answers. After 60 seconds the run then failed with
  // "[vitest-worker]: Timeout calling onTaskUpdate" and no failed test. A
  // loaded machine stretches a file to that length.
  await new Promise<void>((resolve) => {
    turnOfTheLoop(() => resolve());
  });
});
