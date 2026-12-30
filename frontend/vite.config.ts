// vitest/config re-exports Vite's defineConfig with the `test` key typed, so
// one file configures both the build and the unit-test runner (Vite 5 idiom).
import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'
import { entryBudget, vendorChunk } from './src/lib/entryBudget'
import { filesThatSetTheZone } from './src/test/filesThatSetTheZone'
import { happyDomBundle, testingLibraryAlias } from './src/test/testBundles'

// The SPA is served under /app by FastAPI (parallel to the legacy /ui during
// migration), so `base` makes built asset URLs absolute under /app/. The dev
// server also serves under /app/.
//
// The dev proxy lets `npm run dev` talk to a real backend: set VITE_API_PROXY to
// your soc-ai origin (e.g. https://soc-ai.example:8443). If the backend has
// API_AUTH_REQUIRED on, also set VITE_API_TOKEN so api.ts sends a bearer.
// Defaults to same-origin (no cross-origin proxy) so no host is baked in.
const apiTarget = process.env.VITE_API_PROXY || 'https://127.0.0.1:8443'

// https://vite.dev/config/
export default defineConfig(({ mode }) => ({
  base: '/app/',
  // The entry budget fails the build when the entry chunk grows over its
  // limit (src/lib/entryBudget.ts, review 1 C4).
  plugins: [react(), entryBudget()],
  build: {
    rollupOptions: {
      output: {
        // React, React DOM and the router in one vendor chunk. It changes
        // only with a dependency, so the browser keeps it across deploys.
        manualChunks: vendorChunk,
      },
    },
  },
  server: {
    proxy: {
      '/api': { target: apiTarget, changeOrigin: true, secure: false },
    },
  },
  test: {
    // happy-dom over jsdom, deliberately: jsdom implements the WHATWG
    // LegacyUnforgeable Location (window.location and location.reload are
    // non-configurable — verified on jsdom 26), so the reload-on-stale-chunk
    // path in lazyWithReload/ErrorBoundary cannot be stubbed under jsdom at
    // all. happy-dom's location is configurable (mockable) and the runner is
    // faster; none of our components need jsdom-only APIs.
    //
    // The environment is vitest's own happy-dom environment, loaded from one
    // bundled file that the global setup writes (src/test/testBundles.ts).
    environment: './src/test/happyDomEnvironment.ts',
    globalSetup: './src/test/testBundles.ts',
    alias: testingLibraryAlias,
    environmentOptions: {
      happyDomBundle,
      happyDOM: {
        // Script/CSS file loading is (rightly) off in tests, but happy-dom
        // reports each refused load as a console error. useUpdateCheck's tests
        // must insert a real `<script type=module src=/app/assets/…>` (the
        // hook reads it from the DOM), so treat refused loads as silent
        // successes instead of stderr noise.
        settings: {
          handleDisabledFileLoadingAsSuccess: true,
          // A click on a target="_blank" link opens a page, and happy-dom loads
          // its address with a real request that the fetch stub of setup.ts
          // does not see. The new page keeps its URL and requests nothing.
          navigation: { disableChildPageNavigation: true },
        },
      },
    },
    // loadedScheduler.ts does nothing outside `npm run test:loaded` (vitest
    // mode "loaded"). It must load before setup.ts loads React.
    setupFiles: ['./src/test/loadedScheduler.ts', './src/test/setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
    // MUST stay above setup.ts's asyncUtilTimeout (5000). Both were 5000, so
    // RTL's findBy wait and vitest's own deadline expired on the same tick:
    // under CI contention the runner killed the test at the instant the wait
    // would have resolved, surfacing as a bare "Test timed out in 5000ms" with
    // no assertion — the Dashboard.generalChat "flake" that blocked three
    // pipelines. A test may now use its full wait and still have room to fail
    // with a real message.
    testTimeout: 15_000,
    // Each test file runs in a new worker thread. A thread starts faster than a
    // process and isolates a file in the same way: its own globals, modules
    // and copy of process.env. One difference counts here: a write of
    // process.env.TZ moves the clock of a process and does nothing in a
    // thread. The files that write it run in a process.
    pool: 'threads',
    poolMatchGlobs: mode === 'production' ? [] : filesThatSetTheZone().map((file) => [file, 'forks']),
    // `npm test` runs test files on half of the CPUs, so each worker has a CPU
    // of its own and the runner has one too. It proves the suite in the order
    // of a machine that is not busy. `npm run test:loaded` takes all CPUs but
    // one and proves the order of a busy machine.
    //
    // Until 2026-12-28 `npm test` ran one file at a time. Some suites read real
    // timers (the Alerts focus guard after a re-sort, the hop of the Dashboard
    // chat from send to reply), and at 76 files they failed next to parallel
    // workers. The loaded mode has since found those tests that read too
    // early, and they now wait for the state. Do not hide a new failure with a
    // return to one worker: find the read that is too early.
    maxWorkers: mode === 'loaded' ? undefined : '50%',
  },
}))
