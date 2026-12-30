// The happy-dom environment of vitest, loaded from one bundled file.
//
// setup() repeats vitest's own happy-dom environment (vitest 3.2.7). The one
// difference is the source of happy-dom: the bundle of testBundles.ts and
// not the package with its 600 modules. Compare the two when vitest or
// happy-dom changes its major version.
import { pathToFileURL } from 'node:url';
import type { Environment } from 'vitest/environments';
import { populateGlobal } from 'vitest/environments';

interface Options {
  happyDomBundle: string;
  happyDOM?: { url?: string; settings?: Record<string, unknown> };
}

export default {
  name: 'happy-dom',
  transformMode: 'web',
  async setup(global, options) {
    const { happyDomBundle, happyDOM = {} } = options as Options;
    const { GlobalWindow } = (await import(
      /* @vite-ignore */ pathToFileURL(happyDomBundle).href
    )) as typeof import('happy-dom');
    const win = new GlobalWindow({
      ...happyDOM,
      console: global.console,
      url: happyDOM.url ?? 'http://localhost:3000',
      settings: { ...happyDOM.settings, disableErrorCapturing: true } as never,
    });
    const { keys, originals } = populateGlobal(global, win, {
      bindFunctions: true,
      additionalKeys: ['Request', 'Response', 'MessagePort', 'fetch'],
    });
    return {
      async teardown(global) {
        await win.happyDOM.abort();
        win.close();
        keys.forEach((key) => delete global[key]);
        originals.forEach((v, k) => (global[k] = v));
      },
    };
  },
} satisfies Environment;
