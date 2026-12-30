// Bundles of the test libraries, written once by vitest's global setup.
//
// Each test file runs in a new worker, so each file loads happy-dom and the
// testing library again. They ship as about 800 small modules, and a large
// part of the time of a short test file was the load of those modules. The
// bundles hold the same code in a few files. The isolation does not change:
// each worker still evaluates its own copy.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { mkdir, rename, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const here = fileURLToPath(import.meta.url);
const frontend = join(dirname(here), '..', '..');

// The lock file names each version, and this file holds the options. A change
// of one of them makes a new folder.
const key = createHash('sha256')
  .update(readFileSync(join(frontend, 'package-lock.json')))
  .update(readFileSync(here))
  .digest('hex')
  .slice(0, 16);
const folder = join(frontend, 'node_modules', '.cache', 'soc-ai-tests', key);

const LIBRARIES = {
  dom: '@testing-library/dom',
  react: '@testing-library/react',
  'user-event': '@testing-library/user-event',
  'jest-dom': '@testing-library/jest-dom/vitest',
};

/** The file that src/test/happyDomEnvironment.ts loads. */
export const happyDomBundle = join(folder, 'happy-dom.mjs');

/** The import names of the testing library, each one led to its bundle. */
export const testingLibraryAlias = Object.entries(LIBRARIES).map(([name, id]) => ({
  find: new RegExp(`^${id}$`),
  replacement: join(folder, `${name}.mjs`),
}));

interface Esbuild {
  build(options: Record<string, unknown>): Promise<unknown>;
}

export default async function writeTestBundles(): Promise<void> {
  if (existsSync(folder)) return;
  // esbuild is a dependency of Vite and not of the console, so Vite's own
  // resolution finds it.
  const esbuild = createRequire(require.resolve('vite'))('esbuild') as Esbuild;
  const scratch = `${folder}.${process.pid}.tmp`;
  const options = {
    outdir: scratch,
    absWorkingDir: frontend,
    outExtension: { '.js': '.mjs' },
    bundle: true,
    format: 'esm',
    target: 'node20',
    platform: 'node',
    // The DOM matchers and the printer of a failed test read the name of a
    // class, such as HTMLElement. The bundler must not rename one.
    keepNames: true,
    logLevel: 'error',
    banner: {
      js: "import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);",
    },
  };
  await mkdir(scratch, { recursive: true });
  try {
    await esbuild.build({ ...options, entryPoints: { 'happy-dom': 'happy-dom' } });
    await esbuild.build({
      ...options,
      entryPoints: LIBRARIES,
      // One copy of @testing-library/dom for the four entries: render() of the
      // React library sets the act() wrapper that user-event reads.
      splitting: true,
      // The ES builds, because a CommonJS entry loses its named exports.
      mainFields: ['module', 'main'],
      // The console and the runner must stay the same instances.
      external: ['react', 'react-dom', 'vitest'],
    });
    // Two runs can start at the same time. A rename shows each a whole folder,
    // and the second one keeps the folder of the first.
    await rename(scratch, folder).catch((error: unknown) => {
      if (!existsSync(folder)) throw error;
    });
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
}
