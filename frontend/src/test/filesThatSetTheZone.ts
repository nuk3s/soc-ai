// The test files that write process.env.TZ. vite.config.ts runs them in a
// process, because the write changes no clock in a worker thread. The list
// comes from the text of the files, so a new file needs no entry.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const src = fileURLToPath(new URL('..', import.meta.url));

/** One glob for each file: its full path, with the marks of a glob escaped. A
 *  glob that starts with two stars finds no file under a folder with a dot name,
 *  such as .worktrees. */
export function filesThatSetTheZone(): string[] {
  return readdirSync(src, { recursive: true, encoding: 'utf8' })
    .filter((file) => /\.test\.tsx?$/.test(file))
    .map((file) => join(src, file))
    .filter((file) => /process\.env\.TZ\s*=[^=]/.test(readFileSync(file, 'utf8')))
    .map((file) => file.replace(/[\\*?+@!(){}[\]]/g, '\\$&'));
}
