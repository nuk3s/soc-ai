// The size budget of the entry chunk of the console (review 1, C4).
//
// The entry chunk is the script that every visit downloads before the first
// page shows. It was 639 kB at 694d68ec, with React, the router, the tour
// text, the command palette and the chat panel in it. The build now fails
// when the entry chunk grows over the limit below. The limit sits just above
// the size after the split, so a new eager import shows up in review.
// Raise it only with a reason in the commit.
//
// The vendor chunk (React, React DOM and the router) is apart, so a deploy
// that changes the console keeps the vendor chunk in the browser cache.

/** The most bytes the entry chunk may hold, before gzip. */
export const ENTRY_CHUNK_LIMIT_BYTES = 330_000;

/** The modules of the vendor chunk: React, React DOM, the scheduler of
 *  React and the router. */
export function vendorChunk(id: string): string | undefined {
  if (!id.includes('/node_modules/')) return undefined;
  return /\/node_modules\/(react|react-dom|scheduler|react-router|react-router-dom|@remix-run\/router)\//.test(id)
    ? 'vendor-react'
    : undefined;
}

/** The size of a text in UTF-8 bytes. */
export function utf8Bytes(text: string): number {
  let n = 0;
  for (const ch of text) {
    const c = ch.codePointAt(0) ?? 0;
    n += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
  }
  return n;
}

/** The part of a Rollup output item that the check reads. */
export interface BundleItem {
  type: 'chunk' | 'asset';
  fileName: string;
  isEntry?: boolean;
  code?: string;
}

/** One sentence for each entry chunk over the limit. Empty when each fits. */
export function entryOverBudget(bundle: Record<string, BundleItem>, limit: number): string[] {
  const out: string[] = [];
  for (const item of Object.values(bundle)) {
    if (item.type !== 'chunk' || !item.isEntry) continue;
    const size = utf8Bytes(item.code ?? '');
    if (size > limit) {
      out.push(
        `The entry chunk ${item.fileName} holds ${size} bytes, over the limit of ${limit} bytes ` +
          '(src/lib/entryBudget.ts). Load the new code on first use, or raise the limit with a reason.',
      );
    }
  }
  return out;
}

/** The Vite plugin: the build fails when the entry chunk is over the limit. */
export function entryBudget(limit: number = ENTRY_CHUNK_LIMIT_BYTES) {
  return {
    name: 'soc-ai-entry-budget',
    apply: 'build' as const,
    enforce: 'post' as const,
    // writeBundle reads the code as the file holds it, after Vite writes the
    // preload list into the entry chunk.
    writeBundle(_options: unknown, bundle: Record<string, BundleItem>) {
      const over = entryOverBudget(bundle, limit);
      if (over.length > 0) throw new Error(over.join('\n'));
    },
  };
}
