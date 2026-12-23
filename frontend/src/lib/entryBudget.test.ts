// The size budget of the entry chunk (review 1, C4). The build fails when the
// entry chunk grows over the limit. The vendor chunk holds React, React DOM
// and the router.
import { describe, expect, it } from 'vitest';
import { ENTRY_CHUNK_LIMIT_BYTES, entryBudget, entryOverBudget, utf8Bytes, vendorChunk } from './entryBudget';

describe('the entry budget', () => {
  it('names an entry chunk over the limit, and no other chunk', () => {
    const bundle = {
      'index.js': { type: 'chunk' as const, fileName: 'assets/index.js', isEntry: true, code: 'x'.repeat(11) },
      'big.js': { type: 'chunk' as const, fileName: 'assets/big.js', isEntry: false, code: 'x'.repeat(99) },
      'a.css': { type: 'asset' as const, fileName: 'assets/a.css' },
    };
    const over = entryOverBudget(bundle, 10);
    expect(over).toHaveLength(1);
    expect(over[0]).toContain('assets/index.js holds 11 bytes, over the limit of 10 bytes');
    // NEGATIVE CONTROL: at the limit the entry fits.
    expect(entryOverBudget(bundle, 11)).toEqual([]);
  });

  it('fails the build in the hook of the plugin', () => {
    const plugin = entryBudget(5);
    const bundle = { 'i.js': { type: 'chunk' as const, fileName: 'i.js', isEntry: true, code: '123456' } };
    expect(() => plugin.writeBundle({}, bundle)).toThrow(/over the limit of 5 bytes/);
    expect(() => entryBudget(6).writeBundle({}, bundle)).not.toThrow();
  });

  it('counts the bytes of UTF-8', () => {
    expect(utf8Bytes('abc')).toBe(3);
    expect(utf8Bytes('·')).toBe(2);
    expect(utf8Bytes('⌘')).toBe(3);
    expect(utf8Bytes('𝔸')).toBe(4);
  });

  it('holds the limit under the size of the entry before the split', () => {
    // 639,200 bytes at 694d68ec. The owner question on the target stays open.
    expect(ENTRY_CHUNK_LIMIT_BYTES).toBeLessThan(639_200);
  });

  it('puts React, React DOM and the router in the vendor chunk, and nothing else', () => {
    expect(vendorChunk('/w/node_modules/react/index.js')).toBe('vendor-react');
    expect(vendorChunk('/w/node_modules/react-dom/client.js')).toBe('vendor-react');
    expect(vendorChunk('/w/node_modules/react-router/dist/index.mjs')).toBe('vendor-react');
    expect(vendorChunk('/w/node_modules/react-router-dom/dist/index.mjs')).toBe('vendor-react');
    expect(vendorChunk('/w/node_modules/scheduler/index.js')).toBe('vendor-react');
    expect(vendorChunk('/w/node_modules/lucide-react/dist/esm/icons/x.js')).toBeUndefined();
    expect(vendorChunk('/w/node_modules/react-markdown/index.js')).toBeUndefined();
    expect(vendorChunk('/w/src/shell/Topbar.tsx')).toBeUndefined();
  });
});
