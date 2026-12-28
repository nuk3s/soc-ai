// SS-18: each screen of the console gives the page form of a failed load. A
// screen without it shows one thin line on an empty page.
import { describe, expect, it } from 'vitest';
import source from './App.tsx?raw';

describe('the screens of App', () => {
  it('load through lazyScreen, which gives the page form', () => {
    const screens = source.match(/=> import\('\.\/screens\//g) ?? [];
    const withForm = source.match(/= lazyScreen\(\(\) => import\('\.\/screens\//g) ?? [];
    expect(screens.length).toBeGreaterThan(17);
    expect(withForm).toHaveLength(screens.length);
    expect(source).toContain('lazyWithReload(importer, PageFailed)');
  });
});
