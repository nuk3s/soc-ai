// The demo flag came from the async /demo-status probe only, so the first render
// of a list page took the default window of 24 hours and moved to 30 days a
// moment later (outside review 2, A5). The server now marks the page of the
// demo, and the flag is true at the first render.
import { renderHook } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { pageIsDemo, useDemoStatus } from './demo';
import type { DemoStatus } from './demo';

function mark(on: boolean) {
  document.head.querySelector('meta[name="soc-ai-demo"]')?.remove();
  if (!on) return;
  const meta = document.createElement('meta');
  meta.setAttribute('name', 'soc-ai-demo');
  meta.setAttribute('content', 'true');
  document.head.appendChild(meta);
}

afterEach(() => {
  mark(false);
  vi.unstubAllGlobals();
});

describe('the demo mark of the page', () => {
  it('makes the demo flag true at the first render, before the probe answers', () => {
    mark(true);
    vi.stubGlobal('fetch', vi.fn(() => new Promise(() => {})));
    const seen: DemoStatus[] = [];
    renderHook(() => {
      const demo = useDemoStatus();
      seen.push(demo);
      return demo;
    });
    expect(pageIsDemo()).toBe(true);
    expect(seen[0]).toBe(true);
  });

  it('leaves the flag unknown on a page with no mark until the probe answers', () => {
    vi.stubGlobal('fetch', vi.fn(() => new Promise(() => {})));
    const { result } = renderHook(() => useDemoStatus());
    expect(pageIsDemo()).toBe(false);
    expect(result.current).toBeNull();
  });
});
