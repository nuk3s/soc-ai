// The wordmark uses a role of the type scale. About set it at 16 px and Login
// at 17 px, two sizes outside the scale (review 2026-12-06, shell S3).
import { render } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Wordmark } from './Logo';

const SOURCES = import.meta.glob<string>(['../screens/*.tsx', '../shell/*.tsx', '!../**/*.test.tsx'], {
  query: '?raw',
  import: 'default',
  eager: true,
});

describe('the wordmark', () => {
  it('is the lead role by default, with no size in pixels', () => {
    const { container } = render(<Wordmark />);
    const mark = container.firstElementChild as HTMLElement;
    expect(mark.className).toContain('text-lead');
    expect(mark.style.fontSize).toBe('');
  });

  it('takes the title role', () => {
    const { container } = render(<Wordmark size="title" />);
    const mark = container.firstElementChild as HTMLElement;
    expect(mark.className).toContain('text-title');
    expect(mark.className).not.toContain('text-lead');
  });

  it('gets no size in pixels from a page', () => {
    const callers = Object.entries(SOURCES).filter(([, src]) => src.includes('<Wordmark'));
    // Negative control: the sidebar, About and Login show the wordmark.
    expect(callers.length).toBeGreaterThanOrEqual(3);
    for (const [path, src] of callers) expect(src, path).not.toMatch(/<Wordmark[^>]*size=\{\d/);
  });
});
