// Walk 4 (2026-12-07, shell-y10): the clock and the account button drew a
// second ring form, 1 px with no offset, that touched the text. They draw
// the one ring of index.css: 2 px with an offset of 2 px.
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { TopbarClock } from './TopbarClock';

const SOURCES = import.meta.glob<string>(['./TopbarClock.tsx', './AccountMenu.tsx'], {
  query: '?raw',
  import: 'default',
  eager: true,
});

describe('the focus ring of the clock and the account button', () => {
  it('leaves the ring of index.css on the clock', () => {
    render(<TopbarClock />);
    const button = screen.getByTestId('topbar-clock-button');
    expect(button.className).not.toMatch(/outline-none|focus-visible:ring/);
  });

  it('draws no second ring form in the account button', () => {
    const source = SOURCES['./AccountMenu.tsx'];
    const trigger = source.split('\n').find((l) => l.includes('border-t border-border px-1 pb-1 pt-2.5'));
    expect(trigger).toBeDefined();
    expect(trigger).not.toMatch(/outline-none|focus-visible:ring/);
    // NEGATIVE CONTROL: the menu items keep their own ring form, so the
    // reader can see the form it checks.
    expect(source).toMatch(/focus-visible:ring-1/);
  });
});
