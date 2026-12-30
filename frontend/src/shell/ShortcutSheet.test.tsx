// Dogfood 2026-10-19. R1-D16: "?" did nothing outside Alerts while the help
// listed it as a global key. H1-D19: after Escape the focus fell to BODY.
import { act, fireEvent, render, screen } from '@testing-library/react';
import { useEffect } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { KEY_HELP } from '../components/KeyHelpOverlay';
import { NEEDS_YOU_ROW_KEY_HELP } from '../lib/triageKeys';
import { PALETTE_TRIGGER_ATTR } from './platform';
import { ShellProvider } from './ShellContext';
import { useRowKeyHelp } from './pageKeys';
import { ShortcutSheet } from './ShortcutSheet';

const flush = () => act(async () => { await vi.advanceTimersByTimeAsync(0); });

/** A page key layer that owns "?", the way Alerts does: it calls
 *  preventDefault on its own keys. */
function OwnsQuestionMark() {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === '?') e.preventDefault();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);
  return null;
}

const mount = (extra: React.ReactNode = null) =>
  render(
    <ShellProvider>
      <button type="button" {...{ [PALETTE_TRIGGER_ATTR]: '' }}>
        Search or jump to
      </button>
      <input aria-label="Filter" />
      {extra}
      <ShortcutSheet />
    </ShellProvider>,
  );

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('the "?" key', () => {
  it('opens the shortcut help on any page', async () => {
    mount();
    fireEvent.keyDown(document.body, { key: '?', shiftKey: true });
    await flush();
    expect(screen.getByRole('dialog', { name: 'Keyboard shortcuts' })).toBeTruthy();
  });

  it('does nothing while the analyst types in a field', async () => {
    mount();
    fireEvent.keyDown(screen.getByLabelText('Filter'), { key: '?', shiftKey: true });
    await flush();
    expect(screen.queryByRole('dialog', { name: 'Keyboard shortcuts' })).toBeNull();
  });

  it('leaves the key to a page layer that handled it', async () => {
    mount(<OwnsQuestionMark />);
    fireEvent.keyDown(document.body, { key: '?', shiftKey: true });
    await flush();
    expect(screen.queryByRole('dialog', { name: 'Keyboard shortcuts' })).toBeNull();
  });

  it('gives the focus to the palette trigger after Escape when nothing held it', async () => {
    mount();
    (document.activeElement as HTMLElement | null)?.blur?.();
    fireEvent.keyDown(document.body, { key: '?', shiftKey: true });
    await flush();
    fireEvent.keyDown(document, { key: 'Escape' });
    await flush();
    expect(screen.queryByRole('dialog', { name: 'Keyboard shortcuts' })).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Search or jump to' }));
  });
});

// H1-D24. The help listed "⌘K" on Linux.
describe('the shortcut list', () => {
  it('names the palette key of the platform', async () => {
    vi.stubGlobal('navigator', { ...navigator, platform: 'Linux x86_64', userAgent: 'Mozilla/5.0 (X11; Linux x86_64)' });
    mount();
    fireEvent.keyDown(document.body, { key: '?', shiftKey: true });
    await flush();
    const dialog = screen.getByRole('dialog', { name: 'Keyboard shortcuts' });
    expect(dialog.textContent).toContain('Ctrl K');
    expect(dialog.textContent).not.toContain('⌘K');
  });

  it('lists "?" as a key that works on every page', () => {
    expect(KEY_HELP.find((k) => k.keys === '?')?.label).toBe('Show this shortcut help');
  });
});

// V1-S4: the help listed the Alerts row keys on every page.
describe('the page keys', () => {
  afterEach(() => {
    window.history.pushState({}, '', '/');
  });

  it('lists no Alerts row key on another page, and says where they are', async () => {
    window.history.pushState({}, '', '/app/hunts');
    mount();
    fireEvent.keyDown(document.body, { key: '?', shiftKey: true });
    await flush();
    const dialog = screen.getByRole('dialog', { name: 'Keyboard shortcuts' });
    expect(dialog.textContent).not.toContain('Acknowledge the highlighted alert group');
    expect(dialog.textContent).not.toContain('Move to the next or the previous alert group');
    expect(dialog.textContent).toContain('Show this shortcut help');
    // The sheet lists the page keys on every page (review 2026-12-05,
    // system-16), and a page with no row keys lists none.
    expect(screen.queryByTestId('keys-page')).toBeNull();
    expect(screen.getByTestId('keys-go').textContent).toContain('Open Needs you');
    expect(dialog.textContent).toContain('The shortcuts do not fire while you type in a field.');
  });

  it('lists the row keys that the open page registered, under This page', async () => {
    window.history.pushState({}, '', '/app/needs-you');
    const KEYS = [{ keys: 'j / k', label: 'Go to the next row / the previous row' }];
    function Page() {
      useRowKeyHelp(KEYS, 'Row shortcuts act on the row with the accent rail.');
      return null;
    }
    const view = mount(<Page />);
    fireEvent.keyDown(document.body, { key: '?', shiftKey: true });
    await flush();
    const page = screen.getByTestId('keys-page');
    expect(page.textContent).toContain('Go to the next row / the previous row');
    expect(screen.getByRole('dialog', { name: 'Keyboard shortcuts' }).textContent).toContain(
      'Row shortcuts act on the row with the accent rail.',
    );
    // The list leaves with the page.
    view.unmount();
    mount();
    fireEvent.keyDown(document.body, { key: '?', shiftKey: true });
    await flush();
    expect(screen.queryByTestId('keys-page')).toBeNull();
  });

  it('lists the row keys on Alerts', async () => {
    window.history.pushState({}, '', '/app/alerts');
    mount();
    fireEvent.keyDown(document.body, { key: '?', shiftKey: true });
    await flush();
    const dialog = screen.getByRole('dialog', { name: 'Keyboard shortcuts' });
    expect(dialog.textContent).toContain('Acknowledge the highlighted alert group');
    expect(dialog.textContent).toContain('Row shortcuts act on the highlighted alert group.');
    expect(dialog.textContent).toContain('The keys do not fire while you type in a field.');
    // One instruction for a button that has the focus (visual dogfood, AL-28).
    expect(dialog.textContent).toContain('On a button outside the row, a, e and Enter do not act on the row.');
  });
});

// The sheet at 1100 x 800 scrolled on Needs you and on Alerts, and it named
// one action twice: "j / k" and "↓ / ↑" had two lines with one label, and
// "/" and the palette key had two lines for one palette (review 2026-12-06,
// shell S5). Two keys of one action now share a line.
describe('the lines of the sheet', () => {
  afterEach(() => {
    window.history.pushState({}, '', '/');
  });

  /** The label of each line of the sheet, and the text of each key cap. */
  function lines() {
    const dialog = screen.getByRole('dialog', { name: 'Keyboard shortcuts' });
    const rows = [...dialog.querySelectorAll('section > div')];
    return {
      sections: [...dialog.querySelectorAll('section')].map((s) => s.getAttribute('data-testid')),
      labels: rows.map((r) => r.lastElementChild?.textContent ?? ''),
      caps: [...dialog.querySelectorAll('kbd')].map((k) => k.textContent ?? ''),
    };
  }

  /** The values that occur more than once. */
  const twice = (xs: string[]) => xs.filter((x, i) => xs.indexOf(x) !== i);

  it.each([
    ['Needs you', '/app/needs-you', NEEDS_YOU_ROW_KEY_HELP],
    ['Alerts', '/app/alerts', null],
  ] as const)('names each action and each key once on %s, with the keys of the page first', async (_, path, keys) => {
    window.history.pushState({}, '', path);
    function Page() {
      useRowKeyHelp(keys ?? [], undefined, keys != null);
      return null;
    }
    mount(<Page />);
    fireEvent.keyDown(document.body, { key: '?', shiftKey: true });
    await flush();
    const { sections, labels, caps } = lines();
    expect(sections).toEqual(['keys-page', 'keys-go', 'keys-global']);
    expect(twice(labels)).toEqual([]);
    expect(twice(caps)).toEqual([]);
    // The arrows and the palette key share a line with their twin.
    expect(caps).toContain('↓ / ↑');
    expect(caps).toContain('/');
    // Six keys of the page, six page keys and five global keys: 17 lines
    // of 24 px fit a window of 800 px with the head and the note. There were
    // 18 lines of 28 px. The key b of the selection bar is the fifth global
    // key (dogfood round 2, R2-BAR-07).
    expect(labels.length).toBe(17);
    // A line is 24 px: 4 px above and below a key cap of 16 px. At 28 px the
    // body of the Needs you sheet scrolled by 12 px at 1100x800, after the
    // label of "d" took two lines (round 4, R3-S5).
    const keyLines = screen.getAllByTestId('key-line');
    expect(keyLines).toHaveLength(17);
    for (const line of keyLines) {
      expect(line.classList.contains('py-1')).toBe(true);
      expect(line.classList.contains('py-1.5')).toBe(false);
    }
  });

  it('finds a repeated action (negative control)', () => {
    expect(twice(['Move', 'Open', 'Move'])).toEqual(['Move']);
  });
});
