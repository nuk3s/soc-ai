// Review 2026-12-05, system-16: "g" then a letter opens one of the six work
// pages. The second key belongs to the chord: "c" does not open Ask soc-ai,
// and "a" does not reach the key layer of the Alerts page.
import { act, fireEvent, render, screen } from '@testing-library/react';
import { useEffect } from 'react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { GO_KEY_HELP, GO_KEYS, goTarget, useGoKeys } from './pageKeys';
import { ShellProvider } from './ShellContext';

function Address() {
  return <div data-testid="address">{useLocation().pathname}</div>;
}

function Keys() {
  useGoKeys();
  return null;
}

/** A page layer that listens to "a" and "c", the way Alerts and Ask do. */
function Layer({ seen }: { seen: string[] }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => seen.push(e.key);
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [seen]);
  return null;
}

const mount = (seen: string[] = []) =>
  render(
    <MemoryRouter initialEntries={['/operate']}>
      <ShellProvider>
        <Keys />
        <Layer seen={seen} />
        <input aria-label="Filter" />
        <Address />
      </ShellProvider>
    </MemoryRouter>,
  );

const press = (key: string, target: Element = document.body) => fireEvent.keyDown(target, { key });
const address = () => screen.getByTestId('address').textContent;

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

describe('the page keys', () => {
  it('map the six letters to the six work pages', () => {
    expect(GO_KEYS.map((g) => g.key).join('')).toBe('naichu');
    expect(goTarget('n')).toBe('/needs-you');
    expect(goTarget('u')).toBe('/hunts');
    expect(goTarget('z')).toBeNull();
    expect(GO_KEY_HELP[0]).toEqual({ keys: 'g n', label: 'Open Needs you' });
  });

  it('opens a page on "g" then its letter', () => {
    mount();
    press('g');
    press('h');
    expect(address()).toBe('/hosts');
    press('g');
    press('n');
    expect(address()).toBe('/needs-you');
  });

  it('keeps the second key from every other layer', () => {
    const seen: string[] = [];
    mount(seen);
    press('g');
    press('c');
    expect(address()).toBe('/campaigns');
    press('g');
    press('a');
    expect(address()).toBe('/alerts');
    // The layer saw each "g", and no "c" and no "a".
    expect(seen).toEqual(['g', 'g']);
  });

  it('does nothing while the analyst types in a field', () => {
    mount();
    const field = screen.getByLabelText('Filter');
    press('g', field);
    press('h', field);
    expect(address()).toBe('/operate');
  });

  // Panel 1.6.2, F1: the chord ended after 1.5 s. The late "a" then reached
  // Alerts and acknowledged the highlighted group.
  it.each([[['g']], [['g', 'g']]])('%j, a pause, then "a" opens Alerts and acknowledges nothing', (first) => {
    const seen: string[] = [];
    mount(seen);
    for (const k of first) {
      press(k);
      act(() => {
        vi.advanceTimersByTime(10_000);
      });
    }
    press('a');
    expect(address()).toBe('/alerts');
    expect(seen).not.toContain('a');
  });

  it('ends the chord on another key and on a press of the pointer', () => {
    const seen: string[] = [];
    mount(seen);
    press('g');
    press('x');
    press('a');
    press('g');
    fireEvent.pointerDown(document.body);
    press('h');
    expect(address()).toBe('/operate');
    expect(seen).toEqual(['g', 'x', 'a', 'g', 'h']);
  });

  it('does not fire with a modifier key', () => {
    mount();
    press('g');
    fireEvent.keyDown(document.body, { key: 'h', ctrlKey: true });
    expect(address()).toBe('/operate');
  });

  // Review 2026-12-06, shell-r2. Five dialogs set aria-modal and push no
  // modal, so "g" then "h" left the page with the dialog and its draft.
  it('does nothing while a modal dialog is open, also one outside the modal stack', () => {
    mount();
    const dialog = document.createElement('div');
    dialog.setAttribute('role', 'dialog');
    dialog.setAttribute('aria-modal', 'true');
    const button = document.createElement('button');
    dialog.appendChild(button);
    document.body.appendChild(dialog);
    try {
      press('g', button);
      press('h', button);
      expect(address()).toBe('/operate');
    } finally {
      dialog.remove();
    }
    // Negative control: with the dialog closed the same keys open the page.
    press('g');
    press('h');
    expect(address()).toBe('/hosts');
  });

  // Skeptic round 4, shell-r2: no test guarded the reset of a pressed g. A g
  // before the dialog opened, a key under the dialog, and a key after the
  // close within the chord time completed the old chord.
  it('forgets a g pressed before a modal dialog opened', () => {
    mount();
    press('g');
    const dialog = document.createElement('div');
    dialog.setAttribute('role', 'dialog');
    dialog.setAttribute('aria-modal', 'true');
    const button = document.createElement('button');
    dialog.appendChild(button);
    document.body.appendChild(dialog);
    try {
      press('h', button);
      expect(address()).toBe('/operate');
    } finally {
      dialog.remove();
    }
    press('h');
    expect(address()).toBe('/operate');
  });

  it('does not count a dialog that is not modal', () => {
    mount();
    const panel = document.createElement('div');
    panel.setAttribute('role', 'dialog');
    document.body.appendChild(panel);
    try {
      press('g');
      press('h');
      expect(address()).toBe('/hosts');
    } finally {
      panel.remove();
    }
  });
});
