// The last-resort boundary: without it, any render/lazy error blanks the whole
// SPA. Pins both halves of the contract — transparent pass-through when
// healthy, and the reload card (plain words, a link to Needs you, the message
// folded behind Details, and a working Reload) when a child throws.
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  CRASH_HOME_LINK,
  CRASH_NEXT,
  CRASH_SENTENCE,
  ErrorBoundary,
  PART_LOAD,
  PART_SENTENCE,
  PartNotLoaded,
} from './ErrorBoundary';

afterEach(() => {
  vi.restoreAllMocks();
});

describe('ErrorBoundary', () => {
  it('renders children untouched when nothing throws', () => {
    render(
      <ErrorBoundary>
        <div>healthy screen</div>
      </ErrorBoundary>,
    );
    expect(screen.getByText('healthy screen')).toBeInTheDocument();
    expect(screen.queryByText('This page could not load')).toBeNull();
  });

  it('shows the reload card with the error message when a child throws; Reload reloads', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {}); // React logs the caught error
    const reload = vi
      .spyOn(window.location, 'reload')
      .mockImplementation(() => {}); // happy-dom: configurable (jsdom's is not)
    const Bomb = () => {
      throw new Error('kaboom during render');
    };
    render(
      <ErrorBoundary>
        <Bomb />
      </ErrorBoundary>,
    );
    expect(screen.getByText('This page could not load')).toBeInTheDocument();
    expect(screen.getByText(/kaboom during render/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Reload' }));
    expect(reload).toHaveBeenCalledTimes(1);
  });

  // The card showed the raw error message as its only text, and Reload as its
  // only way out. A data error fails again on a reload (outside review 2, A2).
  it('states the failure in plain words, links to Needs you and folds the error text', () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const Bomb = () => {
      throw new TypeError("Cannot read properties of undefined (reading 'map')");
    };
    render(
      <ErrorBoundary>
        <Bomb />
      </ErrorBoundary>,
    );
    const card = screen.getByTestId('route-error');
    expect(card).toHaveTextContent(CRASH_SENTENCE);
    expect(card).toHaveTextContent(CRASH_NEXT);
    const home = screen.getByRole('link', { name: CRASH_HOME_LINK });
    expect(home.getAttribute('href')).toMatch(/\/needs-you$/);
    // The technical text sits in a closed fold named Details.
    const details = screen.getByTestId('route-error-details');
    expect(details.tagName).toBe('DETAILS');
    expect(details).not.toHaveAttribute('open');
    expect(within(details).getByText('Details').tagName).toBe('SUMMARY');
    expect(details).toHaveTextContent("TypeError: Cannot read properties of undefined (reading 'map')");
    // The message is in the fold and nowhere else on the card.
    const outside = card.cloneNode(true) as HTMLElement;
    outside.querySelector('details')?.remove();
    expect(outside.textContent).not.toContain('Cannot read properties');
  });
});

describe('PartNotLoaded', () => {
  it('states the failure and calls onLoad at a press', async () => {
    const onLoad = vi.fn();
    render(<PartNotLoaded onLoad={onLoad} />);
    expect(screen.getByRole('alert')).toHaveTextContent(PART_SENTENCE);
    await userEvent.click(screen.getByRole('button', { name: PART_LOAD }));
    expect(onLoad).toHaveBeenCalledTimes(1);
  });
});
