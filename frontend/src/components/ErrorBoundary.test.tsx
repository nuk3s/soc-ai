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
  PAGE_HEADING,
  PAGE_SENTENCE,
  PART_LOAD,
  PART_NO_ANSWER,
  PART_SENTENCE,
  PageNotLoaded,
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
    const onLoad = vi.fn(async () => true);
    render(<PartNotLoaded onLoad={onLoad} />);
    expect(screen.getByRole('alert')).toHaveTextContent(PART_SENTENCE);
    await userEvent.click(screen.getByRole('button', { name: PART_LOAD }));
    expect(onLoad).toHaveBeenCalledTimes(1);
  });

  // NEGATIVE CONTROL of the page form: the banner of the demo is 36 px high.
  it('has no heading', () => {
    render(<PartNotLoaded onLoad={async () => true} />);
    expect(screen.queryByRole('heading')).toBeNull();
  });
});

// Dogfood 2026-12-25, SS-18: a whole page was one thin line, with the button
// between two sentences.
describe('PageNotLoaded', () => {
  it('shows a heading, one sentence, the button and the answer under it', async () => {
    const onLoad = vi.fn(async () => false);
    render(<PageNotLoaded onLoad={onLoad} />);
    const page = screen.getByRole('alert');
    expect(within(page).getByRole('heading', { level: 1 })).toHaveTextContent(PAGE_HEADING);
    expect(page.textContent).toBe(`${PAGE_HEADING}${PAGE_SENTENCE}${PART_LOAD}`);
    const button = within(page).getByRole('button', { name: PART_LOAD });
    await userEvent.click(button);
    expect(onLoad).toHaveBeenCalledTimes(1);
    const answer = await screen.findByText(PART_NO_ANSWER);
    expect(answer.tagName).toBe('P');
    expect(button.compareDocumentPosition(answer) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });
});
