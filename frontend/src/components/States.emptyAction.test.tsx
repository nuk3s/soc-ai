// The quiet action of an empty state aligns its words with the sentence
// above it (review 2026-12-06, shell S4). A quiet button has no frame, so its
// padding read as an indent of 10 px. The wrapper gives a quiet button a
// negative margin of its padding, as the undo of a receipt does.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { EmptyState } from './States';
import { Button, ButtonLink } from './ui/Button';

/** The rule of the wrapper that applies to a child of this variant and size. */
function pulls(wrapper: HTMLElement, child: HTMLElement): string | null {
  const v = child.dataset.variant;
  const s = child.dataset.size;
  const hit = wrapper.className.split(' ').find((c) => c.startsWith(`[&>[data-variant=${v}][data-size=${s}]]:`));
  return hit ? hit.split(']]:')[1] : null;
}

describe('the action of an empty state', () => {
  it('pulls a quiet button left by its padding, for each size', () => {
    render(
      <EmptyState action={<Button variant="quiet">Show all time</Button>}>
        No investigation matches the search.
      </EmptyState>,
    );
    const button = screen.getByRole('button', { name: 'Show all time' });
    expect(button.dataset.size).toBe('sm');
    // The padding of a small button is px-2.5, so the margin is -ml-2.5.
    expect(button.className).toContain('px-2.5');
    expect(pulls(button.parentElement as HTMLElement, button)).toBe('-ml-2.5');
    const md = render(<Button variant="quiet" size="md">x</Button>).container.firstElementChild as HTMLElement;
    expect(md.className).toContain('px-3');
    expect(pulls(button.parentElement as HTMLElement, md)).toBe('-ml-3');
  });

  it('pulls a quiet link button too', () => {
    render(
      <MemoryRouter>
        <EmptyState
          action={
            <ButtonLink to="/alerts" variant="quiet">
              Start from Alerts
            </ButtonLink>
          }
        />
      </MemoryRouter>,
    );
    const link = screen.getByRole('link', { name: 'Start from Alerts' });
    expect(pulls(link.parentElement as HTMLElement, link)).toBe('-ml-2.5');
  });

  it('leaves a framed button where it is (negative control)', () => {
    render(<EmptyState action={<Button>New hunt</Button>}>No hunt yet.</EmptyState>);
    const button = screen.getByRole('button', { name: 'New hunt' });
    expect(button.dataset.variant).toBe('secondary');
    expect(pulls(button.parentElement as HTMLElement, button)).toBeNull();
  });
});
