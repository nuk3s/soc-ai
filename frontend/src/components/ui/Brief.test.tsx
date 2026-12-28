// The framed block of an object page: the rail of its state, the one h1, the
// labeled sections, the aside of what waits, and the trail at the foot.
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Brief, BriefSection, LONG_TITLE_CHARS } from './Brief';

describe('Brief', () => {
  it('states the title once as the one h1, with the meta line, the chips and the toolbar', () => {
    render(
      <Brief
        tone="threat"
        testId="brief"
        title="Lead 22 hunt: 192.0.2.10"
        titleTestId="title"
        titleHint="The whole objective."
        meta="Lead hunt, started 2026-11-23 08:22 UTC"
        chips={<span data-testid="chip">Running</span>}
        toolbar={<button type="button">Hunt again</button>}
      >
        <BriefSection label="Why soc-ai hunted">
          <p>soc-ai saw one alert.</p>
        </BriefSection>
      </Brief>,
    );
    const h1 = screen.getByRole('heading', { level: 1 });
    expect(h1).toBe(screen.getByTestId('title'));
    expect(h1.textContent).toBe('Lead 22 hunt: 192.0.2.10');
    expect(h1.className).toContain('text-title');
    expect(h1.getAttribute('title')).toBe('The whole objective.');
    // The page has one h1, and the label of each section is an h2 (panel of
    // 1.6.2, L15).
    expect(screen.getAllByRole('heading')).toHaveLength(2);
    expect(screen.getByRole('heading', { level: 2 }).textContent).toBe('Why soc-ai hunted');
    expect(screen.getByTestId('chip')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Hunt again' })).toBeInTheDocument();
    const frame = screen.getByTestId('brief');
    expect(frame.getAttribute('data-tone')).toBe('threat');
    expect(frame.className).toContain('border-l-2');
    expect(frame.className).toContain('border-l-danger');
    expect(frame.className).toContain('rounded-panel');
  });

  it('draws the rail of each state: amber for a wait, the control border for neutral', () => {
    const { rerender } = render(
      <Brief tone="waits" testId="b" title="T">
        <p>x</p>
      </Brief>,
    );
    expect(screen.getByTestId('b').className).toContain('border-l-warn');
    rerender(
      <Brief tone="neutral" testId="b" title="T">
        <p>x</p>
      </Brief>,
    );
    expect(screen.getByTestId('b').className).toContain('border-l-border-strong');
    expect(screen.getByTestId('b').className).not.toMatch(/border-l-(danger|warn)/);
  });

  it('steps a long title down to the lead role', () => {
    render(
      <Brief tone="neutral" title={'x'.repeat(LONG_TITLE_CHARS + 1)}>
        <p>x</p>
      </Brief>,
    );
    const h1 = screen.getByRole('heading', { level: 1 });
    expect(h1.className).toContain('text-lead');
    expect(h1.className).not.toContain('text-title');
  });

  it('labels each section with the one caps recipe', () => {
    render(
      <Brief tone="neutral" title="T">
        <BriefSection label="What the hunt found" testId="found">
          <p>No threat.</p>
        </BriefSection>
      </Brief>,
    );
    const label = screen.getByText('What the hunt found');
    expect(label.className).toContain('label-caps');
    expect(screen.getByTestId('found').className).toContain('[&_p]:max-w-[80ch]');
  });

  it('tints the aside only when it waits on the analyst, and never boxes it with a border', () => {
    const { rerender } = render(
      <Brief
        tone="waits"
        title="T"
        aside={<p>Decide on the lead.</p>}
        asideLabel="What waits on you"
        asideTestId="next"
        asideWaits
      >
        <p>x</p>
      </Brief>,
    );
    const aside = screen.getByTestId('next');
    expect(aside.tagName).toBe('ASIDE');
    expect(aside.getAttribute('data-waits')).toBe('true');
    expect(aside.firstElementChild?.textContent).toBe('What waits on you');
    expect(aside.firstElementChild?.className).toContain('label-caps');
    expect(aside.className).toContain('bg-warn/[0.06]');
    expect(aside.className).not.toMatch(/(^|\s)border(\s|$)/);
    rerender(
      <Brief tone="neutral" title="T" aside={<p>Nothing waits.</p>} asideTestId="next">
        <p>x</p>
      </Brief>,
    );
    expect(screen.getByTestId('next').className).not.toContain('bg-warn');
  });

  it('puts the trail at the foot and sweeps the top edge while a job runs', () => {
    const { container } = render(
      <Brief tone="neutral" title="T" busy footer={<nav data-testid="trail">Hit, Lead, Hunt</nav>}>
        <p>x</p>
      </Brief>,
    );
    expect(screen.getByTestId('trail')).toBeInTheDocument();
    expect(container.querySelector('.animate-scanline-slow')).not.toBeNull();
  });

  it('NEGATIVE CONTROL: no aside, no footer and no sweep when none is given', () => {
    const { container } = render(
      <Brief tone="neutral" title="T">
        <p>x</p>
      </Brief>,
    );
    expect(container.querySelector('aside')).toBeNull();
    expect(container.querySelector('.animate-scanline-slow')).toBeNull();
  });
});

// Review 2026-12-05, shell-f12: below xl the columns stack, and the block of
// what waits follows the answer. The aside that does not wait comes after it.
describe('Brief order of the block below', () => {
  it('puts the block below before an aside that does not wait while the columns stack', () => {
    render(
      <Brief tone="neutral" title="t" aside={<p>evidence</p>} asideTestId="aside" below={<p>waits</p>} belowTestId="below">
        <p>answer</p>
      </Brief>,
    );
    const below = screen.getByTestId('below');
    const aside = screen.getByTestId('aside');
    // The block below joins the grid at the full width.
    expect(below.parentElement).toBe(aside.parentElement);
    expect(below.classList.contains('order-2')).toBe(true);
    expect(below.classList.contains('col-span-full')).toBe(true);
    expect(below.classList.contains('xl:order-3')).toBe(true);
    expect(aside.classList.contains('order-3')).toBe(true);
    expect(aside.classList.contains('xl:order-2')).toBe(true);
  });

  it('NEGATIVE CONTROL: an aside that waits keeps its place, and the block below stays under the grid', () => {
    render(
      <Brief tone="waits" title="t" aside={<p>decide</p>} asideTestId="aside" asideWaits below={<p>more</p>} belowTestId="below">
        <p>answer</p>
      </Brief>,
    );
    const below = screen.getByTestId('below');
    const aside = screen.getByTestId('aside');
    expect(below.parentElement).not.toBe(aside.parentElement);
    expect(below.classList.contains('order-2')).toBe(false);
    expect(aside.classList.contains('order-3')).toBe(false);
  });

  // The main column holds order-1. An aside with no order took order 0 and
  // stood at the left, in the wide column, on the hunt and the campaign page.
  it('keeps the aside after the main column on a brief with no block below', () => {
    render(
      <Brief tone="waits" title="t" aside={<p>decide</p>} asideTestId="aside" asideWaits>
        <p data-testid="answer">answer</p>
      </Brief>,
    );
    const aside = screen.getByTestId('aside');
    const main = screen.getByTestId('answer').parentElement as HTMLElement;
    expect(main.classList.contains('order-1')).toBe(true);
    expect(aside.classList.contains('order-2')).toBe(true);
  });
});
