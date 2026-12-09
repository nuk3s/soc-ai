// Nothing moves on load: the page reserves its height (design system, rule
// "Nothing moves on load", review 2026-12-06, shell-w2 and decide-w13). A
// page showed one spinner at y=300 on an empty canvas, and the whole page
// jumped in when the read landed. The skeleton of a page draws the frame of
// the page with dim bars of fixed width, so the header stands at the same y
// before and after the load.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import {
  ListSkeleton,
  ObjectSkeleton,
  PendingCount,
  RouteFallback,
  SkeletonRows,
  routeSkeleton,
} from './States';

const at = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <RouteFallback />
    </MemoryRouter>,
  );

describe('the skeleton of a route', () => {
  it.each([
    ['/needs-you', 'Needs you'],
    ['/alerts', 'Alerts'],
    ['/investigations', 'Investigations'],
    ['/hosts', 'Hosts'],
    ['/campaigns', 'Campaigns'],
    ['/hunts', 'Hunts'],
    ['/notifications', 'Notifications'],
    ['/operate', 'Status'],
  ])('draws the list header of %s with the true title', (path, title) => {
    expect(routeSkeleton(path)).toEqual({ kind: 'list', title });
    at(path);
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe(title);
    expect(screen.getByTestId('list-skeleton')).toBeInTheDocument();
    // The count of the header is a dim bar, never a number.
    expect(screen.getByRole('img', { name: 'counting' })).toBeInTheDocument();
    expect(screen.getByTestId('list-skeleton').textContent).not.toMatch(/\d/);
  });

  it.each([
    ['/investigation/01M35RHYHYZSHCK4WDZJ798FET', 'Loading investigation'],
    ['/hunts/01HUNT', 'Loading hunt'],
    ['/leads/23', 'Reading the lead'],
    ['/campaigns/1', 'Reading the campaign'],
    ['/hosts/agent%3A7f3a', 'Loading host'],
    ['/entity/10.1.2.3', 'Loading entity'],
    ['/needs-you/rule/ET%20SCAN', 'Reading the rule'],
  ])('draws the object frame of %s', (path, label) => {
    expect(routeSkeleton(path)).toMatchObject({ kind: 'object', label });
    at(path);
    expect(screen.getByTestId('object-skeleton')).toBeInTheDocument();
    expect(screen.getByText(label)).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: a path outside the shell keeps the spinner', () => {
    expect(routeSkeleton('/login')).toBeNull();
    expect(routeSkeleton('/')).toBeNull();
    expect(routeSkeleton('/config')).toBeNull();
    at('/login');
    expect(screen.queryByTestId('list-skeleton')).toBeNull();
    expect(screen.queryByTestId('object-skeleton')).toBeNull();
    expect(screen.getByRole('status', { name: 'loading' })).toBeInTheDocument();
  });

  it('keeps the spinner outside a router', () => {
    render(<RouteFallback />);
    expect(screen.getByRole('status', { name: 'loading' })).toBeInTheDocument();
  });

  it('gives the rule page the full width, as the page has', () => {
    expect(routeSkeleton('/needs-you/rule/x')).toMatchObject({ wide: true });
    const { container } = at('/needs-you/rule/x');
    expect((container.firstElementChild as HTMLElement).className).not.toContain('max-w-workstation');
    // NEGATIVE CONTROL: another object page holds to the workstation width.
    const other = at('/campaigns/1');
    expect((other.container.firstElementChild as HTMLElement).className).toContain('max-w-workstation');
  });
});

describe('the skeleton of an object page', () => {
  it('draws a Brief frame with the neutral rail, with no heading until the title lands', () => {
    render(<ObjectSkeleton label="Loading investigation" />);
    const frame = screen.getByTestId('object-skeleton').querySelector('section');
    expect(frame?.getAttribute('data-tone')).toBe('neutral');
    expect(frame?.className).toContain('border-l-border-strong');
    // The title keeps the geometry of the h1 of the Brief and is no heading.
    const title = screen.getByTestId('object-skeleton-title');
    expect(title.tagName).toBe('DIV');
    expect(title.className).toContain('text-title');
    expect(screen.queryByRole('heading')).toBeNull();
    expect(screen.getByText('Loading investigation').className).toContain('sr-only');
  });

  it('draws the place of the back link, and none when the page draws its own', () => {
    const { container, rerender } = render(<ObjectSkeleton label="Loading hunt" />);
    const bars = () => container.querySelectorAll('[data-testid="object-skeleton"] > [aria-hidden] [data-skeleton-bar]');
    expect(bars()).toHaveLength(1);
    rerender(<ObjectSkeleton label="Loading hunt" back={false} />);
    expect(bars()).toHaveLength(0);
  });

  // triage-x12: the frame was 184 px on every page. The loaded brief of an
  // investigation was near 680 px at 1440, so the content under it moved
  // down by about 500 px when the read landed.
  const minHeight = (label: string) => {
    const { unmount } = render(<ObjectSkeleton label={label} />);
    const cls = screen.getByTestId('object-skeleton').querySelector('section')?.className ?? '';
    unmount();
    const m = cls.match(/\bmin-h-\[(\d+)px\]/);
    return m ? Number(m[1]) : null;
  };

  it('holds the height of the loaded brief of each object page', () => {
    expect(minHeight('Loading investigation')).toBe(678);
    expect(minHeight('Loading hunt')).toBe(468);
    expect(minHeight('Reading the lead')).toBe(348);
    expect(minHeight('Reading the campaign')).toBe(358);
    expect(minHeight('Loading host')).toBe(308);
  });

  it('gives the routed skeleton of each object path the same height as the page skeleton', () => {
    for (const path of ['/investigation/x', '/hunts/x', '/leads/1', '/campaigns/1', '/hosts/x']) {
      const s = routeSkeleton(path);
      expect(s?.kind).toBe('object');
      expect(minHeight(s && s.kind === 'object' ? s.label : '')).toBeGreaterThan(300);
    }
  });

  it('NEGATIVE CONTROL: a page with no measured brief keeps the frame of the bars', () => {
    expect(minHeight('Loading entity')).toBeNull();
    expect(minHeight('Reading the rule')).toBeNull();
  });
});

describe('the bars and reduced motion', () => {
  const all = () => [
    ...document.querySelectorAll<HTMLElement>('[data-skeleton-bar], [data-pending-count]'),
  ];

  it('pulse only for a reader who allows motion', () => {
    render(
      <>
        <ObjectSkeleton label="Loading host" />
        <ListSkeleton title="Hosts" />
        <SkeletonRows label="Loading machines" />
        <PendingCount />
      </>,
    );
    const bars = all();
    expect(bars.length).toBeGreaterThan(20);
    for (const bar of bars) {
      const classes = bar.className.split(/\s+/);
      expect(classes).toContain('motion-safe:animate-skeleton');
      // NEGATIVE CONTROL: no bar pulses with an unprefixed animation.
      expect(classes.filter((c) => c.startsWith('animate-'))).toEqual([]);
      // The reduced-motion block of index.css exempts role="status" and its
      // children. A bar under that role would pulse again.
      expect(bar.closest('[role="status"]')).toBeNull();
    }
  });

  // Walk 3 (2026-12-06, shell-x15): on surface-3 the bars were nearly the
  // color of the page. Each bar is one step lighter.
  it('draws each bar one step lighter than a raised surface', () => {
    render(
      <>
        <ObjectSkeleton label="Loading host" />
        <PendingCount />
      </>,
    );
    const bars = all();
    expect(bars.length).toBeGreaterThan(0);
    for (const bar of bars) {
      const classes = bar.className.split(/\s+/);
      expect(classes).toContain('bg-border-2');
      // NEGATIVE CONTROL: no bar keeps the fill of a raised surface.
      expect(classes).not.toContain('bg-surface-3');
    }
  });

  it('has a fixed width, so nothing moves when the text lands', () => {
    render(<SkeletonRows label="Loading machines" />);
    const widths = all().map((bar) => bar.style.width);
    expect(widths.every((w) => /^\d+px$/.test(w))).toBe(true);
    expect(screen.getAllByText('Loading machines')).toHaveLength(1);
    expect(screen.getByTestId('skeleton-rows').querySelectorAll(':scope > div')).toHaveLength(6);
  });
});
