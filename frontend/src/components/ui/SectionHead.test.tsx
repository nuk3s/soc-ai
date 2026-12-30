// The one head of a section (review 2026-12-06, round 4, fC). The walk
// measured four recipes of one head on the object pages: a 15 px title
// outside a frame, a 13 px title with an accent icon in a frame, a 15 px
// title with an icon in a frame, and a strip with the count in the title.
import { fireEvent, render, screen } from '@testing-library/react';
import { useState } from 'react';
import { describe, expect, it } from 'vitest';
import { Panel, PanelHeader } from '../Panel';
import { SECTION_TITLE, SectionHead } from './SectionHead';

describe('SectionHead', () => {
  it('is an h2 in the lead role at weight 600, with the count and the note outside the heading', () => {
    render(<SectionHead title="Findings" count={6} countTestId="c" note="Last 24 hours" noteTestId="n" />);
    const h = screen.getByRole('heading', { level: 2, name: 'Findings' });
    for (const c of SECTION_TITLE.split(' ')) expect(h.className).toContain(c);
    expect(screen.getByTestId('c').textContent).toBe('6');
    expect(screen.getByTestId('n').textContent).toBe('Last 24 hours');
    expect(screen.getByTestId('n').className).toContain('text-meta');
    // The name of the heading is the title alone.
    expect(h.contains(screen.getByTestId('c'))).toBe(false);
    expect(h.contains(screen.getByTestId('n'))).toBe(false);
  });

  it('shows no count when the caller gives none, and holds the place of an unknown count', () => {
    const { rerender } = render(<SectionHead title="Peers" countTestId="c" />);
    expect(screen.queryByTestId('c')).toBeNull();
    rerender(<SectionHead title="Peers" count={null} countTestId="c" />);
    expect(screen.getByTestId('c').getAttribute('data-state')).toBe('unknown');
  });

  it('puts the actions at the right', () => {
    render(<SectionHead title="Facts" actions={<button type="button">Edit</button>} />);
    const action = screen.getByRole('button', { name: 'Edit' });
    expect(action.parentElement?.className).toContain('ml-auto');
  });

  it('makes the title the button of a fold, and shows the summary only while closed', () => {
    function Fold() {
      const [open, setOpen] = useState(true);
      return (
        <SectionHead
          title="Entity scope"
          open={open}
          onToggle={() => setOpen((o) => !o)}
          summary="The graph has 2 entities."
          controls="body"
        />
      );
    }
    render(<Fold />);
    const button = screen.getByRole('button', { name: 'Entity scope' });
    expect(button.closest('h2')).not.toBeNull();
    expect(button.getAttribute('aria-expanded')).toBe('true');
    expect(button.getAttribute('aria-controls')).toBe('body');
    expect(screen.queryByText('The graph has 2 entities.')).toBeNull();
    fireEvent.click(button);
    expect(button.getAttribute('aria-expanded')).toBe('false');
    expect(screen.getByText('The graph has 2 entities.')).toBeTruthy();
  });

  it('names the fold button with more than the title when the caller asks', () => {
    render(<SectionHead title="Members" open={false} onToggle={() => {}} toggleLabel="Members: 4 machines" />);
    expect(screen.getByRole('button', { name: 'Members: 4 machines' })).toBeTruthy();
    // The heading keeps the title as its name.
    expect(screen.getByRole('heading', { name: 'Members' })).toBeTruthy();
  });

  it('draws the divider of a framed head, and no divider on a closed fold or when the caller drops it', () => {
    const { rerender, container } = render(<SectionHead framed title="Addresses" />);
    const head = () => container.querySelector('[data-section-head]') as HTMLElement;
    expect(head().className).toContain('border-b');
    expect(head().className).toContain('px-4');
    // NEGATIVE CONTROLS: a closed fold, a head with no divider, and an
    // unframed head draw no line.
    rerender(<SectionHead framed title="Addresses" open={false} onToggle={() => {}} />);
    expect(head().className).not.toContain('border-b');
    rerender(<SectionHead framed divider={false} title="Addresses" />);
    expect(head().className).not.toContain('border-b');
    rerender(<SectionHead title="Addresses" />);
    expect(head().className).not.toContain('border-b');
    expect(head().className).toContain('mb-3');
    rerender(<SectionHead flush title="Addresses" />);
    expect(head().className).not.toContain('mb-3');
  });
});

describe('PanelHeader', () => {
  it('is the framed SectionHead: an h2 with the count as a badge and no icon', () => {
    const { container } = render(
      <Panel>
        <PanelHeader title="Hunts on this lead" count={3} right={<span>Fresh</span>} />
      </Panel>,
    );
    expect(screen.getByRole('heading', { level: 2, name: 'Hunts on this lead' })).toBeTruthy();
    const head = container.querySelector('[data-section-head]') as HTMLElement;
    expect(head.className).toContain('border-b');
    expect(head.querySelector('[data-tone="neutral"]')?.textContent).toBe('3');
    expect(head.querySelector('svg')).toBeNull();
  });
});
